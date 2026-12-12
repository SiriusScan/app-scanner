package scribe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	sdk "github.com/SiriusScan/scribe"
	"golang.org/x/net/dns/dnsmessage"
)

// Extended defensive DNS integrity and DANE capability names.
const (
	CapDNSAXFRSummary   = "dns.axfr_summary"
	CapDNSDSCheck       = "dns.ds_check"
	CapDNSZONEMDVerify  = "dns.zonemd_verify"
	CapDNSDANESMTPCheck = "dns.dane_smtp_check"
)

const (
	dnsExtTypeMD     = dnsmessage.Type(3)
	dnsExtTypeMF     = dnsmessage.Type(4)
	dnsExtTypeMB     = dnsmessage.Type(7)
	dnsExtTypeMG     = dnsmessage.Type(8)
	dnsExtTypeMR     = dnsmessage.Type(9)
	dnsExtTypeMINFO  = dnsmessage.Type(14)
	dnsExtTypeRP     = dnsmessage.Type(17)
	dnsExtTypeAFSDB  = dnsmessage.Type(18)
	dnsExtTypeRT     = dnsmessage.Type(21)
	dnsExtTypeSIG    = dnsmessage.Type(24)
	dnsExtTypePX     = dnsmessage.Type(26)
	dnsExtTypeNXT    = dnsmessage.Type(30)
	dnsExtTypeNAPTR  = dnsmessage.Type(35)
	dnsExtTypeKX     = dnsmessage.Type(36)
	dnsExtTypeDNSKEY = dnsmessage.Type(48)
	dnsExtTypeZONEMD = dnsmessage.Type(63)
	dnsExtTypeAXFR   = dnsmessage.Type(252)

	dnsExtRCodeNotAuth = dnsmessage.RCode(9)

	dnsExtMaxAXFRWireBytes = 512 << 10 // 512 KiB
	dnsExtMaxAXFRRecords   = 2048
	dnsExtMaxPolicyEntries = 64
	dnsExtMaxTLSADataBytes = 65536

	dnsExtSMTPTimeout      = 6 * time.Second
	dnsExtSMTPMaxLineBytes = 4096
	dnsExtSMTPMaxLines     = 64
	dnsExtSMTPMaxReplySize = 16384
)

// DNSAXFRSummary implements "dns.axfr_summary": a strictly bounded TCP AXFR
// probe that counts answer RRs and verifies opening/closing SOA serials without
// retaining or returning any zone record contents.
func DNSAXFRSummary(ctx context.Context, target sdk.Target, args []any) (any, error) {
	if ctx == nil {
		return nil, fmt.Errorf("DNS context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if target.Protocol != "tcp" || target.Port == 0 || target.TLS {
		return nil, fmt.Errorf("dns.axfr_summary requires an explicit non-TLS TCP endpoint")
	}
	opts, err := dnsExtParseOpts(args, CapDNSAXFRSummary)
	if err != nil {
		return nil, err
	}
	canonicalZone, err := dnsExtParseZoneOpt(opts, "zone", CapDNSAXFRSummary)
	if err != nil {
		return nil, err
	}

	snap, err := dnsExtFetchAXFR(ctx, target, canonicalZone, false)
	if err != nil {
		return nil, err
	}

	return map[string]any{
		"complete":           snap.summaryComplete,
		"rcode":              snap.rcode,
		"transfer_completed": snap.transferCompleted,
		"record_count":       snap.recordCount,
		"soa_serial":         int64(snap.soaSerial),
		"truncated":          snap.truncated,
	}, nil
}

// DNSDSCheck implements "dns.ds_check": queries the authoritative DNSKEY RRset
// for a zone and verifies whether any supported parent DS record (SHA-256 or
// SHA-384) matches an eligible (protocol=3, zone-key, non-revoked) DNSKEY.
func DNSDSCheck(ctx context.Context, target sdk.Target, args []any) (any, error) {
	if ctx == nil {
		return nil, fmt.Errorf("DNS context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if target.Port == 0 || (target.Protocol != "udp" && target.Protocol != "tcp") || target.TLS {
		return nil, fmt.Errorf("dns.ds_check requires an explicit non-TLS UDP or TCP endpoint")
	}
	opts, err := dnsExtParseOpts(args, CapDNSDSCheck)
	if err != nil {
		return nil, err
	}
	canonicalZone, err := dnsExtParseZoneOpt(opts, "zone", CapDNSDSCheck)
	if err != nil {
		return nil, err
	}
	dsRecords, supportedDSCount, err := dnsExtParseParentDSOpt(opts)
	if err != nil {
		return nil, err
	}

	wireFQDN := canonicalZone + "."
	wireName, err := dnsmessage.NewName(wireFQDN)
	if err != nil {
		return nil, fmt.Errorf("encode DNS zone name: %w", err)
	}
	canonicalOwnerWire, _, err := dnsExtCanonicalWireName(wireName)
	if err != nil {
		return nil, fmt.Errorf("canonicalize DNS zone name: %w", err)
	}

	reqID, err := dnsExtRandomID()
	if err != nil {
		return nil, err
	}

	optHeader := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(".")}
	if err := optHeader.SetEDNS0(4096, dnsmessage.RCodeSuccess, true); err != nil {
		return nil, fmt.Errorf("configure EDNS0 OPT record: %w", err)
	}

	queryMsg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               reqID,
			RecursionDesired: false,
		},
		Questions: []dnsmessage.Question{{
			Name:  wireName,
			Type:  dnsExtTypeDNSKEY,
			Class: dnsmessage.ClassINET,
		}},
		Additionals: []dnsmessage.Resource{{
			Header: optHeader,
			Body:   &dnsmessage.OPTResource{},
		}},
	}
	queryWire, err := queryMsg.Pack()
	if err != nil {
		return nil, fmt.Errorf("pack DNSKEY query: %w", err)
	}

	qctx, cancel := context.WithTimeout(ctx, defaultDNSTimeout)
	defer cancel()

	reply, err := exchangeDNSWire(qctx, target.Protocol, dnsExtTargetAddr(target), queryWire)
	if err != nil {
		return nil, err
	}

	var p dnsmessage.Parser
	header, err := p.Start(reply)
	if err != nil {
		return nil, fmt.Errorf("malformed DNSKEY reply header: %w", err)
	}
	if header.ID != reqID {
		return nil, fmt.Errorf("DNSKEY reply transaction ID mismatch")
	}
	if !header.Response {
		return nil, fmt.Errorf("DNSKEY message is not a response")
	}
	if header.OpCode != 0 {
		return nil, fmt.Errorf("DNSKEY reply opcode %d does not match QUERY", header.OpCode)
	}

	q, err := p.Question()
	if err != nil {
		return nil, fmt.Errorf("DNSKEY reply missing question section: %w", err)
	}
	if !strings.EqualFold(q.Name.String(), wireFQDN) || q.Type != dnsExtTypeDNSKEY || q.Class != dnsmessage.ClassINET {
		return nil, fmt.Errorf("DNSKEY reply question does not match query")
	}
	if _, err := p.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		return nil, fmt.Errorf("DNSKEY reply contains unexpected extra question")
	}

	truncated := header.Truncated
	var dnskeyCount int64
	var eligibleKeys []dnsExtDNSKEY

	for entries := 0; ; entries++ {
		h, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("malformed DNSKEY answer header: %w", err)
		}
		if entries >= maxDNSAnswerEntries {
			truncated = true
			if err := p.SkipAnswer(); err != nil {
				return nil, fmt.Errorf("malformed DNSKEY answer: %w", err)
			}
			continue
		}
		if !strings.EqualFold(h.Name.String(), wireFQDN) || h.Class != dnsmessage.ClassINET || h.Type != dnsExtTypeDNSKEY {
			if err := p.SkipAnswer(); err != nil {
				return nil, fmt.Errorf("malformed DNS answer: %w", err)
			}
			continue
		}
		u, err := p.UnknownResource()
		if err != nil {
			return nil, fmt.Errorf("malformed DNSKEY resource: %w", err)
		}
		if len(u.Data) < 4 {
			return nil, fmt.Errorf("malformed DNSKEY resource: rdata shorter than 4 bytes")
		}
		dnskeyCount++
		flags := binary.BigEndian.Uint16(u.Data[0:2])
		protocol := u.Data[2]
		algorithm := u.Data[3]
		// Eligible ZSK/KSK: protocol == 3, Zone Key bit (0x0100) set, REVOKE bit (0x0080) clear.
		if protocol == 3 && (flags&0x0100) != 0 && (flags&0x0080) == 0 {
			rdataCopy := append([]byte(nil), u.Data...)
			eligibleKeys = append(eligibleKeys, dnsExtDNSKEY{
				keyTag:    dnsExtComputeKeyTag(rdataCopy),
				algorithm: algorithm,
				rdata:     rdataCopy,
			})
		}
	}
	if err := p.SkipAllAuthorities(); err != nil {
		return nil, fmt.Errorf("malformed DNSKEY authority section: %w", err)
	}
	if err := p.SkipAllAdditionals(); err != nil {
		return nil, fmt.Errorf("malformed DNSKEY additional section: %w", err)
	}

	rcodeName := dnsExtRCodeName(header.RCode)
	complete := !truncated && header.RCode == dnsmessage.RCodeSuccess

	var matchedDSCount int64
	if complete && supportedDSCount > 0 && len(eligibleKeys) > 0 {
		for _, ds := range dsRecords {
			if !ds.supported {
				continue
			}
			for _, key := range eligibleKeys {
				if key.keyTag != ds.keyTag || key.algorithm != ds.algorithm {
					continue
				}
				digest, ok := dnsExtComputeDSDigest(canonicalOwnerWire, key.rdata, ds.digestType)
				if ok && subtle.ConstantTimeCompare(digest, ds.digest) == 1 {
					matchedDSCount++
					break
				}
			}
		}
	}

	dsMismatch := complete && !truncated && header.RCode == dnsmessage.RCodeSuccess && supportedDSCount > 0 && matchedDSCount == 0

	return map[string]any{
		"complete":              complete,
		"rcode":                 rcodeName,
		"authoritative":         header.Authoritative,
		"truncated":             truncated,
		"dnskey_count":          dnskeyCount,
		"eligible_dnskey_count": int64(len(eligibleKeys)),
		"supported_ds_count":    supportedDSCount,
		"matched_ds_count":      matchedDSCount,
		"ds_mismatch":           dsMismatch,
	}, nil
}

// DNSZONEMDVerify implements "dns.zonemd_verify": fetches a bounded TCP AXFR
// snapshot, verifies opening/closing SOA consistency, and validates any apex
// RFC 8976 ZONEMD (Simple scheme, SHA-384 / SHA-512) digest over canonicalized
// zone records without returning any zone contents.
func DNSZONEMDVerify(ctx context.Context, target sdk.Target, args []any) (any, error) {
	if ctx == nil {
		return nil, fmt.Errorf("DNS context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if target.Protocol != "tcp" || target.Port == 0 || target.TLS {
		return nil, fmt.Errorf("dns.zonemd_verify requires an explicit non-TLS TCP endpoint")
	}
	opts, err := dnsExtParseOpts(args, CapDNSZONEMDVerify)
	if err != nil {
		return nil, err
	}
	canonicalZone, err := dnsExtParseZoneOpt(opts, "zone", CapDNSZONEMDVerify)
	if err != nil {
		return nil, err
	}

	snap, err := dnsExtFetchAXFR(ctx, target, canonicalZone, true)
	if err != nil {
		return nil, err
	}

	// Verification requires a complete, non-truncated AXFR snapshot with matching opening/closing SOA serials.
	if !snap.transferCompleted || snap.truncated || snap.rcode != "NOERROR" {
		return map[string]any{
			"complete":         false,
			"rcode":            snap.rcode,
			"same_serial":      false,
			"zonemd_present":   len(snap.zonemds) > 0,
			"supported_scheme": dnsExtHasSupportedZONEMD(snap.zonemds),
			"digest_matched":   false,
			"record_count":     snap.recordCount,
		}, nil
	}

	zonemdPresent := len(snap.zonemds) > 0
	supportedScheme := dnsExtHasSupportedZONEMD(snap.zonemds)

	// If ZONEMD is absent, the AXFR opening and closing SOA serials matched.
	sameSerial := true
	if zonemdPresent {
		sameSerial = false
		for _, z := range snap.zonemds {
			if z.serial == snap.soaSerial {
				sameSerial = true
				break
			}
		}
	}

	digestMatched := false
	if zonemdPresent && supportedScheme && sameSerial {
		ordered := dnsExtSortAndDedupeCanonicalRRs(snap.canonicalRRs)
		var sha384Digest, sha512Digest []byte
		for _, z := range snap.zonemds {
			if z.serial != snap.soaSerial || z.scheme != 1 {
				continue
			}
			switch z.hashAlg {
			case 1: // SHA-384 (48 bytes)
				if len(z.digest) != sha512.Size384 {
					continue
				}
				if sha384Digest == nil {
					sha384Digest = dnsExtHashCanonicalRRs(ordered, sha512.New384())
				}
				if subtle.ConstantTimeCompare(sha384Digest, z.digest) == 1 {
					digestMatched = true
				}
			case 2: // SHA-512 (64 bytes)
				if len(z.digest) != sha512.Size {
					continue
				}
				if sha512Digest == nil {
					sha512Digest = dnsExtHashCanonicalRRs(ordered, sha512.New())
				}
				if subtle.ConstantTimeCompare(sha512Digest, z.digest) == 1 {
					digestMatched = true
				}
			}
			if digestMatched {
				break
			}
		}
	}

	return map[string]any{
		"complete":         true,
		"rcode":            snap.rcode,
		"same_serial":      sameSerial,
		"zonemd_present":   zonemdPresent,
		"supported_scheme": supportedScheme,
		"digest_matched":   digestMatched,
		"record_count":     snap.recordCount,
	}, nil
}

// DNSDANESMTPCheck implements "dns.dane_smtp_check": dials a cleartext TCP SMTP
// endpoint, negotiates STARTTLS with SNI set to mail_host, and verifies the
// presented peer certificate chain against supplied RFC 6698/7672 TLSA records.
func DNSDANESMTPCheck(ctx context.Context, target sdk.Target, args []any) (any, error) {
	if ctx == nil {
		return nil, fmt.Errorf("SMTP DANE context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if target.Protocol != "tcp" || target.Port == 0 || target.TLS {
		return nil, fmt.Errorf("dns.dane_smtp_check requires an explicit non-TLS TCP endpoint")
	}
	opts, err := dnsExtParseOpts(args, CapDNSDANESMTPCheck)
	if err != nil {
		return nil, err
	}
	mailHost, err := dnsExtParseZoneOpt(opts, "mail_host", CapDNSDANESMTPCheck)
	if err != nil {
		return nil, err
	}
	tlsaRecords, supportedTLSACount, err := dnsExtParseTLSAOpt(opts)
	if err != nil {
		return nil, err
	}

	sctx, cancel := context.WithTimeout(ctx, dnsExtSMTPTimeout)
	defer cancel()

	conn, err := (&net.Dialer{}).DialContext(sctx, "tcp", dnsExtTargetAddr(target))
	if err != nil {
		return nil, fmt.Errorf("SMTP DANE dial: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(sctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := sctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, fmt.Errorf("SMTP DANE deadline: %w", err)
		}
	}

	br := bufio.NewReaderSize(conn, dnsExtSMTPMaxLineBytes)

	incompleteNoSTARTTLS := func() map[string]any {
		return map[string]any{
			"complete":             false,
			"starttls_supported":   false,
			"peer_cert_count":      int64(0),
			"supported_tlsa_count": supportedTLSACount,
			"matched_tlsa_count":   int64(0),
			"dane_mismatch":        false,
		}
	}

	greetCode, _, err := dnsExtReadSMTPReply(br)
	if err != nil {
		return nil, fmt.Errorf("SMTP greeting read: %w", err)
	}
	if greetCode != 220 {
		return incompleteNoSTARTTLS(), nil
	}

	if err := dnsExtWriteAll(conn, []byte("EHLO sirius-probe.invalid\r\n")); err != nil {
		return nil, fmt.Errorf("SMTP EHLO write: %w", err)
	}
	ehloCode, ehloLines, err := dnsExtReadSMTPReply(br)
	if err != nil {
		return nil, fmt.Errorf("SMTP EHLO reply read: %w", err)
	}
	if ehloCode != 250 || !dnsExtSMTPHasSTARTTLS(ehloLines) {
		_ = dnsExtWriteAll(conn, []byte("QUIT\r\n"))
		return incompleteNoSTARTTLS(), nil
	}

	if err := dnsExtWriteAll(conn, []byte("STARTTLS\r\n")); err != nil {
		return nil, fmt.Errorf("SMTP STARTTLS write: %w", err)
	}
	startTLSCode, _, err := dnsExtReadSMTPReply(br)
	if err != nil {
		return nil, fmt.Errorf("SMTP STARTTLS reply read: %w", err)
	}
	if startTLSCode != 220 {
		_ = dnsExtWriteAll(conn, []byte("QUIT\r\n"))
		return incompleteNoSTARTTLS(), nil
	}
	if br.Buffered() > 0 {
		return nil, fmt.Errorf("SMTP server sent unexpected trailing bytes after 220 STARTTLS")
	}

	tlsConn := tls.Client(conn, scannerTLSConfig(mailHost))
	if err := tlsConn.HandshakeContext(sctx); err != nil {
		return nil, fmt.Errorf("SMTP STARTTLS handshake: %w", err)
	}
	state := tlsConn.ConnectionState()
	certs := state.PeerCertificates
	_ = dnsExtWriteAll(tlsConn, []byte("QUIT\r\n"))

	var matchedTLSACount int64
	if len(certs) > 0 && supportedTLSACount > 0 {
		for _, rec := range tlsaRecords {
			if !rec.supported {
				continue
			}
			if dnsExtTLSAMatchesChain(rec, certs) {
				matchedTLSACount++
			}
		}
	}

	complete := len(certs) > 0 && supportedTLSACount > 0
	daneMismatch := complete && matchedTLSACount == 0

	return map[string]any{
		"complete":             complete,
		"starttls_supported":   true,
		"peer_cert_count":      int64(len(certs)),
		"supported_tlsa_count": supportedTLSACount,
		"matched_tlsa_count":   matchedTLSACount,
		"dane_mismatch":        daneMismatch,
	}, nil
}

// --- Shared internal helpers (all prefixed with dnsExt) ---

type dnsExtAXFRSnapshot struct {
	summaryComplete   bool
	rcode             string
	transferCompleted bool
	recordCount       int64
	soaSerial         uint32
	truncated         bool
	zonemds           []dnsExtZONEMD
	canonicalRRs      []dnsExtCanonicalRR
}

type dnsExtZONEMD struct {
	serial  uint32
	scheme  uint8
	hashAlg uint8
	digest  []byte
}

type dnsExtCanonicalRR struct {
	ownerLabels [][]byte
	ownerWire   []byte
	rrType      dnsmessage.Type
	rrClass     dnsmessage.Class
	ttl         uint32
	rdata       []byte
}

type dnsExtDSRecord struct {
	keyTag     uint16
	algorithm  uint8
	digestType uint8
	digest     []byte
	supported  bool
}

type dnsExtDNSKEY struct {
	keyTag    uint16
	algorithm uint8
	rdata     []byte
}

type dnsExtTLSARecord struct {
	usage        uint8
	selector     uint8
	matchingType uint8
	assocData    []byte
	supported    bool
}

func dnsExtParseOpts(args []any, capName string) (map[string]any, error) {
	if len(args) != 1 {
		return nil, fmt.Errorf("%s requires a single options map argument", capName)
	}
	opts, ok := args[0].(map[string]any)
	if !ok || opts == nil {
		return nil, fmt.Errorf("%s options argument must be a map", capName)
	}
	return opts, nil
}

func dnsExtParseZoneOpt(opts map[string]any, field, capName string) (string, error) {
	raw, ok := opts[field].(string)
	if !ok || raw == "" {
		return "", fmt.Errorf("%s requires a non-empty %q string", capName, field)
	}
	canonical, err := validateDNSQueryName(raw)
	if err != nil {
		return "", fmt.Errorf("%s invalid %s: %w", capName, field, err)
	}
	return canonical, nil
}

func dnsExtTargetAddr(target sdk.Target) string {
	host := target.Host
	if target.IP != "" {
		host = target.IP
	}
	return net.JoinHostPort(host, strconv.Itoa(int(target.Port)))
}

func dnsExtRandomID() (uint16, error) {
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return 0, fmt.Errorf("generate DNS transaction ID: %w", err)
	}
	return binary.BigEndian.Uint16(idBytes[:]), nil
}

func dnsExtRCodeName(code dnsmessage.RCode) string {
	if code == dnsExtRCodeNotAuth {
		return "NOTAUTH"
	}
	return dnsRCodeName(code)
}

func dnsExtWriteAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func dnsExtParseParentDSOpt(opts map[string]any) ([]dnsExtDSRecord, int64, error) {
	rawSlice, ok := opts["parent_ds"].([]any)
	if !ok || len(rawSlice) == 0 {
		return nil, 0, fmt.Errorf("%s requires a non-empty parent_ds array", CapDNSDSCheck)
	}
	if len(rawSlice) > dnsExtMaxPolicyEntries {
		return nil, 0, fmt.Errorf("%s accepts at most %d parent_ds entries", CapDNSDSCheck, dnsExtMaxPolicyEntries)
	}

	records := make([]dnsExtDSRecord, 0, len(rawSlice))
	var supportedCount int64
	for i, item := range rawSlice {
		s, isStr := item.(string)
		if !isStr {
			return nil, 0, fmt.Errorf("parent_ds[%d] must be a string", i)
		}
		rec, err := dnsExtParseDSString(s)
		if err != nil {
			return nil, 0, fmt.Errorf("parent_ds[%d]: %w", i, err)
		}
		if rec.supported {
			supportedCount++
		}
		records = append(records, rec)
	}
	return records, supportedCount, nil
}

func dnsExtParseDSString(raw string) (dnsExtDSRecord, error) {
	fields := strings.Fields(raw)
	if len(fields) != 4 {
		return dnsExtDSRecord{}, fmt.Errorf("malformed DS record: expected 4 whitespace-separated fields")
	}
	keyTag64, err := strconv.ParseUint(fields[0], 10, 16)
	if err != nil {
		return dnsExtDSRecord{}, fmt.Errorf("malformed DS keytag: %w", err)
	}
	alg64, err := strconv.ParseUint(fields[1], 10, 8)
	if err != nil {
		return dnsExtDSRecord{}, fmt.Errorf("malformed DS algorithm: %w", err)
	}
	dt64, err := strconv.ParseUint(fields[2], 10, 8)
	if err != nil || dt64 == 0 {
		return dnsExtDSRecord{}, fmt.Errorf("malformed DS digest type")
	}
	digest, err := hex.DecodeString(fields[3])
	if err != nil || len(digest) == 0 || len(digest) > 128 {
		return dnsExtDSRecord{}, fmt.Errorf("malformed DS hex digest")
	}

	dt := uint8(dt64)
	supported := false
	switch dt {
	case 2: // SHA-256
		if len(digest) != sha256.Size {
			return dnsExtDSRecord{}, fmt.Errorf("malformed SHA-256 DS digest length %d (want %d)", len(digest), sha256.Size)
		}
		supported = true
	case 4: // SHA-384
		if len(digest) != sha512.Size384 {
			return dnsExtDSRecord{}, fmt.Errorf("malformed SHA-384 DS digest length %d (want %d)", len(digest), sha512.Size384)
		}
		supported = true
	}

	return dnsExtDSRecord{
		keyTag:     uint16(keyTag64),
		algorithm:  uint8(alg64),
		digestType: dt,
		digest:     digest,
		supported:  supported,
	}, nil
}

// dnsExtComputeKeyTag computes the RFC 4034 Appendix B key tag over the full
// DNSKEY RDATA (flags, protocol, algorithm, public key).
func dnsExtComputeKeyTag(rdata []byte) uint16 {
	// RFC 4034 Appendix B.1 special case for deprecated RSA/MD5 (algorithm 1).
	if len(rdata) >= 7 && rdata[3] == 1 {
		return binary.BigEndian.Uint16(rdata[len(rdata)-3 : len(rdata)-1])
	}
	var ac uint32
	for i, b := range rdata {
		if i&1 == 1 {
			ac += uint32(b)
		} else {
			ac += uint32(b) << 8
		}
	}
	ac += (ac >> 16) & 0xFFFF
	return uint16(ac & 0xFFFF)
}

// dnsExtComputeDSDigest computes the RFC 4034 §5.1.4 / RFC 4509 / RFC 6605 DS
// digest: H(canonicalWireName(owner) || dnskey_rdata).
func dnsExtComputeDSDigest(canonicalOwnerWire, dnskeyRData []byte, digestType uint8) ([]byte, bool) {
	var h hash.Hash
	switch digestType {
	case 2:
		h = sha256.New()
	case 4:
		h = sha512.New384()
	default:
		return nil, false
	}
	_, _ = h.Write(canonicalOwnerWire)
	_, _ = h.Write(dnskeyRData)
	return h.Sum(nil), true
}

func dnsExtFetchAXFR(ctx context.Context, target sdk.Target, canonicalZone string, collectRRs bool) (dnsExtAXFRSnapshot, error) {
	wireFQDN := canonicalZone + "."
	wireName, err := dnsmessage.NewName(wireFQDN)
	if err != nil {
		return dnsExtAXFRSnapshot{}, fmt.Errorf("encode DNS zone name: %w", err)
	}
	reqID, err := dnsExtRandomID()
	if err != nil {
		return dnsExtAXFRSnapshot{}, err
	}

	queryMsg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               reqID,
			RecursionDesired: false,
		},
		Questions: []dnsmessage.Question{{
			Name:  wireName,
			Type:  dnsExtTypeAXFR,
			Class: dnsmessage.ClassINET,
		}},
	}
	queryWire, err := queryMsg.Pack()
	if err != nil {
		return dnsExtAXFRSnapshot{}, fmt.Errorf("pack AXFR query: %w", err)
	}

	qctx, cancel := context.WithTimeout(ctx, defaultDNSTimeout)
	defer cancel()

	conn, err := (&net.Dialer{}).DialContext(qctx, "tcp", dnsExtTargetAddr(target))
	if err != nil {
		return dnsExtAXFRSnapshot{}, fmt.Errorf("DNS AXFR dial: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(qctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := qctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return dnsExtAXFRSnapshot{}, fmt.Errorf("DNS AXFR deadline: %w", err)
		}
	}

	frame := make([]byte, 2+len(queryWire))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(queryWire)))
	copy(frame[2:], queryWire)
	if err := dnsExtWriteAll(conn, frame); err != nil {
		return dnsExtAXFRSnapshot{}, fmt.Errorf("DNS AXFR write: %w", err)
	}

	var snap dnsExtAXFRSnapshot
	totalWireBytes := 0
	openingSOA := false
	msgIndex := 0

	for {
		var lenBuf [2]byte
		_, err := io.ReadFull(conn, lenBuf[:])
		if err != nil {
			if errors.Is(err, io.EOF) && msgIndex > 0 {
				// Server closed stream before closing SOA.
				return snap, nil
			}
			if qctx.Err() != nil {
				return dnsExtAXFRSnapshot{}, qctx.Err()
			}
			return dnsExtAXFRSnapshot{}, fmt.Errorf("DNS AXFR length read: %w", err)
		}

		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen < 12 {
			return dnsExtAXFRSnapshot{}, fmt.Errorf("DNS AXFR message length %d shorter than 12-byte header", msgLen)
		}
		if totalWireBytes+msgLen > dnsExtMaxAXFRWireBytes {
			snap.truncated = true
			snap.summaryComplete = false
			snap.transferCompleted = false
			return snap, nil
		}

		msgBuf := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, msgBuf); err != nil {
			if qctx.Err() != nil {
				return dnsExtAXFRSnapshot{}, qctx.Err()
			}
			return dnsExtAXFRSnapshot{}, fmt.Errorf("DNS AXFR body read: %w", err)
		}
		totalWireBytes += msgLen

		var p dnsmessage.Parser
		header, err := p.Start(msgBuf)
		if err != nil {
			return dnsExtAXFRSnapshot{}, fmt.Errorf("malformed AXFR response header: %w", err)
		}
		if header.ID != reqID {
			return dnsExtAXFRSnapshot{}, fmt.Errorf("AXFR response transaction ID mismatch")
		}
		if !header.Response {
			return dnsExtAXFRSnapshot{}, fmt.Errorf("AXFR message is not a response")
		}
		if header.OpCode != 0 {
			return dnsExtAXFRSnapshot{}, fmt.Errorf("AXFR response opcode %d does not match QUERY", header.OpCode)
		}

		// First message must carry the matching AXFR question; subsequent
		// messages may omit the question section or repeat the same question (RFC 5936 §2.2).
		q, qerr := p.Question()
		if errors.Is(qerr, dnsmessage.ErrSectionDone) {
			if msgIndex == 0 {
				return dnsExtAXFRSnapshot{}, fmt.Errorf("AXFR first response missing question section")
			}
		} else if qerr != nil {
			return dnsExtAXFRSnapshot{}, fmt.Errorf("malformed AXFR question section: %w", qerr)
		} else {
			if !strings.EqualFold(q.Name.String(), wireFQDN) || q.Type != dnsExtTypeAXFR || q.Class != dnsmessage.ClassINET {
				return dnsExtAXFRSnapshot{}, fmt.Errorf("AXFR response question does not match query")
			}
			if _, err := p.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) {
				return dnsExtAXFRSnapshot{}, fmt.Errorf("AXFR response contains unexpected extra question")
			}
		}

		snap.rcode = dnsExtRCodeName(header.RCode)
		if header.RCode != dnsmessage.RCodeSuccess {
			// A clean refusal / error on the first reply completes the probe with transfer_completed=false.
			snap.summaryComplete = msgIndex == 0 && !openingSOA
			snap.transferCompleted = false
			return snap, nil
		}
		if header.Truncated {
			snap.truncated = true
			snap.summaryComplete = false
			snap.transferCompleted = false
			return snap, nil
		}

		for {
			h, err := p.AnswerHeader()
			if errors.Is(err, dnsmessage.ErrSectionDone) {
				break
			}
			if err != nil {
				return dnsExtAXFRSnapshot{}, fmt.Errorf("malformed AXFR answer header: %w", err)
			}
			if snap.recordCount >= dnsExtMaxAXFRRecords {
				snap.truncated = true
				snap.summaryComplete = false
				snap.transferCompleted = false
				return snap, nil
			}

			isApex := strings.EqualFold(h.Name.String(), wireFQDN)

			if !openingSOA {
				if !isApex || h.Class != dnsmessage.ClassINET || h.Type != dnsmessage.TypeSOA {
					return snap, nil
				}
				soa, err := p.SOAResource()
				if err != nil {
					return dnsExtAXFRSnapshot{}, fmt.Errorf("malformed AXFR opening SOA: %w", err)
				}
				openingSOA = true
				snap.soaSerial = soa.Serial
				snap.recordCount++
				if collectRRs {
					rr, err := dnsExtCanonicalizeSOA(h, soa)
					if err != nil {
						return dnsExtAXFRSnapshot{}, err
					}
					snap.canonicalRRs = append(snap.canonicalRRs, rr)
				}
				continue
			}

			if isApex && h.Class == dnsmessage.ClassINET && h.Type == dnsmessage.TypeSOA {
				soa, err := p.SOAResource()
				if err != nil {
					return dnsExtAXFRSnapshot{}, fmt.Errorf("malformed AXFR closing SOA: %w", err)
				}
				snap.recordCount++
				if soa.Serial == snap.soaSerial {
					snap.transferCompleted = true
					snap.summaryComplete = true
				}
				return snap, nil
			}

			if !collectRRs {
				if err := p.SkipAnswer(); err != nil {
					return dnsExtAXFRSnapshot{}, fmt.Errorf("malformed AXFR answer: %w", err)
				}
				snap.recordCount++
				continue
			}

			// Collect mode (for ZONEMD verification): parse canonical RR or apex ZONEMD.
			if isApex && h.Class == dnsmessage.ClassINET && h.Type == dnsExtTypeZONEMD {
				u, err := p.UnknownResource()
				if err != nil {
					return dnsExtAXFRSnapshot{}, fmt.Errorf("malformed ZONEMD resource: %w", err)
				}
				if len(u.Data) < 6 {
					return dnsExtAXFRSnapshot{}, fmt.Errorf("malformed ZONEMD resource: rdata shorter than 6 bytes")
				}
				snap.zonemds = append(snap.zonemds, dnsExtZONEMD{
					serial:  binary.BigEndian.Uint32(u.Data[0:4]),
					scheme:  u.Data[4],
					hashAlg: u.Data[5],
					digest:  append([]byte(nil), u.Data[6:]...),
				})
				snap.recordCount++
				continue
			}

			if !dnsNameCovers(wireFQDN, h.Name.String()) {
				// RFC 8976 §3.3.1: out-of-zone records are excluded from digest calculation.
				if err := p.SkipAnswer(); err != nil {
					return dnsExtAXFRSnapshot{}, fmt.Errorf("malformed AXFR answer: %w", err)
				}
				snap.recordCount++
				continue
			}

			if isApex && h.Class == dnsmessage.ClassINET && h.Type == dnsTypeRRSIG {
				u, err := p.UnknownResource()
				if err != nil {
					return dnsExtAXFRSnapshot{}, fmt.Errorf("malformed RRSIG resource: %w", err)
				}
				snap.recordCount++
				// RFC 8976 §3.3.1: exclude apex RRSIG covering ZONEMD (TypeCovered == 63).
				if len(u.Data) >= 2 && binary.BigEndian.Uint16(u.Data[0:2]) == uint16(dnsExtTypeZONEMD) {
					continue
				}
				rr, err := dnsExtCanonicalizeUnknown(h, u.Data)
				if err != nil {
					return dnsExtAXFRSnapshot{}, err
				}
				snap.canonicalRRs = append(snap.canonicalRRs, rr)
				continue
			}

			rr, err := dnsExtParseCanonicalAnswer(&p, h)
			if err != nil {
				return dnsExtAXFRSnapshot{}, err
			}
			snap.canonicalRRs = append(snap.canonicalRRs, rr)
			snap.recordCount++
		}

		if err := p.SkipAllAuthorities(); err != nil {
			return dnsExtAXFRSnapshot{}, fmt.Errorf("malformed AXFR authority section: %w", err)
		}
		if err := p.SkipAllAdditionals(); err != nil {
			return dnsExtAXFRSnapshot{}, fmt.Errorf("malformed AXFR additional section: %w", err)
		}

		msgIndex++
	}
}

func dnsExtHasSupportedZONEMD(records []dnsExtZONEMD) bool {
	for _, z := range records {
		if z.scheme == 1 && (z.hashAlg == 1 || z.hashAlg == 2) {
			return true
		}
	}
	return false
}

func dnsExtLowerASCIIByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

// dnsExtCanonicalWireName encodes a dnsmessage.Name into uncompressed,
// ASCII-lowercased wire format and returns both the wire bytes and lowercase
// labels for RFC 4034 §6.1 canonical name comparison.
func dnsExtCanonicalWireName(name dnsmessage.Name) ([]byte, [][]byte, error) {
	raw := name.Data[:name.Length]
	if len(raw) == 0 || raw[len(raw)-1] != '.' {
		return nil, nil, fmt.Errorf("invalid non-FQDN DNS name")
	}
	if len(raw) == 1 {
		return []byte{0}, nil, nil
	}
	trimmed := raw[:len(raw)-1]
	wire := make([]byte, 0, len(trimmed)+2)
	labels := make([][]byte, 0, 4)

	start := 0
	for i := 0; i <= len(trimmed); i++ {
		if i < len(trimmed) && trimmed[i] != '.' {
			continue
		}
		labelLen := i - start
		if labelLen == 0 || labelLen > 63 {
			return nil, nil, fmt.Errorf("invalid DNS label length %d", labelLen)
		}
		label := make([]byte, labelLen)
		for j := 0; j < labelLen; j++ {
			label[j] = dnsExtLowerASCIIByte(trimmed[start+j])
		}
		wire = append(wire, byte(labelLen))
		wire = append(wire, label...)
		labels = append(labels, label)
		start = i + 1
	}
	wire = append(wire, 0)
	if len(wire) > 255 {
		return nil, nil, fmt.Errorf("DNS wire name exceeds 255 bytes")
	}
	return wire, labels, nil
}

// dnsExtLowercaseWireName lowercases ASCII uppercase bytes in an uncompressed
// DNS wire domain name starting at off inside buf and returns the offset
// immediately after the terminating zero root label.
func dnsExtLowercaseWireName(buf []byte, off int) (int, error) {
	if off < 0 || off >= len(buf) {
		return 0, fmt.Errorf("wire name offset out of range")
	}
	for off < len(buf) {
		l := int(buf[off])
		off++
		if l == 0 {
			return off, nil
		}
		if l > 63 || off+l > len(buf) {
			return 0, fmt.Errorf("invalid uncompressed wire name label")
		}
		for i := off; i < off+l; i++ {
			buf[i] = dnsExtLowerASCIIByte(buf[i])
		}
		off += l
	}
	return 0, fmt.Errorf("unterminated DNS wire name")
}

func dnsExtCanonicalizeSOA(h dnsmessage.ResourceHeader, soa dnsmessage.SOAResource) (dnsExtCanonicalRR, error) {
	ownerWire, ownerLabels, err := dnsExtCanonicalWireName(h.Name)
	if err != nil {
		return dnsExtCanonicalRR{}, err
	}
	nsWire, _, err := dnsExtCanonicalWireName(soa.NS)
	if err != nil {
		return dnsExtCanonicalRR{}, err
	}
	mboxWire, _, err := dnsExtCanonicalWireName(soa.MBox)
	if err != nil {
		return dnsExtCanonicalRR{}, err
	}
	rdata := make([]byte, 0, len(nsWire)+len(mboxWire)+20)
	rdata = append(rdata, nsWire...)
	rdata = append(rdata, mboxWire...)
	rdata = binary.BigEndian.AppendUint32(rdata, soa.Serial)
	rdata = binary.BigEndian.AppendUint32(rdata, soa.Refresh)
	rdata = binary.BigEndian.AppendUint32(rdata, soa.Retry)
	rdata = binary.BigEndian.AppendUint32(rdata, soa.Expire)
	rdata = binary.BigEndian.AppendUint32(rdata, soa.MinTTL)

	return dnsExtCanonicalRR{
		ownerLabels: ownerLabels,
		ownerWire:   ownerWire,
		rrType:      h.Type,
		rrClass:     h.Class,
		ttl:         h.TTL,
		rdata:       rdata,
	}, nil
}

func dnsExtCanonicalizeUnknown(h dnsmessage.ResourceHeader, raw []byte) (dnsExtCanonicalRR, error) {
	ownerWire, ownerLabels, err := dnsExtCanonicalWireName(h.Name)
	if err != nil {
		return dnsExtCanonicalRR{}, err
	}
	rdata := append([]byte(nil), raw...)

	// Lowercase embedded uncompressed domain names per RFC 4034 §6.2 & RFC 6840 §5.1.
	switch h.Type {
	case dnsTypeDNAME, dnsExtTypeMD, dnsExtTypeMF, dnsExtTypeMB, dnsExtTypeMG, dnsExtTypeMR, dnsExtTypeNXT:
		if _, err := dnsExtLowercaseWireName(rdata, 0); err != nil {
			return dnsExtCanonicalRR{}, fmt.Errorf("canonicalize RR type %d: %w", h.Type, err)
		}
	case dnsExtTypeMINFO, dnsExtTypeRP:
		next, err := dnsExtLowercaseWireName(rdata, 0)
		if err != nil {
			return dnsExtCanonicalRR{}, fmt.Errorf("canonicalize RR type %d: %w", h.Type, err)
		}
		if _, err := dnsExtLowercaseWireName(rdata, next); err != nil {
			return dnsExtCanonicalRR{}, fmt.Errorf("canonicalize RR type %d: %w", h.Type, err)
		}
	case dnsExtTypeAFSDB, dnsExtTypeRT, dnsExtTypeKX:
		if len(rdata) < 3 {
			return dnsExtCanonicalRR{}, fmt.Errorf("canonicalize RR type %d: rdata too short", h.Type)
		}
		if _, err := dnsExtLowercaseWireName(rdata, 2); err != nil {
			return dnsExtCanonicalRR{}, fmt.Errorf("canonicalize RR type %d: %w", h.Type, err)
		}
	case dnsExtTypePX:
		if len(rdata) < 4 {
			return dnsExtCanonicalRR{}, fmt.Errorf("canonicalize RR type %d: rdata too short", h.Type)
		}
		next, err := dnsExtLowercaseWireName(rdata, 2)
		if err != nil {
			return dnsExtCanonicalRR{}, fmt.Errorf("canonicalize RR type %d: %w", h.Type, err)
		}
		if _, err := dnsExtLowercaseWireName(rdata, next); err != nil {
			return dnsExtCanonicalRR{}, fmt.Errorf("canonicalize RR type %d: %w", h.Type, err)
		}
	case dnsTypeRRSIG, dnsExtTypeSIG:
		if len(rdata) < 19 {
			return dnsExtCanonicalRR{}, fmt.Errorf("canonicalize RR type %d: rdata too short", h.Type)
		}
		if _, err := dnsExtLowercaseWireName(rdata, 18); err != nil {
			return dnsExtCanonicalRR{}, fmt.Errorf("canonicalize RR type %d: %w", h.Type, err)
		}
	case dnsExtTypeNAPTR:
		if len(rdata) < 7 {
			return dnsExtCanonicalRR{}, fmt.Errorf("canonicalize NAPTR: rdata too short")
		}
		off := 4
		for range 3 {
			if off >= len(rdata) {
				return dnsExtCanonicalRR{}, fmt.Errorf("canonicalize NAPTR: truncated string")
			}
			strLen := int(rdata[off])
			off += 1 + strLen
			if off > len(rdata) {
				return dnsExtCanonicalRR{}, fmt.Errorf("canonicalize NAPTR: string exceeds rdata")
			}
		}
		if _, err := dnsExtLowercaseWireName(rdata, off); err != nil {
			return dnsExtCanonicalRR{}, fmt.Errorf("canonicalize NAPTR: %w", err)
		}
	}

	return dnsExtCanonicalRR{
		ownerLabels: ownerLabels,
		ownerWire:   ownerWire,
		rrType:      h.Type,
		rrClass:     h.Class,
		ttl:         h.TTL,
		rdata:       rdata,
	}, nil
}

func dnsExtParseCanonicalAnswer(p *dnsmessage.Parser, h dnsmessage.ResourceHeader) (dnsExtCanonicalRR, error) {
	ownerWire, ownerLabels, err := dnsExtCanonicalWireName(h.Name)
	if err != nil {
		return dnsExtCanonicalRR{}, err
	}

	var rdata []byte
	switch h.Type {
	case dnsmessage.TypeA:
		res, err := p.AResource()
		if err != nil {
			return dnsExtCanonicalRR{}, fmt.Errorf("malformed A resource: %w", err)
		}
		rdata = append([]byte(nil), res.A[:]...)
	case dnsmessage.TypeAAAA:
		res, err := p.AAAAResource()
		if err != nil {
			return dnsExtCanonicalRR{}, fmt.Errorf("malformed AAAA resource: %w", err)
		}
		rdata = append([]byte(nil), res.AAAA[:]...)
	case dnsmessage.TypeNS:
		res, err := p.NSResource()
		if err != nil {
			return dnsExtCanonicalRR{}, fmt.Errorf("malformed NS resource: %w", err)
		}
		rdata, _, err = dnsExtCanonicalWireName(res.NS)
		if err != nil {
			return dnsExtCanonicalRR{}, err
		}
	case dnsmessage.TypeCNAME:
		res, err := p.CNAMEResource()
		if err != nil {
			return dnsExtCanonicalRR{}, fmt.Errorf("malformed CNAME resource: %w", err)
		}
		rdata, _, err = dnsExtCanonicalWireName(res.CNAME)
		if err != nil {
			return dnsExtCanonicalRR{}, err
		}
	case dnsmessage.TypePTR:
		res, err := p.PTRResource()
		if err != nil {
			return dnsExtCanonicalRR{}, fmt.Errorf("malformed PTR resource: %w", err)
		}
		rdata, _, err = dnsExtCanonicalWireName(res.PTR)
		if err != nil {
			return dnsExtCanonicalRR{}, err
		}
	case dnsmessage.TypeMX:
		res, err := p.MXResource()
		if err != nil {
			return dnsExtCanonicalRR{}, fmt.Errorf("malformed MX resource: %w", err)
		}
		mxWire, _, err := dnsExtCanonicalWireName(res.MX)
		if err != nil {
			return dnsExtCanonicalRR{}, err
		}
		rdata = make([]byte, 0, 2+len(mxWire))
		rdata = binary.BigEndian.AppendUint16(rdata, res.Pref)
		rdata = append(rdata, mxWire...)
	case dnsmessage.TypeSRV:
		res, err := p.SRVResource()
		if err != nil {
			return dnsExtCanonicalRR{}, fmt.Errorf("malformed SRV resource: %w", err)
		}
		targetWire, _, err := dnsExtCanonicalWireName(res.Target)
		if err != nil {
			return dnsExtCanonicalRR{}, err
		}
		rdata = make([]byte, 0, 6+len(targetWire))
		rdata = binary.BigEndian.AppendUint16(rdata, res.Priority)
		rdata = binary.BigEndian.AppendUint16(rdata, res.Weight)
		rdata = binary.BigEndian.AppendUint16(rdata, res.Port)
		rdata = append(rdata, targetWire...)
	case dnsmessage.TypeTXT:
		res, err := p.TXTResource()
		if err != nil {
			return dnsExtCanonicalRR{}, fmt.Errorf("malformed TXT resource: %w", err)
		}
		for _, chunk := range res.TXT {
			if len(chunk) > 255 {
				return dnsExtCanonicalRR{}, fmt.Errorf("malformed TXT chunk length %d", len(chunk))
			}
			rdata = append(rdata, byte(len(chunk)))
			rdata = append(rdata, chunk...)
		}
	case dnsmessage.TypeSOA:
		res, err := p.SOAResource()
		if err != nil {
			return dnsExtCanonicalRR{}, fmt.Errorf("malformed SOA resource: %w", err)
		}
		return dnsExtCanonicalizeSOA(h, res)
	default:
		u, err := p.UnknownResource()
		if err != nil {
			return dnsExtCanonicalRR{}, fmt.Errorf("malformed RR type %d: %w", h.Type, err)
		}
		return dnsExtCanonicalizeUnknown(h, u.Data)
	}

	return dnsExtCanonicalRR{
		ownerLabels: ownerLabels,
		ownerWire:   ownerWire,
		rrType:      h.Type,
		rrClass:     h.Class,
		ttl:         h.TTL,
		rdata:       rdata,
	}, nil
}

// dnsExtCompareCanonicalName compares two DNS names in RFC 4034 §6.1 canonical
// order (right-to-left label comparison on lowercase unsigned octets).
func dnsExtCompareCanonicalName(aLabels, bLabels [][]byte) int {
	ia, ib := len(aLabels)-1, len(bLabels)-1
	for ia >= 0 && ib >= 0 {
		if c := bytes.Compare(aLabels[ia], bLabels[ib]); c != 0 {
			return c
		}
		ia--
		ib--
	}
	if ia < 0 && ib < 0 {
		return 0
	}
	if ia < 0 {
		return -1
	}
	return 1
}

func dnsExtCompareCanonicalRR(a, b dnsExtCanonicalRR) int {
	if c := dnsExtCompareCanonicalName(a.ownerLabels, b.ownerLabels); c != 0 {
		return c
	}
	if a.rrType != b.rrType {
		if a.rrType < b.rrType {
			return -1
		}
		return 1
	}
	if a.rrClass != b.rrClass {
		if a.rrClass < b.rrClass {
			return -1
		}
		return 1
	}
	return bytes.Compare(a.rdata, b.rdata)
}

func dnsExtSortAndDedupeCanonicalRRs(rrs []dnsExtCanonicalRR) []dnsExtCanonicalRR {
	if len(rrs) == 0 {
		return nil
	}
	sorted := append([]dnsExtCanonicalRR(nil), rrs...)
	sort.Slice(sorted, func(i, j int) bool {
		return dnsExtCompareCanonicalRR(sorted[i], sorted[j]) < 0
	})
	deduped := sorted[:0]
	for _, rr := range sorted {
		if len(deduped) > 0 && dnsExtCompareCanonicalRR(deduped[len(deduped)-1], rr) == 0 {
			continue
		}
		deduped = append(deduped, rr)
	}
	return deduped
}

func dnsExtHashCanonicalRRs(rrs []dnsExtCanonicalRR, h hash.Hash) []byte {
	var hdr [10]byte
	for _, rr := range rrs {
		_, _ = h.Write(rr.ownerWire)
		binary.BigEndian.PutUint16(hdr[0:2], uint16(rr.rrType))
		binary.BigEndian.PutUint16(hdr[2:4], uint16(rr.rrClass))
		binary.BigEndian.PutUint32(hdr[4:8], rr.ttl)
		binary.BigEndian.PutUint16(hdr[8:10], uint16(len(rr.rdata)))
		_, _ = h.Write(hdr[:])
		_, _ = h.Write(rr.rdata)
	}
	return h.Sum(nil)
}

func dnsExtParseTLSAOpt(opts map[string]any) ([]dnsExtTLSARecord, int64, error) {
	rawSlice, ok := opts["tlsa_records"].([]any)
	if !ok || len(rawSlice) == 0 {
		return nil, 0, fmt.Errorf("%s requires a non-empty tlsa_records array", CapDNSDANESMTPCheck)
	}
	if len(rawSlice) > dnsExtMaxPolicyEntries {
		return nil, 0, fmt.Errorf("%s accepts at most %d tlsa_records entries", CapDNSDANESMTPCheck, dnsExtMaxPolicyEntries)
	}

	records := make([]dnsExtTLSARecord, 0, len(rawSlice))
	var supportedCount int64
	for i, item := range rawSlice {
		s, isStr := item.(string)
		if !isStr {
			return nil, 0, fmt.Errorf("tlsa_records[%d] must be a string", i)
		}
		rec, err := dnsExtParseTLSAString(s)
		if err != nil {
			return nil, 0, fmt.Errorf("tlsa_records[%d]: %w", i, err)
		}
		if rec.supported {
			supportedCount++
		}
		records = append(records, rec)
	}
	return records, supportedCount, nil
}

func dnsExtParseTLSAString(raw string) (dnsExtTLSARecord, error) {
	fields := strings.Fields(raw)
	if len(fields) != 4 {
		return dnsExtTLSARecord{}, fmt.Errorf("malformed TLSA record: expected 4 whitespace-separated fields")
	}
	usage64, err := strconv.ParseUint(fields[0], 10, 8)
	if err != nil {
		return dnsExtTLSARecord{}, fmt.Errorf("malformed TLSA usage: %w", err)
	}
	sel64, err := strconv.ParseUint(fields[1], 10, 8)
	if err != nil {
		return dnsExtTLSARecord{}, fmt.Errorf("malformed TLSA selector: %w", err)
	}
	mt64, err := strconv.ParseUint(fields[2], 10, 8)
	if err != nil {
		return dnsExtTLSARecord{}, fmt.Errorf("malformed TLSA matching type: %w", err)
	}
	assocData, err := hex.DecodeString(fields[3])
	if err != nil || len(assocData) == 0 || len(assocData) > dnsExtMaxTLSADataBytes {
		return dnsExtTLSARecord{}, fmt.Errorf("malformed TLSA hex certificate association data")
	}

	usage := uint8(usage64)
	selector := uint8(sel64)
	matchingType := uint8(mt64)

	supported := usage <= 3 && selector <= 1 && matchingType <= 2
	if supported {
		switch matchingType {
		case 1:
			if len(assocData) != sha256.Size {
				return dnsExtTLSARecord{}, fmt.Errorf("malformed SHA-256 TLSA digest length %d (want %d)", len(assocData), sha256.Size)
			}
		case 2:
			if len(assocData) != sha512.Size {
				return dnsExtTLSARecord{}, fmt.Errorf("malformed SHA-512 TLSA digest length %d (want %d)", len(assocData), sha512.Size)
			}
		}
	}

	return dnsExtTLSARecord{
		usage:        usage,
		selector:     selector,
		matchingType: matchingType,
		assocData:    assocData,
		supported:    supported,
	}, nil
}

func dnsExtReadSMTPReply(br *bufio.Reader) (int, []string, error) {
	lines := make([]string, 0, 8)
	totalBytes := 0
	expectedCode := -1

	for len(lines) < dnsExtSMTPMaxLines {
		line, err := dnsExtReadBoundedLine(br, dnsExtSMTPMaxLineBytes)
		if err != nil {
			return 0, nil, err
		}
		totalBytes += len(line)
		if totalBytes > dnsExtSMTPMaxReplySize {
			return 0, nil, fmt.Errorf("SMTP reply exceeds %d bytes", dnsExtSMTPMaxReplySize)
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if len(trimmed) < 3 {
			return 0, nil, fmt.Errorf("malformed SMTP reply line")
		}
		code, err := strconv.Atoi(trimmed[:3])
		if err != nil || code < 100 || code > 599 {
			return 0, nil, fmt.Errorf("malformed SMTP reply status code")
		}
		if expectedCode == -1 {
			expectedCode = code
		} else if code != expectedCode {
			return 0, nil, fmt.Errorf("inconsistent SMTP multi-line status code")
		}
		lines = append(lines, trimmed)
		if len(trimmed) == 3 || trimmed[3] == ' ' {
			return expectedCode, lines, nil
		}
		if trimmed[3] != '-' {
			return 0, nil, fmt.Errorf("malformed SMTP reply continuation delimiter")
		}
	}
	return 0, nil, fmt.Errorf("SMTP reply exceeds %d lines", dnsExtSMTPMaxLines)
}

func dnsExtReadBoundedLine(br *bufio.Reader, maxBytes int) (string, error) {
	var buf []byte
	for {
		frag, isPrefix, err := br.ReadLine()
		if err != nil {
			return "", err
		}
		if len(buf)+len(frag) > maxBytes {
			return "", fmt.Errorf("SMTP line exceeds %d bytes", maxBytes)
		}
		buf = append(buf, frag...)
		if !isPrefix {
			return string(buf), nil
		}
	}
}

func dnsExtSMTPHasSTARTTLS(ehloLines []string) bool {
	for _, line := range ehloLines {
		if len(line) < 4 {
			continue
		}
		rest := strings.TrimSpace(line[4:])
		if rest == "" {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) > 0 && strings.EqualFold(fields[0], "STARTTLS") {
			return true
		}
	}
	return false
}

func dnsExtTLSAMatchesChain(rec dnsExtTLSARecord, certs []*x509.Certificate) bool {
	if len(certs) == 0 {
		return false
	}
	switch rec.usage {
	case 1, 3: // PKIX-EE / DANE-EE: match leaf certificate only.
		return dnsExtTLSAMatchesCert(rec, certs[0])
	case 0, 2: // PKIX-TA / DANE-TA: match any certificate in the presented chain.
		for _, cert := range certs {
			if dnsExtTLSAMatchesCert(rec, cert) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func dnsExtTLSAMatchesCert(rec dnsExtTLSARecord, cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	var selected []byte
	switch rec.selector {
	case 0:
		selected = cert.Raw
	case 1:
		selected = cert.RawSubjectPublicKeyInfo
	default:
		return false
	}
	if len(selected) == 0 {
		return false
	}

	var computed []byte
	switch rec.matchingType {
	case 0:
		computed = selected
	case 1:
		sum := sha256.Sum256(selected)
		computed = sum[:]
	case 2:
		sum := sha512.Sum512(selected)
		computed = sum[:]
	default:
		return false
	}
	return subtle.ConstantTimeCompare(computed, rec.assocData) == 1
}
