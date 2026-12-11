package scribe

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	sdk "github.com/SiriusScan/scribe"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	defaultDNSSECClockUncertaintySeconds int64 = 300
	maxDNSSECClockUncertaintySeconds     int64 = 86400
	maxDNSSECTrustAnchors                      = 2
	maxDNSRRSIGRecords                         = 32
	minPlausibleObservedUnix             int64 = 1704067200 // 2024-01-01T00:00:00Z
)

// dnsNowFunc supplies the host observation clock for DNSSEC signature-window
// evaluation. Tests may replace it deterministically; Lua callers cannot.
var dnsNowFunc = func() time.Time { return time.Now().UTC() }

type dnssecTrustAnchor struct {
	keyTag     uint16
	algorithm  uint8
	digestType uint8
	digest     []byte
}

type parsedDNSKEY struct {
	flags     uint16
	protocol  uint8
	algorithm uint8
	pubKey    []byte
	rawRData  []byte
	keyTag    uint16
}

func (k parsedDNSKEY) eligibleZoneKey() bool {
	// RFC 4034 §2.1.1 (Zone Key bit 7 = 0x0100), RFC 5011 §2.1 (Revoke bit 8 = 0x0080),
	// and RFC 4034 §2.1.2 (Protocol = 3).
	return k.protocol == 3 && (k.flags&0x0100) != 0 && (k.flags&0x0080) == 0 && len(k.pubKey) > 0
}

type parsedRRSIG struct {
	typeCovered         dnsmessage.Type
	algorithm           uint8
	labels              uint8
	origTTL             uint32
	expiration          uint32
	inception           uint32
	keyTag              uint16
	signerName          string
	canonicalSignerWire []byte
	signature           []byte
}

type dnssecWireReply struct {
	wireBytes        int64
	rcode            string
	authoritative    bool
	truncated        bool
	rrsetTruncated   bool
	hasCNAME         bool
	otherAnswerCount int64
	edns0Present     bool
	edns0DO          bool
	rrsetRData       [][]byte
	dnskeys          []parsedDNSKEY
	rrsigs           []parsedRRSIG
}

type dnssecSigEvalSummary struct {
	state                         string
	totalSignatures               int64
	verifiedSignatures            int64
	validSignatures               int64
	expiredSignatures             int64
	notYetValidSignatures         int64
	invalidWindowSignatures       int64
	clockUncertainSignatures      int64
	unsupportedAlgorithmSigs      int64
	untrustedOrInvalidSignatures  int64
	verifiedKeyTags               []int64
	verifiedAlgorithms            []int64
	hasLatestExpiration           bool
	latestExpirationUnix          int64
	hasEarliestInception          bool
	earliestInceptionUnix         int64
	hasValidAlternateWithExpired  bool
}

// DNSDNSSECRRset implements the bounded, non-recursive "dns.dnssec_rrset"
// capability. It reuses the shared DNS wire transport in dns.go with RD=0 and
// EDNS0 DO=1, authenticates live DNSKEYs against explicit operator-supplied DS
// trust anchor(s), verifies canonical RRset signatures with Go stdlib crypto,
// and evaluates RFC 1982 signature validity windows with clock uncertainty.
func DNSDNSSECRRset(ctx context.Context, target sdk.Target, args []any) (any, error) {
	addr, err := validateDNSTarget(ctx, target)
	if err != nil {
		return nil, err
	}
	if len(args) != 1 {
		return nil, fmt.Errorf("dns.dnssec_rrset requires a single options table")
	}
	opts, ok := args[0].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("dns.dnssec_rrset options must be a table")
	}

	zoneName, rrsetName, rrtypeName, rrType, anchors, uncertainty, err := parseDNSSECOptions(opts)
	if err != nil {
		return nil, err
	}

	observedAt := dnsNowFunc().UTC().Unix()
	clockSane := observedAt >= minPlausibleObservedUnix

	queryCtx, cancel := context.WithTimeout(ctx, defaultDNSTimeout)
	defer cancel()

	// Step 1: Query live DNSKEY RRset at zone apex (RD=0, DO=1).
	dnskeyReply, err := queryDNSSECRRset(queryCtx, target.Protocol, addr, zoneName, dnsTypeDNSKEY)
	if err != nil {
		return nil, err
	}
	totalQueries := int64(1)
	totalWireBytes := dnskeyReply.wireBytes

	isDNSKEYTarget := rrsetName == zoneName && rrType == dnsTypeDNSKEY
	base := map[string]any{
		"zone_name":                 zoneName,
		"rrset_name":                rrsetName,
		"rrtype":                    rrtypeName,
		"transport":                 target.Protocol,
		"observed_at_unix":          observedAt,
		"clock_sane":                clockSane,
		"clock_uncertainty_seconds": uncertainty,
		"queries_sent":              totalQueries,
		"wire_bytes":                totalWireBytes,
		"dnskey_rcode":              dnskeyReply.rcode,
		"dnskey_authoritative":      dnskeyReply.authoritative,
		"dnskey_truncated":          dnskeyReply.truncated || dnskeyReply.rrsetTruncated,
		"dnskey_record_count":       int64(len(dnskeyReply.dnskeys)),
		"dnskey_signature_count":    int64(len(dnskeyReply.rrsigs)),
		"edns0_present":             dnskeyReply.edns0Present,
		"edns0_do":                  dnskeyReply.edns0DO,
		"trust_anchor_matched":      false,
		"dnskey_validated":          false,
		"authoritative":             dnskeyReply.authoritative,
		"rcode":                     dnskeyReply.rcode,
		"truncated":                 dnskeyReply.truncated,
		"rrset_truncated":           dnskeyReply.rrsetTruncated,
		"has_cname":                 dnskeyReply.hasCNAME,
		"other_answer_count":        dnskeyReply.otherAnswerCount,
		"rrset_complete":            false,
		"observation_complete":      false,
		"record_count":              int64(len(dnskeyReply.dnskeys)),
	}

	if reason := incompleteReplyReason(dnskeyReply, len(dnskeyReply.dnskeys), len(dnskeyReply.rrsigs), "dnskey"); reason != "" {
		base["validation_state"] = reason
		base["dnskey_validation_state"] = reason
		return base, nil
	}

	zoneWire, err := canonicalWireName(zoneName)
	if err != nil {
		return nil, err
	}

	anchorKeys, matchedTags := matchTrustAnchors(zoneWire, dnskeyReply.dnskeys, anchors)
	if len(anchorKeys) == 0 {
		base["observation_complete"] = true
		base["rrset_complete"] = isDNSKEYTarget
		base["validation_state"] = "anchor_mismatch"
		base["dnskey_validation_state"] = "anchor_mismatch"
		return base, nil
	}
	base["trust_anchor_matched"] = true
	base["trust_anchor_key_tags"] = toAnyInt64Slice(matchedTags)

	// Verify RRSIG(DNSKEY) strictly using anchor-matched DNSKEYs.
	dnskeySummary := evaluateRRSIGSet(
		zoneName,
		zoneName,
		dnsTypeDNSKEY,
		dnskeyReply.rrsetRData,
		dnskeyReply.rrsigs,
		anchorKeys,
		observedAt,
		uncertainty,
	)
	base["dnskey_validation_state"] = dnskeySummary.state
	base["dnskey_validated"] = dnskeySummary.validSignatures > 0

	if isDNSKEYTarget {
		base["observation_complete"] = true
		base["rrset_complete"] = true
		applySigEvalSummary(base, dnskeySummary)
		return base, nil
	}

	// For non-DNSKEY RRsets, signer key trust for zone keys requires a
	// currently valid trust-anchored RRSIG(DNSKEY) before evaluating ZSKs.
	if dnskeySummary.validSignatures == 0 {
		base["observation_complete"] = true
		base["rrset_complete"] = false
		base["validation_state"] = "dnskey_not_validated"
		return base, nil
	}

	// All eligible non-revoked zone keys in the authenticated DNSKEY RRset are trusted.
	trustedZoneKeys := make([]parsedDNSKEY, 0, len(dnskeyReply.dnskeys))
	for _, k := range dnskeyReply.dnskeys {
		if k.eligibleZoneKey() {
			trustedZoneKeys = append(trustedZoneKeys, k)
		}
	}

	// Step 2: Query designated signed RRset at rrset_name (RD=0, DO=1).
	targetReply, err := queryDNSSECRRset(queryCtx, target.Protocol, addr, rrsetName, rrType)
	if err != nil {
		return nil, err
	}
	totalQueries++
	totalWireBytes += targetReply.wireBytes
	base["queries_sent"] = totalQueries
	base["wire_bytes"] = totalWireBytes
	base["authoritative"] = targetReply.authoritative
	base["rcode"] = targetReply.rcode
	base["truncated"] = targetReply.truncated
	base["rrset_truncated"] = targetReply.rrsetTruncated
	base["has_cname"] = targetReply.hasCNAME
	base["other_answer_count"] = targetReply.otherAnswerCount
	base["edns0_present"] = targetReply.edns0Present
	base["edns0_do"] = targetReply.edns0DO
	base["record_count"] = int64(len(targetReply.rrsetRData))

	if reason := incompleteReplyReason(targetReply, len(targetReply.rrsetRData), len(targetReply.rrsigs), "rrset"); reason != "" {
		base["validation_state"] = reason
		return base, nil
	}

	targetSummary := evaluateRRSIGSet(
		zoneName,
		rrsetName,
		rrType,
		targetReply.rrsetRData,
		targetReply.rrsigs,
		trustedZoneKeys,
		observedAt,
		uncertainty,
	)
	base["observation_complete"] = true
	base["rrset_complete"] = true
	applySigEvalSummary(base, targetSummary)
	return base, nil
}

func parseDNSSECOptions(opts map[string]any) (zoneName, rrsetName, rrtypeName string, rrType dnsmessage.Type, anchors []dnssecTrustAnchor, uncertainty int64, err error) {
	allowedKeys := map[string]bool{
		"zone_name":                 true,
		"rrset_name":                true,
		"rrtype":                    true,
		"trust_anchors":             true,
		"clock_uncertainty_seconds": true,
	}
	for k := range opts {
		if !allowedKeys[k] {
			return "", "", "", 0, nil, 0, fmt.Errorf("dns.dnssec_rrset received unsupported option %q", k)
		}
	}

	rawZone, ok := opts["zone_name"].(string)
	if !ok {
		return "", "", "", 0, nil, 0, fmt.Errorf("dns.dnssec_rrset requires zone_name string")
	}
	zoneName, err = validateDNSQueryName(rawZone)
	if err != nil {
		return "", "", "", 0, nil, 0, fmt.Errorf("invalid zone_name: %w", err)
	}

	rrsetName = zoneName
	if rawOwner, present := opts["rrset_name"]; present && rawOwner != nil {
		ownerStr, ok := rawOwner.(string)
		if !ok {
			return "", "", "", 0, nil, 0, fmt.Errorf("dns.dnssec_rrset rrset_name must be a string")
		}
		rrsetName, err = validateDNSQueryName(ownerStr)
		if err != nil {
			return "", "", "", 0, nil, 0, fmt.Errorf("invalid rrset_name: %w", err)
		}
		if rrsetName != zoneName && !strings.HasSuffix(rrsetName, "."+zoneName) {
			return "", "", "", 0, nil, 0, fmt.Errorf("rrset_name must be equal to or a subdomain of zone_name")
		}
	}

	rawRRType, ok := opts["rrtype"].(string)
	if !ok {
		return "", "", "", 0, nil, 0, fmt.Errorf("dns.dnssec_rrset requires rrtype string")
	}
	rrType, err = parseDNSSECRRType(rawRRType)
	if err != nil {
		return "", "", "", 0, nil, 0, err
	}
	rrtypeName = rawRRType

	rawAnchors, ok := opts["trust_anchors"].([]any)
	if !ok || len(rawAnchors) == 0 || len(rawAnchors) > maxDNSSECTrustAnchors {
		return "", "", "", 0, nil, 0, fmt.Errorf("dns.dnssec_rrset requires 1 to %d DS trust_anchors", maxDNSSECTrustAnchors)
	}
	seenAnchors := make(map[string]bool, len(rawAnchors))
	anchors = make([]dnssecTrustAnchor, 0, len(rawAnchors))
	for _, entry := range rawAnchors {
		dsStr, ok := entry.(string)
		if !ok {
			return "", "", "", 0, nil, 0, fmt.Errorf("dns.dnssec_rrset trust_anchors entries must be strings")
		}
		parsed, err := parseDNSSECTrustAnchorDS(dsStr)
		if err != nil {
			return "", "", "", 0, nil, 0, err
		}
		canonKey := fmt.Sprintf("%d:%d:%d:%x", parsed.keyTag, parsed.algorithm, parsed.digestType, parsed.digest)
		if !seenAnchors[canonKey] {
			seenAnchors[canonKey] = true
			anchors = append(anchors, parsed)
		}
	}

	uncertainty = defaultDNSSECClockUncertaintySeconds
	if rawUnc, present := opts["clock_uncertainty_seconds"]; present && rawUnc != nil {
		u, ok := exactInt64(rawUnc)
		if !ok || u < 0 || u > maxDNSSECClockUncertaintySeconds {
			return "", "", "", 0, nil, 0, fmt.Errorf("clock_uncertainty_seconds must be an integer in 0..%d", maxDNSSECClockUncertaintySeconds)
		}
		uncertainty = u
	}

	return zoneName, rrsetName, rrtypeName, rrType, anchors, uncertainty, nil
}

func exactInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int64:
		return n, true
	case int32:
		return int64(n), true
	case float64:
		if n >= 0 && n <= float64(maxDNSSECClockUncertaintySeconds) && float64(int64(n)) == n {
			return int64(n), true
		}
		return 0, false
	default:
		return 0, false
	}
}

func parseDNSSECRRType(qtype string) (dnsmessage.Type, error) {
	switch qtype {
	case "SOA":
		return dnsmessage.TypeSOA, nil
	case "NS":
		return dnsmessage.TypeNS, nil
	case "A":
		return dnsmessage.TypeA, nil
	case "AAAA":
		return dnsmessage.TypeAAAA, nil
	case "MX":
		return dnsmessage.TypeMX, nil
	case "TXT":
		return dnsmessage.TypeTXT, nil
	case "DNSKEY":
		return dnsTypeDNSKEY, nil
	case "CAA":
		return dnsTypeCAA, nil
	default:
		return 0, fmt.Errorf("unsupported DNSSEC rrtype %q (allowed: SOA, NS, A, AAAA, MX, TXT, DNSKEY, CAA)", qtype)
	}
}

func parseDNSSECTrustAnchorDS(raw string) (dnssecTrustAnchor, error) {
	if raw == "" || len(raw) > 256 || strings.TrimSpace(raw) != raw {
		return dnssecTrustAnchor{}, fmt.Errorf("invalid DS trust anchor format")
	}
	parts := strings.Split(raw, " ")
	if len(parts) != 4 {
		return dnssecTrustAnchor{}, fmt.Errorf("DS trust anchor must have 4 space-separated fields: <key_tag> <algorithm> <digest_type> <hex_digest>")
	}
	keyTag, err := parseStrictDecimalUint(parts[0], 0, 65535)
	if err != nil {
		return dnssecTrustAnchor{}, fmt.Errorf("invalid DS key_tag: %w", err)
	}
	alg, err := parseStrictDecimalUint(parts[1], 1, 254)
	if err != nil {
		return dnssecTrustAnchor{}, fmt.Errorf("invalid DS algorithm: %w", err)
	}
	digestType, err := parseStrictDecimalUint(parts[2], 1, 254)
	if err != nil {
		return dnssecTrustAnchor{}, fmt.Errorf("invalid DS digest_type: %w", err)
	}
	var wantHexLen int
	switch digestType {
	case 2: // SHA-256 (RFC 4509)
		wantHexLen = 64
	case 4: // SHA-384 (RFC 6605)
		wantHexLen = 96
	default:
		return dnssecTrustAnchor{}, fmt.Errorf("unsupported DS digest_type %d (supported: 2=SHA-256, 4=SHA-384)", digestType)
	}
	if len(parts[3]) != wantHexLen {
		return dnssecTrustAnchor{}, fmt.Errorf("DS digest length %d does not match digest_type %d (%d hex chars)", len(parts[3]), digestType, wantHexLen)
	}
	digest, err := hex.DecodeString(parts[3])
	if err != nil {
		return dnssecTrustAnchor{}, fmt.Errorf("invalid DS hex digest: %w", err)
	}
	return dnssecTrustAnchor{
		keyTag:     uint16(keyTag),
		algorithm:  uint8(alg),
		digestType: uint8(digestType),
		digest:     digest,
	}, nil
}

func parseStrictDecimalUint(s string, minVal, maxVal uint64) (uint64, error) {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return 0, fmt.Errorf("non-canonical integer %q", s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("non-digit in integer %q", s)
		}
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || v < minVal || v > maxVal {
		return 0, fmt.Errorf("integer %q out of range %d..%d", s, minVal, maxVal)
	}
	return v, nil
}

func queryDNSSECRRset(ctx context.Context, proto, addr, canonicalName string, rrType dnsmessage.Type) (dnssecWireReply, error) {
	wireFQDN := canonicalName + "."
	wireName, err := dnsmessage.NewName(wireFQDN)
	if err != nil {
		return dnssecWireReply{}, fmt.Errorf("encode DNS name: %w", err)
	}
	reqID, queryWire, err := packDNSQuery(wireName, rrType, true)
	if err != nil {
		return dnssecWireReply{}, err
	}
	reply, err := exchangeDNSWire(ctx, proto, addr, queryWire)
	if err != nil {
		return dnssecWireReply{}, err
	}
	return parseDNSSECWireReply(reply, reqID, wireFQDN, rrType)
}

func parseDNSSECWireReply(reply []byte, reqID uint16, wireFQDN string, rrType dnsmessage.Type) (dnssecWireReply, error) {
	p, header, err := startDNSReply(reply, reqID, wireFQDN, rrType)
	if err != nil {
		return dnssecWireReply{}, err
	}

	out := dnssecWireReply{
		wireBytes:     int64(len(reply)),
		rcode:         dnsRCodeName(header.RCode),
		authoritative: header.Authoritative,
		truncated:     header.Truncated,
	}

	for entries := 0; ; entries++ {
		h, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return dnssecWireReply{}, fmt.Errorf("malformed DNS answer header: %w", err)
		}
		if entries >= maxDNSAnswerEntries {
			out.rrsetTruncated = true
			if err := p.SkipAnswer(); err != nil {
				return dnssecWireReply{}, fmt.Errorf("malformed DNS answer: %w", err)
			}
			continue
		}

		sameOwner := strings.EqualFold(h.Name.String(), wireFQDN) && h.Class == dnsmessage.ClassINET
		if h.Type == dnsmessage.TypeCNAME {
			out.hasCNAME = true
			out.otherAnswerCount++
			if err := p.SkipAnswer(); err != nil {
				return dnssecWireReply{}, fmt.Errorf("malformed DNS CNAME answer: %w", err)
			}
			continue
		}
		if sameOwner && h.Type == dnsTypeRRSIG {
			if len(out.rrsigs) >= maxDNSRRSIGRecords {
				out.rrsetTruncated = true
				if err := p.SkipAnswer(); err != nil {
					return dnssecWireReply{}, fmt.Errorf("malformed DNS RRSIG answer: %w", err)
				}
				continue
			}
			raw, err := p.UnknownResource()
			if err != nil {
				return dnssecWireReply{}, fmt.Errorf("malformed DNS RRSIG resource: %w", err)
			}
			sig, err := parseRRSIGRData(raw.Data)
			if err != nil {
				return dnssecWireReply{}, fmt.Errorf("invalid DNS RRSIG rdata: %w", err)
			}
			if sig.typeCovered == rrType {
				out.rrsigs = append(out.rrsigs, sig)
			}
			continue
		}
		if !sameOwner || h.Type != rrType {
			out.otherAnswerCount++
			if err := p.SkipAnswer(); err != nil {
				return dnssecWireReply{}, fmt.Errorf("malformed DNS answer: %w", err)
			}
			continue
		}
		if len(out.rrsetRData) >= maxDNSAnswerRecords {
			out.rrsetTruncated = true
			if err := p.SkipAnswer(); err != nil {
				return dnssecWireReply{}, fmt.Errorf("malformed DNS answer: %w", err)
			}
			continue
		}

		canonicalRData, key, truncatedTXT, err := readCanonicalAnswerRData(&p, rrType)
		if err != nil {
			return dnssecWireReply{}, err
		}
		if truncatedTXT {
			out.rrsetTruncated = true
			continue
		}
		out.rrsetRData = append(out.rrsetRData, canonicalRData)
		if rrType == dnsTypeDNSKEY && key != nil {
			out.dnskeys = append(out.dnskeys, *key)
		}
	}

	if err := p.SkipAllAuthorities(); err != nil {
		return dnssecWireReply{}, fmt.Errorf("malformed DNS authority section: %w", err)
	}

	for {
		h, err := p.AdditionalHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return dnssecWireReply{}, fmt.Errorf("malformed DNS additional header: %w", err)
		}
		if h.Type == dnsmessage.TypeOPT {
			out.edns0Present = true
			extUpper := (h.TTL >> 24) & 0xff
			ednsVersion := (h.TTL >> 16) & 0xff
			out.edns0DO = (h.TTL & 0x8000) != 0
			fullRCode := (extUpper << 4) | uint32(header.RCode)
			if ednsVersion != 0 || fullRCode == 16 {
				out.rcode = "BADVERS"
			} else if fullRCode != uint32(header.RCode) {
				out.rcode = fmt.Sprintf("RCODE_%d", fullRCode)
			}
		}
		if err := p.SkipAdditional(); err != nil {
			return dnssecWireReply{}, fmt.Errorf("malformed DNS additional resource: %w", err)
		}
	}

	return out, nil
}

func readCanonicalAnswerRData(p *dnsmessage.Parser, rrType dnsmessage.Type) ([]byte, *parsedDNSKEY, bool, error) {
	switch rrType {
	case dnsmessage.TypeA:
		res, err := p.AResource()
		if err != nil {
			return nil, nil, false, fmt.Errorf("malformed A resource: %w", err)
		}
		rdata := make([]byte, 4)
		copy(rdata, res.A[:])
		return rdata, nil, false, nil
	case dnsmessage.TypeAAAA:
		res, err := p.AAAAResource()
		if err != nil {
			return nil, nil, false, fmt.Errorf("malformed AAAA resource: %w", err)
		}
		rdata := make([]byte, 16)
		copy(rdata, res.AAAA[:])
		return rdata, nil, false, nil
	case dnsmessage.TypeNS:
		res, err := p.NSResource()
		if err != nil {
			return nil, nil, false, fmt.Errorf("malformed NS resource: %w", err)
		}
		rdata, err := canonicalWireName(res.NS.String())
		return rdata, nil, false, err
	case dnsmessage.TypeMX:
		res, err := p.MXResource()
		if err != nil {
			return nil, nil, false, fmt.Errorf("malformed MX resource: %w", err)
		}
		exchWire, err := canonicalWireName(res.MX.String())
		if err != nil {
			return nil, nil, false, err
		}
		rdata := make([]byte, 2+len(exchWire))
		binary.BigEndian.PutUint16(rdata[:2], res.Pref)
		copy(rdata[2:], exchWire)
		return rdata, nil, false, nil
	case dnsmessage.TypeSOA:
		res, err := p.SOAResource()
		if err != nil {
			return nil, nil, false, fmt.Errorf("malformed SOA resource: %w", err)
		}
		nsWire, err := canonicalWireName(res.NS.String())
		if err != nil {
			return nil, nil, false, err
		}
		mboxWire, err := canonicalWireName(res.MBox.String())
		if err != nil {
			return nil, nil, false, err
		}
		rdata := make([]byte, len(nsWire)+len(mboxWire)+20)
		pos := copy(rdata, nsWire)
		pos += copy(rdata[pos:], mboxWire)
		binary.BigEndian.PutUint32(rdata[pos:pos+4], res.Serial)
		binary.BigEndian.PutUint32(rdata[pos+4:pos+8], res.Refresh)
		binary.BigEndian.PutUint32(rdata[pos+8:pos+12], res.Retry)
		binary.BigEndian.PutUint32(rdata[pos+12:pos+16], res.Expire)
		binary.BigEndian.PutUint32(rdata[pos+16:pos+20], res.MinTTL)
		return rdata, nil, false, nil
	case dnsmessage.TypeTXT:
		res, err := p.TXTResource()
		if err != nil {
			return nil, nil, false, fmt.Errorf("malformed TXT resource: %w", err)
		}
		totalLen := 0
		for _, chunk := range res.TXT {
			if len(chunk) > 255 {
				return nil, nil, false, fmt.Errorf("malformed TXT character-string length %d", len(chunk))
			}
			totalLen += 1 + len(chunk)
		}
		if totalLen > maxDNSTXTRecordBytes {
			return nil, nil, true, nil
		}
		rdata := make([]byte, 0, totalLen)
		for _, chunk := range res.TXT {
			rdata = append(rdata, byte(len(chunk)))
			rdata = append(rdata, chunk...)
		}
		return rdata, nil, false, nil
	case dnsTypeDNSKEY:
		raw, err := p.UnknownResource()
		if err != nil {
			return nil, nil, false, fmt.Errorf("malformed DNSKEY resource: %w", err)
		}
		key, err := parseDNSKEYRData(raw.Data)
		if err != nil {
			return nil, nil, false, err
		}
		return key.rawRData, &key, false, nil
	case dnsTypeCAA:
		raw, err := p.UnknownResource()
		if err != nil {
			return nil, nil, false, fmt.Errorf("malformed CAA resource: %w", err)
		}
		if len(raw.Data) < 2 || 2+int(raw.Data[1]) > len(raw.Data) {
			return nil, nil, false, fmt.Errorf("invalid CAA rdata")
		}
		rdata := append([]byte(nil), raw.Data...)
		return rdata, nil, false, nil
	default:
		return nil, nil, false, fmt.Errorf("unsupported DNSSEC rrtype %d", rrType)
	}
}

func incompleteReplyReason(r dnssecWireReply, rrCount, sigCount int, prefix string) string {
	if r.rcode != "NOERROR" {
		return prefix + "_non_noerror"
	}
	if !r.authoritative {
		return prefix + "_not_authoritative"
	}
	if r.truncated || r.rrsetTruncated {
		return prefix + "_truncated"
	}
	if r.hasCNAME {
		return prefix + "_cname_present"
	}
	if r.otherAnswerCount > 0 {
		return prefix + "_unexpected_answers"
	}
	if rrCount == 0 {
		return prefix + "_empty"
	}
	if sigCount == 0 {
		return prefix + "_unsigned"
	}
	return ""
}

func parseDNSKEYRData(rdata []byte) (parsedDNSKEY, error) {
	if len(rdata) < 5 {
		return parsedDNSKEY{}, fmt.Errorf("DNSKEY rdata too short (%d bytes)", len(rdata))
	}
	rawCopy := append([]byte(nil), rdata...)
	return parsedDNSKEY{
		flags:     binary.BigEndian.Uint16(rawCopy[0:2]),
		protocol:  rawCopy[2],
		algorithm: rawCopy[3],
		pubKey:    rawCopy[4:],
		rawRData:  rawCopy,
		keyTag:    dnskeyKeyTag(rawCopy),
	}, nil
}

// dnskeyKeyTag computes the 16-bit key tag per RFC 4034 Appendix B.
func dnskeyKeyTag(rdata []byte) uint16 {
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

// parseRRSIGRData parses RFC 4034 §3.1 RRSIG RDATA. Per §3.1.7, Signer's Name
// MUST NOT use DNS compression pointers.
func parseRRSIGRData(rdata []byte) (parsedRRSIG, error) {
	if len(rdata) < 20 {
		return parsedRRSIG{}, fmt.Errorf("RRSIG rdata too short (%d bytes)", len(rdata))
	}
	signerName, canonSignerWire, nextPos, err := parseUncompressedWireName(rdata, 18)
	if err != nil {
		return parsedRRSIG{}, fmt.Errorf("RRSIG signer name: %w", err)
	}
	if nextPos >= len(rdata) {
		return parsedRRSIG{}, fmt.Errorf("RRSIG missing signature bytes")
	}
	return parsedRRSIG{
		typeCovered:         dnsmessage.Type(binary.BigEndian.Uint16(rdata[0:2])),
		algorithm:           rdata[2],
		labels:              rdata[3],
		origTTL:             binary.BigEndian.Uint32(rdata[4:8]),
		expiration:          binary.BigEndian.Uint32(rdata[8:12]),
		inception:           binary.BigEndian.Uint32(rdata[12:16]),
		keyTag:              binary.BigEndian.Uint16(rdata[16:18]),
		signerName:          signerName,
		canonicalSignerWire: canonSignerWire,
		signature:           append([]byte(nil), rdata[nextPos:]...),
	}, nil
}

func parseUncompressedWireName(buf []byte, offset int) (canonicalName string, canonicalWire []byte, next int, err error) {
	pos := offset
	labels := make([]string, 0, 8)
	wire := make([]byte, 0, 64)
	for {
		if pos >= len(buf) {
			return "", nil, 0, fmt.Errorf("truncated wire name")
		}
		l := int(buf[pos])
		if l == 0 {
			wire = append(wire, 0)
			pos++
			if len(wire) > 255 {
				return "", nil, 0, fmt.Errorf("wire name exceeds 255 octets")
			}
			if len(labels) == 0 {
				return ".", wire, pos, nil
			}
			return strings.Join(labels, "."), wire, pos, nil
		}
		if l > 63 {
			return "", nil, 0, fmt.Errorf("compressed or invalid wire label length 0x%02x", l)
		}
		pos++
		if pos+l > len(buf) {
			return "", nil, 0, fmt.Errorf("truncated wire label")
		}
		wire = append(wire, byte(l))
		labelBytes := make([]byte, l)
		for i := 0; i < l; i++ {
			b := buf[pos+i]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			labelBytes[i] = b
		}
		wire = append(wire, labelBytes...)
		labels = append(labels, string(labelBytes))
		pos += l
		if len(wire) > 255 {
			return "", nil, 0, fmt.Errorf("wire name exceeds 255 octets")
		}
	}
}

func canonicalWireName(name string) ([]byte, error) {
	if name == "" {
		return nil, fmt.Errorf("empty DNS name")
	}
	if name == "." {
		return []byte{0}, nil
	}
	trimmed := strings.TrimSuffix(name, ".")
	if trimmed == "" {
		return nil, fmt.Errorf("malformed DNS name %q", name)
	}
	labels := strings.Split(trimmed, ".")
	wire := make([]byte, 0, len(trimmed)+2)
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("invalid DNS label length in %q", name)
		}
		wire = append(wire, byte(len(label)))
		for i := 0; i < len(label); i++ {
			b := label[i]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			wire = append(wire, b)
		}
	}
	wire = append(wire, 0)
	if len(wire) > 255 {
		return nil, fmt.Errorf("DNS wire name exceeds 255 octets")
	}
	return wire, nil
}

func matchTrustAnchors(zoneWire []byte, keys []parsedDNSKEY, anchors []dnssecTrustAnchor) ([]parsedDNSKEY, []int64) {
	matched := make([]parsedDNSKEY, 0, len(anchors))
	tagSet := make(map[int64]bool, len(anchors))
	for _, k := range keys {
		if !k.eligibleZoneKey() {
			continue
		}
		keyMatched := false
		for _, a := range anchors {
			if k.keyTag != a.keyTag || k.algorithm != a.algorithm {
				continue
			}
			digest := computeDSDigest(zoneWire, k.rawRData, a.digestType)
			if len(digest) == len(a.digest) && subtle.ConstantTimeCompare(digest, a.digest) == 1 {
				keyMatched = true
				tagSet[int64(k.keyTag)] = true
				break
			}
		}
		if keyMatched {
			matched = append(matched, k)
		}
	}
	tags := make([]int64, 0, len(tagSet))
	for tag := range tagSet {
		tags = append(tags, tag)
	}
	slices.Sort(tags)
	return matched, tags
}

func computeDSDigest(zoneWire, dnskeyRData []byte, digestType uint8) []byte {
	switch digestType {
	case 2:
		h := sha256.New()
		h.Write(zoneWire)
		h.Write(dnskeyRData)
		return h.Sum(nil)
	case 4:
		h := sha512.New384()
		h.Write(zoneWire)
		h.Write(dnskeyRData)
		return h.Sum(nil)
	default:
		return nil
	}
}

func evaluateRRSIGSet(
	zoneName string,
	rrsetName string,
	rrType dnsmessage.Type,
	rawRRsetRData [][]byte,
	rrsigs []parsedRRSIG,
	trustedKeys []parsedDNSKEY,
	observedAt int64,
	uncertainty int64,
) dnssecSigEvalSummary {
	canonicalRRset := canonicalizeRRsetRData(rawRRsetRData)
	ownerLabels := countDNSLabels(rrsetName)
	now32 := uint32(observedAt)

	summary := dnssecSigEvalSummary{
		totalSignatures: int64(len(rrsigs)),
	}
	verifiedTagSet := make(map[int64]bool)
	verifiedAlgSet := make(map[int64]bool)

	for _, sig := range rrsigs {
		if sig.signerName != zoneName {
			summary.untrustedOrInvalidSignatures++
			continue
		}
		if int(sig.labels) > ownerLabels {
			summary.untrustedOrInvalidSignatures++
			continue
		}

		// Collect all trusted keys matching (KeyTag, Algorithm).
		var candidates []parsedDNSKEY
		for _, k := range trustedKeys {
			if k.keyTag == sig.keyTag && k.algorithm == sig.algorithm {
				candidates = append(candidates, k)
			}
		}
		if len(candidates) == 0 {
			summary.untrustedOrInvalidSignatures++
			continue
		}
		if !isSupportedDNSSECAlgorithm(sig.algorithm) {
			summary.unsupportedAlgorithmSigs++
			continue
		}

		signedData, err := buildSignedData(rrsetName, ownerLabels, rrType, canonicalRRset, sig)
		if err != nil {
			summary.untrustedOrInvalidSignatures++
			continue
		}

		verified := false
		for _, k := range candidates {
			ok, supported := verifyRRSIGCrypto(k, sig, signedData)
			if !supported {
				continue
			}
			if ok {
				verified = true
				break
			}
		}
		if !verified {
			summary.untrustedOrInvalidSignatures++
			continue
		}

		summary.verifiedSignatures++
		verifiedTagSet[int64(sig.keyTag)] = true
		verifiedAlgSet[int64(sig.algorithm)] = true

		expDiffNow, expOK := rfc1982Diff(sig.expiration, now32)
		incDiffNow, incOK := rfc1982Diff(sig.inception, now32)
		windowDiff, winOK := rfc1982Diff(sig.expiration, sig.inception)

		if expOK {
			expUnix := observedAt + expDiffNow
			if !summary.hasLatestExpiration || expUnix > summary.latestExpirationUnix {
				summary.hasLatestExpiration = true
				summary.latestExpirationUnix = expUnix
			}
		}
		if incOK {
			incUnix := observedAt + incDiffNow
			if !summary.hasEarliestInception || incUnix < summary.earliestInceptionUnix {
				summary.hasEarliestInception = true
				summary.earliestInceptionUnix = incUnix
			}
		}

		if !winOK || !expOK || !incOK {
			summary.clockUncertainSignatures++
			continue
		}
		if windowDiff < 0 {
			// Expiration precedes inception in RFC 1982 serial arithmetic: window can never be valid.
			summary.invalidWindowSignatures++
			continue
		}

		// Interval check for true time T_true in [T_obs - U, T_obs + U] against [inception, expiration].
		// delta(T_obs, expiration) = -expDiffNow; strictly expired when T_obs - U > expiration.
		// delta(inception, T_obs) = incDiffNow; strictly not-yet-valid when T_obs + U < inception.
		// Strictly valid across all uncertainty when T_obs - U >= inception and T_obs + U <= expiration.
		sinceInception := -incDiffNow
		untilExpiration := expDiffNow
		switch {
		case sinceInception >= uncertainty && untilExpiration >= uncertainty:
			summary.validSignatures++
		case -untilExpiration > uncertainty:
			summary.expiredSignatures++
		case -sinceInception > uncertainty:
			summary.notYetValidSignatures++
		default:
			summary.clockUncertainSignatures++
		}
	}

	for tag := range verifiedTagSet {
		summary.verifiedKeyTags = append(summary.verifiedKeyTags, tag)
	}
	slices.Sort(summary.verifiedKeyTags)
	for alg := range verifiedAlgSet {
		summary.verifiedAlgorithms = append(summary.verifiedAlgorithms, alg)
	}
	slices.Sort(summary.verifiedAlgorithms)

	outOfWindow := summary.expiredSignatures + summary.notYetValidSignatures + summary.invalidWindowSignatures
	switch {
	case summary.validSignatures > 0:
		if outOfWindow > 0 {
			summary.state = "valid_with_alternate"
			summary.hasValidAlternateWithExpired = true
		} else {
			summary.state = "valid"
		}
	case summary.clockUncertainSignatures > 0:
		summary.state = "clock_uncertain"
	case summary.unsupportedAlgorithmSigs > 0:
		summary.state = "unsupported_algorithm"
	case outOfWindow > 0:
		switch {
		case summary.expiredSignatures == outOfWindow:
			summary.state = "expired"
		case summary.notYetValidSignatures == outOfWindow:
			summary.state = "not_yet_valid"
		default:
			summary.state = "out_of_window"
		}
	default:
		summary.state = "no_verified_trusted_signature"
	}

	return summary
}

func applySigEvalSummary(dst map[string]any, s dnssecSigEvalSummary) {
	dst["validation_state"] = s.state
	dst["signature_count"] = s.totalSignatures
	dst["verified_signature_count"] = s.verifiedSignatures
	dst["valid_signature_count"] = s.validSignatures
	dst["expired_signature_count"] = s.expiredSignatures
	dst["not_yet_valid_signature_count"] = s.notYetValidSignatures
	dst["invalid_window_signature_count"] = s.invalidWindowSignatures
	dst["clock_uncertain_signature_count"] = s.clockUncertainSignatures
	dst["unsupported_algorithm_signature_count"] = s.unsupportedAlgorithmSigs
	dst["untrusted_or_invalid_signature_count"] = s.untrustedOrInvalidSignatures
	dst["valid_alternate_present"] = s.hasValidAlternateWithExpired
	if len(s.verifiedKeyTags) > 0 {
		dst["verified_key_tags"] = toAnyInt64Slice(s.verifiedKeyTags)
	}
	if len(s.verifiedAlgorithms) > 0 {
		dst["verified_algorithms"] = toAnyInt64Slice(s.verifiedAlgorithms)
	}
	if s.hasLatestExpiration {
		dst["latest_expiration_unix"] = s.latestExpirationUnix
	}
	if s.hasEarliestInception {
		dst["earliest_inception_unix"] = s.earliestInceptionUnix
	}
}

func toAnyInt64Slice(in []int64) []any {
	out := make([]any, len(in))
	for i, v := range in {
		out[i] = v
	}
	return out
}

// canonicalizeRRsetRData deduplicates and sorts RRset RDATA lexicographically
// per RFC 4034 §6.3.
func canonicalizeRRsetRData(rdatas [][]byte) [][]byte {
	sorted := make([][]byte, len(rdatas))
	copy(sorted, rdatas)
	sort.Slice(sorted, func(i, j int) bool {
		return bytes.Compare(sorted[i], sorted[j]) < 0
	})
	unique := make([][]byte, 0, len(sorted))
	for _, r := range sorted {
		if len(unique) == 0 || !bytes.Equal(unique[len(unique)-1], r) {
			unique = append(unique, r)
		}
	}
	return unique
}

func countDNSLabels(canonicalName string) int {
	if canonicalName == "" || canonicalName == "." {
		return 0
	}
	return strings.Count(canonicalName, ".") + 1
}

// buildSignedData reconstructs RFC 4034 §3.1.8.1 / RFC 4035 §5.3.2 signed data.
func buildSignedData(rrsetName string, ownerLabels int, rrType dnsmessage.Type, canonicalRRset [][]byte, sig parsedRRSIG) ([]byte, error) {
	signedOwnerName := rrsetName
	if int(sig.labels) < ownerLabels {
		parts := strings.Split(rrsetName, ".")
		tail := parts[ownerLabels-int(sig.labels):]
		if len(tail) == 0 {
			signedOwnerName = "*"
		} else {
			signedOwnerName = "*." + strings.Join(tail, ".")
		}
	}
	signedOwnerWire, err := canonicalWireName(signedOwnerName)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	// RRSIG RDATA prefix without Signature field.
	var hdr [18]byte
	binary.BigEndian.PutUint16(hdr[0:2], uint16(sig.typeCovered))
	hdr[2] = sig.algorithm
	hdr[3] = sig.labels
	binary.BigEndian.PutUint32(hdr[4:8], sig.origTTL)
	binary.BigEndian.PutUint32(hdr[8:12], sig.expiration)
	binary.BigEndian.PutUint32(hdr[12:16], sig.inception)
	binary.BigEndian.PutUint16(hdr[16:18], sig.keyTag)
	buf.Write(hdr[:])
	buf.Write(sig.canonicalSignerWire)

	var rrMeta [10]byte
	binary.BigEndian.PutUint16(rrMeta[0:2], uint16(rrType))
	binary.BigEndian.PutUint16(rrMeta[2:4], uint16(dnsmessage.ClassINET))
	binary.BigEndian.PutUint32(rrMeta[4:8], sig.origTTL)
	for _, rdata := range canonicalRRset {
		if len(rdata) > 65535 {
			return nil, fmt.Errorf("canonical RDATA exceeds uint16 length")
		}
		binary.BigEndian.PutUint16(rrMeta[8:10], uint16(len(rdata)))
		buf.Write(signedOwnerWire)
		buf.Write(rrMeta[:])
		buf.Write(rdata)
	}
	return buf.Bytes(), nil
}

func isSupportedDNSSECAlgorithm(alg uint8) bool {
	switch alg {
	case 5, 7, 8, 10, 13, 14, 15:
		return true
	default:
		return false
	}
}

func verifyRRSIGCrypto(key parsedDNSKEY, sig parsedRRSIG, signedData []byte) (verified bool, supported bool) {
	switch key.algorithm {
	case 5, 7:
		return verifyRSADNSSEC(key.pubKey, crypto.SHA1, signedData, sig.signature), true
	case 8:
		return verifyRSADNSSEC(key.pubKey, crypto.SHA256, signedData, sig.signature), true
	case 10:
		return verifyRSADNSSEC(key.pubKey, crypto.SHA512, signedData, sig.signature), true
	case 13:
		return verifyECDSADNSSEC(key.pubKey, elliptic.P256(), ecdh.P256(), 32, crypto.SHA256, signedData, sig.signature), true
	case 14:
		return verifyECDSADNSSEC(key.pubKey, elliptic.P384(), ecdh.P384(), 48, crypto.SHA384, signedData, sig.signature), true
	case 15:
		if len(key.pubKey) != ed25519.PublicKeySize || len(sig.signature) != ed25519.SignatureSize {
			return false, true
		}
		return ed25519.Verify(ed25519.PublicKey(key.pubKey), signedData, sig.signature), true
	default:
		return false, false
	}
}

func verifyRSADNSSEC(pub []byte, hashAlg crypto.Hash, signedData, signature []byte) bool {
	if len(pub) < 3 {
		return false
	}
	var expLen, offset int
	if pub[0] != 0 {
		expLen = int(pub[0])
		offset = 1
	} else {
		expLen = int(binary.BigEndian.Uint16(pub[1:3]))
		offset = 3
	}
	if expLen == 0 || expLen > 4 || offset+expLen >= len(pub) {
		return false
	}
	expBig := new(big.Int).SetBytes(pub[offset : offset+expLen])
	if !expBig.IsInt64() || expBig.Int64() < 3 || expBig.Int64() > int64(int(^uint(0)>>1)) {
		return false
	}
	mod := new(big.Int).SetBytes(pub[offset+expLen:])
	bits := mod.BitLen()
	if bits < 512 || bits > 4096 {
		return false
	}
	rsaPub := &rsa.PublicKey{N: mod, E: int(expBig.Int64())}
	var digest []byte
	switch hashAlg {
	case crypto.SHA1:
		sum := sha1.Sum(signedData)
		digest = sum[:]
	case crypto.SHA256:
		sum := sha256.Sum256(signedData)
		digest = sum[:]
	case crypto.SHA512:
		sum := sha512.Sum512(signedData)
		digest = sum[:]
	default:
		return false
	}
	return rsa.VerifyPKCS1v15(rsaPub, hashAlg, digest, signature) == nil
}

func verifyECDSADNSSEC(pub []byte, curve elliptic.Curve, ecdhCurve ecdh.Curve, coordLen int, hashAlg crypto.Hash, signedData, signature []byte) bool {
	if len(pub) != 2*coordLen || len(signature) != 2*coordLen {
		return false
	}
	uncompressed := make([]byte, 1+2*coordLen)
	uncompressed[0] = 0x04
	copy(uncompressed[1:], pub)
	if _, err := ecdhCurve.NewPublicKey(uncompressed); err != nil {
		return false
	}
	x := new(big.Int).SetBytes(pub[:coordLen])
	y := new(big.Int).SetBytes(pub[coordLen:])
	ecPub := &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
	r := new(big.Int).SetBytes(signature[:coordLen])
	s := new(big.Int).SetBytes(signature[coordLen:])
	var digest []byte
	switch hashAlg {
	case crypto.SHA256:
		sum := sha256.Sum256(signedData)
		digest = sum[:]
	case crypto.SHA384:
		sum := sha512.Sum384(signedData)
		digest = sum[:]
	default:
		return false
	}
	return ecdsa.Verify(ecPub, digest, r, s)
}

// rfc1982Diff returns signed seconds (a - b) in 32-bit serial arithmetic.
// Returns ok=false for the ambiguous half-space distance 0x80000000.
func rfc1982Diff(a, b uint32) (int64, bool) {
	d := a - b
	if d == 0x80000000 {
		return 0, false
	}
	return int64(int32(d)), true
}
