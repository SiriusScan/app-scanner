package scribe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	sdk "github.com/SiriusScan/scribe"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	defaultDNSTimeout      = 5 * time.Second
	maxUDPDNSReplyBytes    = 4096
	maxTCPDNSReplyBytes    = 16384
	maxDNSAnswerRecords    = 64
	maxDNSAnswerEntries    = 1024
	maxDNSAuthorityEntries = 1024
	maxDNSTXTRecordBytes   = 4096
	dnsTypeDNAME           = dnsmessage.Type(39)
	dnsTypeRRSIG           = dnsmessage.Type(46)
	dnsTypeDNSKEY          = dnsmessage.Type(48)
	dnsTypeCAA             = dnsmessage.Type(257)
)

// DNSQuery implements the bounded, non-recursive "dns.query" capability.
// It accepts (qname, qtype) with qtype in {"TXT", "MX"}, sends a single
// IN-class query with RD=0 strictly to the selected UDP or non-TLS TCP
// endpoint, validates message attribution, and returns typed RRset data.
func DNSQuery(ctx context.Context, target sdk.Target, args []any) (any, error) {
	addr, err := validateDNSTarget(ctx, target)
	if err != nil {
		return nil, err
	}
	if len(args) != 2 {
		return nil, fmt.Errorf("dns.query requires qname and qtype")
	}
	rawName, ok := args[0].(string)
	if !ok {
		return nil, fmt.Errorf("dns.query qname must be a string")
	}
	canonicalName, err := validateDNSQueryName(rawName)
	if err != nil {
		return nil, err
	}
	qtype, ok := args[1].(string)
	if !ok {
		return nil, fmt.Errorf("dns.query qtype must be a string")
	}
	rrType, err := parseDNSQueryType(qtype)
	if err != nil {
		return nil, err
	}

	wireFQDN := canonicalName + "."
	wireName, err := dnsmessage.NewName(wireFQDN)
	if err != nil {
		return nil, fmt.Errorf("encode DNS name: %w", err)
	}

	reqID, queryWire, err := packDNSQuery(wireName, rrType, false)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, defaultDNSTimeout)
	defer cancel()

	reply, err := exchangeDNSWire(ctx, target.Protocol, addr, queryWire)
	if err != nil {
		return nil, err
	}
	return parseDNSReply(reply, reqID, canonicalName, wireFQDN, qtype, rrType, target.Protocol)
}

func validateDNSTarget(ctx context.Context, target sdk.Target) (string, error) {
	if ctx == nil {
		return "", fmt.Errorf("DNS context is required")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := target.Validate(); err != nil {
		return "", err
	}
	if target.Port == 0 || (target.Protocol != "udp" && target.Protocol != "tcp") || target.TLS {
		return "", fmt.Errorf("DNS query requires an explicit non-TLS UDP or TCP endpoint")
	}
	host := target.Host
	if target.IP != "" {
		host = target.IP
	}
	return net.JoinHostPort(host, strconv.Itoa(int(target.Port))), nil
}

func packDNSQuery(wireName dnsmessage.Name, rrType dnsmessage.Type, dnssecOK bool) (uint16, []byte, error) {
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return 0, nil, fmt.Errorf("generate DNS transaction ID: %w", err)
	}
	reqID := binary.BigEndian.Uint16(idBytes[:])

	queryMsg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               reqID,
			RecursionDesired: false,
		},
		Questions: []dnsmessage.Question{{
			Name:  wireName,
			Type:  rrType,
			Class: dnsmessage.ClassINET,
		}},
	}
	if dnssecOK {
		var optHeader dnsmessage.ResourceHeader
		if err := optHeader.SetEDNS0(maxUDPDNSReplyBytes, dnsmessage.RCodeSuccess, true); err != nil {
			return 0, nil, fmt.Errorf("configure EDNS0 OPT: %w", err)
		}
		queryMsg.Additionals = []dnsmessage.Resource{{
			Header: optHeader,
			Body:   &dnsmessage.OPTResource{},
		}}
	}
	queryWire, err := queryMsg.Pack()
	if err != nil {
		return 0, nil, fmt.Errorf("pack DNS query: %w", err)
	}
	return reqID, queryWire, nil
}

func startDNSReply(reply []byte, reqID uint16, wireFQDN string, rrType dnsmessage.Type) (dnsmessage.Parser, dnsmessage.Header, error) {
	var p dnsmessage.Parser
	header, err := p.Start(reply)
	if err != nil {
		return p, header, fmt.Errorf("malformed DNS reply header: %w", err)
	}
	if header.ID != reqID {
		return p, header, fmt.Errorf("DNS reply transaction ID mismatch")
	}
	if !header.Response {
		return p, header, fmt.Errorf("DNS message is not a response")
	}
	if header.OpCode != 0 {
		return p, header, fmt.Errorf("DNS reply opcode %d does not match QUERY", header.OpCode)
	}

	q, err := p.Question()
	if err != nil {
		return p, header, fmt.Errorf("DNS reply missing question section: %w", err)
	}
	if !strings.EqualFold(q.Name.String(), wireFQDN) || q.Type != rrType || q.Class != dnsmessage.ClassINET {
		return p, header, fmt.Errorf("DNS reply question does not match query")
	}
	if _, err := p.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		return p, header, fmt.Errorf("DNS reply contains unexpected extra question")
	}
	return p, header, nil
}

func validateDNSQueryName(raw string) (string, error) {
	if raw == "" || len(raw) > 253 {
		return "", fmt.Errorf("invalid DNS query name length")
	}
	if strings.HasPrefix(raw, ".") || strings.HasSuffix(raw, ".") {
		return "", fmt.Errorf("DNS query name must not have a leading or trailing dot")
	}
	if net.ParseIP(raw) != nil {
		return "", fmt.Errorf("DNS query name must be a domain name, not an IP address")
	}
	labels := strings.Split(raw, ".")
	for i, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("invalid DNS label length")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("DNS label must not start or end with hyphen")
		}
		allDigits := true
		for j := 0; j < len(label); j++ {
			b := label[j]
			isAlpha := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
			isDigit := b >= '0' && b <= '9'
			if !isAlpha && !isDigit && b != '-' && b != '_' {
				return "", fmt.Errorf("invalid character in DNS query name")
			}
			if !isDigit {
				allDigits = false
			}
		}
		if i == len(labels)-1 && allDigits {
			return "", fmt.Errorf("DNS query name must not have an all-numeric final label")
		}
	}
	return strings.ToLower(raw), nil
}

func parseDNSQueryType(qtype string) (dnsmessage.Type, error) {
	switch qtype {
	case "TXT":
		return dnsmessage.TypeTXT, nil
	case "MX":
		return dnsmessage.TypeMX, nil
	default:
		return 0, fmt.Errorf("unsupported DNS query type %q (allowed: TXT, MX)", qtype)
	}
}

func exchangeDNSWire(ctx context.Context, proto, addr string, query []byte) ([]byte, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, proto, addr)
	if err != nil {
		return nil, fmt.Errorf("DNS dial: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, fmt.Errorf("DNS deadline: %w", err)
		}
	}

	if proto == "udp" {
		n, err := conn.Write(query)
		if err != nil {
			return nil, fmt.Errorf("DNS UDP write: %w", err)
		}
		if n != len(query) {
			return nil, fmt.Errorf("DNS UDP short write")
		}
		buf := make([]byte, maxUDPDNSReplyBytes+1)
		n, err = conn.Read(buf)
		if err != nil {
			return nil, fmt.Errorf("DNS UDP read: %w", err)
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if n > maxUDPDNSReplyBytes {
			return nil, fmt.Errorf("DNS UDP reply exceeds %d bytes", maxUDPDNSReplyBytes)
		}
		return buf[:n], nil
	}

	if len(query) > 65535 {
		return nil, fmt.Errorf("DNS TCP query exceeds 65535 bytes")
	}
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	for len(frame) > 0 {
		n, err := conn.Write(frame)
		if err != nil {
			return nil, fmt.Errorf("DNS TCP write: %w", err)
		}
		if n == 0 {
			return nil, io.ErrShortWrite
		}
		frame = frame[n:]
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, fmt.Errorf("DNS TCP length read: %w", err)
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if msgLen < 12 || msgLen > maxTCPDNSReplyBytes {
		return nil, fmt.Errorf("DNS TCP reply length %d out of bounds (12..%d)", msgLen, maxTCPDNSReplyBytes)
	}
	reply := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, fmt.Errorf("DNS TCP body read: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return reply, nil
}

func parseDNSReply(reply []byte, reqID uint16, canonicalName, wireFQDN, qtype string, rrType dnsmessage.Type, proto string) (map[string]any, error) {
	p, header, err := startDNSReply(reply, reqID, wireFQDN, rrType)
	if err != nil {
		return nil, err
	}

	records := make([]any, 0)
	rrsetTruncated := false
	hasCNAME := false
	hasDNAME := false
	otherAnswerCount := 0

	for entries := 0; ; entries++ {
		h, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("malformed DNS answer header: %w", err)
		}
		if entries >= maxDNSAnswerEntries {
			rrsetTruncated = true
			if err := p.SkipAnswer(); err != nil {
				return nil, fmt.Errorf("malformed DNS answer: %w", err)
			}
			continue
		}

		sameOwner := strings.EqualFold(h.Name.String(), wireFQDN) && h.Class == dnsmessage.ClassINET
		if h.Type == dnsmessage.TypeCNAME {
			hasCNAME = true
			otherAnswerCount++
			if err := p.SkipAnswer(); err != nil {
				return nil, fmt.Errorf("malformed DNS CNAME answer: %w", err)
			}
			continue
		}
		if h.Type == dnsTypeDNAME {
			hasDNAME = true
			otherAnswerCount++
			if err := p.SkipAnswer(); err != nil {
				return nil, fmt.Errorf("malformed DNS DNAME answer: %w", err)
			}
			continue
		}
		if sameOwner && h.Type == dnsTypeRRSIG {
			if err := p.SkipAnswer(); err != nil {
				return nil, fmt.Errorf("malformed DNS RRSIG answer: %w", err)
			}
			continue
		}
		if !sameOwner || h.Type != rrType {
			otherAnswerCount++
			if err := p.SkipAnswer(); err != nil {
				return nil, fmt.Errorf("malformed DNS answer: %w", err)
			}
			continue
		}
		if len(records) >= maxDNSAnswerRecords {
			rrsetTruncated = true
			if err := p.SkipAnswer(); err != nil {
				return nil, fmt.Errorf("malformed DNS answer: %w", err)
			}
			continue
		}

		switch rrType {
		case dnsmessage.TypeTXT:
			res, err := p.TXTResource()
			if err != nil {
				return nil, fmt.Errorf("malformed DNS TXT resource: %w", err)
			}
			totalLen := 0
			for _, part := range res.TXT {
				totalLen += len(part)
			}
			if totalLen > maxDNSTXTRecordBytes {
				rrsetTruncated = true
				continue
			}
			raw := make([]byte, 0, totalLen)
			for _, part := range res.TXT {
				raw = append(raw, part...)
			}
			validUTF8 := utf8.Valid(raw)
			text := ""
			if validUTF8 {
				text = string(raw)
			}
			entry := map[string]any{
				"text":         text,
				"valid_utf8":   validUTF8,
				"ascii":        isPrintableASCII(raw),
				"spf_prefix":   hasSPF1Prefix(raw),
				"dmarc_prefix": hasDMARC1Prefix(raw),
				"chunks":       int64(len(res.TXT)),
			}
			if isDKIMSelectorQName(canonicalName) {
				entry["dkim"] = inspectDKIMKeyRecord(raw)
			}
			records = append(records, entry)
		case dnsmessage.TypeMX:
			res, err := p.MXResource()
			if err != nil {
				return nil, fmt.Errorf("malformed DNS MX resource: %w", err)
			}
			rawExch := res.MX.String()
			isRoot := rawExch == "."
			exch := "."
			if !isRoot {
				trimmed := strings.TrimSuffix(rawExch, ".")
				if trimmed == "" || !utf8.ValidString(trimmed) || hasASCIIControl(trimmed) {
					otherAnswerCount++
					continue
				}
				exch = strings.ToLower(trimmed)
			}
			records = append(records, map[string]any{
				"preference": int64(res.Pref),
				"exchange":   exch,
				"is_root":    isRoot,
			})
		}
	}

	authoritySOACount := 0
	authoritySOACoversQName := false
	authorityNSCount := 0
	authorityNSCoversQName := false
	for entries := 0; ; entries++ {
		h, err := p.AuthorityHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("malformed DNS authority header: %w", err)
		}
		if entries >= maxDNSAuthorityEntries {
			rrsetTruncated = true
			if err := p.SkipAuthority(); err != nil {
				return nil, fmt.Errorf("malformed DNS authority section: %w", err)
			}
			continue
		}
		owner := h.Name.String()
		switch {
		case h.Class == dnsmessage.ClassINET && h.Type == dnsmessage.TypeSOA:
			authoritySOACount++
			if dnsNameCovers(owner, wireFQDN) {
				authoritySOACoversQName = true
			}
			if _, err := p.SOAResource(); err != nil {
				return nil, fmt.Errorf("malformed DNS SOA resource: %w", err)
			}
		case h.Class == dnsmessage.ClassINET && h.Type == dnsmessage.TypeNS:
			authorityNSCount++
			if dnsNameCovers(owner, wireFQDN) {
				authorityNSCoversQName = true
			}
			if _, err := p.NSResource(); err != nil {
				return nil, fmt.Errorf("malformed DNS NS resource: %w", err)
			}
		default:
			if err := p.SkipAuthority(); err != nil {
				return nil, fmt.Errorf("malformed DNS authority section: %w", err)
			}
		}
	}
	if err := p.SkipAllAdditionals(); err != nil {
		return nil, fmt.Errorf("malformed DNS additional section: %w", err)
	}

	return map[string]any{
		"qname":                      canonicalName,
		"qtype":                      qtype,
		"transport":                  proto,
		"rcode":                      dnsRCodeName(header.RCode),
		"authoritative":              header.Authoritative,
		"truncated":                  header.Truncated,
		"recursion_desired":          header.RecursionDesired,
		"recursion_available":        header.RecursionAvailable,
		"rrset_truncated":            rrsetTruncated,
		"has_cname":                  hasCNAME,
		"has_dname":                  hasDNAME,
		"other_answer_count":         int64(otherAnswerCount),
		"authority_soa_count":        int64(authoritySOACount),
		"authority_soa_covers_qname": authoritySOACoversQName,
		"authority_ns_count":         int64(authorityNSCount),
		"authority_ns_covers_qname":  authorityNSCoversQName,
		"record_count":               int64(len(records)),
		"wire_bytes":                 int64(len(reply)),
		"records":                    records,
	}, nil
}

func isPrintableASCII(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func hasASCIIControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func hasSPF1Prefix(b []byte) bool {
	if len(b) < 6 {
		return false
	}
	if !strings.EqualFold(string(b[:6]), "v=spf1") {
		return false
	}
	return len(b) == 6 || b[6] == ' '
}

func hasDMARC1Prefix(b []byte) bool {
	i := 0
	if i >= len(b) || (b[i] != 'v' && b[i] != 'V') {
		return false
	}
	i++
	for i < len(b) && (b[i] == ' ' || b[i] == '\t') {
		i++
	}
	if i >= len(b) || b[i] != '=' {
		return false
	}
	i++
	for i < len(b) && (b[i] == ' ' || b[i] == '\t') {
		i++
	}
	const token = "DMARC1"
	if len(b)-i < len(token) || string(b[i:i+len(token)]) != token {
		return false
	}
	i += len(token)
	for i < len(b) && (b[i] == ' ' || b[i] == '\t') {
		i++
	}
	return i == len(b) || b[i] == ';'
}

func dnsNameCovers(zoneOwner, targetFQDN string) bool {
	zone := strings.ToLower(zoneOwner)
	target := strings.ToLower(targetFQDN)
	if zone == "" || zone == "." || !strings.HasSuffix(zone, ".") || !strings.HasSuffix(target, ".") {
		return false
	}
	return target == zone || strings.HasSuffix(target, "."+zone)
}

func dnsRCodeName(code dnsmessage.RCode) string {
	switch code {
	case dnsmessage.RCodeSuccess:
		return "NOERROR"
	case dnsmessage.RCodeFormatError:
		return "FORMERR"
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmessage.RCodeNameError:
		return "NXDOMAIN"
	case dnsmessage.RCodeNotImplemented:
		return "NOTIMP"
	case dnsmessage.RCodeRefused:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE_%d", uint8(code))
	}
}
