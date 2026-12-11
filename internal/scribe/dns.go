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
)

// DNSQuery implements the bounded, non-recursive "dns.query" capability.
// It accepts (qname, qtype) with qtype in {"TXT", "MX", "SRV"}, sends a single
// IN-class query with RD=0 strictly to the selected UDP or non-TLS TCP
// endpoint, validates message attribution, and returns typed RRset data.
func DNSQuery(ctx context.Context, target sdk.Target, args []any) (any, error) {
	if ctx == nil {
		return nil, fmt.Errorf("DNS context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	isSRV := false
	if len(args) == 2 {
		qtype, _ := args[1].(string)
		isSRV = qtype == "SRV"
	}
	if err := target.Validate(); err != nil {
		if isSRV {
			return nil, fmt.Errorf("invalid DNS SRV endpoint")
		}
		return nil, err
	}
	if target.Port == 0 || (target.Protocol != "udp" && target.Protocol != "tcp") || target.TLS {
		return nil, fmt.Errorf("DNS query requires an explicit non-TLS UDP or TCP endpoint")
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

	if rrType == dnsmessage.TypeSRV && !validSRVQueryName(canonicalName) {
		return nil, fmt.Errorf("invalid DNS SRV query name")
	}

	wireFQDN := canonicalName + "."
	wireName, err := dnsmessage.NewName(wireFQDN)
	if err != nil {
		return nil, fmt.Errorf("encode DNS name: %w", err)
	}

	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, fmt.Errorf("generate DNS transaction ID: %w", err)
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
	queryWire, err := queryMsg.Pack()
	if err != nil {
		return nil, fmt.Errorf("pack DNS query: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, defaultDNSTimeout)
	defer cancel()

	host := target.Host
	if target.IP != "" {
		host = target.IP
	}
	addr := net.JoinHostPort(host, strconv.Itoa(int(target.Port)))

	reply, err := exchangeDNSWire(ctx, target.Protocol, addr, queryWire)
	if err != nil {
		if isSRV {
			return nil, fmt.Errorf("DNS SRV exchange failed")
		}
		return nil, err
	}
	result, err := parseDNSReply(reply, reqID, canonicalName, wireFQDN, qtype, rrType, target.Protocol)
	if isSRV && err != nil {
		return map[string]any{"complete": false}, nil
	}
	return result, err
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

// validSRVQueryName adds SRV-specific restrictions to a canonical name
// whose label lengths and ASCII characters have already been validated.
func validSRVQueryName(name string) bool {
	labels := strings.SplitN(name, ".", 3)
	if len(labels) != 3 || (labels[1] != "_tcp" && labels[1] != "_udp") {
		return false
	}
	service, ok := strings.CutPrefix(labels[0], "_")
	return ok && service != "" && service[0] != '-' &&
		!strings.Contains(service, "_") && !strings.Contains(labels[2], "_")
}

func parseDNSQueryType(qtype string) (dnsmessage.Type, error) {
	switch qtype {
	case "TXT":
		return dnsmessage.TypeTXT, nil
	case "MX":
		return dnsmessage.TypeMX, nil
	case "SRV":
		return dnsmessage.TypeSRV, nil
	default:
		return 0, fmt.Errorf("unsupported DNS query type %q (allowed: TXT, MX, SRV)", qtype)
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
	var p dnsmessage.Parser
	header, err := p.Start(reply)
	if err != nil {
		return nil, fmt.Errorf("malformed DNS reply header: %w", err)
	}
	if header.ID != reqID {
		return nil, fmt.Errorf("DNS reply transaction ID mismatch")
	}
	if !header.Response {
		return nil, fmt.Errorf("DNS message is not a response")
	}
	if header.OpCode != 0 {
		return nil, fmt.Errorf("DNS reply opcode %d does not match QUERY", header.OpCode)
	}

	q, err := p.Question()
	if err != nil {
		return nil, fmt.Errorf("DNS reply missing question section: %w", err)
	}
	if !strings.EqualFold(q.Name.String(), wireFQDN) || q.Type != rrType || q.Class != dnsmessage.ClassINET {
		return nil, fmt.Errorf("DNS reply question does not match query")
	}
	if _, err := p.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		return nil, fmt.Errorf("DNS reply contains unexpected extra question")
	}

	isSRV := rrType == dnsmessage.TypeSRV
	if isSRV && !validDNSWireMessage(reply) {
		return map[string]any{"complete": false}, nil
	}
	srvCount := 0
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
		if !isSRV && sameOwner && h.Type == dnsTypeRRSIG {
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
		if len(records)+srvCount >= maxDNSAnswerRecords {
			rrsetTruncated = true
			if err := p.SkipAnswer(); err != nil {
				return nil, fmt.Errorf("malformed DNS answer: %w", err)
			}
			continue
		}

		switch rrType {
		case dnsmessage.TypeSRV:
			if h.Length < 7 || h.Length > 6+255 {
				return map[string]any{"complete": false}, nil
			}
			// Read the exact RDLENGTH bytes without decoding the target.
			raw, err := p.UnknownResource()
			if err != nil || !validSRVRData(raw.Data) {
				return map[string]any{"complete": false}, nil
			}
			srvCount++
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
		case h.Type == dnsmessage.TypeNS && (isSRV || h.Class == dnsmessage.ClassINET):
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
	if isSRV {
		for {
			h, err := p.AdditionalHeader()
			if errors.Is(err, dnsmessage.ErrSectionDone) {
				break
			}
			if err != nil || p.SkipAdditional() != nil {
				return map[string]any{"complete": false}, nil
			}
			if h.Type == dnsmessage.TypeOPT && h.TTL>>24 != 0 {
				return map[string]any{"complete": false}, nil
			}
		}

		complete := header.Authoritative && !header.Truncated && !header.RecursionDesired && !rrsetTruncated &&
			!hasCNAME && !hasDNAME && otherAnswerCount == 0
		if complete && srvCount > 0 && header.RCode == dnsmessage.RCodeSuccess {
			return map[string]any{"complete": true, "srv_record_count": int64(srvCount)}, nil
		}
		if complete && srvCount == 0 && authorityNSCount == 0 && authoritySOACount == 1 && authoritySOACoversQName &&
			(header.RCode == dnsmessage.RCodeSuccess || header.RCode == dnsmessage.RCodeNameError) {
			return map[string]any{"complete": true, "srv_record_count": int64(0)}, nil
		}
		return map[string]any{"complete": false}, nil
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

// validDNSWireMessage verifies section framing and Authority SOA RDATA bounds.
func validDNSWireMessage(msg []byte) bool {
	if len(msg) < 12 {
		return false
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	nsCount := int(binary.BigEndian.Uint16(msg[8:10]))
	arCount := int(binary.BigEndian.Uint16(msg[10:12]))

	off := 12
	for i := 0; i < qdCount; i++ {
		var ok bool
		off, ok = skipDNSWireName(msg, off, len(msg))
		if !ok || len(msg)-off < 4 {
			return false
		}
		off += 4
	}
	for section, count := range [3]int{anCount, nsCount, arCount} {
		for i := 0; i < count; i++ {
			var ok bool
			off, ok = skipDNSWireName(msg, off, len(msg))
			if !ok || len(msg)-off < 10 {
				return false
			}
			rtype := binary.BigEndian.Uint16(msg[off : off+2])
			rclass := binary.BigEndian.Uint16(msg[off+2 : off+4])
			rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
			off += 10
			if rdlen > len(msg)-off {
				return false
			}
			rdataEnd := off + rdlen
			if section == 1 && rclass == uint16(dnsmessage.ClassINET) && rtype == uint16(dnsmessage.TypeSOA) {
				pos, ok := skipDNSWireName(msg, off, rdataEnd)
				if !ok {
					return false
				}
				pos, ok = skipDNSWireName(msg, pos, rdataEnd)
				if !ok || rdataEnd-pos != 20 {
					return false
				}
			}
			off = rdataEnd
		}
	}
	return off == len(msg)
}

func skipDNSWireName(msg []byte, off, limit int) (int, bool) {
	if limit > len(msg) || off < 0 || off >= limit {
		return 0, false
	}
	pos := off
	endOff := 0
	curLimit := limit
	ptrs := 0
	total := 0
	for steps := 0; steps < 256; steps++ {
		if pos >= curLimit {
			return 0, false
		}
		b := msg[pos]
		switch b & 0xc0 {
		case 0x00:
			if b == 0 {
				if total+1 > 255 {
					return 0, false
				}
				pos++
				if ptrs == 0 {
					endOff = pos
				}
				return endOff, true
			}
			labelLen := int(b)
			if labelLen > curLimit-1-pos || total+1+labelLen > 254 {
				return 0, false
			}
			pos += 1 + labelLen
			total += 1 + labelLen
		case 0xc0:
			if curLimit-pos < 2 {
				return 0, false
			}
			if ptrs == 0 {
				endOff = pos + 2
			}
			ptrs++
			if ptrs > 10 {
				return 0, false
			}
			ptr := int(b&0x3f)<<8 | int(msg[pos+1])
			if ptr >= len(msg) {
				return 0, false
			}
			curLimit = len(msg)
			pos = ptr
		default:
			return 0, false
		}
	}
	return 0, false
}

// An SRV target is an uncompressed wire name after three uint16 fields.
func validSRVRData(data []byte) bool {
	const targetOffset = 6
	for i := targetOffset; i < len(data); {
		length := int(data[i])
		i++
		if length == 0 {
			return i == len(data)
		}
		if length > 63 || length > len(data)-i {
			return false
		}
		i += length
	}
	return false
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
