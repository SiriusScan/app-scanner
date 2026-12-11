package scribe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode/utf8"

	sdk "github.com/SiriusScan/scribe"
	"golang.org/x/net/dns/dnsmessage"
)

var allowedChaosQNames = map[string]bool{
	"version.bind":   true,
	"hostname.bind":  true,
	"version.server": true,
	"id.server":      true,
}

var allowedRecursionQTypes = map[string]dnsmessage.Type{
	"A":    dnsmessage.TypeA,
	"AAAA": dnsmessage.TypeAAAA,
	"TXT":  dnsmessage.TypeTXT,
	"NS":   dnsmessage.TypeNS,
}

// DNSChaosTXT implements the bounded "dns.chaos_txt" capability.
// It queries one strictly allowlisted CHAOS TXT identifier (version.bind,
// hostname.bind, version.server, id.server) with RD=0 over non-TLS UDP or TCP.
func DNSChaosTXT(ctx context.Context, target sdk.Target, args []any) (any, error) {
	if err := validateDNSTarget(ctx, target); err != nil {
		return nil, err
	}
	if len(args) != 1 {
		return nil, fmt.Errorf("dns.chaos_txt requires qname")
	}
	rawName, ok := args[0].(string)
	if !ok {
		return nil, fmt.Errorf("dns.chaos_txt qname must be a string")
	}
	canonical := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawName)), ".")
	if !allowedChaosQNames[canonical] {
		return nil, fmt.Errorf("unsupported dns.chaos_txt qname %q", rawName)
	}

	wireFQDN := canonical + "."
	header, parser, err := exchangeAndVerifyDNS(ctx, target, wireFQDN, dnsmessage.TypeTXT, dnsmessage.ClassCHAOS, false)
	if err != nil {
		return nil, err
	}

	answers := make([]any, 0)
	for entries := 0; ; entries++ {
		h, err := parser.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("malformed DNS answer header: %w", err)
		}
		if entries >= maxDNSAnswerEntries {
			return nil, fmt.Errorf("DNS reply exceeds %d answer entries", maxDNSAnswerEntries)
		}
		sameOwner := strings.EqualFold(h.Name.String(), wireFQDN) && h.Class == dnsmessage.ClassCHAOS && h.Type == dnsmessage.TypeTXT
		if !sameOwner {
			if err := parser.SkipAnswer(); err != nil {
				return nil, fmt.Errorf("malformed DNS answer: %w", err)
			}
			continue
		}
		if len(answers) >= maxDNSAnswerRecords {
			return nil, fmt.Errorf("DNS CHAOS TXT reply exceeds %d records", maxDNSAnswerRecords)
		}
		txt, err := readValidatedTXT(&parser)
		if err != nil {
			return nil, err
		}
		answers = append(answers, txt)
	}

	return map[string]any{
		"rcode":         dnsRCodeName(header.RCode),
		"authoritative": header.Authoritative,
		"truncated":     header.Truncated,
		"answers":       answers,
	}, nil
}

// DNSRecursionProbe implements the bounded "dns.recursion_probe" capability.
// It sends one ClassINET query with RD=1 for an A, AAAA, TXT, or NS record
// to the selected non-TLS UDP or TCP endpoint and reports recursion posture.
func DNSRecursionProbe(ctx context.Context, target sdk.Target, args []any) (any, error) {
	if err := validateDNSTarget(ctx, target); err != nil {
		return nil, err
	}
	if len(args) != 2 {
		return nil, fmt.Errorf("dns.recursion_probe requires qname and qtype")
	}
	rawName, ok := args[0].(string)
	if !ok {
		return nil, fmt.Errorf("dns.recursion_probe qname must be a string")
	}
	canonicalName, err := validateDNSQueryName(rawName)
	if err != nil {
		return nil, err
	}
	qtype, ok := args[1].(string)
	if !ok {
		return nil, fmt.Errorf("dns.recursion_probe qtype must be a string")
	}
	rrType, ok := allowedRecursionQTypes[strings.ToUpper(strings.TrimSpace(qtype))]
	if !ok {
		return nil, fmt.Errorf("unsupported dns.recursion_probe qtype %q (allowed: A, AAAA, TXT, NS)", qtype)
	}

	wireFQDN := canonicalName + "."
	header, parser, err := exchangeAndVerifyDNS(ctx, target, wireFQDN, rrType, dnsmessage.ClassINET, true)
	if err != nil {
		return nil, err
	}

	answers := make([]any, 0)
	answerCount := 0
	for entries := 0; ; entries++ {
		h, err := parser.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("malformed DNS answer header: %w", err)
		}
		if entries >= maxDNSAnswerEntries {
			return nil, fmt.Errorf("DNS reply exceeds %d answer entries", maxDNSAnswerEntries)
		}
		if h.Type == dnsTypeRRSIG {
			if err := parser.SkipAnswer(); err != nil {
				return nil, fmt.Errorf("malformed DNS RRSIG answer: %w", err)
			}
			continue
		}
		answerCount++
		if h.Class != dnsmessage.ClassINET || h.Type != rrType {
			if err := parser.SkipAnswer(); err != nil {
				return nil, fmt.Errorf("malformed DNS answer: %w", err)
			}
			continue
		}
		if len(answers) >= maxDNSAnswerRecords {
			if err := parser.SkipAnswer(); err != nil {
				return nil, fmt.Errorf("malformed DNS answer: %w", err)
			}
			continue
		}
		formatted, err := parseRecursionAnswer(&parser, rrType)
		if err != nil {
			return nil, err
		}
		answers = append(answers, formatted)
	}

	return map[string]any{
		"rcode":               dnsRCodeName(header.RCode),
		"authoritative":       header.Authoritative,
		"recursion_available": header.RecursionAvailable,
		"truncated":           header.Truncated,
		"answer_count":        int64(answerCount),
		"answers":             answers,
	}, nil
}

func validateDNSTarget(ctx context.Context, target sdk.Target) error {
	if ctx == nil {
		return fmt.Errorf("DNS context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := target.Validate(); err != nil {
		return err
	}
	if target.Port == 0 || (target.Protocol != "udp" && target.Protocol != "tcp") || target.TLS {
		return fmt.Errorf("DNS query requires an explicit non-TLS UDP or TCP endpoint")
	}
	return nil
}

func exchangeAndVerifyDNS(ctx context.Context, target sdk.Target, wireFQDN string, rrType dnsmessage.Type, rrClass dnsmessage.Class, recursionDesired bool) (dnsmessage.Header, dnsmessage.Parser, error) {
	var zeroHeader dnsmessage.Header
	var parser dnsmessage.Parser

	wireName, err := dnsmessage.NewName(wireFQDN)
	if err != nil {
		return zeroHeader, parser, fmt.Errorf("encode DNS name: %w", err)
	}

	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return zeroHeader, parser, fmt.Errorf("generate DNS transaction ID: %w", err)
	}
	reqID := binary.BigEndian.Uint16(idBytes[:])

	queryMsg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               reqID,
			RecursionDesired: recursionDesired,
		},
		Questions: []dnsmessage.Question{{
			Name:  wireName,
			Type:  rrType,
			Class: rrClass,
		}},
	}
	queryWire, err := queryMsg.Pack()
	if err != nil {
		return zeroHeader, parser, fmt.Errorf("pack DNS query: %w", err)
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
		return zeroHeader, parser, err
	}

	header, err := parser.Start(reply)
	if err != nil {
		return zeroHeader, parser, fmt.Errorf("malformed DNS reply header: %w", err)
	}
	if header.ID != reqID {
		return zeroHeader, parser, fmt.Errorf("DNS reply transaction ID mismatch")
	}
	if !header.Response {
		return zeroHeader, parser, fmt.Errorf("DNS message is not a response")
	}
	if header.OpCode != 0 {
		return zeroHeader, parser, fmt.Errorf("DNS reply opcode %d does not match QUERY", header.OpCode)
	}

	q, err := parser.Question()
	if err != nil {
		return zeroHeader, parser, fmt.Errorf("DNS reply missing question section: %w", err)
	}
	if !strings.EqualFold(q.Name.String(), wireFQDN) || q.Type != rrType || q.Class != rrClass {
		return zeroHeader, parser, fmt.Errorf("DNS reply question does not match query")
	}
	if _, err := parser.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		return zeroHeader, parser, fmt.Errorf("DNS reply contains unexpected extra question")
	}
	return header, parser, nil
}

func readValidatedTXT(parser *dnsmessage.Parser) (string, error) {
	res, err := parser.TXTResource()
	if err != nil {
		return "", fmt.Errorf("malformed DNS TXT resource: %w", err)
	}
	totalLen := 0
	for _, part := range res.TXT {
		totalLen += len(part)
	}
	if totalLen > maxDNSTXTRecordBytes {
		return "", fmt.Errorf("DNS TXT record exceeds %d bytes", maxDNSTXTRecordBytes)
	}
	raw := make([]byte, 0, totalLen)
	for _, part := range res.TXT {
		raw = append(raw, part...)
	}
	if !utf8.Valid(raw) {
		return "", fmt.Errorf("DNS TXT record contains invalid UTF-8")
	}
	return string(raw), nil
}

func parseRecursionAnswer(parser *dnsmessage.Parser, rrType dnsmessage.Type) (string, error) {
	switch rrType {
	case dnsmessage.TypeA:
		res, err := parser.AResource()
		if err != nil {
			return "", fmt.Errorf("malformed DNS A resource: %w", err)
		}
		return net.IP(res.A[:]).String(), nil
	case dnsmessage.TypeAAAA:
		res, err := parser.AAAAResource()
		if err != nil {
			return "", fmt.Errorf("malformed DNS AAAA resource: %w", err)
		}
		return net.IP(res.AAAA[:]).String(), nil
	case dnsmessage.TypeNS:
		res, err := parser.NSResource()
		if err != nil {
			return "", fmt.Errorf("malformed DNS NS resource: %w", err)
		}
		name := strings.TrimSuffix(res.NS.String(), ".")
		if !utf8.ValidString(name) || hasASCIIControl(name) {
			return "", fmt.Errorf("DNS NS record contains invalid characters")
		}
		return strings.ToLower(name), nil
	case dnsmessage.TypeTXT:
		return readValidatedTXT(parser)
	default:
		return "", fmt.Errorf("unsupported DNS recursion answer type %v", rrType)
	}
}
