package scribe

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	sdk "github.com/SiriusScan/scribe"
	"golang.org/x/net/dns/dnsmessage"
)

func startLoopbackUDPDNS(t *testing.T, handler func(req dnsmessage.Message, raw []byte) []byte) (string, uint16, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var hits atomic.Int32
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			hits.Add(1)
			raw := append([]byte(nil), buf[:n]...)
			var req dnsmessage.Message
			_ = req.Unpack(raw)
			if reply := handler(req, raw); reply != nil {
				_, _ = pc.WriteTo(reply, addr)
			}
		}
	}()
	udpAddr := pc.LocalAddr().(*net.UDPAddr)
	return udpAddr.IP.String(), uint16(udpAddr.Port), &hits
}

func startLoopbackTCPDNS(t *testing.T, handler func(req dnsmessage.Message, raw []byte) []byte) (string, uint16, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var hits atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lenBuf [2]byte
				if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lenBuf[:]))
				raw := make([]byte, n)
				if _, err := io.ReadFull(c, raw); err != nil {
					return
				}
				hits.Add(1)
				var req dnsmessage.Message
				_ = req.Unpack(raw)
				if reply := handler(req, raw); reply != nil {
					frame := make([]byte, 2+len(reply))
					binary.BigEndian.PutUint16(frame[:2], uint16(len(reply)))
					copy(frame[2:], reply)
					_, _ = c.Write(frame)
				}
			}(conn)
		}
	}()
	tcpAddr := ln.Addr().(*net.TCPAddr)
	return tcpAddr.IP.String(), uint16(tcpAddr.Port), &hits
}

func mustDNSName(t *testing.T, s string) dnsmessage.Name {
	t.Helper()
	n, err := dnsmessage.NewName(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestDNSQueryUDPTXTAndNonRecursive(t *testing.T) {
	var sawRD atomic.Bool
	ip, port, hits := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
		if req.Header.RecursionDesired {
			sawRD.Store(true)
		}
		resp := dnsmessage.Message{
			Header: dnsmessage.Header{
				ID:            req.Header.ID,
				Response:      true,
				Authoritative: true,
				RCode:         dnsmessage.RCodeSuccess,
			},
			Questions: req.Questions,
			Answers: []dnsmessage.Resource{
				{
					Header: dnsmessage.ResourceHeader{
						Name:  req.Questions[0].Name,
						Type:  dnsmessage.TypeTXT,
						Class: dnsmessage.ClassINET,
						TTL:   300,
					},
					Body: &dnsmessage.TXTResource{TXT: []string{"v=spf1 ", "ip4:192.0.2.0/24 -all"}},
				},
				{
					Header: dnsmessage.ResourceHeader{
						Name:  req.Questions[0].Name,
						Type:  dnsmessage.TypeTXT,
						Class: dnsmessage.ClassINET,
						TTL:   300,
					},
					Body: &dnsmessage.TXTResource{TXT: []string{"v=spf1 \xffbad"}},
				},
			},
		}
		wire, err := resp.Pack()
		if err != nil {
			t.Errorf("pack: %v", err)
			return nil
		}
		return wire
	})

	// Logical Host is unresolvable; IP pinning must reach loopback directly.
	target := sdk.Target{Host: "ns1.unresolvable.invalid", IP: ip, Port: port, Protocol: "udp", State: "open"}
	res := responseMap(t)(DNSQuery(context.Background(), target, []any{"Example.TEST", "TXT"}))
	if sawRD.Load() {
		t.Fatal("DNS query set RD=1; recursion must be disabled")
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}
	if res["qname"] != "example.test" || res["qtype"] != "TXT" || res["transport"] != "udp" ||
		res["rcode"] != "NOERROR" || res["authoritative"] != true || res["truncated"] != false ||
		res["rrset_truncated"] != false || res["has_cname"] != false || res["other_answer_count"] != int64(0) ||
		res["record_count"] != int64(2) {
		t.Fatalf("unexpected response metadata: %#v", res)
	}
	records := res["records"].([]any)
	first := records[0].(map[string]any)
	if first["text"] != "v=spf1 ip4:192.0.2.0/24 -all" || first["valid_utf8"] != true ||
		first["ascii"] != true || first["spf_prefix"] != true || first["chunks"] != int64(2) {
		t.Fatalf("unexpected first TXT record: %#v", first)
	}
	second := records[1].(map[string]any)
	if second["text"] != "" || second["valid_utf8"] != false || second["ascii"] != false || second["spf_prefix"] != true {
		t.Fatalf("unexpected non-UTF8 TXT record: %#v", second)
	}
}

func TestDNSQueryTCPMXNullAndOrdinary(t *testing.T) {
	ip, port, hits := startLoopbackTCPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
		if req.Header.RecursionDesired {
			t.Error("TCP DNS query set RD=1")
		}
		resp := dnsmessage.Message{
			Header: dnsmessage.Header{
				ID:            req.Header.ID,
				Response:      true,
				Authoritative: true,
				RCode:         dnsmessage.RCodeSuccess,
			},
			Questions: req.Questions,
			Answers: []dnsmessage.Resource{
				{
					Header: dnsmessage.ResourceHeader{
						Name:  req.Questions[0].Name,
						Type:  dnsmessage.TypeMX,
						Class: dnsmessage.ClassINET,
						TTL:   300,
					},
					Body: &dnsmessage.MXResource{Pref: 0, MX: mustDNSName(t, ".")},
				},
				{
					Header: dnsmessage.ResourceHeader{
						Name:  req.Questions[0].Name,
						Type:  dnsmessage.TypeMX,
						Class: dnsmessage.ClassINET,
						TTL:   300,
					},
					Body: &dnsmessage.MXResource{Pref: 10, MX: mustDNSName(t, "Mail.Example.TEST.")},
				},
			},
		}
		wire, _ := resp.Pack()
		return wire
	})

	target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}
	res := responseMap(t)(DNSQuery(context.Background(), target, []any{"example.test", "MX"}))
	if hits.Load() != 1 || res["transport"] != "tcp" || res["authoritative"] != true || res["record_count"] != int64(2) {
		t.Fatalf("unexpected TCP MX response: hits=%d res=%#v", hits.Load(), res)
	}
	records := res["records"].([]any)
	first := records[0].(map[string]any)
	second := records[1].(map[string]any)
	if first["preference"] != int64(0) || first["exchange"] != "." || first["is_root"] != true {
		t.Fatalf("unexpected null MX: %#v", first)
	}
	if second["preference"] != int64(10) || second["exchange"] != "mail.example.test" || second["is_root"] != false {
		t.Fatalf("unexpected ordinary MX: %#v", second)
	}
}

func TestDNSQueryFlagsCNAMETruncationAndAttributionErrors(t *testing.T) {
	t.Run("truncated unauthoritative CNAME preserved without retry", func(t *testing.T) {
		ip, port, hits := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			resp := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID:            req.Header.ID,
					Response:      true,
					Authoritative: false,
					Truncated:     true,
					RCode:         dnsmessage.RCodeSuccess,
				},
				Questions: req.Questions,
				Answers: []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{
						Name:  req.Questions[0].Name,
						Type:  dnsmessage.TypeCNAME,
						Class: dnsmessage.ClassINET,
					},
					Body: &dnsmessage.CNAMEResource{CNAME: mustDNSName(t, "alias.example.test.")},
				}},
			}
			wire, _ := resp.Pack()
			return wire
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "udp", State: "open"}
		res := responseMap(t)(DNSQuery(context.Background(), target, []any{"example.test", "TXT"}))
		if hits.Load() != 1 {
			t.Fatalf("expected single query without retry, got %d", hits.Load())
		}
		if res["authoritative"] != false || res["truncated"] != true || res["has_cname"] != true || res["other_answer_count"] != int64(1) {
			t.Fatalf("unexpected flags: %#v", res)
		}
	})

	t.Run("mismatched TXID rejected", func(t *testing.T) {
		ip, port, _ := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID ^ 0x1234, Response: true, Authoritative: true},
				Questions: req.Questions,
			}
			wire, _ := resp.Pack()
			return wire
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "udp", State: "open"}
		if _, err := DNSQuery(context.Background(), target, []any{"example.test", "TXT"}); err == nil || !strings.Contains(err.Error(), "transaction ID") {
			t.Fatalf("expected TXID error, got %v", err)
		}
	})

	t.Run("mismatched question rejected", func(t *testing.T) {
		ip, port, _ := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			resp := dnsmessage.Message{
				Header: dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions: []dnsmessage.Question{{
					Name:  mustDNSName(t, "other.example.test."),
					Type:  dnsmessage.TypeTXT,
					Class: dnsmessage.ClassINET,
				}},
			}
			wire, _ := resp.Pack()
			return wire
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "udp", State: "open"}
		if _, err := DNSQuery(context.Background(), target, []any{"example.test", "TXT"}); err == nil || !strings.Contains(err.Error(), "question") {
			t.Fatalf("expected question mismatch error, got %v", err)
		}
	})

	t.Run("invalid inputs rejected without network", func(t *testing.T) {
		validTarget := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 53, Protocol: "udp", State: "open"}
		for _, badArgs := range [][]any{
			{},
			{"example.test"},
			{"example.test", "TXT", "extra"},
			{"127.0.0.1", "TXT"},
			{"::1", "TXT"},
			{"example.test.", "TXT"},
			{"bad host.test", "TXT"},
			{"example.123", "TXT"},
			{"example.test", "ANY"},
			{"example.test", "AXFR"},
			{"example.test", "txt"},
		} {
			if _, err := DNSQuery(context.Background(), validTarget, badArgs); err == nil {
				t.Errorf("accepted invalid args %#v", badArgs)
			}
		}
		for _, badTarget := range []sdk.Target{
			{Host: "127.0.0.1", IP: "127.0.0.1", Port: 53, Protocol: "tcp", TLS: true},
			{Host: "127.0.0.1", IP: "127.0.0.1", Port: 0, Protocol: "udp"},
		} {
			if _, err := DNSQuery(context.Background(), badTarget, []any{"example.test", "TXT"}); err == nil {
				t.Errorf("accepted invalid target %+v", badTarget)
			}
		}
	})

	t.Run("non-response QR=0 and malformed wire reply rejected", func(t *testing.T) {
		ip, port, _ := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: false},
				Questions: req.Questions,
			}
			wire, _ := resp.Pack()
			return wire
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "udp", State: "open"}
		if _, err := DNSQuery(context.Background(), target, []any{"example.test", "TXT"}); err == nil || !strings.Contains(err.Error(), "not a response") {
			t.Fatalf("expected non-response error, got %v", err)
		}

		ip2, port2, _ := startLoopbackUDPDNS(t, func(_ dnsmessage.Message, _ []byte) []byte {
			return []byte{0x01, 0x02, 0x03}
		})
		target2 := sdk.Target{Host: ip2, IP: ip2, Port: port2, Protocol: "udp", State: "open"}
		if _, err := DNSQuery(context.Background(), target2, []any{"example.test", "TXT"}); err == nil {
			t.Fatal("expected error for truncated wire reply")
		}
	})

	t.Run("RRset record cap marks rrset_truncated", func(t *testing.T) {
		ip, port, _ := startLoopbackTCPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			answers := make([]dnsmessage.Resource, maxDNSAnswerRecords+2)
			for i := range answers {
				answers[i] = dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{
						Name:  req.Questions[0].Name,
						Type:  dnsmessage.TypeTXT,
						Class: dnsmessage.ClassINET,
					},
					Body: &dnsmessage.TXTResource{TXT: []string{"x"}},
				}
			}
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions: req.Questions,
				Answers:   answers,
			}
			wire, _ := resp.Pack()
			return wire
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}
		res := responseMap(t)(DNSQuery(context.Background(), target, []any{"example.test", "TXT"}))
		if res["rrset_truncated"] != true || res["record_count"] != int64(maxDNSAnswerRecords) {
			t.Fatalf("expected rrset_truncated=true at %d records, got %#v", maxDNSAnswerRecords, res)
		}
	})

	t.Run("authority SOA NODATA, NXDOMAIN, non-covering SOA, and referral NS are distinguished", func(t *testing.T) {
		soa := func(owner string) dnsmessage.Resource {
			return dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, owner), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 300},
				Body: &dnsmessage.SOAResource{
					NS: mustDNSName(t, "ns1.example.test."), MBox: mustDNSName(t, "hostmaster.example.test."),
					Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, MinTTL: 300,
				},
			}
		}
		ns := func(owner string) dnsmessage.Resource {
			return dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, owner), Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.NSResource{NS: mustDNSName(t, "ns1.child.test.")},
			}
		}

		ip, port, _ := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			var rcode dnsmessage.RCode
			var auth []dnsmessage.Resource
			switch strings.ToLower(req.Questions[0].Name.String()) {
			case "nodata.example.test.":
				rcode = dnsmessage.RCodeSuccess
				auth = []dnsmessage.Resource{soa("example.test.")}
			case "missing.example.test.":
				rcode = dnsmessage.RCodeNameError
				auth = []dnsmessage.Resource{soa("example.test.")}
			case "wrongsoa.example.test.":
				rcode = dnsmessage.RCodeSuccess
				auth = []dnsmessage.Resource{soa("other.test.")}
			case "referral.example.test.":
				rcode = dnsmessage.RCodeSuccess
				auth = []dnsmessage.Resource{ns("referral.example.test.")}
			}
			resp := dnsmessage.Message{
				Header:      dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true, RCode: rcode},
				Questions:   req.Questions,
				Authorities: auth,
			}
			wire, _ := resp.Pack()
			return wire
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "udp", State: "open"}

		nodata := responseMap(t)(DNSQuery(context.Background(), target, []any{"nodata.example.test", "TXT"}))
		if nodata["rcode"] != "NOERROR" || nodata["authority_soa_count"] != int64(1) ||
			nodata["authority_soa_covers_qname"] != true || nodata["authority_ns_count"] != int64(0) {
			t.Fatalf("unexpected NODATA authority fields: %#v", nodata)
		}

		nxd := responseMap(t)(DNSQuery(context.Background(), target, []any{"missing.example.test", "TXT"}))
		if nxd["rcode"] != "NXDOMAIN" || nxd["authority_soa_count"] != int64(1) || nxd["authority_soa_covers_qname"] != true {
			t.Fatalf("unexpected NXDOMAIN authority fields: %#v", nxd)
		}

		wrongSOA := responseMap(t)(DNSQuery(context.Background(), target, []any{"wrongsoa.example.test", "TXT"}))
		if wrongSOA["authority_soa_count"] != int64(1) || wrongSOA["authority_soa_covers_qname"] != false {
			t.Fatalf("unexpected wrong SOA authority fields: %#v", wrongSOA)
		}

		ref := responseMap(t)(DNSQuery(context.Background(), target, []any{"referral.example.test", "TXT"}))
		if ref["authority_soa_count"] != int64(0) || ref["authority_ns_count"] != int64(1) || ref["authority_ns_covers_qname"] != true {
			t.Fatalf("unexpected referral authority fields: %#v", ref)
		}
	})

	t.Run("DMARC underscore qname and dmarc_prefix detection", func(t *testing.T) {
		ip, port, _ := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions: req.Questions,
				Answers: []dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
						Body:   &dnsmessage.TXTResource{TXT: []string{"v=DMARC1; ", "p=none"}},
					},
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
						Body:   &dnsmessage.TXTResource{TXT: []string{"v=DMARC1; \xffbad"}},
					},
				},
			}
			wire, _ := resp.Pack()
			return wire
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "udp", State: "open"}
		res := responseMap(t)(DNSQuery(context.Background(), target, []any{"_dmarc.example.test", "TXT"}))
		records := res["records"].([]any)
		first := records[0].(map[string]any)
		second := records[1].(map[string]any)
		if res["qname"] != "_dmarc.example.test" || first["text"] != "v=DMARC1; p=none" || first["dmarc_prefix"] != true {
			t.Fatalf("unexpected first DMARC record: %#v", first)
		}
		if second["valid_utf8"] != false || second["dmarc_prefix"] != true {
			t.Fatalf("unexpected non-UTF8 DMARC record: %#v", second)
		}
	})
}

func TestDNSQuerySRV(t *testing.T) {
	const query = "_sip._udp.private-domain.test."
	const sentinel = "private-target.test."
	zone := mustDNSName(t, "private-domain.test.")
	owner := mustDNSName(t, query)
	root := mustDNSName(t, ".")
	targetName := mustDNSName(t, sentinel)
	h := dnsmessage.ResourceHeader{Name: owner, Class: dnsmessage.ClassINET}
	positive := dnsmessage.Resource{Header: h, Body: &dnsmessage.SRVResource{Port: 5060, Target: targetName}}
	rootRecord := dnsmessage.Resource{Header: h, Body: &dnsmessage.SRVResource{Target: root}}
	soa := dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: zone, Class: dnsmessage.ClassINET},
		Body:   &dnsmessage.SOAResource{NS: targetName, MBox: targetName},
	}
	referral := dnsmessage.Resource{Header: soa.Header, Body: &dnsmessage.NSResource{NS: targetName}}
	nonCovering := soa
	nonCovering.Header.Name = targetName
	unrelated := positive
	unrelated.Header.Name = targetName
	rawSRV := func(target []byte) dnsmessage.Resource {
		return dnsmessage.Resource{Header: h, Body: &dnsmessage.UnknownResource{
			Type: dnsmessage.TypeSRV, Data: append(make([]byte, 6), target...),
		}}
	}
	many := make([]dnsmessage.Resource, 65)
	for i := range many {
		many[i] = rootRecord
	}
	for _, tc := range []struct {
		name                     string
		answers                  []dnsmessage.Resource
		authority                []dnsmessage.Resource
		rcode                    dnsmessage.RCode
		noAA, truncated, rd      bool
		shortWire, extendedRCode bool
		wireMutate               func([]byte) []byte
		complete                 bool
		count                    int64
	}{
		{name: "positive", answers: []dnsmessage.Resource{positive, rootRecord}, complete: true, count: 2},
		{name: "root", answers: []dnsmessage.Resource{rootRecord}, complete: true, count: 1},
		{name: "record cap", answers: many[:64], complete: true, count: 64},
		{name: "NODATA", authority: []dnsmessage.Resource{soa}, complete: true},
		{name: "NXDOMAIN", authority: []dnsmessage.Resource{soa}, rcode: dnsmessage.RCodeNameError, complete: true},
		{name: "non-authoritative", answers: []dnsmessage.Resource{positive}, noAA: true},
		{name: "truncated", answers: []dnsmessage.Resource{positive}, truncated: true},
		{name: "RD set on reply", answers: []dnsmessage.Resource{positive}, rd: true},
		{name: "referral", authority: []dnsmessage.Resource{referral}},
		{name: "positive with NS", answers: []dnsmessage.Resource{positive}, authority: []dnsmessage.Resource{referral}, complete: true, count: 1},
		{name: "empty with SOA and NS", authority: []dnsmessage.Resource{soa, referral}},
		{name: "empty without SOA"},
		{name: "non-covering SOA", authority: []dnsmessage.Resource{nonCovering}, rcode: dnsmessage.RCodeNameError},
		{name: "duplicate SOA", authority: []dnsmessage.Resource{soa, soa}},
		{name: "CNAME", answers: []dnsmessage.Resource{positive, {Header: h, Body: &dnsmessage.CNAMEResource{CNAME: targetName}}}},
		{name: "DNAME", answers: []dnsmessage.Resource{positive, {Header: h, Body: &dnsmessage.UnknownResource{Type: dnsTypeDNAME, Data: []byte{0}}}}},
		{name: "RRSIG", answers: []dnsmessage.Resource{positive, {Header: h, Body: &dnsmessage.UnknownResource{Type: dnsTypeRRSIG, Data: []byte{0}}}}},
		{name: "unrelated owner", answers: []dnsmessage.Resource{positive, unrelated}},
		{name: "compression pointer", answers: []dnsmessage.Resource{positive, rawSRV([]byte{0xc0, 0x0c})}},
		{name: "missing target", answers: []dnsmessage.Resource{rawSRV(nil)}},
		{name: "short label", answers: []dnsmessage.Resource{rawSRV([]byte{3, 'a', 0})}},
		{name: "unterminated label", answers: []dnsmessage.Resource{rawSRV([]byte{1, 'a'})}},
		{name: "invalid label length", answers: []dnsmessage.Resource{rawSRV([]byte{64, 0})}},
		{name: "trailing bytes", answers: []dnsmessage.Resource{rawSRV([]byte{0, 0})}},
		{name: "short wire RDATA", answers: []dnsmessage.Resource{positive}, shortWire: true},
		{
			name:      "SOA RDLENGTH exceeds packet",
			authority: []dnsmessage.Resource{soa},
			wireMutate: func(wire []byte) []byte {
				// Bump the SOA record's RDLENGTH above remaining packet bytes.
				soaRDLenOff := bytes.LastIndex(wire, []byte{0x00, 0x06, 0x00, 0x01}) + 8
				wire[soaRDLenOff+1] += 10
				return wire
			},
		},
		{
			name:      "SOA RDLENGTH shorter than SOA",
			authority: []dnsmessage.Resource{soa},
			wireMutate: func(wire []byte) []byte {
				soaRDLenOff := bytes.LastIndex(wire, []byte{0x00, 0x06, 0x00, 0x01}) + 8
				wire[soaRDLenOff+1] -= 4
				return wire
			},
		},
		{
			name:      "SOA trailing RDATA bytes",
			authority: []dnsmessage.Resource{soa},
			wireMutate: func(wire []byte) []byte {
				soaRDLenOff := bytes.LastIndex(wire, []byte{0x00, 0x06, 0x00, 0x01}) + 8
				wire[soaRDLenOff+1]++
				return append(wire, 0x00)
			},
		},
		{
			name:    "trailing bytes after DNS packet",
			answers: []dnsmessage.Resource{positive},
			wireMutate: func(wire []byte) []byte {
				return append(wire, 0x00)
			},
		},
		{
			name:      "compressed SOA NODATA",
			authority: []dnsmessage.Resource{soa},
			wireMutate: func(wire []byte) []byte {
				// Replace packed authority SOA with a valid compressed-RNAME SOA pointing to question qname (offset 12).
				questionEnd := 12 + int(owner.Length) + 1 + 4
				compressedSOA := []byte{
					0xc0, byte(12 + 1 + len("_sip") + 1 + len("_udp")), // owner = private-domain.test.
					0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c,
					0x00, 26, // RDLENGTH: 2 (ptr) + 4 (label+ptr) + 20 (timers)
					0xc0, 0x0c,
					0x01, 'a', 0xc0, 0x0c,
				}
				compressedSOA = append(compressedSOA, make([]byte, 20)...)
				out := append([]byte(nil), wire[:questionEnd]...)
				return append(out, compressedSOA...)
			},
			complete: true,
		},
		{name: "record cap exceeded", answers: many},
		{name: "extended RCODE", answers: []dnsmessage.Resource{positive}, extendedRCode: true},
		{name: "SERVFAIL", answers: []dnsmessage.Resource{positive}, rcode: dnsmessage.RCodeServerFailure},
	} {
		for _, protocol := range []string{"udp", "tcp"} {
			t.Run(tc.name+"/"+protocol, func(t *testing.T) {
				start := startLoopbackUDPDNS
				if protocol == "tcp" {
					start = startLoopbackTCPDNS
				}
				ip, port, hits := start(t, func(req dnsmessage.Message, raw []byte) []byte {
					want := dnsmessage.Message{
						Header:    dnsmessage.Header{ID: req.ID},
						Questions: []dnsmessage.Question{{Name: owner, Type: dnsmessage.TypeSRV, Class: dnsmessage.ClassINET}},
					}
					wire, err := want.Pack()
					if err != nil || !bytes.Equal(raw, wire) {
						t.Errorf("wire question = %x, want %x (err=%v)", raw, wire, err)
					}
					reply := dnsmessage.Message{
						Header:    dnsmessage.Header{ID: req.ID, Response: true, Authoritative: !tc.noAA, Truncated: tc.truncated, RecursionDesired: tc.rd, RCode: tc.rcode},
						Questions: req.Questions, Answers: tc.answers, Authorities: tc.authority,
					}
					if tc.extendedRCode {
						reply.Additionals = []dnsmessage.Resource{{
							Header: dnsmessage.ResourceHeader{Name: root, Class: 4096, TTL: 1 << 24},
							Body:   &dnsmessage.OPTResource{},
						}}
					}
					wire, err = reply.Pack()
					if err != nil {
						t.Error(err)
						return nil
					}
					if tc.shortWire {
						wire = wire[:len(wire)-1]
					}
					if tc.wireMutate != nil {
						wire = tc.wireMutate(wire)
					}
					return wire
				})
				got, err := DNSQuery(t.Context(), sdk.Target{Host: ip, IP: ip, Port: port, Protocol: protocol},
					[]any{strings.ToUpper(strings.TrimSuffix(query, ".")), "SRV"})
				want := map[string]any{"complete": tc.complete}
				if tc.complete {
					want["srv_record_count"] = tc.count
				}
				if err != nil || !reflect.DeepEqual(got, want) || hits.Load() != 1 {
					t.Fatalf("result = %v, err = %v, queries = %d, want %v and one query", got, err, hits.Load(), want)
				}
			})
		}
	}
}

func TestDNSQuerySRVRejectsInvalidQNameBeforeDial(t *testing.T) {
	ip, port, hits := startLoopbackUDPDNS(t, func(dnsmessage.Message, []byte) []byte { return []byte{0} })
	target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "udp"}
	for _, name := range []string{
		"sip._udp.private-domain.test", "_sip.udp.private-domain.test", "_sip._sctp.private-domain.test",
		"_._udp.private-domain.test", "_-sip._udp.private-domain.test", "_sip-._udp.private-domain.test",
		"_si_p._udp.private-domain.test", "_sip._udp.private_domain.test", "_sip._udp.private-domain.123",
		"_sip._udp.127.0.0.1", "_sip._udp.::1", "_sip._udp..private-domain.test", "_sip._udp.private-domain.test.",
		"_" + strings.Repeat("a", 63) + "._tcp.test",
		"_sip._tcp." + strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("z", 63),
	} {
		if got, err := DNSQuery(t.Context(), target, []any{name, "SRV"}); got != nil || err == nil || strings.Contains(err.Error(), name) {
			t.Errorf("invalid qname %q gave result %v and error %v", name, got, err)
		}
	}
	if got, err := DNSQuery(t.Context(), target, []any{"_sip._udp.private-domain.test", "srv"}); got != nil || err == nil {
		t.Errorf("lowercase type gave result %v and error %v", got, err)
	}
	if hits.Load() != 0 {
		t.Fatalf("invalid request sent %d packets", hits.Load())
	}
}
