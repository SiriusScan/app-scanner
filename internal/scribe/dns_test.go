package scribe

import (
	"context"
	"encoding/binary"
	"io"
	"net"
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
