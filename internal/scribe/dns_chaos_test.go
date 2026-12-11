package scribe

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"

	sdk "github.com/SiriusScan/scribe"
	"golang.org/x/net/dns/dnsmessage"
)

func TestDNSChaosTXTUdpAndTcpVersionBind(t *testing.T) {
	for _, proto := range []string{"udp", "tcp"} {
		t.Run(proto, func(t *testing.T) {
			handler := func(req dnsmessage.Message, _ []byte) []byte {
				if req.Header.RecursionDesired {
					t.Errorf("dns.chaos_txt unexpectedly set RD=1")
				}
				if len(req.Questions) != 1 || req.Questions[0].Class != dnsmessage.ClassCHAOS || req.Questions[0].Type != dnsmessage.TypeTXT {
					t.Errorf("unexpected chaos question: %+v", req.Questions)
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
								Class: dnsmessage.ClassCHAOS,
								TTL:   0,
							},
							Body: &dnsmessage.TXTResource{TXT: []string{"9.18.47"}},
						},
					},
				}
				out, err := resp.Pack()
				if err != nil {
					t.Fatal(err)
				}
				return out
			}

			var ip string
			var port uint16
			if proto == "udp" {
				ip, port, _ = startLoopbackUDPDNS(t, handler)
			} else {
				ip, port, _ = startLoopbackTCPDNS(t, handler)
			}

			target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: proto, State: "open"}
			raw, err := DNSChaosTXT(context.Background(), target, []any{"VERSION.BIND."})
			if err != nil {
				t.Fatalf("DNSChaosTXT error: %v", err)
			}
			m := raw.(map[string]any)
			if m["rcode"] != "NOERROR" || m["authoritative"] != true || m["truncated"] != false {
				t.Fatalf("unexpected metadata: %#v", m)
			}
			answers := m["answers"].([]any)
			if len(answers) != 1 || answers[0] != "9.18.47" {
				t.Fatalf("answers = %#v, want [9.18.47]", answers)
			}
		})
	}
}

func TestDNSChaosTXTRefusedAndValidation(t *testing.T) {
	ip, port, hits := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
		resp := dnsmessage.Message{
			Header: dnsmessage.Header{
				ID:       req.Header.ID,
				Response: true,
				RCode:    dnsmessage.RCodeRefused,
			},
			Questions: req.Questions,
		}
		out, _ := resp.Pack()
		return out
	})
	target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "udp", State: "open"}

	// Disallowed qname rejected before dial.
	if _, err := DNSChaosTXT(context.Background(), target, []any{"example.com"}); err == nil {
		t.Fatal("expected disallowed qname error")
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 wire hits on disallowed qname, got %d", hits.Load())
	}

	// TLS target rejected before dial.
	tlsTarget := target
	tlsTarget.Protocol = "tcp"
	tlsTarget.TLS = true
	if _, err := DNSChaosTXT(context.Background(), tlsTarget, []any{"version.bind"}); err == nil {
		t.Fatal("expected TLS target rejection")
	}

	raw, err := DNSChaosTXT(context.Background(), target, []any{"version.bind"})
	if err != nil {
		t.Fatalf("unexpected REFUSED error: %v", err)
	}
	m := raw.(map[string]any)
	if m["rcode"] != "REFUSED" || len(m["answers"].([]any)) != 0 {
		t.Fatalf("unexpected REFUSED result: %#v", m)
	}
}

func TestDNSChaosTXTRejectsSpoofedIDNonUTF8AndOversized(t *testing.T) {
	ip, port, _ := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
		resp := dnsmessage.Message{
			Header: dnsmessage.Header{
				ID:       req.Header.ID ^ 0x00ff,
				Response: true,
				RCode:    dnsmessage.RCodeSuccess,
			},
			Questions: req.Questions,
		}
		out, _ := resp.Pack()
		return out
	})
	target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "udp", State: "open"}
	if _, err := DNSChaosTXT(context.Background(), target, []any{"version.bind"}); err == nil || !strings.Contains(err.Error(), "transaction ID") {
		t.Fatalf("expected transaction ID mismatch, got %v", err)
	}

	ip2, port2, _ := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
		resp := dnsmessage.Message{
			Header: dnsmessage.Header{
				ID:       req.Header.ID,
				Response: true,
				RCode:    dnsmessage.RCodeSuccess,
			},
			Questions: req.Questions,
			Answers: []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{
					Name:  req.Questions[0].Name,
					Type:  dnsmessage.TypeTXT,
					Class: dnsmessage.ClassCHAOS,
				},
				Body: &dnsmessage.TXTResource{TXT: []string{"\xff\xfe"}},
			}},
		}
		out, _ := resp.Pack()
		return out
	})
	if _, err := DNSChaosTXT(context.Background(), sdk.Target{Host: ip2, IP: ip2, Port: port2, Protocol: "udp", State: "open"}, []any{"version.bind"}); err == nil || !strings.Contains(err.Error(), "invalid UTF-8") {
		t.Fatalf("expected UTF-8 error, got %v", err)
	}

	ip3, port3, _ := startLoopbackTCPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
		answers := make([]dnsmessage.Resource, 0, maxDNSAnswerRecords+1)
		for i := 0; i < maxDNSAnswerRecords+1; i++ {
			answers = append(answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{
					Name:  req.Questions[0].Name,
					Type:  dnsmessage.TypeTXT,
					Class: dnsmessage.ClassCHAOS,
				},
				Body: &dnsmessage.TXTResource{TXT: []string{fmt.Sprintf("v-%d", i)}},
			})
		}
		resp := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, RCode: dnsmessage.RCodeSuccess},
			Questions: req.Questions,
			Answers:   answers,
		}
		out, _ := resp.Pack()
		return out
	})
	if _, err := DNSChaosTXT(context.Background(), sdk.Target{Host: ip3, IP: ip3, Port: port3, Protocol: "tcp", State: "open"}, []any{"version.bind"}); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected record cap error, got %v", err)
	}
}

func TestDNSRecursionProbePostureCases(t *testing.T) {
	for _, tc := range []struct {
		name      string
		proto     string
		ra        bool
		aa        bool
		rcode     dnsmessage.RCode
		addAnswer bool
		wantCount int64
	}{
		{name: "udp open recursion", proto: "udp", ra: true, aa: false, rcode: dnsmessage.RCodeSuccess, addAnswer: true, wantCount: 1},
		{name: "tcp refused non-recursive", proto: "tcp", ra: false, aa: false, rcode: dnsmessage.RCodeRefused, addAnswer: false, wantCount: 0},
		{name: "udp authoritative answer only", proto: "udp", ra: false, aa: true, rcode: dnsmessage.RCodeSuccess, addAnswer: true, wantCount: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := func(req dnsmessage.Message, _ []byte) []byte {
				if !req.Header.RecursionDesired {
					t.Errorf("dns.recursion_probe did not set RD=1")
				}
				var answers []dnsmessage.Resource
				if tc.addAnswer {
					answers = append(answers, dnsmessage.Resource{
						Header: dnsmessage.ResourceHeader{
							Name:  req.Questions[0].Name,
							Type:  dnsmessage.TypeA,
							Class: dnsmessage.ClassINET,
							TTL:   60,
						},
						Body: &dnsmessage.AResource{A: [4]byte{198, 51, 100, 10}},
					})
				}
				resp := dnsmessage.Message{
					Header: dnsmessage.Header{
						ID:                 req.Header.ID,
						Response:           true,
						Authoritative:      tc.aa,
						RecursionAvailable: tc.ra,
						RCode:              tc.rcode,
					},
					Questions: req.Questions,
					Answers:   answers,
				}
				out, _ := resp.Pack()
				return out
			}
			var ip string
			var port uint16
			if tc.proto == "udp" {
				ip, port, _ = startLoopbackUDPDNS(t, handler)
			} else {
				ip, port, _ = startLoopbackTCPDNS(t, handler)
			}
			target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: tc.proto, State: "open"}
			raw, err := DNSRecursionProbe(context.Background(), target, []any{"probe.example.test", "A"})
			if err != nil {
				t.Fatalf("DNSRecursionProbe error: %v", err)
			}
			m := raw.(map[string]any)
			if m["recursion_available"] != tc.ra || m["authoritative"] != tc.aa || m["answer_count"] != tc.wantCount || m["rcode"] != dnsRCodeName(tc.rcode) {
				t.Fatalf("unexpected recursion probe result: %#v", m)
			}
			answers := m["answers"].([]any)
			if tc.addAnswer && (len(answers) != 1 || answers[0] != net.IPv4(198, 51, 100, 10).String()) {
				t.Fatalf("answers = %#v", answers)
			}
		})
	}
}
