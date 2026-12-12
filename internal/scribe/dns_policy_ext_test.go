package scribe

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/SiriusScan/scribe"
	"golang.org/x/net/dns/dnsmessage"
)

func dnsExtTestStartTCPAXFR(t *testing.T, handler func(req dnsmessage.Message) [][]byte) (string, uint16, *atomic.Int32) {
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
				for _, msg := range handler(req) {
					frame := make([]byte, 2+len(msg))
					binary.BigEndian.PutUint16(frame[:2], uint16(len(msg)))
					copy(frame[2:], msg)
					if _, err := c.Write(frame); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), uint16(addr.Port), &hits
}

func dnsExtTestMustPack(t *testing.T, msg dnsmessage.Message) []byte {
	t.Helper()
	wire, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack DNS message: %v", err)
	}
	return wire
}

func dnsExtTestSOAResource(t *testing.T, owner, ns, mbox string, serial, ttl uint32) dnsmessage.Resource {
	t.Helper()
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{
			Name:  mustDNSName(t, owner),
			Type:  dnsmessage.TypeSOA,
			Class: dnsmessage.ClassINET,
			TTL:   ttl,
		},
		Body: &dnsmessage.SOAResource{
			NS:      mustDNSName(t, ns),
			MBox:    mustDNSName(t, mbox),
			Serial:  serial,
			Refresh: 3600,
			Retry:   600,
			Expire:  86400,
			MinTTL:  300,
		},
	}
}

func dnsExtTestDNSKEYRData(flags uint16, protocol, algorithm uint8, pubkey []byte) []byte {
	out := make([]byte, 4+len(pubkey))
	binary.BigEndian.PutUint16(out[0:2], flags)
	out[2] = protocol
	out[3] = algorithm
	copy(out[4:], pubkey)
	return out
}

func dnsExtTestComputeDSString(t *testing.T, zone string, dnskeyRData []byte, digestType uint8) string {
	t.Helper()
	// Independent RFC 4034 wire owner + keytag + digest calculation.
	var ownerWire []byte
	for _, label := range strings.Split(strings.ToLower(zone), ".") {
		ownerWire = append(ownerWire, byte(len(label)))
		ownerWire = append(ownerWire, label...)
	}
	ownerWire = append(ownerWire, 0)

	var ac uint32
	for i, b := range dnskeyRData {
		if i&1 == 1 {
			ac += uint32(b)
		} else {
			ac += uint32(b) << 8
		}
	}
	ac += (ac >> 16) & 0xFFFF
	keyTag := uint16(ac & 0xFFFF)

	var h hash.Hash
	switch digestType {
	case 2:
		h = sha256.New()
	case 4:
		h = sha512.New384()
	default:
		t.Fatalf("unsupported test digestType %d", digestType)
	}
	_, _ = h.Write(ownerWire)
	_, _ = h.Write(dnskeyRData)
	digest := h.Sum(nil)
	return fmt.Sprintf("%d %d %d %s", keyTag, dnskeyRData[3], digestType, hex.EncodeToString(digest))
}

func dnsExtTestWireName(fqdn string) []byte {
	lower := strings.ToLower(fqdn)
	if lower == "." {
		return []byte{0}
	}
	trimmed := strings.TrimSuffix(lower, ".")
	var out []byte
	for _, label := range strings.Split(trimmed, ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}

func dnsExtTestCanonicalWireRR(ownerFQDN string, rrType uint16, ttl uint32, rdata []byte) []byte {
	owner := dnsExtTestWireName(ownerFQDN)
	out := make([]byte, 0, len(owner)+10+len(rdata))
	out = append(out, owner...)
	out = binary.BigEndian.AppendUint16(out, rrType)
	out = binary.BigEndian.AppendUint16(out, uint16(dnsmessage.ClassINET))
	out = binary.BigEndian.AppendUint32(out, ttl)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
	out = append(out, rdata...)
	return out
}

func dnsExtTestZONEMDRData(serial uint32, scheme, hashAlg uint8, digest []byte) []byte {
	out := make([]byte, 6+len(digest))
	binary.BigEndian.PutUint32(out[0:4], serial)
	out[4] = scheme
	out[5] = hashAlg
	copy(out[6:], digest)
	return out
}

func dnsExtTestMakeCertChain(t *testing.T, dnsName string) (tls.Certificate, *x509.Certificate, *x509.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test DANE CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}

	tlsCert := tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
		Leaf:        leafCert,
	}
	return tlsCert, leafCert, caCert
}

func dnsExtTestStartSMTPServer(t *testing.T, advertiseSTARTTLS bool, tlsCert *tls.Certificate, sawSNI *atomic.Value) (string, uint16) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = io.WriteString(c, "220 mail.example.test ESMTP Test\r\n")
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					upper := strings.ToUpper(strings.TrimSpace(line))
					switch {
					case strings.HasPrefix(upper, "EHLO "):
						if advertiseSTARTTLS {
							_, _ = io.WriteString(c, "250-mail.example.test\r\n250-SIZE 10240000\r\n250 STARTTLS\r\n")
						} else {
							_, _ = io.WriteString(c, "250-mail.example.test\r\n250 SIZE 10240000\r\n")
						}
					case upper == "STARTTLS":
						if !advertiseSTARTTLS || tlsCert == nil {
							_, _ = io.WriteString(c, "454 TLS not available\r\n")
							return
						}
						_, _ = io.WriteString(c, "220 Ready to start TLS\r\n")
						srv := tls.Server(c, &tls.Config{
							Certificates: []tls.Certificate{*tlsCert},
							GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
								if sawSNI != nil {
									sawSNI.Store(hello.ServerName)
								}
								return nil, nil
							},
						})
						if err := srv.Handshake(); err != nil {
							return
						}
						// Read optional QUIT after handshake.
						sbr := bufio.NewReader(srv)
						_, _ = sbr.ReadString('\n')
						_, _ = io.WriteString(srv, "221 Bye\r\n")
						return
					case upper == "QUIT":
						_, _ = io.WriteString(c, "221 Bye\r\n")
						return
					default:
						_, _ = io.WriteString(c, "500 Unknown command\r\n")
					}
				}
			}(conn)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), uint16(addr.Port)
}

func TestDNSAXFRSummary(t *testing.T) {
	t.Run("open single-message AXFR returns counts only", func(t *testing.T) {
		var sawRD atomic.Bool
		ip, port, hits := dnsExtTestStartTCPAXFR(t, func(req dnsmessage.Message) [][]byte {
			if req.Header.RecursionDesired {
				sawRD.Store(true)
			}
			soa := dnsExtTestSOAResource(t, "example.test.", "ns1.example.test.", "hostmaster.example.test.", 2026040101, 300)
			msg := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID:            req.Header.ID,
					Response:      true,
					Authoritative: true,
					RCode:         dnsmessage.RCodeSuccess,
				},
				Questions: req.Questions,
				Answers: []dnsmessage.Resource{
					soa,
					{
						Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "example.test."), Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.NSResource{NS: mustDNSName(t, "ns1.example.test.")},
					},
					{
						Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "secret-host.example.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 10}},
					},
					soa,
				},
			}
			return [][]byte{dnsExtTestMustPack(t, msg)}
		})

		target := sdk.Target{Host: "ns1.unresolvable.invalid", IP: ip, Port: port, Protocol: "tcp", State: "open"}
		res := responseMap(t)(DNSAXFRSummary(context.Background(), target, []any{map[string]any{"zone": "Example.TEST"}}))
		if sawRD.Load() {
			t.Fatal("AXFR query must set RD=0")
		}
		if hits.Load() != 1 {
			t.Fatalf("hits = %d, want 1", hits.Load())
		}
		if res["complete"] != true || res["rcode"] != "NOERROR" || res["transfer_completed"] != true ||
			res["record_count"] != int64(4) || res["soa_serial"] != int64(2026040101) || res["truncated"] != false {
			t.Fatalf("unexpected AXFR summary: %#v", res)
		}
		if len(res) != 6 {
			t.Fatalf("expected exactly 6 summary fields (no zone data), got %#v", res)
		}
	})

	t.Run("open multi-message AXFR without repeated question", func(t *testing.T) {
		ip, port, _ := dnsExtTestStartTCPAXFR(t, func(req dnsmessage.Message) [][]byte {
			soa := dnsExtTestSOAResource(t, "example.test.", "ns1.example.test.", "hostmaster.example.test.", 42, 300)
			m1 := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions: req.Questions,
				Answers: []dnsmessage.Resource{
					soa,
					{
						Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "www.example.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 20}},
					},
				},
			}
			m2 := dnsmessage.Message{
				Header:  dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Answers: []dnsmessage.Resource{soa},
			}
			return [][]byte{dnsExtTestMustPack(t, m1), dnsExtTestMustPack(t, m2)}
		})

		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}
		res := responseMap(t)(DNSAXFRSummary(context.Background(), target, []any{map[string]any{"zone": "example.test"}}))
		if res["complete"] != true || res["transfer_completed"] != true || res["record_count"] != int64(3) || res["soa_serial"] != int64(42) {
			t.Fatalf("unexpected multi-message AXFR summary: %#v", res)
		}
	})

	t.Run("refused and NOTAUTH AXFR", func(t *testing.T) {
		for _, tc := range []struct {
			code dnsmessage.RCode
			want string
		}{
			{dnsmessage.RCodeRefused, "REFUSED"},
			{dnsmessage.RCode(9), "NOTAUTH"},
		} {
			ip, port, _ := dnsExtTestStartTCPAXFR(t, func(req dnsmessage.Message) [][]byte {
				msg := dnsmessage.Message{
					Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, RCode: tc.code},
					Questions: req.Questions,
				}
				return [][]byte{dnsExtTestMustPack(t, msg)}
			})
			target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}
			res := responseMap(t)(DNSAXFRSummary(context.Background(), target, []any{map[string]any{"zone": "example.test"}}))
			if res["complete"] != true || res["rcode"] != tc.want || res["transfer_completed"] != false ||
				res["record_count"] != int64(0) || res["soa_serial"] != int64(0) || res["truncated"] != false {
				t.Fatalf("code %s: unexpected response: %#v", tc.want, res)
			}
		}
	})

	t.Run("truncated when exceeding RR cap", func(t *testing.T) {
		ip, port, _ := dnsExtTestStartTCPAXFR(t, func(req dnsmessage.Message) [][]byte {
			soa := dnsExtTestSOAResource(t, "example.test.", "ns1.example.test.", "hostmaster.example.test.", 7, 300)
			var msgs [][]byte
			// Send opening SOA + 2050 A records across 21 messages (~100 RRs/msg).
			firstAnswers := make([]dnsmessage.Resource, 0, 101)
			firstAnswers = append(firstAnswers, soa)
			for i := 0; i < 100; i++ {
				firstAnswers = append(firstAnswers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "a.example.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, byte(i)}},
				})
			}
			msgs = append(msgs, dnsExtTestMustPack(t, dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions: req.Questions,
				Answers:   firstAnswers,
			}))
			for batch := 0; batch < 21; batch++ {
				answers := make([]dnsmessage.Resource, 0, 100)
				for i := 0; i < 100; i++ {
					answers = append(answers, dnsmessage.Resource{
						Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "a.example.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
						Body:   &dnsmessage.AResource{A: [4]byte{192, 0, byte(batch), byte(i)}},
					})
				}
				msgs = append(msgs, dnsExtTestMustPack(t, dnsmessage.Message{
					Header:  dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
					Answers: answers,
				}))
			}
			msgs = append(msgs, dnsExtTestMustPack(t, dnsmessage.Message{
				Header:  dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Answers: []dnsmessage.Resource{soa},
			}))
			return msgs
		})

		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}
		res := responseMap(t)(DNSAXFRSummary(context.Background(), target, []any{map[string]any{"zone": "example.test"}}))
		if res["truncated"] != true || res["complete"] != false || res["transfer_completed"] != false ||
			res["record_count"] != int64(dnsExtMaxAXFRRecords) || res["soa_serial"] != int64(7) {
			t.Fatalf("expected RR-cap truncation: %#v", res)
		}
	})

	t.Run("truncated when exceeding wire byte cap", func(t *testing.T) {
		ip, port, _ := dnsExtTestStartTCPAXFR(t, func(req dnsmessage.Message) [][]byte {
			soa := dnsExtTestSOAResource(t, "example.test.", "ns1.example.test.", "hostmaster.example.test.", 9, 300)
			bigChunk := strings.Repeat("a", 200)
			txtChunks := make([]string, 5)
			for i := range txtChunks {
				txtChunks[i] = bigChunk // 1000 bytes per TXT RR
			}
			var msgs [][]byte
			for batch := 0; batch < 12; batch++ {
				answers := make([]dnsmessage.Resource, 0, 51)
				if batch == 0 {
					answers = append(answers, soa)
				}
				for i := 0; i < 50; i++ { // ~50 KiB per message, 12 msgs ~ 600 KiB > 512 KiB
					answers = append(answers, dnsmessage.Resource{
						Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "big.example.test."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
						Body:   &dnsmessage.TXTResource{TXT: txtChunks},
					})
				}
				m := dnsmessage.Message{
					Header:  dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
					Answers: answers,
				}
				if batch == 0 {
					m.Questions = req.Questions
				}
				msgs = append(msgs, dnsExtTestMustPack(t, m))
			}
			return msgs
		})

		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}
		res := responseMap(t)(DNSAXFRSummary(context.Background(), target, []any{map[string]any{"zone": "example.test"}}))
		if res["truncated"] != true || res["complete"] != false || res["transfer_completed"] != false {
			t.Fatalf("expected wire-cap truncation: %#v", res)
		}
	})

	t.Run("rejects invalid protocol, TLS, and args", func(t *testing.T) {
		udpTarget := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 53, Protocol: "udp", State: "open"}
		if _, err := DNSAXFRSummary(context.Background(), udpTarget, []any{map[string]any{"zone": "example.test"}}); err == nil {
			t.Fatal("expected error for UDP target")
		}
		tlsTarget := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 853, Protocol: "tcp", TLS: true, State: "open"}
		if _, err := DNSAXFRSummary(context.Background(), tlsTarget, []any{map[string]any{"zone": "example.test"}}); err == nil {
			t.Fatal("expected error for TLS target")
		}
		tcpTarget := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 53, Protocol: "tcp", State: "open"}
		if _, err := DNSAXFRSummary(context.Background(), tcpTarget, []any{map[string]any{"zone": "127.0.0.1"}}); err == nil {
			t.Fatal("expected error for IP zone")
		}
	})
}

func TestDNSDSCheck(t *testing.T) {
	kskRData := dnsExtTestDNSKEYRData(257, 3, 13, []byte("ksk-public-key-material-0123456789abcdef"))
	zskRData := dnsExtTestDNSKEYRData(256, 3, 13, []byte("zsk-public-key-material-fedcba9876543210"))
	revokedRData := dnsExtTestDNSKEYRData(257|0x0080, 3, 13, []byte("revoked-ksk-key-material-1111222233334444"))
	badProtoRData := dnsExtTestDNSKEYRData(257, 2, 13, []byte("bad-protocol-key-material-5555666677778888"))
	noZoneBitRData := dnsExtTestDNSKEYRData(1, 3, 13, []byte("no-zone-bit-key-material-9999aaaabbbbcccc"))

	dsSHA256 := dnsExtTestComputeDSString(t, "example.test", kskRData, 2)
	dsSHA384 := dnsExtTestComputeDSString(t, "example.test", zskRData, 4)
	dsRevoked := dnsExtTestComputeDSString(t, "example.test", revokedRData, 2)
	dsMismatch := dnsExtTestComputeDSString(t, "example.test", dnsExtTestDNSKEYRData(257, 3, 13, []byte("completely-different-key-material-abcdef")), 2)
	dsSHA1Unsupported := fmt.Sprintf("12345 13 1 %s", strings.Repeat("aa", 20))

	t.Run("DS match SHA-256 and SHA-384 with non-eligible keys filtered", func(t *testing.T) {
		var sawRD atomic.Bool
		ip, port, hits := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			if req.Header.RecursionDesired {
				sawRD.Store(true)
			}
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions: req.Questions,
				Answers: []dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsExtTypeDNSKEY, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.UnknownResource{Type: dnsExtTypeDNSKEY, Data: kskRData},
					},
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsExtTypeDNSKEY, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.UnknownResource{Type: dnsExtTypeDNSKEY, Data: zskRData},
					},
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsExtTypeDNSKEY, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.UnknownResource{Type: dnsExtTypeDNSKEY, Data: revokedRData},
					},
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsExtTypeDNSKEY, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.UnknownResource{Type: dnsExtTypeDNSKEY, Data: badProtoRData},
					},
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsExtTypeDNSKEY, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.UnknownResource{Type: dnsExtTypeDNSKEY, Data: noZoneBitRData},
					},
				},
			}
			return dnsExtTestMustPack(t, resp)
		})

		target := sdk.Target{Host: "ns1.example.test", IP: ip, Port: port, Protocol: "udp", State: "open"}
		res := responseMap(t)(DNSDSCheck(context.Background(), target, []any{map[string]any{
			"zone":      "Example.TEST",
			"parent_ds": []any{dsSHA256, dsSHA384, dsSHA1Unsupported},
		}}))
		if sawRD.Load() {
			t.Fatal("DNSKEY query must set RD=0")
		}
		if hits.Load() != 1 {
			t.Fatalf("hits = %d, want 1", hits.Load())
		}
		if res["complete"] != true || res["rcode"] != "NOERROR" || res["authoritative"] != true || res["truncated"] != false ||
			res["dnskey_count"] != int64(5) || res["eligible_dnskey_count"] != int64(2) ||
			res["supported_ds_count"] != int64(2) || res["matched_ds_count"] != int64(2) || res["ds_mismatch"] != false {
			t.Fatalf("unexpected DS match response: %#v", res)
		}
	})

	t.Run("DS mismatch including revoked-only key", func(t *testing.T) {
		ip, port, _ := startLoopbackTCPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions: req.Questions,
				Answers: []dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsExtTypeDNSKEY, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.UnknownResource{Type: dnsExtTypeDNSKEY, Data: revokedRData},
					},
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsExtTypeDNSKEY, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.UnknownResource{Type: dnsExtTypeDNSKEY, Data: kskRData},
					},
				},
			}
			return dnsExtTestMustPack(t, resp)
		})

		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}
		// DS points to revoked key + non-existent key -> neither matches eligible keys.
		res := responseMap(t)(DNSDSCheck(context.Background(), target, []any{map[string]any{
			"zone":      "example.test",
			"parent_ds": []any{dsRevoked, dsMismatch},
		}}))
		if res["complete"] != true || res["dnskey_count"] != int64(2) || res["eligible_dnskey_count"] != int64(1) ||
			res["supported_ds_count"] != int64(2) || res["matched_ds_count"] != int64(0) || res["ds_mismatch"] != true {
			t.Fatalf("unexpected DS mismatch response: %#v", res)
		}
	})

	t.Run("unsupported digest type never marks ds_mismatch", func(t *testing.T) {
		ip, port, _ := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions: req.Questions,
				Answers: []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsExtTypeDNSKEY, Class: dnsmessage.ClassINET, TTL: 300},
					Body:   &dnsmessage.UnknownResource{Type: dnsExtTypeDNSKEY, Data: kskRData},
				}},
			}
			return dnsExtTestMustPack(t, resp)
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "udp", State: "open"}
		res := responseMap(t)(DNSDSCheck(context.Background(), target, []any{map[string]any{
			"zone":      "example.test",
			"parent_ds": []any{dsSHA1Unsupported},
		}}))
		if res["complete"] != true || res["supported_ds_count"] != int64(0) ||
			res["matched_ds_count"] != int64(0) || res["ds_mismatch"] != false {
			t.Fatalf("unexpected unsupported-digest response: %#v", res)
		}
	})

	t.Run("truncated or non-NOERROR never marks ds_mismatch", func(t *testing.T) {
		ipTrunc, portTrunc, _ := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true, Truncated: true},
				Questions: req.Questions,
			}
			return dnsExtTestMustPack(t, resp)
		})
		resTrunc := responseMap(t)(DNSDSCheck(context.Background(),
			sdk.Target{Host: ipTrunc, IP: ipTrunc, Port: portTrunc, Protocol: "udp", State: "open"},
			[]any{map[string]any{"zone": "example.test", "parent_ds": []any{dsMismatch}}}))
		if resTrunc["complete"] != false || resTrunc["truncated"] != true || resTrunc["ds_mismatch"] != false {
			t.Fatalf("expected truncated non-mismatch: %#v", resTrunc)
		}

		ipSF, portSF, _ := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, RCode: dnsmessage.RCodeServerFailure},
				Questions: req.Questions,
			}
			return dnsExtTestMustPack(t, resp)
		})
		resSF := responseMap(t)(DNSDSCheck(context.Background(),
			sdk.Target{Host: ipSF, IP: ipSF, Port: portSF, Protocol: "udp", State: "open"},
			[]any{map[string]any{"zone": "example.test", "parent_ds": []any{dsMismatch}}}))
		if resSF["complete"] != false || resSF["rcode"] != "SERVFAIL" || resSF["ds_mismatch"] != false {
			t.Fatalf("expected SERVFAIL non-mismatch: %#v", resSF)
		}
	})

	t.Run("malformed DS rejected before dialing", func(t *testing.T) {
		ip, port, hits := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte { return nil })
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "udp", State: "open"}
		badCases := [][]any{
			{},
			{"not-even-four-fields"},
			{"99999 13 2 " + strings.Repeat("aa", 32)},  // keytag > uint16
			{"12345 300 2 " + strings.Repeat("aa", 32)}, // alg > uint8
			{"12345 13 0 " + strings.Repeat("aa", 32)},  // digest_type == 0
			{"12345 13 2 " + strings.Repeat("aa", 16)},  // SHA-256 wrong length
			{"12345 13 4 " + strings.Repeat("aa", 32)},  // SHA-384 wrong length
			{"12345 13 2 zzznothex"},                    // invalid hex
			{12345},                                     // non-string
		}
		for _, badDS := range badCases {
			if _, err := DNSDSCheck(context.Background(), target, []any{map[string]any{
				"zone":      "example.test",
				"parent_ds": badDS,
			}}); err == nil {
				t.Errorf("accepted malformed parent_ds %#v", badDS)
			}
		}
		if hits.Load() != 0 {
			t.Fatalf("expected 0 network hits for malformed DS inputs, got %d", hits.Load())
		}
	})
}

func TestDNSZONEMDVerify(t *testing.T) {
	// Build a realistic zone with mixed-case names, out-of-order RRs, RRSIG covering A (included),
	// and RRSIG covering ZONEMD (excluded).
	const serial uint32 = 2026040101

	// Build raw RRSIG RData for TypeCovered=A (1) with mixed-case Signer's Name "Example.TEST."
	rrsigAData := make([]byte, 18)
	binary.BigEndian.PutUint16(rrsigAData[0:2], uint16(dnsmessage.TypeA))
	rrsigAData[2] = 13 // ECDSAP256SHA256
	rrsigAData[3] = 2  // labels
	binary.BigEndian.PutUint32(rrsigAData[4:8], 300)
	binary.BigEndian.PutUint32(rrsigAData[8:12], 1800000000)
	binary.BigEndian.PutUint32(rrsigAData[12:16], 1700000000)
	binary.BigEndian.PutUint16(rrsigAData[16:18], 12345)
	rrsigADataMixed := append(append([]byte(nil), rrsigAData...), 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 4, 'T', 'E', 'S', 'T', 0, 0xde, 0xad, 0xbe, 0xef)
	rrsigADataCanon := append(append([]byte(nil), rrsigAData...), 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0, 0xde, 0xad, 0xbe, 0xef)

	// RRSIG covering ZONEMD (TypeCovered=63) at apex — MUST be excluded from ZONEMD hash!
	rrsigZONEMDData := make([]byte, 18)
	binary.BigEndian.PutUint16(rrsigZONEMDData[0:2], uint16(dnsExtTypeZONEMD))
	rrsigZONEMDData = append(rrsigZONEMDData, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0, 0xca, 0xfe)

	// Canonical SOA RData (independent computation)
	var soaCanonRData []byte
	soaCanonRData = append(soaCanonRData, dnsExtTestWireName("ns1.example.test.")...)
	soaCanonRData = append(soaCanonRData, dnsExtTestWireName("hostmaster.example.test.")...)
	soaCanonRData = binary.BigEndian.AppendUint32(soaCanonRData, serial)
	soaCanonRData = binary.BigEndian.AppendUint32(soaCanonRData, 3600)
	soaCanonRData = binary.BigEndian.AppendUint32(soaCanonRData, 600)
	soaCanonRData = binary.BigEndian.AppendUint32(soaCanonRData, 86400)
	soaCanonRData = binary.BigEndian.AppendUint32(soaCanonRData, 300)

	// Canonical MX RData: pref=10 + mail.example.test.
	var mxCanonRData []byte
	mxCanonRData = binary.BigEndian.AppendUint16(mxCanonRData, 10)
	mxCanonRData = append(mxCanonRData, dnsExtTestWireName("mail.example.test.")...)

	// Canonical TXT RData: "v=spf1 -all"
	txtCanonRData := append([]byte{byte(len("v=spf1 -all"))}, "v=spf1 -all"...)

	// Independent canonical ordering per RFC 4034 §6.1 & §6.3:
	// 1. example.test. NS ns1.example.test. (type 2)
	// 2. example.test. NS ns2.example.test. (type 2)
	// 3. example.test. SOA (type 6)
	// 4. example.test. MX 10 mail.example.test. (type 15)
	// 5. example.test. TXT "v=spf1 -all" (type 16)
	// 6. a.example.test. A 192.0.2.1 (type 1)
	// 7. a.example.test. RRSIG(A) (type 46)
	// 8. yljkjljk.a.example.test. A 192.0.2.2 (type 1) -- note 'y' < 'z' in RFC 4034 §6.1!
	// 9. z.a.example.test. A 192.0.2.3 (type 1)
	canonicalOrderedRRs := [][]byte{
		dnsExtTestCanonicalWireRR("example.test.", uint16(dnsmessage.TypeNS), 300, dnsExtTestWireName("ns1.example.test.")),
		dnsExtTestCanonicalWireRR("example.test.", uint16(dnsmessage.TypeNS), 300, dnsExtTestWireName("ns2.example.test.")),
		dnsExtTestCanonicalWireRR("example.test.", uint16(dnsmessage.TypeSOA), 300, soaCanonRData),
		dnsExtTestCanonicalWireRR("example.test.", uint16(dnsmessage.TypeMX), 300, mxCanonRData),
		dnsExtTestCanonicalWireRR("example.test.", uint16(dnsmessage.TypeTXT), 300, txtCanonRData),
		dnsExtTestCanonicalWireRR("a.example.test.", uint16(dnsmessage.TypeA), 300, []byte{192, 0, 2, 1}),
		dnsExtTestCanonicalWireRR("a.example.test.", uint16(dnsTypeRRSIG), 300, rrsigADataCanon),
		dnsExtTestCanonicalWireRR("yljkjljk.a.example.test.", uint16(dnsmessage.TypeA), 300, []byte{192, 0, 2, 2}),
		dnsExtTestCanonicalWireRR("z.a.example.test.", uint16(dnsmessage.TypeA), 300, []byte{192, 0, 2, 3}),
	}

	computeDigest := func(h hash.Hash) []byte {
		for _, rr := range canonicalOrderedRRs {
			_, _ = h.Write(rr)
		}
		return h.Sum(nil)
	}
	validSHA384 := computeDigest(sha512.New384())
	validSHA512 := computeDigest(sha512.New())

	// Build zone answers deliberately out of canonical order and with mixed-case names.
	buildZoneAnswers := func(zonemdRData []byte, closingSerial uint32, tamperA bool) []dnsmessage.Resource {
		soaOpen := dnsExtTestSOAResource(t, "Example.TEST.", "NS1.Example.TEST.", "Hostmaster.Example.TEST.", serial, 300)
		soaClose := dnsExtTestSOAResource(t, "example.test.", "ns1.example.test.", "hostmaster.example.test.", closingSerial, 300)
		aOctet := byte(1)
		if tamperA {
			aOctet = 99
		}
		answers := []dnsmessage.Resource{
			soaOpen,
			{
				Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "Z.a.EXAMPLE.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 3}},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "yljkjljk.A.example.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 2}},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "EXAMPLE.test."), Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.NSResource{NS: mustDNSName(t, "NS2.EXAMPLE.TEST.")},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "example.test."), Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.NSResource{NS: mustDNSName(t, "NS1.example.TEST.")},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "example.test."), Type: dnsmessage.TypeMX, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.MXResource{Pref: 10, MX: mustDNSName(t, "MAIL.Example.TEST.")},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "example.test."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.TXTResource{TXT: []string{"v=spf1 -all"}},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "A.example.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, aOctet}},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "A.example.test."), Type: dnsTypeRRSIG, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.UnknownResource{Type: dnsTypeRRSIG, Data: rrsigADataMixed},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "example.test."), Type: dnsTypeRRSIG, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.UnknownResource{Type: dnsTypeRRSIG, Data: rrsigZONEMDData},
			},
		}
		if zonemdRData != nil {
			answers = append(answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "EXAMPLE.TEST."), Type: dnsExtTypeZONEMD, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.UnknownResource{Type: dnsExtTypeZONEMD, Data: zonemdRData},
			})
		}
		answers = append(answers, soaClose)
		return answers
	}

	t.Run("RFC 8976 Appendix A.1 official SHA-384 test vector", func(t *testing.T) {
		const rfc8976A1Hex = "c68090d90a7aed716bc459f9340e3d7c1370d4d24b7e2fc3a1ddc0b9a87153b9a9713b3c9ae5cc27777f98b8e730044c"
		rfcDigest, err := hex.DecodeString(rfc8976A1Hex)
		if err != nil {
			t.Fatal(err)
		}
		soa := dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{
				Name:  mustDNSName(t, "example."),
				Type:  dnsmessage.TypeSOA,
				Class: dnsmessage.ClassINET,
				TTL:   86400,
			},
			Body: &dnsmessage.SOAResource{
				NS:      mustDNSName(t, "ns1.example."),
				MBox:    mustDNSName(t, "admin.example."),
				Serial:  2018031900,
				Refresh: 1800,
				Retry:   900,
				Expire:  604800,
				MinTTL:  86400,
			},
		}
		answers := []dnsmessage.Resource{
			soa,
			{
				Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "example."), Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET, TTL: 86400},
				Body:   &dnsmessage.NSResource{NS: mustDNSName(t, "ns1.example.")},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "example."), Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET, TTL: 86400},
				Body:   &dnsmessage.NSResource{NS: mustDNSName(t, "ns2.example.")},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "ns1.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 3600},
				Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 113, 63}},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "ns2.example."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 3600},
				Body:   &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x63}},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "example."), Type: dnsExtTypeZONEMD, Class: dnsmessage.ClassINET, TTL: 86400},
				Body:   &dnsmessage.UnknownResource{Type: dnsExtTypeZONEMD, Data: dnsExtTestZONEMDRData(2018031900, 1, 1, rfcDigest)},
			},
			soa,
		}
		ip, port, _ := dnsExtTestStartTCPAXFR(t, func(req dnsmessage.Message) [][]byte {
			return [][]byte{dnsExtTestMustPack(t, dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions: req.Questions,
				Answers:   answers,
			})}
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}
		res := responseMap(t)(DNSZONEMDVerify(context.Background(), target, []any{map[string]any{"zone": "example"}}))
		if res["complete"] != true || res["same_serial"] != true || res["zonemd_present"] != true ||
			res["supported_scheme"] != true || res["digest_matched"] != true || res["record_count"] != int64(7) {
			t.Fatalf("RFC 8976 Appendix A.1 vector failed: %#v", res)
		}
	})

	t.Run("valid SHA-384 ZONEMD", func(t *testing.T) {
		answers := buildZoneAnswers(dnsExtTestZONEMDRData(serial, 1, 1, validSHA384), serial, false)
		ip, port, _ := dnsExtTestStartTCPAXFR(t, func(req dnsmessage.Message) [][]byte {
			return [][]byte{dnsExtTestMustPack(t, dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions: req.Questions,
				Answers:   answers,
			})}
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}
		res := responseMap(t)(DNSZONEMDVerify(context.Background(), target, []any{map[string]any{"zone": "example.test"}}))
		if res["complete"] != true || res["rcode"] != "NOERROR" || res["same_serial"] != true ||
			res["zonemd_present"] != true || res["supported_scheme"] != true || res["digest_matched"] != true ||
			res["record_count"] != int64(len(answers)) {
			t.Fatalf("unexpected valid SHA-384 ZONEMD result: %#v", res)
		}
		if len(res) != 7 {
			t.Fatalf("expected exactly 7 summary fields, got %#v", res)
		}
	})

	t.Run("valid SHA-512 ZONEMD", func(t *testing.T) {
		answers := buildZoneAnswers(dnsExtTestZONEMDRData(serial, 1, 2, validSHA512), serial, false)
		ip, port, _ := dnsExtTestStartTCPAXFR(t, func(req dnsmessage.Message) [][]byte {
			return [][]byte{dnsExtTestMustPack(t, dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions: req.Questions,
				Answers:   answers,
			})}
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}
		res := responseMap(t)(DNSZONEMDVerify(context.Background(), target, []any{map[string]any{"zone": "example.test"}}))
		if res["complete"] != true || res["same_serial"] != true || res["zonemd_present"] != true ||
			res["supported_scheme"] != true || res["digest_matched"] != true {
			t.Fatalf("unexpected valid SHA-512 ZONEMD result: %#v", res)
		}
	})

	t.Run("tampered RRset fails digest verification", func(t *testing.T) {
		answers := buildZoneAnswers(dnsExtTestZONEMDRData(serial, 1, 1, validSHA384), serial, true)
		ip, port, _ := dnsExtTestStartTCPAXFR(t, func(req dnsmessage.Message) [][]byte {
			return [][]byte{dnsExtTestMustPack(t, dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions: req.Questions,
				Answers:   answers,
			})}
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}
		res := responseMap(t)(DNSZONEMDVerify(context.Background(), target, []any{map[string]any{"zone": "example.test"}}))
		if res["complete"] != true || res["same_serial"] != true || res["zonemd_present"] != true ||
			res["supported_scheme"] != true || res["digest_matched"] != false {
			t.Fatalf("expected tampered RRset digest_matched=false: %#v", res)
		}
	})

	t.Run("mismatched ZONEMD serial", func(t *testing.T) {
		answers := buildZoneAnswers(dnsExtTestZONEMDRData(serial+1, 1, 1, validSHA384), serial, false)
		ip, port, _ := dnsExtTestStartTCPAXFR(t, func(req dnsmessage.Message) [][]byte {
			return [][]byte{dnsExtTestMustPack(t, dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions: req.Questions,
				Answers:   answers,
			})}
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}
		res := responseMap(t)(DNSZONEMDVerify(context.Background(), target, []any{map[string]any{"zone": "example.test"}}))
		if res["complete"] != true || res["same_serial"] != false || res["zonemd_present"] != true ||
			res["supported_scheme"] != true || res["digest_matched"] != false {
			t.Fatalf("expected mismatched ZONEMD serial result: %#v", res)
		}
	})

	t.Run("mismatched closing SOA serial", func(t *testing.T) {
		answers := buildZoneAnswers(dnsExtTestZONEMDRData(serial, 1, 1, validSHA384), serial+1, false)
		ip, port, _ := dnsExtTestStartTCPAXFR(t, func(req dnsmessage.Message) [][]byte {
			return [][]byte{dnsExtTestMustPack(t, dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions: req.Questions,
				Answers:   answers,
			})}
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}
		res := responseMap(t)(DNSZONEMDVerify(context.Background(), target, []any{map[string]any{"zone": "example.test"}}))
		if res["complete"] != false || res["same_serial"] != false || res["digest_matched"] != false {
			t.Fatalf("expected mismatched closing SOA result: %#v", res)
		}
	})

	t.Run("unsupported scheme and unsupported hash_alg", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			scheme  uint8
			hashAlg uint8
		}{
			{"scheme 240", 240, 1},
			{"hash_alg 99", 1, 99},
		} {
			answers := buildZoneAnswers(dnsExtTestZONEMDRData(serial, tc.scheme, tc.hashAlg, validSHA384), serial, false)
			ip, port, _ := dnsExtTestStartTCPAXFR(t, func(req dnsmessage.Message) [][]byte {
				return [][]byte{dnsExtTestMustPack(t, dnsmessage.Message{
					Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
					Questions: req.Questions,
					Answers:   answers,
				})}
			})
			target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}
			res := responseMap(t)(DNSZONEMDVerify(context.Background(), target, []any{map[string]any{"zone": "example.test"}}))
			if res["complete"] != true || res["same_serial"] != true || res["zonemd_present"] != true ||
				res["supported_scheme"] != false || res["digest_matched"] != false {
				t.Fatalf("%s: unexpected unsupported scheme result: %#v", tc.name, res)
			}
		}
	})

	t.Run("missing ZONEMD and refused AXFR", func(t *testing.T) {
		answers := buildZoneAnswers(nil, serial, false)
		ip, port, _ := dnsExtTestStartTCPAXFR(t, func(req dnsmessage.Message) [][]byte {
			return [][]byte{dnsExtTestMustPack(t, dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions: req.Questions,
				Answers:   answers,
			})}
		})
		resNoZ := responseMap(t)(DNSZONEMDVerify(context.Background(),
			sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"},
			[]any{map[string]any{"zone": "example.test"}}))
		if resNoZ["complete"] != true || resNoZ["same_serial"] != true || resNoZ["zonemd_present"] != false ||
			resNoZ["supported_scheme"] != false || resNoZ["digest_matched"] != false {
			t.Fatalf("unexpected missing-ZONEMD result: %#v", resNoZ)
		}

		ipRef, portRef, _ := dnsExtTestStartTCPAXFR(t, func(req dnsmessage.Message) [][]byte {
			return [][]byte{dnsExtTestMustPack(t, dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, RCode: dnsmessage.RCodeRefused},
				Questions: req.Questions,
			})}
		})
		resRef := responseMap(t)(DNSZONEMDVerify(context.Background(),
			sdk.Target{Host: ipRef, IP: ipRef, Port: portRef, Protocol: "tcp", State: "open"},
			[]any{map[string]any{"zone": "example.test"}}))
		if resRef["complete"] != false || resRef["rcode"] != "REFUSED" || resRef["digest_matched"] != false {
			t.Fatalf("unexpected refused ZONEMD result: %#v", resRef)
		}
	})
}

func TestDNSDANESMTPCheck(t *testing.T) {
	tlsCert, leafCert, caCert := dnsExtTestMakeCertChain(t, "mail.example.test")

	leafSPKISHA256 := sha256.Sum256(leafCert.RawSubjectPublicKeyInfo)
	leafSPKISHA512 := sha512.Sum512(leafCert.RawSubjectPublicKeyInfo)
	leafCertSHA256 := sha256.Sum256(leafCert.Raw)
	caSPKISHA256 := sha256.Sum256(caCert.RawSubjectPublicKeyInfo)

	tlsa311 := "3 1 1 " + hex.EncodeToString(leafSPKISHA256[:])
	tlsa301 := "3 0 1 " + hex.EncodeToString(leafCertSHA256[:])
	tlsa312 := "3 1 2 " + hex.EncodeToString(leafSPKISHA512[:])
	tlsa310 := "3 1 0 " + hex.EncodeToString(leafCert.RawSubjectPublicKeyInfo)
	tlsa111 := "1 1 1 " + hex.EncodeToString(leafSPKISHA256[:])
	tlsa011CA := "0 1 1 " + hex.EncodeToString(caSPKISHA256[:])
	tlsa211CA := "2 1 1 " + hex.EncodeToString(caSPKISHA256[:])
	tlsa311CAWrongUsage := "3 1 1 " + hex.EncodeToString(caSPKISHA256[:])
	tlsaWrong := "3 1 1 " + strings.Repeat("ff", 32)
	tlsaUnsupported := "4 1 1 " + strings.Repeat("11", 32)

	t.Run("matches 3 1 1, 3 0 1, 3 1 2, 3 1 0, 1 1 1, 0 1 1, and 2 1 1 with SNI", func(t *testing.T) {
		var sawSNI atomic.Value
		ip, port := dnsExtTestStartSMTPServer(t, true, &tlsCert, &sawSNI)
		target := sdk.Target{Host: "mx-pin.unresolvable.invalid", IP: ip, Port: port, Protocol: "tcp", State: "open"}

		for _, tc := range []struct {
			name string
			rec  string
		}{
			{"DANE-EE SPKI SHA-256 (3 1 1)", tlsa311},
			{"DANE-EE Cert SHA-256 (3 0 1)", tlsa301},
			{"DANE-EE SPKI SHA-512 (3 1 2)", tlsa312},
			{"DANE-EE SPKI Exact (3 1 0)", tlsa310},
			{"PKIX-EE SPKI SHA-256 (1 1 1)", tlsa111},
			{"PKIX-TA SPKI SHA-256 (0 1 1)", tlsa011CA},
			{"DANE-TA SPKI SHA-256 (2 1 1)", tlsa211CA},
		} {
			res := responseMap(t)(DNSDANESMTPCheck(context.Background(), target, []any{map[string]any{
				"mail_host":    "Mail.Example.TEST",
				"tlsa_records": []any{tc.rec},
			}}))
			if res["complete"] != true || res["starttls_supported"] != true || res["peer_cert_count"] != int64(2) ||
				res["supported_tlsa_count"] != int64(1) || res["matched_tlsa_count"] != int64(1) || res["dane_mismatch"] != false {
				t.Fatalf("%s: unexpected result: %#v", tc.name, res)
			}
			if gotSNI, _ := sawSNI.Load().(string); gotSNI != "mail.example.test" {
				t.Fatalf("%s: SNI = %q, want %q", tc.name, gotSNI, "mail.example.test")
			}
		}
	})

	t.Run("key rollover with 1 matching and 1 old record passes", func(t *testing.T) {
		ip, port := dnsExtTestStartSMTPServer(t, true, &tlsCert, nil)
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}

		res := responseMap(t)(DNSDANESMTPCheck(context.Background(), target, []any{map[string]any{
			"mail_host":    "mail.example.test",
			"tlsa_records": []any{tlsaWrong, tlsa311},
		}}))
		if res["complete"] != true || res["starttls_supported"] != true ||
			res["supported_tlsa_count"] != int64(2) || res["matched_tlsa_count"] != int64(1) || res["dane_mismatch"] != false {
			t.Fatalf("unexpected rollover result: %#v", res)
		}
	})

	t.Run("mismatch including EE usage against CA cert", func(t *testing.T) {
		ip, port := dnsExtTestStartSMTPServer(t, true, &tlsCert, nil)
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}

		for _, rec := range []string{tlsaWrong, tlsa311CAWrongUsage} {
			res := responseMap(t)(DNSDANESMTPCheck(context.Background(), target, []any{map[string]any{
				"mail_host":    "mail.example.test",
				"tlsa_records": []any{rec},
			}}))
			if res["complete"] != true || res["starttls_supported"] != true || res["peer_cert_count"] != int64(2) ||
				res["supported_tlsa_count"] != int64(1) || res["matched_tlsa_count"] != int64(0) || res["dane_mismatch"] != true {
				t.Fatalf("expected DANE mismatch for %q: %#v", rec, res)
			}
		}
	})

	t.Run("only unsupported TLSA records yields complete=false and dane_mismatch=false", func(t *testing.T) {
		ip, port := dnsExtTestStartSMTPServer(t, true, &tlsCert, nil)
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}

		res := responseMap(t)(DNSDANESMTPCheck(context.Background(), target, []any{map[string]any{
			"mail_host":    "mail.example.test",
			"tlsa_records": []any{tlsaUnsupported},
		}}))
		if res["complete"] != false || res["starttls_supported"] != true || res["peer_cert_count"] != int64(2) ||
			res["supported_tlsa_count"] != int64(0) || res["matched_tlsa_count"] != int64(0) || res["dane_mismatch"] != false {
			t.Fatalf("unexpected unsupported-TLSA result: %#v", res)
		}
	})

	t.Run("no STARTTLS yields complete=false and starttls_supported=false", func(t *testing.T) {
		ip, port := dnsExtTestStartSMTPServer(t, false, nil, nil)
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}

		res := responseMap(t)(DNSDANESMTPCheck(context.Background(), target, []any{map[string]any{
			"mail_host":    "mail.example.test",
			"tlsa_records": []any{tlsa311},
		}}))
		if res["complete"] != false || res["starttls_supported"] != false || res["peer_cert_count"] != int64(0) ||
			res["supported_tlsa_count"] != int64(1) || res["matched_tlsa_count"] != int64(0) || res["dane_mismatch"] != false {
			t.Fatalf("unexpected no-STARTTLS result: %#v", res)
		}
	})

	t.Run("invalid target and malformed TLSA rejected before dialing", func(t *testing.T) {
		target := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 25, Protocol: "tcp", State: "open"}
		for _, badTLSA := range [][]any{
			{},
			{"3 1 1"},
			{"3 1 1 nothex"},
			{"3 1 1 " + strings.Repeat("aa", 16)}, // SHA-256 wrong length
			{"3 1 2 " + strings.Repeat("aa", 32)}, // SHA-512 wrong length
			{"300 1 1 " + strings.Repeat("aa", 32)},
			{42},
		} {
			if _, err := DNSDANESMTPCheck(context.Background(), target, []any{map[string]any{
				"mail_host":    "mail.example.test",
				"tlsa_records": badTLSA,
			}}); err == nil {
				t.Errorf("accepted malformed tlsa_records %#v", badTLSA)
			}
		}
		if _, err := DNSDANESMTPCheck(context.Background(),
			sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 465, Protocol: "tcp", TLS: true, State: "open"},
			[]any{map[string]any{"mail_host": "mail.example.test", "tlsa_records": []any{tlsa311}}}); err == nil {
			t.Fatal("expected error for TLS target")
		}
		if _, err := DNSDANESMTPCheck(context.Background(), target,
			[]any{map[string]any{"mail_host": "127.0.0.1", "tlsa_records": []any{tlsa311}}}); err == nil {
			t.Fatal("expected error for IP mail_host")
		}
	})
}
