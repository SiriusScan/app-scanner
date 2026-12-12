package scribe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/SiriusScan/scribe"
)

func startLoopbackXMPPResponder(t *testing.T, tlsCfg *tls.Config, reply func(conn net.Conn, received string)) (uint16, func() int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	var mu sync.Mutex
	hits := 0
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			mu.Lock()
			hits++
			mu.Unlock()
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				buf := make([]byte, 4096)
				n, _ := c.Read(buf)
				reply(c, string(buf[:n]))
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return uint16(ln.Addr().(*net.TCPAddr).Port), func() int {
		mu.Lock()
		defer mu.Unlock()
		return hits
	}
}

func selfSignedXMPPTLS(t *testing.T, onClientHello func(*tls.ClientHelloInfo)) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "xmpp.local"},
		DNSNames:     []string{"xmpp.local"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if onClientHello != nil {
				onClientHello(chi)
			}
			return &cert, nil
		},
	}
}

func TestXMPPFeaturesDelegatesToSharedXMPPCap(t *testing.T) {
	t.Run("plaintext split write returns immediately without EOF", func(t *testing.T) {
		var saw string
		port, hits := startLoopbackXMPPResponder(t, nil, func(conn net.Conn, received string) {
			saw = received
			_, _ = io.WriteString(conn, "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>")
			time.Sleep(15 * time.Millisecond)
			_, _ = io.WriteString(conn, "<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism><mechanism>SCRAM-SHA-256</mechanism></mechanisms></stream:features>")
			_, _ = io.Copy(io.Discard, conn)
		})
		res, err := XMPPFeatures(context.Background(), sdk.Target{Host: "xmpp.local", IP: "127.0.0.1", Port: port, Protocol: "tcp"}, []any{
			map[string]any{"stream_role": "c2s"},
		})
		if err != nil {
			t.Fatalf("XMPPFeatures: %v", err)
		}
		if hits() != 1 || !strings.Contains(saw, "xmlns='jabber:client'") || strings.Contains(saw, "<auth") {
			t.Fatalf("hits=%d saw=%q", hits(), saw)
		}
		m := res.(map[string]any)
		if m["encrypted"] != false || m["features_complete"] != true || m["starttls_offered"] != false || m["stream_role"] != "c2s" {
			t.Fatalf("got %#v", m)
		}
		if !slices.Equal(m["sasl_mechanisms"].([]string), []string{"PLAIN", "SCRAM-SHA-256"}) {
			t.Fatalf("mechanisms = %#v", m["sasl_mechanisms"])
		}
	})

	t.Run("direct TLS uses scannerTLSConfig with target Host SNI", func(t *testing.T) {
		var mu sync.Mutex
		var seenSNI string
		tlsCfg := selfSignedXMPPTLS(t, func(chi *tls.ClientHelloInfo) {
			mu.Lock()
			seenSNI = chi.ServerName
			mu.Unlock()
		})
		port, hits := startLoopbackXMPPResponder(t, tlsCfg, func(conn net.Conn, _ string) {
			_, _ = io.WriteString(conn, "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'><stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms></stream:features>")
			_, _ = io.Copy(io.Discard, conn)
		})
		res, err := XMPPFeatures(context.Background(), sdk.Target{Host: "xmpp.local", IP: "127.0.0.1", Port: port, Protocol: "tcp", TLS: true}, []any{
			map[string]any{"stream_role": "c2s"},
		})
		if err != nil {
			t.Fatalf("direct TLS XMPPFeatures: %v", err)
		}
		mu.Lock()
		sni := seenSNI
		mu.Unlock()
		if hits() != 1 || sni != "xmpp.local" {
			t.Fatalf("hits=%d sni=%q", hits(), sni)
		}
		m := res.(map[string]any)
		if m["encrypted"] != true || m["features_complete"] != true || m["stream_role"] != "c2s" {
			t.Fatalf("got %#v", m)
		}
	})

	t.Run("unsafe, truncated, contradictory, and forged inputs fail conservatively", func(t *testing.T) {
		cases := []struct {
			name    string
			payload string
			wantErr string
			contra  bool
		}{
			{
				name:    "doctype rejected",
				payload: `<!DOCTYPE x [<!ENTITY e SYSTEM "http://127.0.0.1:1/x">]><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'><stream:features/>`,
				wantErr: "xml_directive_forbidden",
			},
			{
				name:    "truncated mid-features",
				payload: `<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'><stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism>`,
				wantErr: "truncated_xml",
			},
			{
				name:    "contradictory starttls",
				payload: `<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'><stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/><optional/></starttls></stream:features>`,
				contra:  true,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				port, _ := startLoopbackXMPPResponder(t, nil, func(conn net.Conn, _ string) {
					_, _ = io.WriteString(conn, tc.payload)
				})
				res, err := XMPPFeatures(context.Background(), sdk.Target{Host: "xmpp.local", IP: "127.0.0.1", Port: port, Protocol: "tcp"}, []any{
					map[string]any{"stream_role": "c2s"},
				})
				if err != nil {
					t.Fatalf("unexpected transport error: %v", err)
				}
				m := res.(map[string]any)
				if tc.contra {
					if m["contradictory"] != true {
						t.Fatalf("expected contradictory=true, got %#v", m)
					}
				} else if m["features_complete"] != false || m["error_code"] != tc.wantErr {
					t.Fatalf("got %#v, want error_code=%q", m, tc.wantErr)
				}
			})
		}

		if _, err := XMPPFeatures(context.Background(), sdk.Target{Host: "127.0.0.1", Port: 5222, Protocol: "tcp"}, []any{
			map[string]any{"stream_role": "c2s", "starttls_offered": false},
		}); err == nil {
			t.Fatal("expected unknown option error")
		}
	})
}
