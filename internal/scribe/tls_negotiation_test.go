package scribe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

func tlsNegTestCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tlsneg-scanner.test"},
		DNSNames:     []string{"tlsneg-scanner.test"},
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
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func startTLSNegLoopback(t *testing.T, minVer, maxVer uint16, cert tls.Certificate) (string, uint16, *atomic.Int64) {
	t.Helper()
	var conns atomic.Int64
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   minVer,
		MaxVersion:   maxVer,
	})
	if err != nil {
		t.Fatal(err)
	}
	host, portText, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	portNum, err := strconv.Atoi(portText)
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
				_ = tc.Handshake()
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return host, uint16(portNum), &conns
}

func TestTLSNegotiationCapabilityAndMappingLoopback(t *testing.T) {
	cert := tlsNegTestCert(t)
	httpClient := newTestClient(t)
	fns := Functions(httpClient)
	rt, err := lua54.NewNative(lua54.Options{Functions: fns})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := sdk.New(sdk.Options{ScriptTimeout: 5 * time.Second}, rt)
	if err != nil {
		t.Fatal(err)
	}

	const probeLua = `return {
		api_version = 1,
		rule = function(target) return target.protocol == "tcp" and target.port > 0 and target.tls == true end,
		action = function(target, args)
			local neg = sirius.call("tls.negotiation")
			if neg.tls_version_code == 0x0301 or neg.tls_version_code == 0x0302 then
				local id = neg.tls_version_code == 0x0301 and "tls10" or "tls11"
				return {
					verdict = "vulnerable",
					data = neg,
					findings = {{
						id = id,
						title = neg.protocol .. " accepted",
						severity = "medium",
						evidence = "Server selected " .. neg.protocol,
						metadata = {
							protocol = neg.protocol,
							suite = neg.suite,
							bulk_cipher = neg.bulk_cipher,
							block_bits = neg.block_bits,
							effective_key_bits = neg.effective_key_bits,
							dh_bits = neg.dh_bits,
							observation_complete = neg.observation_complete,
						},
					}},
				}
			end
			return { verdict = "unknown", data = neg, findings = {} }
		end,
	}`
	mod := Module{
		ManifestEntry: ManifestEntry{
			ID:           "tls-negotiation",
			Title:        "TLS Protocol Negotiation Observer",
			Description:  "Single ordinary TLS handshake protocol observer.",
			Severity:     "medium",
			Capabilities: []string{CapTLSNegotiation},
			References:   []string{"https://www.rfc-editor.org/rfc/rfc8996.html"},
		},
	}

	cases := []struct {
		name      string
		minVer    uint16
		maxVer    uint16
		wantVID   string
		wantProto string
	}{
		{"TLS10-Positive", tls.VersionTLS10, tls.VersionTLS10, "SCRIBE-TLS-NEGOTIATION-TLS10", "TLS 1.0"},
		{"TLS11-Positive", tls.VersionTLS11, tls.VersionTLS11, "SCRIBE-TLS-NEGOTIATION-TLS11", "TLS 1.1"},
		{"TLS13-Modern-Unknown", tls.VersionTLS13, tls.VersionTLS13, "", "TLS 1.3"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip, port, conns := startTLSNegLoopback(t, tc.minVer, tc.maxVer, cert)
			results, err := engine.Batch(context.Background(), []sdk.Task{{
				Script:       sdk.Script{ID: mod.ID, Dialect: sdk.Sirius, Source: []byte(probeLua)},
				Target:       sdk.Target{Host: "tlsneg-scanner.test", IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true},
				Capabilities: grantCapabilities(mod.Capabilities, fns),
			}})
			if err != nil {
				t.Fatal(err)
			}
			if len(results) != 1 || results[0].Status != sdk.Completed {
				t.Fatalf("unexpected results: %+v", results)
			}
			if conns.Load() != 1 {
				t.Fatalf("connections = %d, want 1", conns.Load())
			}
			records := MapResult(mod, results[0])
			if tc.wantVID == "" {
				if len(records) != 0 {
					t.Fatalf("expected 0 records for modern negotiation, got %+v", records)
				}
				if results[0].Verdict != sdk.Unknown {
					t.Fatalf("verdict = %s, want unknown", results[0].Verdict)
				}
				return
			}
			if len(records) != 1 {
				t.Fatalf("expected 1 record, got %d", len(records))
			}
			rec := records[0]
			if rec.VID != tc.wantVID {
				t.Fatalf("VID = %q, want %q", rec.VID, tc.wantVID)
			}
			fm, ok := rec.Metadata["finding_metadata"].(map[string]any)
			if !ok {
				t.Fatalf("finding_metadata missing: %#v", rec.Metadata)
			}
			if fm["protocol"] != tc.wantProto || fm["observation_complete"] != true || fm["dh_bits"] != int64(0) {
				t.Fatalf("unexpected typed finding_metadata: %#v", fm)
			}
		})
	}
}
