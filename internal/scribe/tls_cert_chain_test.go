package scribe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/capability/tlscap"
)

func startCertTestTLSServer(t *testing.T, cfg *tls.Config) (string, uint16, *atomic.Int32) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	var conns atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
	host, portText, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	return host, uint16(port), &conns
}

func TestRunnerInjectsTLSCertOptionsIntoSharedTLSCap(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Injected Scanner Root CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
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
		SerialNumber: big.NewInt(10),
		Subject:      pkix.Name{CommonName: "injected-trust.example.test"},
		DNSNames:     []string{"injected-trust.example.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ip, port, conns := startCertTestTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}},
	})

	const mod = `return {
  api_version = 1,
  action = function(target, args)
    local obs = sirius.call("tls.certificate_chain")
    if obs.trust.path_trusted and obs.trust.store_id == "operator-injected-ca" and obs.name_check.matched then
      return { verdict = "unknown", data = { trusted = true, store_id = obs.trust.store_id } }
    end
    return {
      verdict = "vulnerable",
      findings = {{ id = "unexpected-untrusted", title = "Unexpected untrusted", severity = "medium" }},
    }
  end,
}`
	repo := newFixtureRepo(t)
	repo.add("tls-injected-check", mod, map[string]any{
		"title":        "Injected TLS Trust Check",
		"capabilities": []string{CapTLSCertificateChain},
	})
	runner := newTestRunner(t, repo.catalog(nil), Options{
		TLSCertOptions: tlscap.Options{
			Timeout:      2 * time.Second,
			Now:          func() time.Time { return now },
			TrustStoreID: "operator-injected-ca",
			RootCerts:    []*x509.Certificate{caCert},
		},
	})
	records, summary, err := runner.RunForHost(context.Background(), HostFacts{
		IP:       ip,
		Hostname: "injected-trust.example.test",
		Ports:    []PortFact{{Port: int(port), Protocol: "tcp", State: "open", Service: "https", TLS: true}},
	}, Selection{IDs: []string{"tls-injected-check"}})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Completed != 1 || summary.Failed != 0 || len(summary.Unsupported) != 0 || len(records) != 0 || conns.Load() != 1 {
		t.Fatalf("summary=%+v records=%d conns=%d", summary, len(records), conns.Load())
	}
}

func TestRunnerExecutesTLSCertificateChainCapability(t *testing.T) {
	now := time.Now().UTC()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: "expired-small.example.test"},
		DNSNames:     []string{"wrong.example.test"},
		NotBefore:    now.Add(-48 * time.Hour),
		NotAfter:     now.Add(-time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsaKey.PublicKey, rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	ip, port, conns := startCertTestTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: rsaKey}},
	})

	const mod = `return {
  api_version = 1,
  action = function(target, args)
    local obs = sirius.call("tls.certificate_chain")
    local leaf = obs.certificates[1]
    local findings = {}
    if obs.observed_at_unix > leaf.not_after_unix then
      findings[#findings + 1] = {
        id = "expired",
        title = "Expired TLS leaf certificate",
        severity = "medium",
        evidence = "Observed clock exceeds leaf notAfter.",
        metadata = {
          expired = true,
          observed_at_unix = obs.observed_at_unix,
          leaf = { issuer_dn = leaf.issuer_dn, sha256 = leaf.sha256, not_before_unix = leaf.not_before_unix, not_after_unix = leaf.not_after_unix },
        },
      }
    end
    if leaf.key_algorithm == "RSA" and leaf.key_bits < 2048 then
      findings[#findings + 1] = {
        id = "small-rsa",
        title = "Presented certificate has an RSA key shorter than 2048 bits",
        severity = "medium",
        evidence = "Presented RSA modulus is under 2048 bits.",
        metadata = { rsa_bits = leaf.key_bits, chain_position = 0 },
      }
    end
    return { verdict = #findings > 0 and "vulnerable" or "unknown", findings = findings }
  end,
}`

	repo := newFixtureRepo(t)
	repo.add("certificate-chain", mod, map[string]any{
		"title":        "Certificate Chain Test",
		"capabilities": []string{CapTLSCertificateChain},
	})
	runner := newTestRunner(t, repo.catalog(nil), Options{})
	records, summary, err := runner.RunForHost(context.Background(), HostFacts{
		IP:       ip,
		Hostname: "intended.example.test",
		Ports:    []PortFact{{Port: int(port), Protocol: "tcp", State: "open", Service: "https", TLS: true}},
	}, Selection{IDs: []string{"certificate-chain"}})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Completed != 1 || summary.Failed != 0 || len(summary.Unsupported) != 0 || len(records) != 2 || conns.Load() != 1 {
		t.Fatalf("summary=%+v records=%d conns=%d", summary, len(records), conns.Load())
	}
	byVID := map[string]map[string]any{}
	for _, r := range records {
		byVID[r.VID], _ = r.Metadata["finding_metadata"].(map[string]any)
	}
	if expiredMeta := byVID["SCRIBE-CERTIFICATE-CHAIN-EXPIRED"]; expiredMeta == nil || expiredMeta["expired"] != true {
		t.Fatalf("expired finding metadata = %#v", expiredMeta)
	}
	if smallMeta := byVID["SCRIBE-CERTIFICATE-CHAIN-SMALL-RSA"]; smallMeta == nil || smallMeta["rsa_bits"] != int64(1024) {
		t.Fatalf("small-rsa finding metadata = %#v", smallMeta)
	}
}

func TestTLSCertificateChainAdapterRejectsInvalidOptions(t *testing.T) {
	if _, err := NewRunner(newFixtureRepo(t).catalog(nil), Options{
		TLSCertOptions: tlscap.Options{Timeout: -time.Second},
	}); err == nil {
		t.Fatal("negative TLSCertOptions.Timeout accepted")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var conns atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			_ = c.Close()
		}
	}()
	host, portText, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portText)
	target := sdk.Target{Host: host, IP: host, Port: uint16(port), Protocol: "tcp", State: "open"}
	client := newTestClient(t)
	fn := Functions(client)[CapTLSCertificateChain]
	for _, bad := range []map[string]any{
		{"certificate": map[string]any{"not_after_unix": 1}},
		{"observed_at_unix": 1700000000},
		{"trust_store_mode": "bogus"},
		{"trust_anchors_pem": "bad"},
	} {
		if _, err := fn(context.Background(), target, []any{bad}); err == nil {
			t.Errorf("bad option %#v accepted", bad)
		}
	}
	if conns.Load() != 0 {
		t.Fatalf("connections = %d, want 0", conns.Load())
	}
}
