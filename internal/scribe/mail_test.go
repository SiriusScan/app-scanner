package scribe

import (
	"bufio"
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
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/SiriusScan/scribe"
)

func startMailFixture(t *testing.T, useTLS bool, handler func(net.Conn)) (uint16, *atomic.Int32) {
	t.Helper()
	var ln net.Listener
	var err error
	if useTLS {
		key, keyErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "self-signed-mail.test"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, certErr := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if certErr != nil {
			t.Fatal(certErr)
		}
		ln, err = tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		})
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	var conns atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			conns.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				handler(conn)
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
	return uint16(ln.Addr().(*net.TCPAddr).Port), &conns
}

func mailStringSlice(v any) []string {
	items, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = item.(string)
	}
	return out
}

func TestMailCapabilitiesProtocolsAndSelfSignedTLS(t *testing.T) {
	t.Run("smtp_plaintext", func(t *testing.T) {
		var mu sync.Mutex
		var cmds []string
		port, conns := startMailFixture(t, false, func(c net.Conn) {
			_, _ = io.WriteString(c, "220-mail.test ESMTP\r\n220 Ready\r\n")
			r := bufio.NewReader(c)
			cmd, err := r.ReadString('\n')
			if err != nil {
				return
			}
			mu.Lock()
			cmds = append(cmds, strings.TrimSpace(cmd))
			mu.Unlock()
			_, _ = io.WriteString(c, "250-auth-plain.test STARTTLS\r\n250-AUTH PLAIN LOGIN CRAM-MD5\r\n250 STARTTLS\r\n")
			if q, err := r.ReadString('\n'); err == nil {
				mu.Lock()
				cmds = append(cmds, strings.TrimSpace(q))
				mu.Unlock()
				_, _ = io.WriteString(c, "221 Bye\r\n")
			}
		})
		resp := responseMap(t)(MailCapabilities(context.Background(), sdk.Target{Host: "127.0.0.1", Port: port, Protocol: "tcp"}, nil))
		if resp["protocol"] != "smtp" || resp["encrypted"] != false || resp["capabilities_complete"] != true ||
			resp["upgrade_offered"] != true || conns.Load() != 1 {
			t.Fatalf("SMTP resp = %#v (conns=%d)", resp, conns.Load())
		}
		if got := mailStringSlice(resp["password_mechanisms"]); !slices.Equal(got, []string{"LOGIN", "PLAIN"}) {
			t.Fatalf("password_mechanisms = %v", got)
		}
		mu.Lock()
		gotCmds := append([]string(nil), cmds...)
		mu.Unlock()
		if len(gotCmds) == 0 || gotCmds[0] != "EHLO scribe.invalid" {
			t.Fatalf("commands = %v", gotCmds)
		}
	})

	t.Run("imap_plaintext_and_partial", func(t *testing.T) {
		port, _ := startMailFixture(t, false, func(c net.Conn) {
			_, _ = io.WriteString(c, "* OK IMAP ready\r\n")
			r := bufio.NewReader(c)
			_, _ = r.ReadString('\n')
			_, _ = io.WriteString(c, "* CAPABILITY IMAP4rev1 AUTH=PLAIN AUTH=XOAUTH2\r\nA001 OK done\r\n")
			_, _ = r.ReadString('\n')
		})
		resp := responseMap(t)(MailCapabilities(context.Background(), sdk.Target{Host: "127.0.0.1", Port: port, Protocol: "tcp"}, nil))
		if resp["protocol"] != "imap" || resp["capabilities_complete"] != true || resp["upgrade_offered"] != false {
			t.Fatalf("IMAP resp = %#v", resp)
		}
		if got := mailStringSlice(resp["password_mechanisms"]); !slices.Equal(got, []string{"PLAIN"}) {
			t.Fatalf("password_mechanisms = %v", got)
		}

		partialPort, _ := startMailFixture(t, false, func(c net.Conn) {
			_, _ = io.WriteString(c, "* OK IMAP ready\r\n")
			r := bufio.NewReader(c)
			_, _ = r.ReadString('\n')
			_, _ = io.WriteString(c, "* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n")
		})
		partial := responseMap(t)(MailCapabilities(context.Background(), sdk.Target{Host: "127.0.0.1", Port: partialPort, Protocol: "tcp"}, nil))
		if partial["capabilities_complete"] != false || partial["failure_reason"] != "capabilities_incomplete" {
			t.Fatalf("partial IMAP = %#v", partial)
		}
	})

	t.Run("pop3_self_signed_implicit_tls", func(t *testing.T) {
		port, _ := startMailFixture(t, true, func(c net.Conn) {
			_, _ = io.WriteString(c, "+OK POP3S ready\r\n")
			r := bufio.NewReader(c)
			_, _ = r.ReadString('\n')
			_, _ = io.WriteString(c, "+OK\r\nUSER\r\nSASL PLAIN\r\n.\r\n")
			_, _ = r.ReadString('\n')
		})
		target := sdk.Target{Host: "127.0.0.1", Port: port, Protocol: "tcp", TLS: true}
		resp := responseMap(t)(MailCapabilities(context.Background(), target, nil))
		if resp["protocol"] != "pop3" || resp["encrypted"] != true || resp["tls_verified"] != false || resp["capabilities_complete"] != true {
			t.Fatalf("POP3S resp = %#v", resp)
		}
	})

	t.Run("forged_tls_true_on_plaintext_fails_handshake", func(t *testing.T) {
		port, _ := startMailFixture(t, false, func(c net.Conn) {
			_, _ = io.WriteString(c, "220 plain.test ESMTP\r\n")
		})
		if _, err := MailCapabilities(context.Background(), sdk.Target{Host: "127.0.0.1", Port: port, Protocol: "tcp", TLS: true}, nil); err == nil {
			t.Fatal("expected TLS handshake failure against plaintext SMTP")
		}
	})

	t.Run("rejects_args_and_udp", func(t *testing.T) {
		if _, err := MailCapabilities(context.Background(), sdk.Target{Host: "127.0.0.1", Port: 25, Protocol: "tcp"}, []any{"forged"}); err == nil {
			t.Fatal("expected arg rejection")
		}
		if _, err := MailCapabilities(context.Background(), sdk.Target{Host: "127.0.0.1", Port: 25, Protocol: "udp"}, nil); err == nil {
			t.Fatal("expected UDP rejection")
		}
	})
}

func TestMailCapabilitiesEndToEndMapping(t *testing.T) {
	// Exercise Runner + MapResult with a minimal module calling mail.capabilities
	// across plaintext SMTP/IMAP/POP3 and implicit TLS.
	smtpPort, smtpConns := startMailFixture(t, false, func(c net.Conn) {
		_, _ = io.WriteString(c, "220 mail.test ESMTP\r\n")
		r := bufio.NewReader(c)
		_, _ = r.ReadString('\n')
		_, _ = io.WriteString(c, "250-mail.test\r\n250 AUTH PLAIN\r\n")
		_, _ = r.ReadString('\n')
	})
	smtpsPort, _ := startMailFixture(t, true, func(c net.Conn) {
		_, _ = io.WriteString(c, "220 smtps.test ESMTP\r\n")
		r := bufio.NewReader(c)
		_, _ = r.ReadString('\n')
		_, _ = io.WriteString(c, "250-smtps.test\r\n250 AUTH PLAIN\r\n")
		_, _ = r.ReadString('\n')
	})

	modulePath := os.Getenv("MAIL_CAPABILITIES_MODULE")
	var src string
	if modulePath != "" {
		b, err := os.ReadFile(modulePath)
		if err != nil {
			t.Fatal(err)
		}
		src = string(b)
	} else {
		src = `
return {
  api_version = 1,
  action = function(target, args)
    local r = sirius.call("mail.capabilities")
    if r.capabilities_complete and not r.encrypted and r.protocol == "smtp" and #r.password_mechanisms > 0 then
      return {
        verdict = "vulnerable",
        findings = {{
          id = "smtp-clear-auth",
          title = "SMTP advertises cleartext password authentication before TLS",
          severity = "medium",
          evidence = "Plaintext SMTP advertised password auth.",
          metadata = {
            protocol = r.protocol,
            encrypted = r.encrypted,
            capabilities_complete = r.capabilities_complete,
            upgrade_offered = r.upgrade_offered,
            password_mechanisms = r.password_mechanisms,
            observation_complete = true,
          },
        }},
      }
    end
    return { verdict = "not_vulnerable", data = { encrypted = r.encrypted } }
  end,
}`
	}

	repo := newFixtureRepo(t)
	repo.add("mail-capabilities", src, map[string]any{
		"title":        "Mail Transport Capabilities Observer",
		"capabilities": []string{CapMailCapabilities},
	})
	runner := newTestRunner(t, repo.catalog(nil), Options{})
	facts := HostFacts{
		IP: "127.0.0.1",
		Ports: []PortFact{
			{Port: int(smtpPort), Protocol: "tcp", State: "open", Service: "http", Product: "ForgedProduct", Version: "0.0"},
			{Port: int(smtpsPort), Protocol: "tcp", State: "open", Service: "smtps", TLS: true},
		},
	}
	records, summary, err := runner.RunForHost(context.Background(), facts, Selection{IDs: []string{"mail-capabilities"}})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Completed != 2 || summary.Failed != 0 || smtpConns.Load() != 1 || len(records) != 1 {
		t.Fatalf("summary=%+v conns=%d records=%+v", summary, smtpConns.Load(), records)
	}
	rec := records[0]
	if rec.VID != "SCRIBE-MAIL-CAPABILITIES-SMTP-CLEAR-AUTH" || rec.Confidence != 0.9 || rec.RiskScore != 5.0 {
		t.Fatalf("mapped record = %+v", rec)
	}
	if fm, ok := rec.Metadata["finding_metadata"].(map[string]any); !ok || fm["protocol"] != "smtp" || fm["encrypted"] != false || fm["capabilities_complete"] != true || fm["upgrade_offered"] != false {
		t.Fatalf("finding_metadata = %#v", rec.Metadata["finding_metadata"])
	}
}

func TestMailCapabilitiesAllSixMappedVIDs(t *testing.T) {
	// Verify every catalog VID produced by mail-capabilities maps cleanly through MapResult.
	module := Module{
		ManifestEntry: ManifestEntry{
			ID:           "mail-capabilities",
			Title:        "Mail Transport Capabilities Observer",
			Description:  "Mail capabilities assessment",
			Capabilities: []string{CapMailCapabilities},
		},
	}
	res := sdk.Result{
		Status:  sdk.Completed,
		Verdict: sdk.Vulnerable,
		Target:  sdk.Target{Host: "127.0.0.1", Port: 587, Protocol: "tcp"},
		Output: sdk.Output{
			Verdict: sdk.Vulnerable,
			Findings: []sdk.Finding{
				{ID: "smtp-clear-auth", Title: "SMTP clear auth", Severity: "medium", Metadata: map[string]any{"protocol": "smtp", "encrypted": false, "capabilities_complete": true, "upgrade_offered": false, "password_mechanisms": []any{"PLAIN"}, "observation_complete": true}},
				{ID: "pop-clear-auth", Title: "POP clear auth", Severity: "medium", Metadata: map[string]any{"protocol": "pop3", "encrypted": false, "capabilities_complete": true, "upgrade_offered": false, "password_mechanisms": []any{"USER"}, "prerequisite_met": true, "impact_demonstrated": false}},
				{ID: "imap-clear-auth", Title: "IMAP clear auth", Severity: "medium", Metadata: map[string]any{"protocol": "imap", "encrypted": false, "capabilities_complete": true, "upgrade_offered": false, "password_mechanisms": []any{"PLAIN"}, "prerequisite_met": true, "impact_demonstrated": false}},
				{ID: "smtp-no-starttls", Title: "SMTP no STARTTLS", Severity: "medium", Metadata: map[string]any{"protocol": "smtp", "encrypted": false, "capabilities_complete": true, "upgrade_offered": false, "policy_id": "rfc8314", "vantage_class": "external", "policy_match": true}},
				{ID: "imap-no-starttls", Title: "IMAP no STARTTLS", Severity: "medium", Metadata: map[string]any{"protocol": "imap", "encrypted": false, "capabilities_complete": true, "upgrade_offered": false, "policy_id": "rfc8314", "vantage_class": "external", "policy_match": true}},
				{ID: "pop-no-stls", Title: "POP no STLS", Severity: "medium", Metadata: map[string]any{"protocol": "pop3", "encrypted": false, "capabilities_complete": true, "upgrade_offered": false, "policy_id": "rfc8314", "vantage_class": "external", "policy_match": true}},
			},
		},
	}
	records := MapResult(module, res)
	want := []string{
		"SCRIBE-MAIL-CAPABILITIES-SMTP-CLEAR-AUTH",
		"SCRIBE-MAIL-CAPABILITIES-POP-CLEAR-AUTH",
		"SCRIBE-MAIL-CAPABILITIES-IMAP-CLEAR-AUTH",
		"SCRIBE-MAIL-CAPABILITIES-SMTP-NO-STARTTLS",
		"SCRIBE-MAIL-CAPABILITIES-IMAP-NO-STARTTLS",
		"SCRIBE-MAIL-CAPABILITIES-POP-NO-STLS",
	}
	if len(records) != len(want) {
		t.Fatalf("got %d records, want %d", len(records), len(want))
	}
	for i, w := range want {
		if records[i].VID != w {
			t.Fatalf("record[%d].VID = %q, want %q", i, records[i].VID, w)
		}
		if records[i].Metadata["finding_metadata"] == nil {
			t.Fatalf("record[%d] missing finding_metadata", i)
		}
	}
}
