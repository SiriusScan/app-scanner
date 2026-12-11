package scribe

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestSSHHandshakeCapabilityInRunner(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	var authCalls atomic.Int32
	srvCfg := &ssh.ServerConfig{
		Config: ssh.Config{
			KeyExchanges: []string{"diffie-hellman-group14-sha1", "curve25519-sha256"},
			Ciphers:      []string{"aes128-cbc", "aes128-ctr"},
			MACs:         []string{"hmac-sha1-96", "hmac-sha2-256"},
		},
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			authCalls.Add(1)
			return nil, errors.New("auth forbidden")
		},
	}
	srvCfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				sc, _, _, scErr := ssh.NewServerConn(conn, srvCfg)
				if scErr == nil && sc != nil {
					_ = sc.Close()
				}
			}(c)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)

	source := []byte(`return {
		api_version = 1,
		action = function()
			local hs = sirius.call("ssh.handshake")
			return {
				verdict = "vulnerable",
				data = {
					protocol_version = hs.protocol_version,
					kexinit_complete = hs.kexinit_complete,
					kex_completed = hs.kex_completed,
					strict_kex = hs.strict_kex.negotiated,
				},
				findings = {{
					id = "short-rsa",
					title = "SSH host key RSA modulus under policy minimum",
					severity = "medium",
					evidence = "Exchanged RSA host key is below 2048 bits.",
					metadata = {
						host_key_type = hs.host_key.key_type,
						host_key_bits = hs.host_key.key_bits,
						strict_kex = hs.strict_kex.negotiated,
						observation_complete = hs.kexinit_complete,
					},
				}},
			}
		end,
	}`)
	sum := sha256.Sum256(source)
	repo := t.TempDir()
	scribeDir := filepath.Join(repo, "scribe")
	if err := os.MkdirAll(scribeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scribeDir, "ssh-algorithms.lua"), source, 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := map[string]any{
		"schema_version": 1,
		"name":           "test",
		"version":        "1.0.0",
		"modules": map[string]any{
			"ssh-algorithms": map[string]any{
				"id":           "ssh-algorithms",
				"path":         "scribe/ssh-algorithms.lua",
				"sha256":       hex.EncodeToString(sum[:]),
				"dialect":      "sirius",
				"capabilities": []string{CapSSHHandshake},
			},
		},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scribeDir, "manifest.json"), manifestBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	catalog := NewCatalog(repo, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	runner, err := NewRunner(catalog, Options{ScriptTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	records, summary, err := runner.RunForHost(context.Background(), HostFacts{
		IP: "127.0.0.1",
		Ports: []PortFact{
			{Port: addr.Port, Protocol: "tcp", State: "open", Service: "http", Product: "fake", Version: "9.9"},
		},
	}, Selection{IDs: []string{"ssh-algorithms"}})
	if err != nil {
		t.Fatal(err)
	}
	if authCalls.Load() != 0 {
		t.Fatalf("auth callbacks = %d, want 0", authCalls.Load())
	}
	if summary.Completed != 1 || summary.Failed != 0 || len(summary.Unsupported) != 0 || len(records) != 1 {
		t.Fatalf("summary=%+v records=%d", summary, len(records))
	}
	rec := records[0]
	if rec.VID != "SCRIBE-SSH-ALGORITHMS-SHORT-RSA" {
		t.Fatalf("VID = %q, want SCRIBE-SSH-ALGORITHMS-SHORT-RSA", rec.VID)
	}
	fmeta, ok := rec.Metadata["finding_metadata"].(map[string]any)
	if !ok {
		t.Fatalf("missing finding_metadata: %#v", rec.Metadata)
	}
	if fmeta["host_key_type"] != "ssh-rsa" || fmeta["host_key_bits"] != int64(1024) || fmeta["strict_kex"] != true || fmeta["observation_complete"] != true {
		t.Fatalf("finding_metadata = %#v", fmeta)
	}
}
