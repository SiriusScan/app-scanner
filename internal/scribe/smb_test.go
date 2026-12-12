package scribe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/SiriusScan/scribe"
)

func buildLoopbackSMBNegotiateFrame(dialect uint16, securityMode uint16, capabilities uint32, include311Contexts bool) []byte {
	hdr := make([]byte, 64)
	copy(hdr[0:4], []byte{0xFE, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(hdr[4:6], 64)
	binary.LittleEndian.PutUint16(hdr[12:14], 0)
	binary.LittleEndian.PutUint16(hdr[14:16], 1)
	binary.LittleEndian.PutUint32(hdr[16:20], 0x00000001)

	fixed := make([]byte, 64)
	binary.LittleEndian.PutUint16(fixed[0:2], 65)
	binary.LittleEndian.PutUint16(fixed[2:4], securityMode)
	binary.LittleEndian.PutUint16(fixed[4:6], dialect)
	binary.LittleEndian.PutUint32(fixed[24:28], capabilities)
	binary.LittleEndian.PutUint32(fixed[28:32], 8388608)
	binary.LittleEndian.PutUint32(fixed[32:36], 8388608)
	binary.LittleEndian.PutUint32(fixed[36:40], 8388608)

	var body bytes.Buffer
	if include311Contexts {
		binary.LittleEndian.PutUint16(fixed[6:8], 2)
		binary.LittleEndian.PutUint32(fixed[60:64], 128)
		body.Write(hdr)
		body.Write(fixed)

		// Context 1: PreauthIntegrity (SHA-512 + 32-byte salt)
		preauth := make([]byte, 8+6+32)
		binary.LittleEndian.PutUint16(preauth[0:2], 0x0001)
		binary.LittleEndian.PutUint16(preauth[2:4], 38)
		binary.LittleEndian.PutUint16(preauth[8:10], 1)
		binary.LittleEndian.PutUint16(preauth[10:12], 32)
		binary.LittleEndian.PutUint16(preauth[12:14], 0x0001)
		body.Write(preauth)
		body.Write([]byte{0, 0}) // pad 46 -> 48 for 8-byte alignment

		// Context 2: EncryptionCapabilities (AES-128-GCM)
		enc := make([]byte, 8+4)
		binary.LittleEndian.PutUint16(enc[0:2], 0x0002)
		binary.LittleEndian.PutUint16(enc[2:4], 4)
		binary.LittleEndian.PutUint16(enc[8:10], 1)
		binary.LittleEndian.PutUint16(enc[10:12], 0x0002)
		body.Write(enc)
	} else {
		body.Write(hdr)
		body.Write(fixed)
	}

	payload := body.Bytes()
	frame := make([]byte, 4+len(payload))
	frame[0] = 0x00
	frame[1] = byte(len(payload) >> 16)
	frame[2] = byte(len(payload) >> 8)
	frame[3] = byte(len(payload))
	copy(frame[4:], payload)
	return frame
}

func startLoopbackSMBResponder(t *testing.T, wire []byte) (uint16, func() int, func() ([]byte, int)) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int64
	var mu sync.Mutex
	var firstReq []byte
	var extraBytes int
	var connWG sync.WaitGroup
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			hits.Add(1)
			connWG.Add(1)
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer connWG.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				buf := make([]byte, 4096)
				n, _ := conn.Read(buf)
				mu.Lock()
				if firstReq == nil {
					firstReq = append([]byte(nil), buf[:n]...)
				}
				mu.Unlock()
				if len(wire) > 0 {
					_, _ = conn.Write(wire)
				}
				tail, _ := io.ReadAll(conn)
				mu.Lock()
				extraBytes += len(tail)
				mu.Unlock()
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return uint16(ln.Addr().(*net.TCPAddr).Port),
		func() int { return int(hits.Load()) },
		func() ([]byte, int) {
			connWG.Wait()
			mu.Lock()
			defer mu.Unlock()
			return append([]byte(nil), firstReq...), extraBytes
		}
}

func TestSMBNegotiateDelegatesToSharedSMBCap(t *testing.T) {
	wireOpt := buildLoopbackSMBNegotiateFrame(0x0311, 0x0001, 0, true)
	port, hits, captured := startLoopbackSMBResponder(t, wireOpt)

	res, err := SMBNegotiate(context.Background(), sdk.Target{
		Host: "smb.local", IP: "127.0.0.1", Port: port, Protocol: "tcp",
	}, nil)
	if err != nil {
		t.Fatalf("SMBNegotiate: %v", err)
	}
	req, extra := captured()
	if hits() != 1 || extra != 0 || len(req) < 104 || req[0] != 0x00 || !bytes.Equal(req[4:8], []byte{0xFE, 'S', 'M', 'B'}) {
		t.Fatalf("hits=%d extra=%d reqLen=%d", hits(), extra, len(req))
	}
	m := res.(map[string]any)
	if m["observation_complete"] != true || m["dialect"] != "3.1.1" || m["signing_required"] != false || m["encryption_capable"] != true || m["encryption_context_present"] != true {
		t.Fatalf("got %#v", m)
	}
	if ciphers, ok := m["offered_encryption_ciphers"].([]string); !ok || len(ciphers) != 4 {
		t.Fatalf("offered_encryption_ciphers = %#v", m["offered_encryption_ciphers"])
	}

	// Non-SMB HTTP responder yields incomplete observation.
	httpPort, _, _ := startLoopbackSMBResponder(t, []byte("HTTP/1.1 200 OK\r\n\r\n"))
	httpRes, err := SMBNegotiate(context.Background(), sdk.Target{
		Host: "127.0.0.1", IP: "127.0.0.1", Port: httpPort, Protocol: "tcp",
	}, nil)
	if err != nil {
		t.Fatalf("HTTP SMBNegotiate error: %v", err)
	}
	hm := httpRes.(map[string]any)
	if hm["observation_complete"] != false || hm["error_code"] != "invalid_netbios_header" {
		t.Fatalf("http got %#v", hm)
	}

	// Rejects caller arguments and TLS endpoints.
	if _, err := SMBNegotiate(context.Background(), sdk.Target{Host: "127.0.0.1", Port: port, Protocol: "tcp"}, []any{"forged"}); err == nil {
		t.Fatal("expected argument rejection")
	}
	if _, err := SMBNegotiate(context.Background(), sdk.Target{Host: "127.0.0.1", Port: port, Protocol: "tcp", TLS: true}, nil); err == nil {
		t.Fatal("expected TLS rejection")
	}
}

func TestSMBNegotiateCapabilityInRunnerAndMapper(t *testing.T) {
	optPort, optHits, _ := startLoopbackSMBResponder(t, buildLoopbackSMBNegotiateFrame(0x0311, 0x0001, 0, true))
	reqPort, reqHits, _ := startLoopbackSMBResponder(t, buildLoopbackSMBNegotiateFrame(0x0311, 0x0003, 0, true))
	truncPort, truncHits, _ := startLoopbackSMBResponder(t, buildLoopbackSMBNegotiateFrame(0x0210, 0x0001, 0, false)[:40])

	source := []byte(`return {
		api_version = 1,
		action = function()
			local r = sirius.call("smb.negotiate")
			if not r.observation_complete or r.signing_required then
				return {
					verdict = "unknown",
					data = {
						dialect = r.dialect,
						signing_required = r.signing_required,
						encryption_capable = r.encryption_capable,
						observation_complete = r.observation_complete,
					},
				}
			end
			return {
				verdict = "vulnerable",
				data = {
					dialect = r.dialect,
					signing_required = r.signing_required,
					encryption_capable = r.encryption_capable,
					observation_complete = true,
				},
				findings = {{
					id = "signing-optional",
					title = "SMB signing optional",
					severity = "medium",
					evidence = "SMB2/3 NEGOTIATE did not set SMB2_NEGOTIATE_SIGNING_REQUIRED.",
					metadata = {
						dialect = r.dialect,
						signing_required = r.signing_required,
						encryption_capable = r.encryption_capable,
						observation_complete = r.observation_complete,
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
	if err := os.WriteFile(filepath.Join(scribeDir, "smb-negotiate.lua"), source, 0o644); err != nil {
		t.Fatal(err)
	}
	manifest, err := json.Marshal(map[string]any{
		"schema_version": 1,
		"name":           "test",
		"version":        "1.0.0",
		"modules": map[string]any{
			"smb-negotiate": map[string]any{
				"id":           "smb-negotiate",
				"path":         "scribe/smb-negotiate.lua",
				"sha256":       hex.EncodeToString(sum[:]),
				"dialect":      "sirius",
				"capabilities": []string{CapSMBNegotiate},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scribeDir, "manifest.json"), manifest, 0o644); err != nil {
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
			{Port: int(optPort), Protocol: "tcp", State: "open", Service: "unknown", Product: "fake-http", Version: "1.0"},
			{Port: int(reqPort), Protocol: "tcp", State: "open", Service: "microsoft-ds"},
			{Port: int(truncPort), Protocol: "tcp", State: "open", Service: "microsoft-ds"},
		},
	}, Selection{IDs: []string{"smb-negotiate"}})
	if err != nil {
		t.Fatal(err)
	}
	if optHits() != 1 || reqHits() != 1 || truncHits() != 1 {
		t.Fatalf("hits opt=%d req=%d trunc=%d", optHits(), reqHits(), truncHits())
	}
	if summary.Completed != 3 || summary.Failed != 0 || len(summary.Unsupported) != 0 || len(records) != 1 {
		t.Fatalf("summary=%+v records=%d", summary, len(records))
	}
	rec := records[0]
	if rec.VID != "SCRIBE-SMB-NEGOTIATE-SIGNING-OPTIONAL" || rec.Metadata["port"] != int(optPort) {
		t.Fatalf("unexpected record: %+v", rec)
	}
	fm, ok := rec.Metadata["finding_metadata"].(map[string]any)
	if !ok {
		t.Fatalf("missing finding_metadata: %#v", rec.Metadata)
	}
	if fm["dialect"] != "3.1.1" || fm["signing_required"] != false || fm["encryption_capable"] != true || fm["observation_complete"] != true {
		t.Fatalf("finding_metadata = %#v", fm)
	}
}
