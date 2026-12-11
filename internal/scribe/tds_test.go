package scribe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/capability/tdscap"
)

func buildTestTDSPreloginResponse(major, minor uint8, build, subbuild uint16, encryption uint8) []byte {
	// VERSION(0x00, 6B) + ENCRYPTION(0x01, 1B) + INSTOPT(0x02, 1B) + THREADID(0x03, 0B) + MARS(0x04, 1B) + TERMINATOR(0xFF)
	dirLen := 5*5 + 1
	payload := make([]byte, 0, dirLen+9)
	payload = append(payload,
		0x00, 0x00, byte(dirLen), 0x00, 0x06,
		0x01, 0x00, byte(dirLen+6), 0x00, 0x01,
		0x02, 0x00, byte(dirLen+7), 0x00, 0x01,
		0x03, 0x00, byte(dirLen+8), 0x00, 0x00,
		0x04, 0x00, byte(dirLen+8), 0x00, 0x01,
		0xFF,
	)
	ver := make([]byte, 6)
	ver[0] = major
	ver[1] = minor
	binary.BigEndian.PutUint16(ver[2:4], build)
	binary.LittleEndian.PutUint16(ver[4:6], subbuild)
	payload = append(payload, ver...)
	payload = append(payload, encryption, 0x00, 0x00)

	pkt := make([]byte, 8+len(payload))
	pkt[0] = 0x04
	pkt[1] = 0x01
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[6] = 0x01
	copy(pkt[8:], payload)
	return pkt
}

func TestTDSPreloginPlaintextAndSelfSignedTLS(t *testing.T) {
	t.Run("plaintext TDS 7.x stops before Login7", func(t *testing.T) {
		reply := buildTestTDSPreloginResponse(13, 0, 6500, 0, 0x03)
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()

		var conns atomic.Int64
		done := make(chan error, 1)
		go func() {
			conn, err := listener.AcceptTCP()
			if err != nil {
				done <- err
				return
			}
			conns.Add(1)
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			req := make([]byte, len(tdscap.PreloginRequest()))
			if _, err := io.ReadFull(conn, req); err != nil {
				done <- err
				return
			}
			if !bytes.Equal(req, tdscap.PreloginRequest()) {
				done <- io.ErrUnexpectedEOF
				return
			}
			// Fragment response across writes.
			if _, err := conn.Write(reply[:4]); err != nil {
				done <- err
				return
			}
			time.Sleep(5 * time.Millisecond)
			if _, err := conn.Write(reply[4:]); err != nil {
				done <- err
				return
			}
			var extra [1]byte
			n, err := conn.Read(extra[:])
			if n != 0 || err != io.EOF {
				done <- io.ErrShortBuffer
				return
			}
			done <- nil
		}()

		port := uint16(listener.Addr().(*net.TCPAddr).Port)
		target := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: port, Protocol: "tcp", State: "open", Service: "ms-sql-s"}
		resp := responseMap(t)(TDSPrelogin(context.Background(), target, nil))
		if err := <-done; err != nil {
			t.Fatalf("loopback server assertion failed: %v", err)
		}
		if conns.Load() != 1 {
			t.Fatalf("connections = %d, want 1", conns.Load())
		}
		if resp["version"] != "13.0.6500" || resp["encryption_mode"] != "encrypt_req" ||
			resp["transport_encrypted"] != false || resp["observation_complete"] != true {
			t.Fatalf("unexpected response: %#v", resp)
		}
	})

	t.Run("self-signed TLS TDS 8.0 uses scannerTLSConfig", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "self-signed.local"},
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
		reply := buildTestTDSPreloginResponse(16, 0, 4335, 0, 0x01)

		listener, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()

		done := make(chan error, 1)
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				done <- err
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			req := make([]byte, len(tdscap.PreloginRequest()))
			if _, err := io.ReadFull(conn, req); err != nil {
				done <- err
				return
			}
			if _, err := conn.Write(reply); err != nil {
				done <- err
				return
			}
			var extra [1]byte
			n, err := conn.Read(extra[:])
			if n != 0 || err != io.EOF {
				done <- io.ErrShortBuffer
				return
			}
			done <- nil
		}()

		port := uint16(listener.Addr().(*net.TCPAddr).Port)
		target := sdk.Target{Host: "sql2022.internal", IP: "127.0.0.1", Port: port, Protocol: "tcp", State: "open", TLS: true}
		resp := responseMap(t)(TDSPrelogin(context.Background(), target, nil))
		if err := <-done; err != nil {
			t.Fatalf("TLS loopback server assertion failed: %v", err)
		}
		if resp["version"] != "16.0.4335" || resp["transport_encrypted"] != true {
			t.Fatalf("unexpected TLS response: %#v", resp)
		}
	})

	t.Run("non-TDS responder returns error", func(t *testing.T) {
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		go func() {
			conn, err := listener.AcceptTCP()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		}()
		port := uint16(listener.Addr().(*net.TCPAddr).Port)
		target := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: port, Protocol: "tcp", State: "open"}
		if _, err := TDSPrelogin(context.Background(), target, nil); err == nil {
			t.Fatal("expected error for HTTP responder")
		}
	})
}
