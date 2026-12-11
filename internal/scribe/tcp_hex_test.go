package scribe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

func tcpHexTestServer(t *testing.T, listener net.Listener, serve func(net.Conn) error) (sdk.Target, <-chan error) {
	t.Helper()
	t.Cleanup(func() { _ = listener.Close() })
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			err = serve(conn)
		}
		done <- err
	}()
	return sdk.Target{
		Host:     "self-signed.test",
		IP:       "127.0.0.1",
		Port:     uint16(listener.Addr().(*net.TCPAddr).Port),
		Protocol: "tcp",
		State:    "open",
	}, done
}

func tcpHexSelfSignedListener(t *testing.T) net.Listener {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"self-signed.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	cert.Subject.CommonName = "self-signed.test"
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

func assertTCPHexFrames(conn net.Conn, requests, replies []string) error {
	for i, request := range requests {
		got := make([]byte, len(request))
		if _, err := io.ReadFull(conn, got); err != nil {
			return err
		}
		if string(got) != request {
			return fmt.Errorf("request %d = %x, want %x", i, got, request)
		}
		if _, err := io.WriteString(conn, replies[i]); err != nil {
			return err
		}
	}
	return nil
}

func runScannerHexLua(t *testing.T, target sdk.Target, body string) {
	t.Helper()
	rt, err := lua54.NewNative(lua54.Options{Functions: Functions(nil)})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := sdk.New(sdk.Options{}, rt)
	if err != nil {
		t.Fatal(err)
	}
	task := sdk.Task{
		Target: target,
		Script: sdk.Script{
			ID:      "scanner-hex-fixture",
			Dialect: sdk.Sirius,
			Source:  []byte("return {api_version=1, action=function()\n" + body + "\nreturn {verdict='unknown'} end}"),
		},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	count := 0
	if err := engine.Run(ctx, []sdk.Task{task}, func(r sdk.Result) error {
		count++
		if r.Status != sdk.Completed {
			return fmt.Errorf("Lua exchange failed: %s", r.Error)
		}
		return nil
	}); err != nil || count != 1 {
		t.Fatalf("Lua results = %d, err = %v", count, err)
	}
}

func TestScannerTCPHexAndSelfSignedTLS(t *testing.T) {
	t.Run("single", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		target, done := tcpHexTestServer(t, listener, func(c net.Conn) error {
			if err := assertTCPHexFrames(c, []string{"\x00\x80\x82\xff"}, []string{"\xff"}); err != nil {
				return err
			}
			_, _ = io.Copy(io.Discard, c)
			return nil
		})
		runScannerHexLua(t, target, `
local r = sirius.call("tcp.exchange", "008082FF", nil, {encoding = "hex"})
assert(r.data_hex == "ff" and r.eof == false and r.data == nil and r.tls == nil)
`)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})

	t.Run("single_exact", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		target, done := tcpHexTestServer(t, listener, func(c net.Conn) error {
			if err := assertTCPHexFrames(c, []string{"\x00\x80\x82\xff"}, []string{"\xff\x82\x80\x00"}); err != nil {
				return err
			}
			_, _ = io.Copy(io.Discard, c)
			return nil
		})
		runScannerHexLua(t, target, `
local r = sirius.call("tcp.exchange", "008082FF", 4, {encoding = "hex"})
assert(r.data_hex == "ff828000" and r.eof == false and r.data == nil and r.tls == nil)
`)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})

	for _, transport := range []string{"tcp", "self-signed-tls"} {
		t.Run(transport, func(t *testing.T) {
			secure := transport == "self-signed-tls"
			var listener net.Listener
			var err error
			if secure {
				listener = tcpHexSelfSignedListener(t)
			} else {
				listener, err = net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
			}
			target, done := tcpHexTestServer(t, listener, func(c net.Conn) error {
				if err := assertTCPHexFrames(c, []string{"\x00\x80\x82\xff"}, []string{"\x00\xff"}); err != nil {
					return err
				}
				time.Sleep(15 * time.Millisecond)
				if _, err := io.WriteString(c, "\x82\x80"); err != nil {
					return err
				}
				if err := assertTCPHexFrames(c, []string{"\xff\x82\x80\x00"}, []string{"\x82\xff\x00\x80"}); err != nil {
					return err
				}
				if secure && c.(*tls.Conn).ConnectionState().ServerName != "self-signed.test" {
					return fmt.Errorf("unexpected TLS server name")
				}
				return nil
			})
			target.TLS = secure
			tlsCheck := "assert(r.tls == nil)"
			if secure {
				tlsCheck = `assert(r.tls.version >= 771 and r.tls.verified == false
  and r.tls.subject == "CN=self-signed.test" and r.tls.issuer == r.tls.subject
  and r.tls.cipher_suite ~= "" and r.tls.not_before ~= "" and r.tls.not_after ~= "")`
			}
			runScannerHexLua(t, target, `
local r = sirius.call("tcp.exchange", {
  {"008082FF", 0}, {"", "FF82"}, {"", 1}, {"FF828000", -1}
}, {encoding = "hex"})
assert(#r.replies == 4 and r.data_hex == nil)
local expected = {"", "00ff82", "80", "82ff0080"}
for i, reply in ipairs(r.replies) do
  assert(reply.data_hex == expected[i] and reply.data == nil and reply.eof == (i == 4))
end
`+tlsCheck)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestScannerTCPHexValidationBeforeDial(t *testing.T) {
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	target := sdk.Target{Host: "127.0.0.1", Port: uint16(listener.Addr().(*net.TCPAddr).Port), Protocol: "tcp"}
	opts := map[string]any{"encoding": "hex"}
	maxPayload := strings.Repeat("80", maxTCPExchangeLen)
	outbound, declared := make([]any, 8), make([]any, 8)
	for i := range outbound {
		outbound[i] = []any{maxPayload, int64(0)}
		declared[i] = []any{"", int64(maxTCPExchangeLen)}
	}
	outbound[7] = []any{"", "ff"}

	cases := [][]any{
		{"00", nil, map[string]any{}},
		{"00", nil, map[string]any{"encoding": 1}},
		{"00", nil, map[string]any{"encoding": "HEX"}},
		{"00", nil, map[string]any{"encoding": "hex", "extra": true}},
		{"00", opts},
		{[]any{[]any{"00"}}, nil, opts},
		{"0", nil, opts},
		{"gg", nil, opts},
		{"0x00", nil, opts},
		{"00 0", nil, opts},
		{maxPayload + "ff", nil, opts},
		{"", int64(-2), opts},
		{"", int64(maxTCPExchangeLen + 1), opts},
		{"", float64(1), opts},
		{"", "", opts},
		{"", "x0", opts},
		{"", strings.Repeat("ff", 257), opts},
		{[]any{}, opts},
		{make([]any, 17), opts},
		{[]any{[]any{"00", int64(0)}, []any{"x0"}}, opts},
		{outbound, opts},
		{declared, opts},
	}
	for i, args := range cases {
		if got, err := TCPExchange(t.Context(), target, args); err == nil || got != nil {
			t.Fatalf("case %d accepted invalid args: got=%v err=%v", i, got, err)
		}
	}
	if err := listener.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := listener.AcceptTCP(); err == nil {
		conn.Close()
		t.Fatal("invalid TCP hex arguments dialed target")
	} else if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatal(err)
	}
}

func TestScannerTCPHexAtomicFailures(t *testing.T) {
	opts := map[string]any{"encoding": "hex"}
	maxFrame := strings.Repeat("\xff", maxTCPExchangeLen)
	budgetSteps := make([]any, 8)
	for i := 0; i < 7; i++ {
		budgetSteps[i] = []any{"80", int64(maxTCPExchangeLen)}
	}
	budgetSteps[7] = []any{"80"}

	for _, tc := range []struct {
		name  string
		args  []any
		serve func(net.Conn)
	}{
		{"short_exact", []any{"00", int64(2), opts}, func(c net.Conn) { _, _ = c.Write([]byte("\xff")) }},
		{"missing_delimiter", []any{"", "ff", opts}, func(c net.Conn) { _, _ = c.Write([]byte("ok")) }},
		{"EOF_overflow", []any{"", int64(-1), opts}, func(c net.Conn) { _, _ = c.Write([]byte(maxFrame + "\x00")) }},
		{"aggregate_overflow", []any{budgetSteps, opts}, func(c net.Conn) {
			for i := 0; i < 7; i++ {
				_, _ = io.ReadFull(c, make([]byte, 1))
				_, _ = c.Write([]byte(maxFrame))
			}
			_, _ = io.ReadFull(c, make([]byte, 1))
			_, _ = c.Write([]byte("\x00"))
		}},
		{"second_step", []any{[]any{[]any{"00", int64(1)}, []any{"01", int64(2)}}, opts}, func(c net.Conn) {
			_, _ = io.ReadFull(c, make([]byte, 1))
			_, _ = c.Write([]byte("\xff"))
			_, _ = io.ReadFull(c, make([]byte, 1))
			_, _ = c.Write([]byte("\x80"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			target, done := tcpHexTestServer(t, listener, func(c net.Conn) error {
				tc.serve(c)
				return nil
			})
			got, callErr := TCPExchange(t.Context(), target, tc.args)
			_ = <-done
			if callErr == nil || got != nil {
				t.Fatalf("got = %#v, err = %v, want atomic failure", got, callErr)
			}
		})
	}
}

func TestScannerUDPHexAndLegacyTextRegression(t *testing.T) {
	t.Run("udp_hex", func(t *testing.T) {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
		done := make(chan error, 1)
		go func() {
			buf := make([]byte, 64)
			for i, want := range []string{"\x80\xff", ""} {
				n, addr, readErr := pc.ReadFrom(buf)
				if readErr != nil {
					done <- readErr
					return
				}
				if string(buf[:n]) != want {
					done <- fmt.Errorf("datagram %d = %x, want %x", i, buf[:n], want)
					return
				}
				reply := []byte("\x00\xff")
				if i == 1 {
					reply = nil
				}
				if _, writeErr := pc.WriteTo(reply, addr); writeErr != nil {
					done <- writeErr
					return
				}
			}
			done <- nil
		}()

		addr := pc.LocalAddr().(*net.UDPAddr)
		target := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: uint16(addr.Port), Protocol: "udp"}
		runScannerHexLua(t, target, `
local r = sirius.call("udp.exchange", {"80FF", ""}, 16, {encoding = "hex"})
assert(#r == 2 and r.data_hex == nil)
assert(r[1].data_hex == "00ff" and r[1].data == nil)
assert(r[2].data_hex == "" and r[2].data == nil)
`)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})

	t.Run("legacy_text_truncation", func(t *testing.T) {
		oversized := strings.Repeat("a", maxTCPExchangeLen+10)
		for _, tc := range []struct {
			name     string
			selector any
		}{
			{"eof", int64(-1)},
			{"delimiter", "\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				target, done := tcpHexTestServer(t, listener, func(c net.Conn) error {
					_, writeErr := io.WriteString(c, oversized)
					return writeErr
				})
				got, err := TCPExchange(t.Context(), target, []any{"", tc.selector})
				_ = <-done
				if err != nil {
					t.Fatalf("legacy overflow err = %v", err)
				}
				m, _ := got.(map[string]any)
				if m["truncated"] != true || m["eof"] != false || len(m["data"].(string)) != maxTCPExchangeLen {
					t.Fatalf("unexpected legacy overflow result: %#v", m)
				}
			})
		}
	})
}
