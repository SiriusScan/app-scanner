package scribe

import (
	"bytes"
	"context"
	"io"
	"net"
	"reflect"
	"testing"
	"testing/iotest"
	"time"

	sdk "github.com/SiriusScan/scribe"
)

func TestReadMySQLPacket(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire []byte
		want string
	}{
		{name: "binary packet with subsequent frame", wire: []byte{2, 0, 0, 0, 0x80, 0xff, 0x01}, want: "0200000080ff"},
		{name: "partial header", wire: []byte{2, 0}},
		{name: "partial payload", wire: []byte{2, 0, 0, 0, 0x80}},
		{name: "empty packet", wire: []byte{0, 0, 0, 0}},
		{name: "oversize packet", wire: []byte{1, 4, 0, 0}},
		{name: "nonzero high length byte", wire: []byte{1, 0, 1, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream := bytes.NewReader(tc.wire)
			result, err := readMySQLPacket(iotest.OneByteReader(stream))
			if tc.want == "" {
				if err == nil || result != nil {
					t.Fatalf("got result %v, error %v", result, err)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(result, map[string]any{"packet_hex": tc.want}) {
				t.Fatalf("got result %v, error %v", result, err)
			}
			if trailing, err := io.ReadAll(stream); err != nil || !bytes.Equal(trailing, []byte{1}) {
				t.Fatalf("next frame bytes %x, error %v", trailing, err)
			}
		})
	}
}

func TestTCPMySQLFrameSelectorValidation(t *testing.T) {
	for _, args := range [][]any{
		{"payload", map[string]any{"frame": "mysql_packet"}},
		{"", map[string]any{"frame": "mysql_packet", "extra": true}},
		{"", map[string]any{"frame": []any{"mysql_packet"}}},
	} {
		if _, err := parseTCPStep(args, false, maxTCPBinaryBytes); err == nil {
			t.Fatalf("step accepted invalid selector: %v", args)
		}
		if _, _, _, err := parseTCPPlan(args); err == nil {
			t.Fatalf("plan accepted invalid selector: %v", args)
		}
	}
	frame := map[string]any{"frame": "mysql_packet"}
	hex := map[string]any{"encoding": "hex"}
	for _, args := range [][]any{
		{"", frame, hex},
		{[]any{[]any{"", frame}}, hex},
	} {
		if _, _, _, err := parseTCPPlan(args); err == nil {
			t.Fatalf("plan accepted MySQL framing with hex encoding: %v", args)
		}
	}
}

func TestTCPExchangeMySQLPacket(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target, done := tcpHexTestServer(t, listener, func(conn net.Conn) error {
		_, err := conn.Write([]byte{2, 0, 0, 0, 0x80, 0xff, 1, 0, 0, 1, 0x42})
		return err
	})
	result, err := TCPExchange(context.Background(), target, []any{"", map[string]any{"frame": "mysql_packet"}})
	if err != nil || !reflect.DeepEqual(result, map[string]any{"packet_hex": "0200000080ff"}) {
		t.Fatalf("got result %v, error %v", result, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestMySQLGreetingValidation(t *testing.T) {
	for _, tc := range []struct {
		name       string
		authLength byte
		sequence   byte
		protocol   byte
		short      bool
		want       bool
	}{
		{"Oracle challenge terminator", 21, 0, 10, false, true},
		{"MariaDB challenge without terminator", 20, 0, 10, false, true},
		{"not initial packet", 21, 1, 10, false, false},
		{"server error packet", 21, 0, 255, false, false},
		{"short plugin field", 21, 0, 10, true, false},
		{"invalid challenge length", 19, 0, 10, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := append([]byte{tc.protocol}, []byte("5.5.5-10.5.29-MariaDB\x00")...)
			fixed := make([]byte, 31)
			fixed[14] = 0x82
			fixed[18] = 0x08
			fixed[20] = tc.authLength
			payload = append(payload, fixed...)
			payload = append(payload, bytes.Repeat([]byte{'x'}, int(tc.authLength)-8)...)
			if tc.authLength >= 21 {
				payload[len(payload)-1] = 0
			}
			payload = append(payload, []byte("mysql_native_password\x00")...)
			if tc.short {
				payload = payload[:len(payload)-1]
			}
			version, err := mysqlGreetingVersion(tc.sequence, payload)
			if (err == nil) != tc.want || (tc.want && version != "5.5.5-10.5.29-MariaDB") {
				t.Fatalf("version=%q err=%v", version, err)
			}
		})
	}
}

func TestTCPExchangeMySQLGreetingValidationBeforeDial(t *testing.T) {
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	frame := map[string]any{"frame": "mysql_greeting"}
	for _, tc := range []struct {
		name string
		tls  bool
		args []any
		want string
	}{
		{"TLS", true, []any{"", frame}, "MySQL greeting requires a standalone plaintext read"},
		{"sequence", false, []any{[]any{[]any{"", frame}, []any{"", int64(0)}}}, "MySQL greeting requires a standalone plaintext read"},
		{"hex", false, []any{"", frame, map[string]any{"encoding": "hex"}}, "invalid TCP frame selector or nonempty payload"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: uint16(listener.Addr().(*net.TCPAddr).Port), Protocol: "tcp", TLS: tc.tls, State: "open"}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			result, err := TCPExchange(ctx, target, tc.args)
			if result != nil || err == nil || err.Error() != tc.want {
				t.Fatalf("got result %v, error %v; want %q", result, err, tc.want)
			}
		})
	}
	if err := listener.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := listener.Accept(); err == nil {
		conn.Close()
		t.Fatal("invalid greeting exchange dialed the listener")
	} else if e, ok := err.(net.Error); !ok || !e.Timeout() {
		t.Fatal(err)
	}
}

func TestTCPExchangeMySQLGreeting(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	const version = "8.0.42"
	target, done := tcpHexTestServer(t, listener, func(conn net.Conn) error {
		payload := append([]byte{10}, version+"\x00"...)
		fixed := make([]byte, 31)
		fixed[14] = 0x02 // Protocol 4.1 capability; no optional fields.
		payload = append(payload, fixed...)
		_, err := conn.Write(append([]byte{byte(len(payload)), 0, 0, 0}, payload...))
		return err
	})
	result, err := TCPExchange(context.Background(), target, []any{"", map[string]any{"frame": "mysql_greeting"}})
	facts, _ := result.(map[string]any)
	if err != nil || len(facts) != 2 || facts["server_version"] != version {
		t.Fatalf("got result %v, error %v", result, err)
	}
	observed, _ := facts["observed_at"].(string)
	if ts, err := time.Parse(time.RFC3339, observed); err != nil || ts.Location() != time.UTC {
		t.Fatalf("observed_at = %q, want RFC3339 UTC", observed)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
