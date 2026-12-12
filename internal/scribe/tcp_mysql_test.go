package scribe

import (
	"bytes"
	"context"
	"io"
	"net"
	"reflect"
	"testing"
	"testing/iotest"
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
