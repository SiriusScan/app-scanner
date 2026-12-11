package scribe

import (
	"bytes"
	"io"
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
		if _, err := tcpStep(nil, args); err == nil {
			t.Fatalf("invalid selector accepted: %v", args)
		}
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
