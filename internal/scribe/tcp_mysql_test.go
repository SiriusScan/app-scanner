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
