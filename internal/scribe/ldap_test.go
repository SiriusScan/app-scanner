package scribe

import (
	"bytes"
	"reflect"
	"testing"
)

func TestReadLDAPMechanisms(t *testing.T) {
	const done = "\x30\x0c\x02\x01\x01\x65\x07\x0a\x01\x00\x04\x00\x04\x00"
	const entry = "\x30\x38\x02\x01\x01\x64\x33\x04\x00\x30\x2f\x30\x2d" +
		"\x04\x17SUPPORTEDsaslMECHANISMS\x31\x12\x04\x05PLAIN\x04\x09SCRAM-SHA"
	for _, tc := range []struct {
		name, wire string
		want       []any
	}{
		{"complete", entry + done, []any{"PLAIN", "SCRAM-SHA"}},
		{"long form envelope", "\x30\x81\x38" + entry[2:] + done, []any{"PLAIN", "SCRAM-SHA"}},
		{"no successful completion", entry, nil},
		{"no entry", done, nil},
		{"invalid mechanism", entry[:len(entry)-1] + "a" + done, nil},
		{"ambiguous attribute length", entry[:10] + "\x80" + entry[11:] + done, nil},
		{"oversized envelope", "\x30\x82\x10\x00", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := readLDAPMechanisms(bytes.NewBufferString(tc.wire))
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("mechanisms = %#v, want %#v", got, tc.want)
			}
		})
	}
}
