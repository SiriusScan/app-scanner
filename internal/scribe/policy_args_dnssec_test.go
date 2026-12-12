package scribe

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDNSNameAndDNSSECDSPolicyArguments(t *testing.T) {
	module := Module{ManifestEntry: ManifestEntry{
		ID: "dns-policy",
		PolicyArgs: map[string]PolicyArgRule{
			"zone_name":       {Type: "dns-name"},
			"trust_anchor_ds": {Type: "dnssec-ds"},
		},
	}}

	for _, tc := range []struct {
		value string
		valid bool
	}{
		{"example.test", true},
		{"www.Example.TEST", true},
		{"_443._tcp.example.test", true},
		{"127.0.0.1", false},
		{"::1", false},
		{"example.test.", false},
		{".example.test", false},
		{"-bad.example.test", false},
		{"example.123", false},
		{"bad host.test", false},
		{"", false},
	} {
		raw, err := json.Marshal(tc.value)
		if err != nil {
			t.Fatal(err)
		}
		args, err := module.ValidatePolicyArgs(map[string]json.RawMessage{"zone_name": raw})
		if tc.valid && (err != nil || args["zone_name"] != tc.value) {
			t.Errorf("dns-name %q rejected: args=%v err=%v", tc.value, args, err)
		}
		if !tc.valid && err == nil {
			t.Errorf("dns-name %q unexpectedly accepted", tc.value)
		}
	}

	sha256Hex := strings.Repeat("a1", 32)
	sha384Hex := strings.Repeat("b2", 48)
	for _, tc := range []struct {
		value string
		valid bool
	}{
		{"12345 13 2 " + sha256Hex, true},
		{"0 15 4 " + strings.ToUpper(sha384Hex), true},
		{"65535 8 2 " + sha256Hex, true},
		{"65536 13 2 " + sha256Hex, false},                // key_tag > 65535
		{"01234 13 2 " + sha256Hex, false},                // leading zero
		{"12345 0 2 " + sha256Hex, false},                 // alg 0
		{"12345 255 2 " + sha256Hex, false},               // alg 255
		{"12345 13 1 " + strings.Repeat("a1", 20), false}, // SHA-1 unsupported
		{"12345 13 2 " + sha384Hex, false},                // wrong length for SHA-256
		{"12345 13 4 " + sha256Hex, false},                // wrong length for SHA-384
		{"12345 13 2 " + strings.Repeat("zz", 32), false}, // non-hex
		{" 12345 13 2 " + sha256Hex, false},               // leading space
		{"12345  13 2 " + sha256Hex, false},               // double space
		{"12345 13 2 " + sha256Hex + " extra", false},     // extra token
		{"", false},
	} {
		raw, err := json.Marshal(tc.value)
		if err != nil {
			t.Fatal(err)
		}
		args, err := module.ValidatePolicyArgs(map[string]json.RawMessage{"trust_anchor_ds": raw})
		if tc.valid && (err != nil || args["trust_anchor_ds"] != tc.value) {
			t.Errorf("dnssec-ds %q rejected: args=%v err=%v", tc.value, args, err)
		}
		if !tc.valid && err == nil {
			t.Errorf("dnssec-ds %q unexpectedly accepted", tc.value)
		}
	}
}
