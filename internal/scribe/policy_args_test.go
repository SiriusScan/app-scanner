package scribe

import (
	"encoding/json"
	"testing"
)

func TestCookieNamePolicyArgument(t *testing.T) {
	module := Module{ManifestEntry: ManifestEntry{
		ID: "cookie-fixture",
		PolicyArgs: map[string]PolicyArgRule{
			"name": {Type: "cookie-name"},
		},
	}}
	for _, tc := range []struct {
		value string
		valid bool
	}{
		{"__Host-session", true},
		{"_session", true},
		{"app!session", true},
		{"session=secret", false},
		{"session;Secure", false},
		{"session name", false},
		{"session\r\n", false},
		{"", false},
	} {
		raw, err := json.Marshal(tc.value)
		if err != nil {
			t.Fatal(err)
		}
		args, err := module.ValidatePolicyArgs(map[string]json.RawMessage{"name": raw})
		if tc.valid && (err != nil || args["name"] != tc.value) {
			t.Errorf("value %q was not preserved: %v, %v", tc.value, args, err)
		}
		if !tc.valid && err == nil {
			t.Errorf("value %q accepted", tc.value)
		}
	}
}
