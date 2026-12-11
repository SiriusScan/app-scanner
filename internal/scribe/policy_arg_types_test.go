package scribe

import (
	"encoding/json"
	"reflect"
	"testing"
)

// Values that satisfy at least one known declaration type. A type admission
// can decode accepts at least one of them; an unknown type accepts none.
var policyArgSamples = []string{
	`true`, `1`, `"a"`, `"/a"`, `"example.test"`, `"SID"`,
	`"20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"`,
}

func TestAdmitsPolicyArgFollowsValidation(t *testing.T) {
	types := []string{"boolean", "integer", "identifier", "enum", "host", "path",
		"cookie-name", "dns-name", "dnssec-ds", "regex", "object", "", "Boolean"}
	low, high := int64(0), int64(10)
	for _, typ := range types {
		module := Module{ManifestEntry: ManifestEntry{ID: "fixture", PolicyArgs: map[string]PolicyArgRule{
			"setting": {Type: typ, Values: []string{"a"}, Min: &low, Max: &high},
		}}}
		accepted := false
		for _, sample := range policyArgSamples {
			if _, err := module.ValidatePolicyArgs(map[string]json.RawMessage{"setting": json.RawMessage(sample)}); err == nil {
				accepted = true
			}
		}
		if got := module.AdmitsPolicyArg("setting"); got != accepted {
			t.Errorf("type %q: AdmitsPolicyArg = %v, validation accepted a sample = %v", typ, got, accepted)
		}
	}
	module := Module{ManifestEntry: ManifestEntry{ID: "fixture", PolicyArgs: map[string]PolicyArgRule{
		"Bad-Name": {Type: "boolean"},
	}}}
	if module.AdmitsPolicyArg("Bad-Name") || module.AdmitsPolicyArg("undeclared") {
		t.Fatal("admitted an argument validation refuses by name")
	}
}

func TestPublishedManifestListsAdmittedPolicyArgs(t *testing.T) {
	repo := newFixtureRepo(t)
	repo.add("alpha", neutralModule, map[string]any{"policy_args": map[string]any{
		"enabled": map[string]any{"type": "boolean"},
		"limit":   map[string]any{"type": "integer", "min": 1, "max": 5},
		"pattern": map[string]any{"type": "regex"},
	}})
	repo.add("beta", neutralModule, nil)
	tampered := repo.add("gamma", neutralModule, map[string]any{"policy_args": map[string]any{
		"enabled": map[string]any{"type": "boolean"},
	}})
	tampered["sha256"] = "00" + tampered["sha256"].(string)[2:]
	kv := newMemKV()
	repo.catalog(kv)

	raw, ok := kv.get(ValKeyManifestKey)
	if !ok {
		t.Fatal("manifest key not published")
	}
	var manifest struct {
		Modules  map[string]map[string]any
		Admitted map[string][]string `json:"admitted_policy_args"`
	}
	if err := json.Unmarshal([]byte(raw), &manifest); err != nil {
		t.Fatal(err)
	}
	// The undeclared type stays in the republished entry but is not admitted.
	// The module whose digest did not verify has no admitted arguments.
	if !reflect.DeepEqual(manifest.Admitted, map[string][]string{"alpha": {"enabled", "limit"}}) {
		t.Fatalf("admitted_policy_args = %v", manifest.Admitted)
	}
	if _, kept := manifest.Modules["alpha"]["policy_args"].(map[string]any)["pattern"]; !kept {
		t.Fatal("manifest entry not republished verbatim")
	}

	empty := newFixtureRepo(t)
	empty.add("beta", neutralModule, nil)
	kv = newMemKV()
	empty.catalog(kv)
	raw, _ = kv.get(ValKeyManifestKey)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		t.Fatal(err)
	}
	if string(fields["admitted_policy_args"]) != "{}" {
		t.Fatalf("admitted_policy_args must be present even when empty: %s", fields["admitted_policy_args"])
	}
}
