package nse

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fixtureRepo creates a module repo with neutral placeholder scripts.
func fixtureRepo(t *testing.T, scripts ...string) string {
	t.Helper()
	base := t.TempDir()
	dir := ScriptsDir(base)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range scripts {
		body := "-- fixture script\nportrule = function() return false end\naction = function() end\n"
		if err := os.WriteFile(filepath.Join(dir, name+".nse"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return base
}

func writeDefaults(t *testing.T, base, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(base, DefaultsFile), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadDefaultNSEScripts(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string // empty: no defaults.json
		want []string
	}{
		{name: "missing file", want: nil},
		{name: "malformed json", body: `{"schema_version":1,"nse":`, want: nil},
		{name: "unknown schema", body: `{"schema_version":2,"nse":{"default_scripts":["fixture-one"]}}`, want: nil},
		{name: "no schema", body: `{"nse":{"default_scripts":["fixture-one"]}}`, want: nil},
		{name: "empty list", body: `{"schema_version":1,"nse":{"default_scripts":[]}}`, want: []string{}},
		{
			name: "validated existing names in file order",
			body: `{"schema_version":1,"nse":{"default_scripts":[
				"fixture-two.nse", "fixture-one", "fixture-two", "../fixture-one", "dir/fixture-one",
				"fixture-absent", "", " ", ".hidden", "vuln", "fixture-*"]}}`,
			want: []string{"fixture-two", "fixture-one"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := fixtureRepo(t, "fixture-one", "fixture-two")
			if tc.body != "" {
				writeDefaults(t, base, tc.body)
			}
			got := LoadDefaultNSEScripts(base)
			if len(got) != len(tc.want) || (len(got) > 0 && !slices.Equal(got, tc.want)) {
				t.Fatalf("LoadDefaultNSEScripts = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLoadDefaultNSEScriptsRereadsFile(t *testing.T) {
	base := fixtureRepo(t, "fixture-one", "fixture-two")
	writeDefaults(t, base, `{"schema_version":1,"nse":{"default_scripts":["fixture-one"]}}`)
	if got := LoadDefaultNSEScripts(base); !slices.Equal(got, []string{"fixture-one"}) {
		t.Fatalf("first read = %q", got)
	}
	writeDefaults(t, base, `{"schema_version":1,"nse":{"default_scripts":["fixture-one","fixture-two"]}}`)
	if got := LoadDefaultNSEScripts(base); !slices.Equal(got, []string{"fixture-one", "fixture-two"}) {
		t.Fatalf("repo update not picked up: %q", got)
	}
}

func TestCheckNmapScriptEntry(t *testing.T) {
	base := fixtureRepo(t, "fixture-one")
	for _, tc := range []struct {
		entry   string
		wantErr error
	}{
		{entry: "fixture-one"},
		{entry: "fixture-one.nse"},
		{entry: "+fixture-one"},
		{entry: "vuln"},
		{entry: "SAFE"},
		{entry: "default"},
		{entry: "broadcast"},
		{entry: "http-*"},
		{entry: "default and not intrusive"},
		{entry: "(vuln or auth)"},
		{entry: "fixture-absent", wantErr: ErrUnknownScript},
		{entry: "fixture-absent.nse", wantErr: ErrUnknownScript},
		{entry: "../fixture-one", wantErr: ErrInvalidScriptName},
		{entry: "dir/fixture-one", wantErr: ErrInvalidScriptName},
		{entry: "", wantErr: ErrInvalidScriptName},
	} {
		t.Run(tc.entry, func(t *testing.T) {
			verified, err := CheckNmapScriptEntry(base, tc.entry)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil || !verified {
				t.Fatalf("verified=%v err=%v, want kept and verified", verified, err)
			}
		})
	}
}

func TestCheckNmapScriptEntryWithoutScriptsDir(t *testing.T) {
	base := t.TempDir() // no scripts directory: names cannot be verified
	verified, err := CheckNmapScriptEntry(base, "fixture-one")
	if err != nil || verified {
		t.Fatalf("verified=%v err=%v, want kept unverified", verified, err)
	}
	if _, err := CheckNmapScriptEntry(base, "../x"); !errors.Is(err, ErrInvalidScriptName) {
		t.Fatalf("invalid name not rejected: %v", err)
	}
}

func TestWildcardScriptsAppendsDefaults(t *testing.T) {
	base := fixtureRepo(t, "fixture-one", "banner")
	writeDefaults(t, base, `{"schema_version":1,"nse":{"default_scripts":["banner","fixture-one"]}}`)

	got := WildcardScripts(base)
	curated := CuratedWildcardScripts()
	if !slices.Equal(got[:len(curated)], curated) {
		t.Fatalf("curated prefix changed: %q", got)
	}
	if !slices.Equal(got[len(curated):], []string{"fixture-one"}) {
		t.Fatalf("defaults not appended once: %q", got)
	}

	// Without defaults.json the expansion is the curated set.
	if got := WildcardScripts(fixtureRepo(t)); !slices.Equal(got, curated) {
		t.Fatalf("expansion without defaults = %q", got)
	}
}

func TestBuildNmapScriptFlagWildcardIncludesDefaults(t *testing.T) {
	base := fixtureRepo(t, "fixture-one")
	writeDefaults(t, base, `{"schema_version":1,"nse":{"default_scripts":["fixture-one"]}}`)
	previous := NSEBasePath
	NSEBasePath = base
	t.Cleanup(func() { NSEBasePath = previous })

	flag, err := NewScriptSelector(&Manifest{Scripts: map[string]Script{}}).BuildNmapScriptFlag("*")
	if err != nil {
		t.Fatal(err)
	}
	rules := strings.Split(flag, ",")
	if !slices.Contains(rules, "vulners") || rules[len(rules)-1] != "fixture-one" {
		t.Fatalf("wildcard flag = %q", flag)
	}
}

func TestAppendUniqueScripts(t *testing.T) {
	got := AppendUniqueScripts([]string{"fixture-one.nse", "vuln"}, "fixture-one", "fixture-two", "fixture-two.nse", "vuln")
	if !slices.Equal(got, []string{"fixture-one.nse", "vuln", "fixture-two"}) {
		t.Fatalf("AppendUniqueScripts = %q", got)
	}
}
