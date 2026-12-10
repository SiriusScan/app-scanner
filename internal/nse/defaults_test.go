package nse

import (
	"bytes"
	"errors"
	"log/slog"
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

func TestResolveScriptEntryAcceptsOnlyExistingBareNames(t *testing.T) {
	base := fixtureRepo(t, "fixture-one", "fixture+two")
	for _, tc := range []struct {
		entry   string
		want    string
		wantErr error
	}{
		{entry: "fixture-one", want: "fixture-one"},
		{entry: " fixture-one.nse ", want: "fixture-one"},
		{entry: "scripts/fixture-one.nse", want: "fixture-one"},
		{entry: "/sirius-nse/scripts/fixture-one.nse", want: "fixture-one"},
		{entry: "fixture+two", want: "fixture+two"},
		{entry: "fixture-absent", wantErr: ErrUnknownScript},
		// nmap categories, wildcards and expressions are never passed through.
		{entry: "vuln", wantErr: ErrUnknownScript},
		{entry: "default", wantErr: ErrUnknownScript},
		{entry: "http-*", wantErr: ErrInvalidScriptName},
		{entry: "a,b", wantErr: ErrInvalidScriptName},
		{entry: "fixture-one,fixture+two", wantErr: ErrInvalidScriptName},
		{entry: "default and safe", wantErr: ErrInvalidScriptName},
		{entry: "(vuln or auth)", wantErr: ErrInvalidScriptName},
		{entry: "not intrusive", wantErr: ErrInvalidScriptName},
		{entry: "--script-args=x", wantErr: ErrInvalidScriptName},
		{entry: "-oN", wantErr: ErrInvalidScriptName},
		{entry: "+fixture-one", wantErr: ErrInvalidScriptName},
		{entry: "../x", wantErr: ErrInvalidScriptName},
		{entry: "../fixture-one", wantErr: ErrInvalidScriptName},
		{entry: "scripts/../fixture-one", wantErr: ErrInvalidScriptName},
		{entry: "dir/fixture-one", wantErr: ErrInvalidScriptName},
		{entry: `scripts\fixture-one`, wantErr: ErrInvalidScriptName},
		{entry: "fixture one", wantErr: ErrInvalidScriptName},
		{entry: strings.Repeat("a", 129), wantErr: ErrInvalidScriptName},
		{entry: "", wantErr: ErrInvalidScriptName},
	} {
		t.Run(tc.entry, func(t *testing.T) {
			got, err := ResolveScriptEntry(base, tc.entry)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ResolveScriptEntry(%q) = %q, %v; want %v", tc.entry, got, err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("ResolveScriptEntry(%q) = %q, %v; want %q", tc.entry, got, err, tc.want)
			}
		})
	}
	// The longest accepted name is 128 characters.
	if _, ok := NormalizeScriptEntry(strings.Repeat("a", 128)); !ok {
		t.Fatal("128-character name rejected")
	}
}

func TestResolveScriptEntryWithoutScriptsDirDropsEverything(t *testing.T) {
	base := t.TempDir() // no scripts directory: nothing can be verified
	if _, err := ResolveScriptEntry(base, "fixture-one"); !errors.Is(err, ErrUnknownScript) {
		t.Fatalf("unverifiable name kept: %v", err)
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

func TestMissingDefaultsWarnedOncePerCommit(t *testing.T) {
	var buf bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	base := fixtureRepo(t, "fixture-one")
	gitDir := filepath.Join(base, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte(strings.Repeat("a", 40)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = LoadDefaultNSEScripts(base)
	_ = LoadDefaultNSEScripts(base)
	if count := strings.Count(buf.String(), "no module defaults file"); count != 1 {
		t.Fatalf("expected 1 warning for same commit, got %d:\n%s", count, buf.String())
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte(strings.Repeat("b", 40)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = LoadDefaultNSEScripts(base)
	if count := strings.Count(buf.String(), "no module defaults file"); count != 2 {
		t.Fatalf("expected second warning after commit change, got %d:\n%s", count, buf.String())
	}
}

func TestResolveScriptEntryRejectsSymlink(t *testing.T) {
	base := fixtureRepo(t, "fixture-one")
	target := filepath.Join(t.TempDir(), "outside.nse")
	if err := os.WriteFile(target, []byte("-- outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(ScriptsDir(base), "linked.nse")); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveScriptEntry(base, "linked"); !errors.Is(err, ErrUnknownScript) {
		t.Fatalf("symlinked script accepted: %v", err)
	}
}
