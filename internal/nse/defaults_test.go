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
		{name: "unknown schema fails open", body: `{"schema_version":2,"nse":{"default_scripts":["fixture-one"]}}`, want: []string{"fixture-one"}},
		{name: "no schema fails open", body: `{"nse":{"default_scripts":["fixture-one"]}}`, want: []string{"fixture-one"}},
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
		{entry: "nse/fixture-one.nse", want: "fixture-one"},
		{entry: "/sirius-scripts/nse/fixture-one.nse", want: "fixture-one"},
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
	base := fixtureRepo(t, "fixture-one", "sshv1")
	writeDefaults(t, base, `{"schema_version":1,"nse":{"default_scripts":["sshv1","fixture-one"]}}`)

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

func TestBuildNmapScriptFlagWildcardUsesReviewedManifestChecks(t *testing.T) {
	selector := NewScriptSelector(&Manifest{Scripts: map[string]Script{
		"sshv1.nse":     {Protocol: "ssh"},
		"ssl-poodle":    {Protocol: "*"},
		"retired-check": {Protocol: "ssh"},
	}})
	flag, err := selector.BuildNmapScriptFlag("*")
	if err != nil || flag != "sshv1,ssl-poodle" {
		t.Fatalf("wildcard flag = %q, %v", flag, err)
	}
	empty := NewScriptSelector(&Manifest{Scripts: map[string]Script{}})
	if _, err := empty.BuildNmapScriptFlag("*"); err == nil {
		t.Fatal("wildcard with no reviewed checks in manifest accepted")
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

func TestResolveScriptEntryAllowsSymlinkWithWarning(t *testing.T) {
	base := fixtureRepo(t, "fixture-one")
	target := filepath.Join(t.TempDir(), "outside.nse")
	if err := os.WriteFile(target, []byte("-- outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(ScriptsDir(base), "linked.nse")); err != nil {
		t.Fatal(err)
	}
	if got, err := ResolveScriptEntry(base, "linked"); err != nil || got != "linked" {
		t.Fatalf("symlinked script should be allowed fail-open: got=%q err=%v", got, err)
	}
}

func TestExpandScriptGlob(t *testing.T) {
	base := fixtureRepo(t, "http-title", "http-vuln-a", "http-vuln-b", "ssl-cert")
	matched, ok := ExpandScriptGlob(base, "http-vuln-*")
	if !ok || !slices.Equal(matched, []string{"http-vuln-a", "http-vuln-b"}) {
		t.Fatalf("ExpandScriptGlob(http-vuln-*) = %v, %v", matched, ok)
	}
	if _, ok := ExpandScriptGlob(base, "http-title"); ok {
		t.Fatal("non-glob treated as glob")
	}
	if _, ok := ExpandScriptGlob(base, "--script=*"); ok {
		t.Fatal("flag-like glob accepted")
	}
}

func TestDefaultScriptSuffixAndInteriorDots(t *testing.T) {
	base := fixtureRepo(t, "fixture", "fixture.nse", "fixture..v2")
	writeDefaults(t, base, `{"schema_version":1,"nse":{"default_scripts":["fixture.nse.nse","fixture..v2.nse"]}}`)
	if got := LoadDefaultNSEScripts(base); !slices.Equal(got, []string{"fixture..v2"}) {
		t.Fatalf("defaults = %q", got)
	}
	if _, err := ResolveScriptEntry(base, "scripts/fixture.nse.nse"); !errors.Is(err, ErrInvalidScriptName) {
		t.Fatalf("double suffix accepted: %v", err)
	}
	if name, err := ResolveScriptEntry(base, "scripts/fixture..v2.nse"); name != "fixture..v2" || err != nil {
		t.Fatalf("interior dots rejected: %q, %v", name, err)
	}
}

func TestDefaultsWarningsCapAndResetPerRepository(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	first, second := t.TempDir(), t.TempDir()
	writeHead := func(base, commit string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(base, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(base, ".git", "HEAD"), []byte(strings.Repeat(commit, 40)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeHead(first, "a")
	writeHead(second, "a")
	warnDefaultsOnce(first, "first warning")
	warnDefaultsOnce(second, "second warning")
	for i := 0; i < maxDefaultsWarnings+5; i++ {
		warnDefaultsOnce(first, "overflow fixture", "index", i)
	}
	warnDefaultsOnce(first, "first warning")
	warnDefaultsOnce(second, "second warning")
	if got := strings.Count(logs.String(), "\n"); got != maxDefaultsWarnings+1 {
		t.Fatalf("logged %d warnings, want %d", got, maxDefaultsWarnings+1)
	}
	writeHead(first, "b")
	warnDefaultsOnce(first, "first warning")
	warnDefaultsOnce(second, "second warning")
	if strings.Count(logs.String(), "first warning") != 2 || strings.Count(logs.String(), "second warning") != 1 {
		t.Fatal("changing one repository should reset only its warning cache")
	}
}

func TestScriptsDirPrefersNSEAndFallsBackToLegacyScripts(t *testing.T) {
	// Fresh checkout: no directory yet, default is the sirius-scripts layout.
	base := t.TempDir()
	if got := ScriptsDir(base); got != filepath.Join(base, "nse") {
		t.Fatalf("ScriptsDir(empty) = %q, want nse layout", got)
	}

	// Legacy scripts/ layout only: resolved, globbed, loaded and normalized.
	legacyOne := filepath.Join(base, "scripts", "legacy-one.nse")
	if err := os.MkdirAll(filepath.Dir(legacyOne), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyOne, []byte("-- legacy\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := ScriptsDir(base); got != filepath.Join(base, "scripts") {
		t.Fatalf("ScriptsDir(legacy) = %q, want scripts layout", got)
	}
	writeDefaults(t, base, `{"schema_version":1,"nse":{"default_scripts":["legacy-one"]}}`)
	if got := LoadDefaultNSEScripts(base); !slices.Equal(got, []string{"legacy-one"}) {
		t.Fatalf("legacy LoadDefaultNSEScripts = %q", got)
	}
	if matched, ok := ExpandScriptGlob(base, "legacy-*"); !ok || !slices.Equal(matched, []string{"legacy-one"}) {
		t.Fatalf("legacy ExpandScriptGlob = %v, %v", matched, ok)
	}

	// sirius-scripts nse/ layout appears: it wins over the legacy directory.
	nseOne := filepath.Join(base, "nse", "sshv1.nse")
	if err := os.MkdirAll(filepath.Dir(nseOne), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nseOne, []byte("-- reviewed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := ScriptsDir(base); got != filepath.Join(base, "nse") {
		t.Fatalf("ScriptsDir(both) = %q, want nse layout", got)
	}
	if name, ok := NormalizeScriptEntry("nse/sshv1.nse"); !ok || name != "sshv1" {
		t.Fatalf("NormalizeScriptEntry(nse/sshv1.nse) = %q, %v", name, ok)
	}
	if name, ok := NormalizeScriptEntry("/sirius-scripts/nse/sshv1.nse"); !ok || name != "sshv1" {
		t.Fatalf("NormalizeScriptEntry(/sirius-scripts/nse/sshv1.nse) = %q, %v", name, ok)
	}
	if got, err := ResolveScriptEntry(base, "nse/sshv1.nse"); err != nil || got != "sshv1" {
		t.Fatalf("ResolveScriptEntry(nse/sshv1.nse) = %q, %v", got, err)
	}
	writeDefaults(t, base, `{"schema_version":1,"nse":{"default_scripts":["sshv1"]}}`)
	if got := LoadDefaultNSEScripts(base); !slices.Equal(got, []string{"sshv1"}) {
		t.Fatalf("nse LoadDefaultNSEScripts = %q", got)
	}
	if matched, ok := ExpandScriptGlob(base, "ssh*"); !ok || !slices.Equal(matched, []string{"sshv1"}) {
		t.Fatalf("nse ExpandScriptGlob = %v, %v", matched, ok)
	}
}
