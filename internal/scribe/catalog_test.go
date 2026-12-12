package scribe

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const neutralModule = `return { api_version = 1, action = function(target, args) return { data = { ok = true } } end }`

func TestCatalogLoadsValidModules(t *testing.T) {
	repo := newFixtureRepo(t)
	repo.add("alpha", neutralModule, map[string]any{"enabled_by_default": true})
	repo.add("beta.check-2", neutralModule+"\n", nil)
	c := repo.catalog(nil)

	if got := moduleIDs(c); !slices.Equal(got, []string{"alpha", "beta.check-2"}) {
		t.Fatalf("modules = %v", got)
	}
	if got := c.Defaults(); !slices.Equal(got, []string{"alpha"}) {
		t.Fatalf("defaults = %v", got)
	}
	m, ok := c.Lookup("alpha")
	if !ok || string(m.Source) != neutralModule || m.Dialect != "sirius" || m.Title != "Fixture alpha" {
		t.Fatalf("lookup = %+v %v", m, ok)
	}
	if c.Version() != "1.0.0" {
		t.Fatalf("version = %q", c.Version())
	}
}

func TestCatalogEnforcesSHA256AndPathSecurity(t *testing.T) {
	repo := newFixtureRepo(t)
	repo.add("good", neutralModule, nil)

	// Fail closed on missing, malformed, mismatched, or tampered sha256.
	repo.add("badsha", neutralModule, map[string]any{"sha256": strings.Repeat("0", 64)})
	repo.add("missingsha", neutralModule, map[string]any{"sha256": ""})
	repo.add("shortsha", neutralModule, map[string]any{"sha256": "deadbeef"})
	repo.add("nonhexsha", neutralModule, map[string]any{"sha256": strings.Repeat("z", 64)})
	repo.add("tampered", neutralModule, nil)
	if err := os.WriteFile(filepath.Join(repo.base, "scribe", "tampered.lua"), []byte(neutralModule+"\n-- modified\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Non-integrity metadata mismatches still warn and load when SHA-256 matches.
	repo.add("mismatch", neutralModule, map[string]any{"id": "other"})
	repo.add("nse-dialect", neutralModule, map[string]any{"dialect": "nse"})
	repo.add("future-api", neutralModule, map[string]any{"min_api_version": 2})
	// Symlinked module file: follow with warning when SHA-256 matches.
	repo.add("linktarget", neutralModule, nil)
	if err := os.Symlink(filepath.Join(repo.base, "scribe", "linktarget.lua"), filepath.Join(repo.base, "scribe", "symlinked.lua")); err != nil {
		t.Fatal(err)
	}
	repo.add("symlinked-entry", neutralModule, map[string]any{"path": "scribe/symlinked.lua"})
	delete(repo.entries, "linktarget")

	// Traversal, missing files, bad IDs, and oversize files are skipped individually.
	outside := filepath.Join(repo.base, "outside.lua")
	if err := os.WriteFile(outside, []byte(neutralModule), 0o644); err != nil {
		t.Fatal(err)
	}
	repo.add("traversal", neutralModule, map[string]any{"path": "scribe/../outside.lua"})
	repo.add("parent", neutralModule, map[string]any{"path": "../outside.lua"})
	repo.add("absolute", neutralModule, map[string]any{"path": outside})
	repo.add("wrongdir", neutralModule, map[string]any{"path": "outside.lua"})
	repo.add("Bad_ID", neutralModule, nil)
	big := neutralModule + "\n--" + strings.Repeat("x", MaxModuleBytes)
	repo.add("oversize", big, nil)
	repo.add("missing", neutralModule, map[string]any{"path": "scribe/nope.lua"})

	c := repo.catalog(nil)
	want := []string{"future-api", "good", "mismatch", "nse-dialect", "symlinked-entry"}
	if got := moduleIDs(c); !slices.Equal(got, want) {
		t.Fatalf("modules = %v, want %v", got, want)
	}
	for _, rejected := range []string{"badsha", "missingsha", "shortsha", "nonhexsha", "tampered"} {
		if _, ok := c.Lookup(rejected); ok {
			t.Fatalf("module %q with invalid or mismatched sha256 must not load", rejected)
		}
	}
}

func TestCatalogDefaultDialectIsSirius(t *testing.T) {
	repo := newFixtureRepo(t)
	entry := repo.add("nodialect", neutralModule, nil)
	delete(entry, "dialect")
	c := repo.catalog(nil)
	if m, ok := c.Lookup("nodialect"); !ok || m.Dialect != "sirius" {
		t.Fatalf("lookup = %+v %v", m, ok)
	}
}

func TestCatalogUnknownSchemaMissingOrCorruptManifestLoadsNoModules(t *testing.T) {
	repo := newFixtureRepo(t)
	repo.add("alpha", neutralModule, nil)
	repo.schema = 2
	if got := moduleIDs(repo.catalog(nil)); len(got) != 0 {
		t.Fatalf("unknown schema must fail closed and load no modules, got %v", got)
	}

	empty := NewCatalog(t.TempDir(), nil)
	if err := empty.Refresh(context.Background()); err != nil || len(empty.Modules()) != 0 {
		t.Fatalf("missing directory: err=%v modules=%v", err, empty.Modules())
	}

	noManifest := newFixtureRepo(t)
	if err := os.WriteFile(filepath.Join(noManifest.base, ModuleDir, "direct.lua"), []byte(neutralModule), 0o644); err != nil {
		t.Fatal(err)
	}
	c := NewCatalog(noManifest.base, nil)
	if err := c.Refresh(context.Background()); err != nil || len(c.Modules()) != 0 {
		t.Fatalf("missing manifest must not load unmanifested lua files: err=%v modules=%v", err, moduleIDs(c))
	}

	corrupt := newFixtureRepo(t)
	if err := os.WriteFile(filepath.Join(corrupt.base, ModuleDir, ManifestFile), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(corrupt.base, ModuleDir, "rescued.lua"), []byte(neutralModule), 0o644); err != nil {
		t.Fatal(err)
	}
	c = NewCatalog(corrupt.base, nil)
	if err := c.Refresh(context.Background()); err != nil || len(c.Modules()) != 0 {
		t.Fatalf("corrupt manifest must fail closed and not load unmanifested lua files: err=%v modules=%v", err, moduleIDs(c))
	}
}

func TestCatalogPublishesAndPrunesValKeyKeys(t *testing.T) {
	repo := newFixtureRepo(t)
	gitDir := filepath.Join(repo.base, ".git", "refs", "heads")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	commit := strings.Repeat("ab", 20)
	if err := os.WriteFile(filepath.Join(repo.base, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "main"), []byte(commit+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	repo.add("alpha", neutralModule, map[string]any{"target_hints": map[string]any{"ports": []int{80}}})
	repo.add("beta", neutralModule, nil)
	kv := newMemKV()
	kv.values[ValKeyModulePrefix+"gone"] = "{}"
	c := repo.catalog(kv)

	if c.Commit() != commit {
		t.Fatalf("commit = %q", c.Commit())
	}
	raw, ok := kv.get(ValKeyManifestKey)
	if !ok {
		t.Fatal("manifest key not published")
	}
	var manifest struct {
		Name, Version, Commit string
		SyncedAt              string `json:"synced_at"`
		Modules               map[string]map[string]any
	}
	if err := json.Unmarshal([]byte(raw), &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Name != "sirius-scribe" || manifest.Version != "1.0.0" || manifest.Commit != commit || manifest.SyncedAt == "" || len(manifest.Modules) != 2 {
		t.Fatalf("manifest = %+v", manifest)
	}
	if hints, isMap := manifest.Modules["alpha"]["target_hints"].(map[string]any); !isMap || hints["ports"] == nil {
		t.Fatalf("manifest entry not republished verbatim: %v", manifest.Modules["alpha"])
	}
	raw, ok = kv.get(ValKeyModulePrefix + "alpha")
	if !ok {
		t.Fatal("module key not published")
	}
	var module struct {
		ID        string
		Content   string
		Metadata  map[string]any
		UpdatedAt int64 `json:"updatedAt"`
	}
	if err := json.Unmarshal([]byte(raw), &module); err != nil {
		t.Fatal(err)
	}
	if module.ID != "alpha" || module.Content != neutralModule || module.Metadata["sha256"] == nil || module.UpdatedAt == 0 {
		t.Fatalf("module = %+v", module)
	}
	if _, stale := kv.get(ValKeyModulePrefix + "gone"); stale {
		t.Fatal("stale module key was not removed")
	}

	// Unchanged repo: Refresh is a no-op, ForceRefresh republishes synced_at.
	sets := kv.sets
	if err := c.Refresh(context.Background()); err != nil || kv.sets != sets {
		t.Fatalf("unchanged refresh wrote again: err=%v sets %d -> %d", err, sets, kv.sets)
	}
	if err := c.ForceRefresh(context.Background()); err != nil || kv.sets == sets {
		t.Fatalf("force refresh did not republish: err=%v sets %d -> %d", err, sets, kv.sets)
	}

	// Removing a module republishes and prunes its key.
	delete(repo.entries, "beta")
	repo.writeManifest()
	if err := os.Remove(filepath.Join(repo.base, "scribe", "beta.lua")); err != nil {
		t.Fatal(err)
	}
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, present := kv.get(ValKeyModulePrefix + "beta"); present {
		t.Fatal("removed module key still published")
	}
	if got := moduleIDs(c); !slices.Equal(got, []string{"alpha"}) {
		t.Fatalf("modules after removal = %v", got)
	}
}
