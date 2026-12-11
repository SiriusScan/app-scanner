package nse

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/SiriusScan/go-api/sirius/store"
	"github.com/SiriusScan/go-api/sirius/store/templates"
)

func catalogFixture(t *testing.T, repos map[string]map[string]string) (*SyncManager, *mockKVStore, string) {
	t.Helper()
	dir := t.TempDir()
	list := RepositoryList{Repositories: []Repository{}}
	for name, scripts := range repos {
		writeRepoFixture(t, dir, name, scripts)
		list.Repositories = append(list.Repositories, Repository{Name: name})
	}
	kv := newMockKVStore()
	data, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	kv.SetValue(context.Background(), ValKeyRepoManifestKey, string(data))
	return NewSyncManager(NewRepoManager(filepath.Join(dir, "placeholder"), ""), kv), kv, dir
}

func decodeCatalog(t *testing.T, kv *mockKVStore) (map[string]json.RawMessage, map[string]json.RawMessage, map[string]bool) {
	t.Helper()
	value := kv.snapshot()[ValKeyManifestKey]
	root, entries, _, deleted, err := readCatalog(&value)
	if err != nil {
		t.Fatal(err)
	}
	return root, entries, deleted
}

func TestCatalogPreservesCustomEntriesAndEveryRepository(t *testing.T) {
	sm, kv, _ := catalogFixture(t, map[string]map[string]string{"alpha": {"one.nse": "-- one"}, "beta": {"two": "-- two"}})
	original := `{"name":"UI catalog","extension":{"keep":1},"scripts":{"custom":{"name":"custom","path":"scripts/custom/custom.nse","protocol":"http","extra":{"keep":2},"source":{"type":"custom"}},"legacy":{"name":"legacy","path":"legacy.nse","protocol":"*","future":true}}}`
	custom := `{"content":"-- custom","custom":true,"metadata":{"future":true}}`
	kv.SetValue(context.Background(), ValKeyManifestKey, original)
	kv.SetValue(context.Background(), templates.NseScriptKey("custom"), custom)
	if err := sm.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	root, entries, _ := decodeCatalog(t, kv)
	if len(entries) != 4 {
		t.Fatalf("catalog lost entries: %s", kv.snapshot()[ValKeyManifestKey])
	}
	if string(root["extension"]) != "{\"keep\":1}" || string(root["name"]) != `"UI catalog"` {
		t.Fatalf("root metadata lost: %v", root)
	}
	var old Manifest
	json.Unmarshal([]byte(original), &old)
	if !strings.Contains(string(entries["custom"]), `"extra":{"keep":2}`) || !strings.Contains(string(entries["legacy"]), `"future":true`) {
		t.Fatalf("custom metadata lost: %v", entries)
	}
	for id, repo := range map[string]string{"one": "alpha", "two": "beta"} {
		source, err := entrySource(entries[id])
		if err != nil || source.Repository != repo || source.Type != "repository" {
			t.Fatalf("ownership %s: %+v %v", id, source, err)
		}
	}
	if kv.snapshot()[templates.NseScriptKey("custom")] != custom {
		t.Fatal("custom content changed")
	}
}

func TestCatalogRemovesUneditedUpstreamRemovalsAndKeepsUserEdits(t *testing.T) {
	ctx := context.Background()
	sm, kv, dir := catalogFixture(t, map[string]map[string]string{"alpha": {"one": "-- one", "removed": "-- remove", "edited": "-- edited v1"}})
	if err := sm.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	// The user edits one repository script in the UI (body changes, the
	// recorded repository hash does not).
	var edited map[string]any
	if err := json.Unmarshal([]byte(kv.snapshot()[templates.NseScriptKey("edited")]), &edited); err != nil {
		t.Fatal(err)
	}
	edited["content"] = "-- user edit"
	data, _ := json.Marshal(edited)
	kv.SetValue(ctx, templates.NseScriptKey("edited"), string(data))

	root, entries, _ := decodeCatalog(t, kv)
	entries["legacy"] = json.RawMessage(`{"name":"legacy","path":"legacy.nse","protocol":"*"}`)
	root["scripts"], _ = json.Marshal(entries)
	data, _ = json.Marshal(root)
	kv.SetValue(ctx, ValKeyManifestKey, string(data))

	// Upstream updates an edited script before removing it: KeptNotes reports it.
	writeRepoFixture(t, dir, "alpha", map[string]string{"one": "-- one", "removed": "-- remove", "edited": "-- edited v2"})
	keptReport, err := sm.SyncWithOptions(ctx, SyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if keptReport.Kept != 1 || !slices.Contains(keptReport.KeptNotes, "edited") {
		t.Fatalf("kept over repo report = %+v", keptReport)
	}

	// Upstream removes both scripts.
	os.Remove(filepath.Join(dir, "alpha", "scripts", "removed.nse"))
	os.Remove(filepath.Join(dir, "alpha", "scripts", "edited.nse"))
	writeRepoFixture(t, dir, "alpha", map[string]string{"one": "-- one"})
	report, err := sm.SyncWithOptions(ctx, SyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if report.Removed != 1 || report.Retained != 1 || !slices.Contains(report.KeptNotes, "edited") {
		t.Fatalf("report = %+v", report)
	}
	_, entries, _ = decodeCatalog(t, kv)
	if _, exists := entries["removed"]; exists {
		t.Fatal("unedited script removed upstream survived in the catalog")
	}
	if _, exists := kv.snapshot()[templates.NseScriptKey("removed")]; exists {
		t.Fatal("unedited body of a script removed upstream was kept")
	}
	if _, exists := entries["edited"]; !exists {
		t.Fatal("user-modified script removed upstream was dropped from the catalog")
	}
	if !strings.Contains(kv.snapshot()[templates.NseScriptKey("edited")], "-- user edit") {
		t.Fatal("user-modified body was not kept")
	}
	if body, readErr := os.ReadFile(filepath.Join(dir, "alpha", "scripts", "edited.nse")); readErr != nil || string(body) != "-- user edit" {
		t.Fatalf("kept script is not runnable on disk: %q %v", body, readErr)
	}
	if _, exists := entries["legacy"]; !exists {
		t.Fatal("unclassified legacy entry was pruned")
	}

	// Dropping the whole repository applies the same rule.
	kv.SetValue(ctx, ValKeyRepoManifestKey, `{"repositories":[]}`)
	if report, err = sm.SyncWithOptions(ctx, SyncOptions{}); err != nil {
		t.Fatal(err)
	}
	_, entries, _ = decodeCatalog(t, kv)
	if len(entries) != 2 || entries["legacy"] == nil || entries["edited"] == nil || report.Removed != 1 {
		t.Fatalf("removed repo pruning = %v, report %+v", entries, report)
	}
}

// A legacy envelope without repoSha256 is unedited when it equals the file
// at the commit checked out before the update.
func TestCatalogRemovalComparesLegacyEnvelopesWithPreviousCommit(t *testing.T) {
	ctx := context.Background()
	sm, kv, dir := catalogFixture(t, map[string]map[string]string{"alpha": {"one": "-- one", "legacy-body": "-- legacy"}})
	if err := sm.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	// Replace the hashed envelope with a pre-hash legacy raw body.
	kv.SetValue(ctx, templates.NseScriptKey("legacy-body"), "-- legacy")
	var asked []string
	sm.repoManager.runGit = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		asked = append(asked, strings.Join(args, " "))
		if len(args) == 2 && args[0] == "show" && args[1] == strings.Repeat("a", 40)+":scripts/legacy-body.nse" {
			return []byte("-- legacy"), nil
		}
		return nil, errors.New("unexpected git call")
	}
	os.Remove(filepath.Join(dir, "alpha", "scripts", "legacy-body.nse"))
	writeRepoFixture(t, dir, "alpha", map[string]string{"one": "-- one"})
	report, err := sm.SyncWithOptions(ctx, SyncOptions{PreviousCommits: map[string]string{filepath.Join(dir, "alpha"): strings.Repeat("a", 40)}})
	if err != nil {
		t.Fatal(err)
	}
	if report.Removed != 1 || report.Retained != 0 {
		t.Fatalf("report = %+v (git calls %q)", report, asked)
	}
	if _, exists := kv.snapshot()[templates.NseScriptKey("legacy-body")]; exists {
		t.Fatal("unedited legacy body was kept")
	}
}

func TestCatalogReadsOnlyNSEFilesUnderScripts(t *testing.T) {
	sm, kv, dir := catalogFixture(t, map[string]map[string]string{"alpha": {"one": "-- one"}})
	repo := filepath.Join(dir, "alpha")
	os.WriteFile(filepath.Join(repo, "notes.txt"), []byte("not a script"), 0o644)
	os.WriteFile(filepath.Join(repo, ".git", "config"), []byte("[core]"), 0o644)
	os.WriteFile(filepath.Join(repo, "scripts", "readme.txt"), []byte("text"), 0o644)
	manifest := `{"name":"alpha","version":"1","scripts":{
		"one":{"name":"one","path":"scripts/one.nse","protocol":"*"},
		"outside":{"name":"outside","path":"notes.txt","protocol":"*"},
		"gitmeta":{"name":"gitmeta","path":".git/config","protocol":"*"},
		"nested-git":{"name":"nested-git","path":"scripts/.git/x.nse","protocol":"*"},
		"text":{"name":"text","path":"scripts/readme.txt","protocol":"*"}}}`
	os.WriteFile(filepath.Join(repo, ManifestFile), []byte(manifest), 0o644)
	report, err := sm.SyncWithOptions(context.Background(), SyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, entries, _ := decodeCatalog(t, kv)
	if len(entries) != 1 || entries["one"] == nil || report.Skipped != 4 {
		t.Fatalf("entries = %v, report %+v", entries, report)
	}
	for _, id := range []string{"outside", "gitmeta", "nested-git", "text"} {
		if _, exists := kv.snapshot()[templates.NseScriptKey(id)]; exists {
			t.Fatalf("%s was read into the catalog", id)
		}
	}
}

func TestCatalogHonorsDeletionMarkers(t *testing.T) {
	sm, kv, dir := catalogFixture(t, map[string]map[string]string{"alpha": {"gone": "-- original file", "keep": "-- keep"}})
	kv.SetValue(context.Background(), ValKeyManifestKey, `{"scripts":{},"deletedScripts":{"gone":true},"future":1}`)
	if err := sm.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, entries, deleted := decodeCatalog(t, kv)
	if entries["gone"] != nil || !deleted["gone"] || entries["keep"] == nil {
		t.Fatalf("deletion resurrected: %v %v", entries, deleted)
	}
	if _, exists := kv.snapshot()[templates.NseScriptKey("gone")]; exists {
		t.Fatal("deleted content resurrected")
	}
	body, _ := os.ReadFile(filepath.Join(dir, "alpha/scripts/gone.nse"))
	if string(body) != "-- original file" {
		t.Fatal("deleted catalog entry changed local file")
	}
}

// requireOnlyGood asserts a sync skipped the bad entries but still published
// the healthy "good" script.
func requireOnlyGood(t *testing.T, sm *SyncManager, kv *mockKVStore, bad ...string) SyncReport {
	t.Helper()
	report, err := sm.SyncWithOptions(context.Background(), SyncOptions{})
	if err != nil {
		t.Fatalf("bad entries blocked the catalog: %v", err)
	}
	_, entries, _ := decodeCatalog(t, kv)
	if entries["good"] == nil {
		t.Fatalf("healthy entry not published: %v", entries)
	}
	if _, ok := kv.snapshot()[templates.NseScriptKey("good")]; !ok {
		t.Fatal("healthy body not published")
	}
	for _, id := range bad {
		if entries[id] != nil {
			t.Fatalf("invalid entry %q published", id)
		}
		if _, ok := kv.snapshot()[templates.NseScriptKey(id)]; ok {
			t.Fatalf("invalid entry %q body published", id)
		}
	}
	if report.Skipped == 0 || len(report.SkipNotes) != report.Skipped {
		t.Fatalf("skips not reported: %+v", report)
	}
	return report
}

func TestCatalogDuplicateIDsAreSkippedOthersSync(t *testing.T) {
	for name, repos := range map[string]map[string]map[string]string{
		"two repositories":        {"alpha": {"same.nse": "-- alpha", "good": "-- good"}, "beta": {"same": "-- beta"}},
		"same repository aliases": {"alpha": {"same.nse": "-- alpha", "same": "-- alias", "good": "-- good"}},
	} {
		t.Run(name, func(t *testing.T) {
			sm, kv, _ := catalogFixture(t, repos)
			report := requireOnlyGood(t, sm, kv, "same")
			if report.Skipped != 2 || !strings.Contains(strings.Join(report.SkipNotes, "\n"), "duplicate") {
				t.Fatalf("both colliding entries must be skipped: %+v", report)
			}
		})
	}
}

func TestCatalogSkippedEntryKeepsPublishedState(t *testing.T) {
	sm, kv, dir := catalogFixture(t, map[string]map[string]string{"alpha": {"one": "-- one", "good": "-- good"}})
	if err := sm.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	published := kv.snapshot()[templates.NseScriptKey("one")]
	// The upstream file disappears while the manifest still lists it.
	os.Remove(filepath.Join(dir, "alpha/scripts/one.nse"))
	report, err := sm.SyncWithOptions(context.Background(), SyncOptions{})
	if err != nil || report.Skipped != 1 {
		t.Fatalf("missing file must be skipped individually: %+v %v", report, err)
	}
	_, entries, _ := decodeCatalog(t, kv)
	if entries["one"] == nil || kv.snapshot()[templates.NseScriptKey("one")] != published {
		t.Fatal("skipped entry was pruned or rewritten")
	}
}

func TestCatalogInvalidRepositoriesFailBeforeWrites(t *testing.T) {
	sm, kv, dir := catalogFixture(t, map[string]map[string]string{"alpha": {"one": "-- one"}, "beta": {"two": "-- two"}})
	os.WriteFile(filepath.Join(dir, "beta/manifest.json"), []byte(`{"scripts":`), 0644)
	before := kv.snapshot()
	if err := sm.Sync(context.Background()); err == nil {
		t.Fatal("invalid repo accepted")
	}
	if !reflect.DeepEqual(before, kv.snapshot()) {
		t.Fatal("partial repository catalog published")
	}
}

func TestCatalogCorruptManifestFailsClosed(t *testing.T) {
	for _, raw := range []string{"", `null`, `{"scripts":[]}`, `{"scripts":{"one":null}}`, `{"scripts":{"one":{},"one.nse":{}}}`, `{"scripts":{},"deletedScripts":{"one":false}}`, `{"scripts":{"one":{}},"deletedScripts":{"one":true}}`} {
		t.Run(raw, func(t *testing.T) {
			sm, kv, _ := catalogFixture(t, map[string]map[string]string{"alpha": {"one": "-- one"}})
			kv.SetValue(context.Background(), ValKeyManifestKey, raw)
			before := kv.snapshot()
			if err := sm.Sync(context.Background()); err == nil {
				t.Fatal("corrupt manifest accepted")
			}
			if !reflect.DeepEqual(before, kv.snapshot()) {
				t.Fatal("corrupt manifest replaced")
			}
		})
	}
}

type interleavingCatalogStore struct {
	*mockKVStore
	beforeCommit func()
	attempts     int
}

func (s *interleavingCatalogStore) CompareAndSwapValues(ctx context.Context, expected map[string]*string, updates map[string]*string) (bool, error) {
	s.attempts++
	if s.beforeCommit != nil {
		action := s.beforeCommit
		s.beforeCommit = nil
		action()
	}
	return s.mockKVStore.CompareAndSwapValues(ctx, expected, updates)
}

func TestCatalogConcurrentCreateIsNotLost(t *testing.T) {
	sm, kv, _ := catalogFixture(t, map[string]map[string]string{"alpha": {"one": "-- one"}})
	raced := &interleavingCatalogStore{mockKVStore: kv}
	raced.beforeCommit = func() {
		kv.SetValue(context.Background(), ValKeyManifestKey, `{"scripts":{"custom":{"name":"mine","path":"custom.nse","protocol":"http","source":{"type":"custom"}}}}`)
		kv.SetValue(context.Background(), templates.NseScriptKey("custom"), `{"content":"-- mine"}`)
	}
	sm.kvStore = raced
	if err := sm.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, entries, _ := decodeCatalog(t, kv)
	if entries["custom"] == nil || entries["one"] == nil || raced.attempts != 2 {
		t.Fatalf("lost concurrent create or no retry: %v %d", entries, raced.attempts)
	}
}

func TestCatalogConcurrentDeleteIsNotResurrected(t *testing.T) {
	sm, kv, _ := catalogFixture(t, map[string]map[string]string{"alpha": {"gone": "-- gone"}})
	kv.SetValue(context.Background(), ValKeyManifestKey, `{"scripts":{"gone":{"name":"gone","path":"scripts/gone.nse","protocol":"*","source":{"type":"repository","repository":"alpha"}}}}`)
	raced := &interleavingCatalogStore{mockKVStore: kv}
	raced.beforeCommit = func() {
		kv.SetValue(context.Background(), ValKeyManifestKey, `{"scripts":{},"deletedScripts":{"gone":true}}`)
		kv.DeleteValue(context.Background(), templates.NseScriptKey("gone"))
	}
	sm.kvStore = raced
	if err := sm.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, entries, deleted := decodeCatalog(t, kv)
	if entries["gone"] != nil || !deleted["gone"] {
		t.Fatal("delete was lost")
	}
	if _, exists := kv.snapshot()[templates.NseScriptKey("gone")]; exists {
		t.Fatal("deleted content resurrected")
	}
}

func TestCatalogConcurrentEditWinsOverSeed(t *testing.T) {
	sm, kv, dir := catalogFixture(t, map[string]map[string]string{"alpha": {"one": "-- local"}})
	raced := &interleavingCatalogStore{mockKVStore: kv}
	raced.beforeCommit = func() {
		kv.SetValue(context.Background(), templates.NseScriptKey("one"), `{"content":"-- edited","unknown":true}`)
	}
	sm.kvStore = raced
	if err := sm.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if kv.snapshot()[templates.NseScriptKey("one")] != `{"content":"-- edited","unknown":true}` {
		t.Fatal("concurrent body was overwritten")
	}
	body, _ := os.ReadFile(filepath.Join(dir, "alpha/scripts/one.nse"))
	if string(body) != "-- edited" {
		t.Fatalf("local body stale: %q", body)
	}
}

func TestCatalogConcurrentRepositoryRemovalWins(t *testing.T) {
	sm, kv, _ := catalogFixture(t, map[string]map[string]string{"alpha": {"one": "-- one"}})
	raced := &interleavingCatalogStore{mockKVStore: kv}
	raced.beforeCommit = func() { kv.SetValue(context.Background(), ValKeyRepoManifestKey, `{"repositories":[]}`) }
	sm.kvStore = raced
	if err := sm.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, entries, _ := decodeCatalog(t, kv)
	if len(entries) != 0 {
		t.Fatal("removed repository was republished")
	}
	if _, exists := kv.snapshot()[templates.NseScriptKey("one")]; exists {
		t.Fatal("removed repository content was seeded")
	}
}

func TestCatalogDoesNotRepairMissingCustomBodyFromRepository(t *testing.T) {
	sm, kv, _ := catalogFixture(t, map[string]map[string]string{"alpha": {"one": "-- unrelated repo body"}})
	kv.SetValue(context.Background(), ValKeyManifestKey, `{"scripts":{"one":{"name":"my script","source":{"type":"custom"}}}}`)
	if err := sm.Sync(context.Background()); err == nil {
		t.Fatal("missing custom body silently repaired")
	}
	if _, exists := kv.snapshot()[templates.NseScriptKey("one")]; exists {
		t.Fatal("custom body replaced from repo")
	}
}

func TestCatalogRejectsUnsupportedAtomicStore(t *testing.T) {
	sm, kv, _ := catalogFixture(t, map[string]map[string]string{"alpha": {"one": "-- one"}})
	sm.kvStore = struct{ store.KVStore }{kv}
	before := kv.snapshot()
	if err := sm.Sync(context.Background()); err == nil {
		t.Fatal("unsupported atomic store accepted")
	}
	if !reflect.DeepEqual(before, kv.snapshot()) {
		t.Fatal("fallback wrote non-atomically")
	}
}

func TestCatalogGuardedHelpersRespectDeletion(t *testing.T) {
	sm, kv, dir := catalogFixture(t, map[string]map[string]string{"alpha": {"gone": "-- gone"}})
	sm.repoManager.BasePath = filepath.Join(dir, "alpha")
	kv.SetValue(context.Background(), ValKeyManifestKey, `{"scripts":{},"deletedScripts":{"gone":true}}`)
	if err := sm.createScriptContent(context.Background(), "gone", &ScriptContent{Content: "-- body"}); err == nil {
		t.Fatal("helper resurrected body")
	}
	if err := sm.UpdateValKeyManifest(context.Background(), &Manifest{Name: "alpha", Scripts: map[string]Script{"gone": {Name: "gone"}}}); err != nil {
		t.Fatal(err)
	}
	_, entries, deleted := decodeCatalog(t, kv)
	if entries["gone"] != nil || !deleted["gone"] {
		t.Fatal("helper lost tombstone")
	}
	if _, exists := kv.snapshot()[templates.NseScriptKey("gone")]; exists {
		t.Fatal("helper resurrected content")
	}
	if err := sm.UpdateValKeyManifest(context.Background(), &Manifest{Name: "empty", Scripts: map[string]Script{}}); err == nil {
		t.Fatal("unsafe reset accepted")
	}
}

func TestCatalogCancelledDoesNotWrite(t *testing.T) {
	sm, kv, _ := catalogFixture(t, map[string]map[string]string{"alpha": {"one": "-- one"}})
	before := kv.snapshot()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sm.Sync(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation not propagated: %v", err)
	}
	if !reflect.DeepEqual(before, kv.snapshot()) {
		t.Fatal("cancelled sync wrote state")
	}
}

func TestCatalogMigratesLegacyBodyWithoutLosingOverride(t *testing.T) {
	for _, legacyEntry := range []bool{false, true} {
		t.Run(map[bool]string{true: "legacy custom entry", false: "legacy body before catalog"}[legacyEntry], func(t *testing.T) {
			sm, kv, dir := catalogFixture(t, map[string]map[string]string{"alpha": {"one.nse": "-- repository default"}})
			if legacyEntry {
				kv.SetValue(context.Background(), ValKeyManifestKey, `{"scripts":{"one.nse":{"name":"custom legacy","source":{"type":"custom"}}}}`)
			}
			original := `{"content":"-- legacy override","extra":{"keep":true}}`
			kv.SetValue(context.Background(), ValKeyScriptPrefix+"one.nse", original)
			if err := sm.Sync(context.Background()); err != nil {
				t.Fatal(err)
			}
			snap := kv.snapshot()
			if snap[templates.NseScriptKey("one")] != original {
				t.Fatal("legacy override overwritten")
			}
			if _, exists := snap[ValKeyScriptPrefix+"one.nse"]; exists {
				t.Fatal("legacy body was not migrated")
			}
			body, _ := os.ReadFile(filepath.Join(dir, "alpha/scripts/one.nse"))
			if string(body) != "-- legacy override" {
				t.Fatalf("wrong body %q", body)
			}
		})
	}
}

func TestCatalogRejectsAmbiguousBodies(t *testing.T) {
	sm, kv, _ := catalogFixture(t, map[string]map[string]string{"alpha": {"one.nse": "-- default"}})
	kv.SetValue(context.Background(), templates.NseScriptKey("one"), `{"content":"-- canonical"}`)
	kv.SetValue(context.Background(), ValKeyScriptPrefix+"one.nse", `{"content":"-- legacy","custom":true,"metadata":{"future":true}}`)
	before := kv.snapshot()
	if err := sm.Sync(context.Background()); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguity error: %v", err)
	}
	if !reflect.DeepEqual(before, kv.snapshot()) {
		t.Fatal("ambiguous body overwritten")
	}
}

func TestCatalogRejectsSymlinkScriptPaths(t *testing.T) {
	sm, kv, dir := catalogFixture(t, map[string]map[string]string{"alpha": {"one": "-- default"}})
	target := filepath.Join(t.TempDir(), "outside.nse")
	os.WriteFile(target, []byte("-- outside"), 0644)
	scriptPath := filepath.Join(dir, "alpha/scripts/one.nse")
	os.Remove(scriptPath)
	os.Symlink(target, scriptPath)
	writeRepoFixture(t, dir, "alpha", map[string]string{"good": "-- good"})
	os.WriteFile(filepath.Join(dir, "alpha/manifest.json"), []byte(`{"name":"alpha","scripts":{"one":{"name":"one","path":"scripts/one.nse","protocol":"*"},"good":{"name":"good","path":"scripts/good.nse","protocol":"*"}}}`), 0644)
	report := requireOnlyGood(t, sm, kv, "one")
	if !strings.Contains(strings.Join(report.SkipNotes, ""), "symlink") {
		t.Fatalf("expected symlink note: %+v", report)
	}
	body, _ := os.ReadFile(target)
	if string(body) != "-- outside" {
		t.Fatal("symlink target modified")
	}
}

func TestCatalogRejectsNonIdempotentIDs(t *testing.T) {
	sm, kv, _ := catalogFixture(t, map[string]map[string]string{"alpha": {"one.nse.nse": "-- unsafe identity", "good": "-- good"}})
	requireOnlyGood(t, sm, kv, "one.nse", "one.nse.nse")
	sm, kv, _ = catalogFixture(t, map[string]map[string]string{"alpha": {"one": "-- one"}})
	kv.SetValue(context.Background(), ValKeyManifestKey, `{"scripts":{"bad.nse.nse":{}}}`)
	before := kv.snapshot()
	if err := sm.Sync(context.Background()); err == nil {
		t.Fatal("non-idempotent global ID accepted")
	}
	if !reflect.DeepEqual(before, kv.snapshot()) {
		t.Fatal("invalid global identity mutated store")
	}
}

func TestCatalogDirectUpdateMigratesLegacyBody(t *testing.T) {
	sm, kv, dir := catalogFixture(t, map[string]map[string]string{"alpha": {"one.nse": "-- local"}})
	sm.repoManager.BasePath = filepath.Join(dir, "alpha")
	kv.SetValue(context.Background(), ValKeyManifestKey, `{"scripts":{"one.nse":{"name":"one"}}}`)
	kv.SetValue(context.Background(), ValKeyScriptPrefix+"one.nse", `{"content":"-- legacy","custom":true,"metadata":{"future":true}}`)
	if err := sm.UpdateScriptFromUI(context.Background(), "one.nse", &ScriptContent{Content: "-- edited"}); err != nil {
		t.Fatal(err)
	}
	snap := kv.snapshot()
	if _, exists := snap[ValKeyScriptPrefix+"one.nse"]; exists {
		t.Fatal("duplicate legacy body remains")
	}
	var body ScriptContent
	json.Unmarshal([]byte(snap[templates.NseScriptKey("one")]), &body)
	if body.Content != "-- edited" {
		t.Fatal("update lost")
	}
	if !strings.Contains(snap[templates.NseScriptKey("one")], `"custom":true`) || !strings.Contains(snap[templates.NseScriptKey("one")], `"future":true`) {
		t.Fatal("direct update lost unknown fields")
	}

	if err := sm.Sync(context.Background()); err != nil {
		t.Fatalf("update poisoned next sync: %v", err)
	}
}

func TestCatalogMergeUsesConfiguredOwnerNotDisplayName(t *testing.T) {
	sm, kv, dir := catalogFixture(t, map[string]map[string]string{"alpha": {"one": "-- local"}})
	sm.repoManager.BasePath = filepath.Join(dir, "alpha")
	manifest := &Manifest{Name: "Repository Display Name", Scripts: map[string]Script{"one": {Name: "one", Path: "scripts/one.nse", Protocol: "*"}}}
	if err := sm.UpdateValKeyManifest(context.Background(), manifest); err != nil {
		t.Fatal(err)
	}
	_, entries, _ := decodeCatalog(t, kv)
	source, err := entrySource(entries["one"])
	if err != nil || source.Repository != "alpha" {
		t.Fatalf("wrong provenance %+v / %v", source, err)
	}
	if err := sm.Sync(context.Background()); err != nil {
		t.Fatalf("merge poisoned sync: %v", err)
	}
}

func TestCatalogRejectsIDsUnsupportedByUI(t *testing.T) {
	for _, id := range []string{"*", " bad ", "bad\\name", "bad:name"} {
		t.Run(id, func(t *testing.T) {
			sm, kv, _ := catalogFixture(t, map[string]map[string]string{"alpha": {id: "-- script", "good": "-- good"}})
			requireOnlyGood(t, sm, kv, id)
		})
	}
}

func TestCatalogReplacesLegacyDefaultWithoutChangingCustomEntries(t *testing.T) {
	ctx := context.Background()
	sm, kv, dir := catalogFixture(t, map[string]map[string]string{
		defaultNSERepoName: {"sshv1": "-- reviewed SSH check"},
	})
	oldRepositories := `{"repositories":[{"name":"sirius-nse","url":"https://github.com/SiriusScan/sirius-nse.git"}]}`
	oldManifest := `{"name":"sirius-nse","scripts":{"sshv1":{"path":"scripts/sshv1.nse","source":{"type":"repository","repository":"sirius-nse"}},"retired":{"path":"scripts/retired.nse","source":{"type":"repository","repository":"sirius-nse"}},"custom":{"path":"scripts/custom.nse","source":{"type":"custom"}}},"deletedScripts":{"deleted":true}}`
	kv.SetValue(ctx, ValKeyRepoManifestKey, oldRepositories)
	kv.SetValue(ctx, ValKeyManifestKey, oldManifest)
	catalogPath := filepath.Join(dir, defaultNSERepoName, ManifestFile)
	data, err := os.ReadFile(catalogPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(catalogPath); err != nil {
		t.Fatal(err)
	}
	if err := sm.Sync(ctx); err == nil {
		t.Fatal("missing replacement catalog was accepted")
	}
	if got := kv.snapshot(); got[ValKeyRepoManifestKey] != oldRepositories || got[ValKeyManifestKey] != oldManifest {
		t.Fatal("failed migration changed the published catalog")
	}
	if err := os.WriteFile(catalogPath, data, 0644); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := sm.Sync(ctx); err != nil {
			t.Fatal(err)
		}
		_, entries, deleted := decodeCatalog(t, kv)
		if len(entries) != 2 || entries["custom"] == nil || !deleted["deleted"] {
			t.Fatalf("curation or custom data changed: %v %v", entries, deleted)
		}
		source, err := entrySource(entries["sshv1"])
		if err != nil || source.Repository != defaultNSERepoName {
			t.Fatalf("retained script ownership: %+v, %v", source, err)
		}
		if got := kv.snapshot()[ValKeyRepoManifestKey]; !strings.Contains(got, DefaultNSERepoURL) {
			t.Fatalf("replacement repository not published: %s", got)
		}
	}
}

func TestCatalogTransfersOwnershipOnRepositoryReplacement(t *testing.T) {
	ctx := context.Background()
	sm, kv, dir := catalogFixture(t, map[string]map[string]string{
		"beta": {"overlap.nse": "-- beta overlap body"},
	})
	// Point beta at an nse/<id>.nse path under a renamed script so the test
	// can prove name and path transfer, not just source ownership.
	betaDir := filepath.Join(dir, "beta")
	if err := os.MkdirAll(filepath.Join(betaDir, "nse"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(betaDir, "nse", "overlap.nse"), []byte("-- beta overlap body"), 0o644); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(betaDir, ManifestFile)
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var betaManifest Manifest
	if err := json.Unmarshal(data, &betaManifest); err != nil {
		t.Fatal(err)
	}
	script := betaManifest.Scripts["overlap.nse"]
	script.Name = "overlap-v2"
	script.Path = "nse/overlap.nse"
	betaManifest.Scripts["overlap.nse"] = script
	data, err = json.Marshal(betaManifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	// The catalog was built against repo "alpha"; nse:repo-manifest now
	// points directly at "beta" (no legacy-default migration is involved).
	kv.SetValue(ctx, ValKeyRepoManifestKey, `{"repositories":[{"name":"beta"}]}`)
	kv.SetValue(ctx, ValKeyManifestKey, `{"scripts":{`+
		`"overlap":{"name":"old-overlap","path":"scripts/overlap.nse","protocol":"http","source":{"type":"repository","repository":"alpha"}},`+
		`"retired":{"name":"retired","path":"scripts/retired.nse","protocol":"http","source":{"type":"repository","repository":"alpha"}},`+
		`"custom":{"name":"custom","path":"scripts/custom.nse","protocol":"http","source":{"type":"custom"}}`+
		`}}`)
	override := `{"content":"-- user override","custom":true}`
	kv.SetValue(ctx, templates.NseScriptKey("overlap"), override)
	kv.SetValue(ctx, templates.NseScriptKey("retired"), `{"content":"-- retired body"}`)
	kv.SetValue(ctx, templates.NseScriptKey("custom"), `{"content":"-- custom body"}`)
	if err := sm.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	_, entries, _ := decodeCatalog(t, kv)
	if len(entries) != 2 {
		t.Fatalf("unexpected catalog after transfer: %v", entries)
	}
	source, err := entrySource(entries["overlap"])
	if err != nil || source.Type != "repository" || source.Repository != "beta" {
		t.Fatalf("ownership not transferred: %+v %v", source, err)
	}
	var overlapEntry struct {
		Name string `json:"name"`
		Path string `json:"path"`
	}
	if err := json.Unmarshal(entries["overlap"], &overlapEntry); err != nil {
		t.Fatal(err)
	}
	if overlapEntry.Name != "overlap-v2" || overlapEntry.Path != "nse/overlap.nse" {
		t.Fatalf("transferred entry not updated: %+v", overlapEntry)
	}
	snap := kv.snapshot()
	if snap[templates.NseScriptKey("overlap")] != override {
		t.Fatal("content override was not preserved on transfer")
	}
	if _, exists := entries["retired"]; exists {
		t.Fatal("retired entry survived repository replacement")
	}
	if _, exists := snap[templates.NseScriptKey("retired")]; !exists {
		t.Fatal("retired script body was deleted")
	}
	if entries["custom"] == nil {
		t.Fatal("custom entry was lost on transfer")
	}
	if snap[templates.NseScriptKey("custom")] != `{"content":"-- custom body"}` {
		t.Fatal("custom content changed on transfer")
	}
	body, err := os.ReadFile(filepath.Join(betaDir, "nse", "overlap.nse"))
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "-- user override" {
		t.Fatalf("local body not updated from preserved override: %q", body)
	}
}

func TestCatalogPartialRepositoryRemovalPrunesOnlyRemovedRepo(t *testing.T) {
	ctx := context.Background()
	sm, kv, _ := catalogFixture(t, map[string]map[string]string{
		"alpha": {"one": "-- one"},
		"beta":  {"two": "-- two"},
	})
	if err := sm.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	kv.SetValue(ctx, ValKeyRepoManifestKey, `{"repositories":[{"name":"beta"}]}`)
	if err := sm.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	_, entries, _ := decodeCatalog(t, kv)
	if len(entries) != 1 {
		t.Fatalf("unexpected catalog after partial removal: %v", entries)
	}
	if _, exists := entries["one"]; exists {
		t.Fatal("removed repository entry survived")
	}
	source, err := entrySource(entries["two"])
	if err != nil || source.Type != "repository" || source.Repository != "beta" {
		t.Fatalf("remaining repository entry damaged: %+v %v", source, err)
	}
	if _, exists := kv.snapshot()[templates.NseScriptKey("one")]; !exists {
		t.Fatal("removed repository body was deleted")
	}
}
