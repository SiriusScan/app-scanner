package nse

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/SiriusScan/go-api/sirius/store/templates"
)

// gitFixture is an upstream repository with two commits and a clone whose
// detached HEAD sits at the older one, mirroring the engine image.
type gitFixture struct {
	upstream, clone string
	oldCommit       string
	newCommit       string
}

func runGitT(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func writeFixtureFiles(t *testing.T, repo string, scripts map[string]string) {
	t.Helper()
	manifest := Manifest{Name: "sirius-nse", Version: "1", Scripts: map[string]Script{}}
	for id, body := range scripts {
		path := filepath.Join("scripts", id+".nse")
		if err := os.MkdirAll(filepath.Join(repo, "scripts"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, path), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		manifest.Scripts[id] = Script{Name: id, Path: path, Protocol: "*"}
	}
	data, _ := json.MarshalIndent(manifest, "", "  ")
	if err := os.WriteFile(filepath.Join(repo, ManifestFile), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func newGitFixture(t *testing.T) *gitFixture {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	root := t.TempDir()
	f := &gitFixture{upstream: filepath.Join(root, "upstream"), clone: filepath.Join(root, "modules", "sirius-nse")}
	os.MkdirAll(f.upstream, 0o755)
	runGitT(t, f.upstream, "init", "-q", "-b", "main")
	writeFixtureFiles(t, f.upstream, map[string]string{"alpha": "-- alpha v1\n", "edited": "-- edited v1\n"})
	runGitT(t, f.upstream, "add", "-A")
	runGitT(t, f.upstream, "commit", "-q", "-m", "v1")
	f.oldCommit = runGitT(t, f.upstream, "rev-parse", "HEAD")
	writeFixtureFiles(t, f.upstream, map[string]string{"alpha": "-- alpha v2\n", "edited": "-- edited v2\n", "beta": "-- beta v2\n"})
	os.WriteFile(filepath.Join(f.upstream, "defaults.json"), []byte(`{}`), 0o644)
	os.MkdirAll(filepath.Join(f.upstream, "scribe"), 0o755)
	os.WriteFile(filepath.Join(f.upstream, "scribe", "fixture.yaml"), []byte("id: fixture\n"), 0o644)
	runGitT(t, f.upstream, "add", "-A")
	runGitT(t, f.upstream, "commit", "-q", "-m", "v2")
	f.newCommit = runGitT(t, f.upstream, "rev-parse", "HEAD")

	os.MkdirAll(filepath.Dir(f.clone), 0o755)
	runGitT(t, filepath.Dir(f.clone), "clone", "-q", f.upstream, f.clone)
	runGitT(t, f.clone, "checkout", "-q", "--detach", f.oldCommit)
	return f
}

func (f *gitFixture) manager(t *testing.T) *RepoManager {
	t.Helper()
	rm := NewRepoManager(f.clone, f.upstream)
	rm.Ref, rm.AutoUpdate = "main", true
	return rm
}

func TestUpdateMovesToFetchedCommit(t *testing.T) {
	f := newGitFixture(t)
	rm := f.manager(t)
	// A locally modified tracked file (as in the image) and an untracked
	// user script must not block the update; the user script must survive.
	os.WriteFile(filepath.Join(f.clone, "scripts", "alpha.nse"), []byte("-- local drift\n"), 0o644)
	userScript := filepath.Join(f.clone, "scripts", "custom", "mine.nse")
	os.MkdirAll(filepath.Dir(userScript), 0o755)
	os.WriteFile(userScript, []byte("-- user script\n"), 0o644)

	result, err := rm.Update(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.OldCommit != f.oldCommit || result.NewCommit != f.newCommit || !result.Changed {
		t.Fatalf("unexpected result %+v (old %s new %s)", result, f.oldCommit, f.newCommit)
	}
	for path, want := range map[string]string{"scripts/beta.nse": "-- beta v2\n", "scripts/alpha.nse": "-- alpha v2\n", "scribe/fixture.yaml": "id: fixture\n", "defaults.json": "{}"} {
		got, readErr := os.ReadFile(filepath.Join(f.clone, path))
		if readErr != nil || string(got) != want {
			t.Fatalf("%s = %q, %v", path, got, readErr)
		}
	}
	if body, readErr := os.ReadFile(userScript); readErr != nil || string(body) != "-- user script\n" {
		t.Fatal("untracked user script was removed")
	}
	if head, _ := rm.HeadCommit(context.Background()); head != f.newCommit {
		t.Fatalf("HEAD = %s", head)
	}
	// A second update is a no-op.
	again, err := rm.Update(context.Background())
	if err != nil || again.Changed || again.OldCommit != f.newCommit {
		t.Fatalf("second update %+v %v", again, err)
	}
}

func TestUpdateUnreachableRemoteLeavesTreeIntact(t *testing.T) {
	f := newGitFixture(t)
	rm := f.manager(t)
	rm.RepoURL = filepath.Join(t.TempDir(), "does-not-exist.git")
	before, _ := os.ReadFile(filepath.Join(f.clone, "scripts", "alpha.nse"))
	result, err := rm.Update(context.Background())
	if err == nil {
		t.Fatal("unreachable remote reported success")
	}
	if result.Changed || result.NewCommit != f.oldCommit {
		t.Fatalf("failed update moved HEAD: %+v", result)
	}
	if head, _ := rm.HeadCommit(context.Background()); head != f.oldCommit {
		t.Fatal("HEAD moved")
	}
	after, _ := os.ReadFile(filepath.Join(f.clone, "scripts", "alpha.nse"))
	if string(before) != string(after) {
		t.Fatal("tree changed after failed update")
	}
	if _, err := os.Stat(filepath.Join(f.clone, "scripts", "beta.nse")); !os.IsNotExist(err) {
		t.Fatal("new script appeared after failed update")
	}

	// Not a git repository at all: also a plain error, never a panic.
	broken := NewRepoManager(t.TempDir(), f.upstream)
	broken.AutoUpdate = true
	if _, err := broken.Update(context.Background()); err == nil {
		t.Fatal("non-repository update reported success")
	}
}

type recordingGit struct {
	mu    sync.Mutex
	calls [][]string
}

func (r *recordingGit) run(ctx context.Context, dir string, args ...string) ([]byte, error) {
	r.mu.Lock()
	r.calls = append(r.calls, append([]string(nil), args...))
	r.mu.Unlock()
	return execGit(ctx, dir, args...)
}

func (r *recordingGit) count(name string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, call := range r.calls {
		if len(call) > 0 && (call[0] == name) {
			n++
		}
	}
	return n
}

func TestUpdateDisabledPerformsNoNetworkOperation(t *testing.T) {
	f := newGitFixture(t)
	rm := f.manager(t)
	rm.AutoUpdate = false
	recorder := &recordingGit{}
	rm.runGit = recorder.run
	result, err := rm.Update(context.Background())
	if !errors.Is(err, ErrAutoUpdateDisabled) {
		t.Fatalf("expected ErrAutoUpdateDisabled, got %v", err)
	}
	if result.Changed || result.NewCommit != f.oldCommit {
		t.Fatalf("disabled update moved HEAD: %+v", result)
	}
	for _, op := range []string{"fetch", "pull", "clone", "ls-remote", "reset"} {
		if recorder.count(op) != 0 {
			t.Fatalf("disabled update ran git %s: %v", op, recorder.calls)
		}
	}
}

func TestNSESyncIntervalParsing(t *testing.T) {
	for raw, want := range map[string]string{"": "1h0m0s", "0": "0s", "15m": "15m0s", "garbage": "1h0m0s", "-5m": "1h0m0s"} {
		t.Setenv("NSE_SYNC_INTERVAL", raw)
		if got := NSESyncInterval().String(); got != want {
			t.Errorf("NSE_SYNC_INTERVAL=%q -> %s, want %s", raw, got, want)
		}
	}
}

func storedBody(t *testing.T, kv *mockKVStore, id string) ScriptContent {
	t.Helper()
	var record ScriptContent
	if err := json.Unmarshal([]byte(kv.snapshot()[templates.NseScriptKey(id)]), &record); err != nil {
		t.Fatalf("decode %s: %v", id, err)
	}
	return record
}

func gitSyncFixture(t *testing.T) (*gitFixture, *SyncManager, *mockKVStore) {
	t.Helper()
	f := newGitFixture(t)
	kv := newMockKVStore()
	data, _ := json.Marshal(RepositoryList{Repositories: []Repository{{Name: "sirius-nse", URL: f.upstream}}})
	kv.SetValue(context.Background(), ValKeyRepoManifestKey, string(data))
	return f, NewSyncManager(f.manager(t), kv), kv
}

func syncAfterUpdate(t *testing.T, f *gitFixture, sm *SyncManager) SyncReport {
	t.Helper()
	result, err := sm.Repo().Update(context.Background())
	if err != nil || !result.Changed {
		t.Fatalf("update %+v %v", result, err)
	}
	clone := filepath.Clean(f.clone)
	report, err := sm.SyncWithOptions(context.Background(), SyncOptions{PreviousCommits: map[string]string{clone: result.OldCommit}, FreshRepos: map[string]bool{clone: true}})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func TestRepoUpdateReplacesUneditedButKeepsUserEdits(t *testing.T) {
	f, sm, kv := gitSyncFixture(t)
	if err := sm.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if record := storedBody(t, kv, "alpha"); record.RepoSHA256 != bodyDigest("-- alpha v1\n") || record.RepoCommit != f.oldCommit {
		t.Fatalf("seed not stamped: %+v", record)
	}
	// The user edits one script through the UI path.
	if err := sm.UpdateScriptFromUI(context.Background(), "edited", &ScriptContent{Content: "-- my edit\n"}); err != nil {
		t.Fatal(err)
	}

	// Sync twice on the same revision: the second sync reads a tree
	// where the first sync already materialized the override.
	for i := 0; i < 2; i++ {
		if err := sm.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if record := storedBody(t, kv, "edited"); record.RepoSHA256 != bodyDigest("-- edited v1\n") {
		t.Fatalf("override became the repository baseline: %+v", record)
	}

	report := syncAfterUpdate(t, f, sm)
	if report.Updated != 1 || report.Added != 1 || report.Kept != 1 {
		t.Fatalf("report %+v", report)
	}
	for id, want := range map[string]string{"alpha": "-- alpha v2\n", "beta": "-- beta v2\n", "edited": "-- my edit\n"} {
		if got := storedBody(t, kv, id).Content; got != want {
			t.Errorf("ValKey %s = %q, want %q", id, got, want)
		}
		disk, _ := os.ReadFile(filepath.Join(f.clone, "scripts", id+".nse"))
		if string(disk) != want {
			t.Errorf("disk %s = %q, want %q", id, disk, want)
		}
	}
	if record := storedBody(t, kv, "alpha"); record.RepoSHA256 != bodyDigest("-- alpha v2\n") || record.RepoCommit != f.newCommit {
		t.Fatalf("updated body not restamped: %+v", record)
	}

	writeFixtureFiles(t, f.upstream, map[string]string{"alpha": "-- alpha v2\n", "beta": "-- beta v2\n"})
	if err := os.Remove(filepath.Join(f.upstream, "scripts", "edited.nse")); err != nil {
		t.Fatal(err)
	}
	runGitT(t, f.upstream, "add", "-A")
	runGitT(t, f.upstream, "commit", "-qm", "remove edited script")
	report = syncAfterUpdate(t, f, sm)
	disk, err := os.ReadFile(filepath.Join(f.clone, "scripts", "edited.nse"))
	if report.Retained != 1 || storedBody(t, kv, "edited").Content != "-- my edit\n" || err != nil || string(disk) != "-- my edit\n" {
		t.Fatalf("override lost after upstream removal: %+v body=%q err=%v", report, disk, err)
	}
}

func TestRepoUpdateHandlesLegacyEnvelopesWithoutHash(t *testing.T) {
	f, sm, kv := gitSyncFixture(t)
	// Envelopes written before repoSha256 existed: one still equals the old
	// commit's file, one was customised.
	kv.SetValue(context.Background(), templates.NseScriptKey("alpha"), `{"content":"-- alpha v1\n","metadata":{"author":"System"},"extra":"keep"}`)
	kv.SetValue(context.Background(), templates.NseScriptKey("edited"), `{"content":"-- customised\n"}`)

	report := syncAfterUpdate(t, f, sm)
	if report.Updated != 1 || report.Kept != 1 {
		t.Fatalf("report %+v", report)
	}
	if got := storedBody(t, kv, "alpha").Content; got != "-- alpha v2\n" {
		t.Fatalf("unedited legacy body not refreshed: %q", got)
	}
	if !strings.Contains(kv.snapshot()[templates.NseScriptKey("alpha")], `"extra":"keep"`) {
		t.Fatal("unknown envelope fields lost")
	}
	if got := storedBody(t, kv, "edited").Content; got != "-- customised\n" {
		t.Fatalf("legacy customisation overwritten: %q", got)
	}
}

func TestRepoSyncDoesNotDowngradeFromOlderTree(t *testing.T) {
	f, sm, kv := gitSyncFixture(t)
	// ValKey holds bodies from the newer commit (an earlier container that
	// updated); this container could not fetch and still has the old tree.
	kv.SetValue(context.Background(), templates.NseScriptKey("alpha"), mustJSON(t, ScriptContent{Content: "-- alpha v2\n", RepoSHA256: bodyDigest("-- alpha v2\n"), RepoCommit: f.newCommit}))
	runGitT(t, f.clone, "fetch", "-q", "origin") // newer object known locally
	report, err := sm.SyncWithOptions(context.Background(), SyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := storedBody(t, kv, "alpha").Content; got != "-- alpha v2\n" || report.Kept != 1 {
		t.Fatalf("newer body downgraded: %q %+v", got, report)
	}
	// Unknown commit (object not present locally) is also kept.
	kv.SetValue(context.Background(), templates.NseScriptKey("alpha"), mustJSON(t, ScriptContent{Content: "-- alpha v9\n", RepoSHA256: bodyDigest("-- alpha v9\n"), RepoCommit: strings.Repeat("ab", 20)}))
	if _, err := sm.SyncWithOptions(context.Background(), SyncOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := storedBody(t, kv, "alpha").Content; got != "-- alpha v9\n" {
		t.Fatalf("unknown-commit body downgraded: %q", got)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestRepoUpdateNeverTouchesCustomOwnedEntries(t *testing.T) {
	f, sm, kv := gitSyncFixture(t)
	kv.SetValue(context.Background(), ValKeyManifestKey, `{"scripts":{"alpha":{"name":"mine","path":"scripts/alpha.nse","protocol":"*","source":{"type":"custom"}}}}`)
	// Even a body identical to the previous repository file stays put.
	kv.SetValue(context.Background(), templates.NseScriptKey("alpha"), `{"content":"-- alpha v1\n"}`)
	syncAfterUpdate(t, f, sm)
	if got := storedBody(t, kv, "alpha").Content; got != "-- alpha v1\n" {
		t.Fatalf("custom-owned body replaced: %q", got)
	}
}

func TestOfflineRepoDoesNotPruneNewerCatalogEntries(t *testing.T) {
	ctx := context.Background()
	f, sm, kv := gitSyncFixture(t)
	syncAfterUpdate(t, f, sm)
	key := templates.NseScriptKey("beta")
	for _, storedCommit := range []string{f.newCommit, strings.Repeat("ab", 20)} {
		record := storedBody(t, kv, "beta")
		record.RepoCommit = storedCommit
		want := mustJSON(t, record)
		kv.SetValue(ctx, key, want)
		runGitT(t, f.clone, "reset", "-q", "--hard", f.oldCommit)
		report, err := sm.SyncWithOptions(ctx, SyncOptions{})
		if err != nil || report.Removed != 0 || report.Retained != 0 {
			t.Fatalf("offline report = %+v, %v", report, err)
		}
		_, entries, _ := decodeCatalog(t, kv)
		if entries["beta"] == nil || kv.snapshot()[key] != want {
			t.Fatal("older working tree pruned a newer script")
		}
	}
}
