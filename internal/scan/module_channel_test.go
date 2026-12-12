package scan

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/nse"
	"github.com/SiriusScan/go-api/sirius/store/templates"
)

// captureLogs routes slog to a buffer for the duration of the test.
func captureLogs(t *testing.T) *lockedBuffer {
	t.Helper()
	buf := &lockedBuffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return buf
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type upstreamFixture struct {
	t        *testing.T
	upstream string
	clone    string
}

func (f *upstreamFixture) git(dir string, args ...string) string {
	f.t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=f", "-c", "user.email=f@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		f.t.Fatalf("git %v: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// commit writes files into the upstream repo and commits them.
func (f *upstreamFixture) commit(files map[string]string) string {
	f.t.Helper()
	for path, body := range files {
		full := filepath.Join(f.upstream, path)
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			f.t.Fatal(err)
		}
	}
	f.git(f.upstream, "add", "-A")
	f.git(f.upstream, "commit", "-q", "-m", "update")
	return f.git(f.upstream, "rev-parse", "HEAD")
}

const validRootManifest = `{"name":"fixture","scripts":{"one":{"name":"one","path":"scripts/one.nse","protocol":"*"}}}`

func newUpstreamFixture(t *testing.T) (*upstreamFixture, *ScanManager, string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	root := t.TempDir()
	f := &upstreamFixture{t: t, upstream: filepath.Join(root, "upstream"), clone: filepath.Join(root, "modules", "sirius-scripts")}
	os.MkdirAll(f.upstream, 0o755)
	f.git(f.upstream, "init", "-q", "-b", "main")
	first := f.commit(map[string]string{"manifest.json": validRootManifest, "scripts/one.nse": "-- one v1\n"})
	os.MkdirAll(filepath.Dir(f.clone), 0o755)
	f.git(filepath.Dir(f.clone), "clone", "-q", f.upstream, f.clone)
	repo := nse.NewRepoManager(f.clone, f.upstream)
	repo.Ref, repo.AutoUpdate = "main", true
	kv := &fakeKVStore{data: map[string]string{}, expires: map[string]int{}}
	return f, &ScanManager{nseSync: nse.NewSyncManager(repo, kv)}, first
}

func TestModuleCycleValidatesBeforeActivating(t *testing.T) {
	logs := captureLogs(t)
	f, sm, first := newUpstreamFixture(t)
	mc := sm.moduleState()
	head := func() string { return f.git(f.clone, "rev-parse", "HEAD") }

	// A revision whose root manifest does not parse is never activated.
	broken := f.commit(map[string]string{"manifest.json": `{"scripts":`, "scripts/one.nse": "-- one v2\n"})
	err := mc.runCycle(context.Background(), cycleManual)
	if err == nil || !strings.Contains(err.Error(), "manifest.json") || head() != first {
		t.Fatalf("broken root manifest: err=%v head=%s", err, head())
	}
	if body, _ := os.ReadFile(filepath.Join(f.clone, "scripts", "one.nse")); string(body) != "-- one v1\n" {
		t.Fatalf("working tree changed: %q", body)
	}
	// Nor is one whose Scribe manifest does not parse.
	badScribe := f.commit(map[string]string{"manifest.json": validRootManifest, "scribe/manifest.json": "not json"})
	if err = mc.runCycle(context.Background(), cyclePeriod); err == nil || !strings.Contains(err.Error(), "scribe/manifest.json") || head() != first {
		t.Fatalf("broken scribe manifest: err=%v head=%s", err, head())
	}
	// The next good revision activates, with one audit line of full SHAs.
	good := f.commit(map[string]string{"scribe/manifest.json": `{"schema_version":1,"modules":{}}`})
	_ = mc.runCycle(context.Background(), cyclePeriod)
	if head() != good {
		t.Fatalf("good revision not activated: head=%s want %s", head(), good)
	}
	if _, full := sm.ModuleRepoCommit(); full != good {
		t.Fatalf("ModuleRepoCommit = %s", full)
	}
	out := logs.String()
	if strings.Count(out, "Module repository revision activated") != 1 ||
		!strings.Contains(out, "old_commit="+first) || !strings.Contains(out, "new_commit="+good) {
		t.Fatalf("audit line missing or repeated:\n%s", out)
	}
	for _, rejected := range []string{broken, badScribe} {
		if !strings.Contains(out, "fetched_commit="+rejected) {
			t.Fatalf("rejection of %s not logged", rejected)
		}
	}
}

// scriptedRepo is a moduleRepo whose fetch the test controls.
type scriptedRepo struct {
	mu       sync.Mutex
	head     string
	fetchGo  chan struct{}
	target   string
	fetching atomic.Int32
}

func (r *scriptedRepo) HeadCommit(context.Context) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.head, nil
}

func (r *scriptedRepo) Fetch(ctx context.Context) (string, error) {
	r.fetching.Add(1)
	select {
	case <-r.fetchGo:
		return r.target, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (r *scriptedRepo) ValidateRevision(context.Context, string) error { return nil }

func (r *scriptedRepo) ResetTo(_ context.Context, commit string) error {
	r.mu.Lock()
	r.head = commit
	r.mu.Unlock()
	return nil
}

func TestStartupDoesNotBlockOnSlowFetch(t *testing.T) {
	sm, _ := moduleFixture(t)
	mc := sm.moduleState()
	repo := &scriptedRepo{head: strings.Repeat("a", 40), target: strings.Repeat("b", 40), fetchGo: make(chan struct{})}
	mc.repo = repo
	var hooks atomic.Int32
	sm.RegisterModuleSyncHook(func(context.Context) { hooks.Add(1) })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start := time.Now()
	mc.startup(ctx, 50*time.Millisecond)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("startup blocked for %s", elapsed)
	}
	// Admission is ready on the installed revision: catalogs, templates and
	// hooks ran once, and the tree did not move.
	if hooks.Load() != 1 {
		t.Fatalf("hooks after startup = %d", hooks.Load())
	}
	if head, _ := repo.HeadCommit(ctx); head != strings.Repeat("a", 40) {
		t.Fatalf("tree moved before the fetch finished: %s", head)
	}
	// A manual trigger meanwhile waits for the background activation.
	manualDone := make(chan struct{})
	go func() { _ = mc.runCycle(ctx, cycleManual); close(manualDone) }()
	select {
	case <-manualDone:
		t.Fatal("a second cycle ran while the startup fetch was in flight")
	case <-time.After(50 * time.Millisecond):
	}
	close(repo.fetchGo)
	select {
	case <-manualDone:
	case <-time.After(5 * time.Second):
		t.Fatal("background activation never finished")
	}
	if head, _ := repo.HeadCommit(ctx); head != repo.target {
		t.Fatalf("fetched revision not activated: %s", head)
	}
	if _, full := sm.ModuleRepoCommit(); full != repo.target {
		t.Fatalf("ModuleRepoCommit = %s", full)
	}
	if hooks.Load() < 2 {
		t.Fatalf("hooks did not run after activation: %d", hooks.Load())
	}
}

func TestStartupWithFastFetchActivatesBeforeListening(t *testing.T) {
	sm, _ := moduleFixture(t)
	mc := sm.moduleState()
	repo := &scriptedRepo{head: strings.Repeat("a", 40), target: strings.Repeat("c", 40), fetchGo: make(chan struct{})}
	close(repo.fetchGo)
	mc.repo = repo
	mc.startup(context.Background(), 5*time.Second)
	if head, _ := repo.HeadCommit(context.Background()); head != repo.target {
		t.Fatalf("fast fetch not activated during startup: %s", head)
	}
}

func TestModuleGatePrefersPendingUpdateWithBoundedWait(t *testing.T) {
	g := newModuleGate()
	ctx := context.Background()
	inFlight := g.enterScan()

	result := make(chan bool, 1)
	go func() { result <- g.lockForUpdate(ctx, 300*time.Millisecond) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		g.mu.Lock()
		pending := g.pending
		g.mu.Unlock()
		if pending == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("update never started waiting")
		}
		time.Sleep(time.Millisecond)
	}
	// New per-host scans wait behind the pending update...
	entered := make(chan struct{})
	go func() {
		release := g.enterScan()
		close(entered)
		release()
	}()
	select {
	case <-entered:
		t.Fatal("a new scan started while an update was pending")
	case <-time.After(50 * time.Millisecond):
	}
	// ...but admission does not (it would deadlock behind the scan queue).
	admitted := make(chan struct{})
	go func() { g.enterAdmission()(); close(admitted) }()
	select {
	case <-admitted:
	case <-time.After(time.Second):
		t.Fatal("admission blocked by a pending update")
	}
	// The in-flight scan outlives the bounded wait: the update gives up and
	// held scans resume.
	if <-result {
		t.Fatal("update acquired the gate under a running scan")
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("held scan did not resume after the update gave up")
	}
	inFlight()

	// When in-flight scans finish within the wait, the update proceeds.
	short := g.enterScan()
	go func() { time.Sleep(30 * time.Millisecond); short() }()
	if !g.lockForUpdate(ctx, 2*time.Second) {
		t.Fatal("update did not acquire the gate after scans drained")
	}
	g.unlockUpdate()

	// Cancellation ends the wait at once.
	blocker := g.enterScan()
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if g.lockForUpdate(cancelled, time.Hour) {
		t.Fatal("cancelled update acquired the gate")
	}
	blocker()
}

func TestModuleCycleReportsFetchFailureAndKeepsTree(t *testing.T) {
	f, sm, first := newUpstreamFixture(t)
	if err := os.RemoveAll(f.upstream); err != nil {
		t.Fatal(err)
	}
	err := sm.moduleState().runCycle(context.Background(), cycleManual)
	if err == nil || errors.Is(err, errUpdateDeferred) {
		t.Fatalf("offline fetch not reported: %v", err)
	}
	if head := f.git(f.clone, "rev-parse", "HEAD"); head != first {
		t.Fatalf("tree moved: %s", head)
	}
}

type moduleCatalogStore struct {
	*fakeKVStore
	publishErr error
}

func (s *moduleCatalogStore) CompareAndSwapValues(_ context.Context, expected, updates map[string]*string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.publishErr != nil {
		return false, s.publishErr
	}
	for key, want := range expected {
		got, exists := s.data[key]
		if (want == nil && exists) || (want != nil && (!exists || got != *want)) {
			return false, nil
		}
	}
	for key, value := range updates {
		if value == nil {
			delete(s.data, key)
		} else {
			s.data[key] = *value
		}
	}
	return true, nil
}

type moduleTemplateInitializer struct {
	err   error
	calls int
}

func (t *moduleTemplateInitializer) InitializeSystemTemplates(context.Context) error {
	t.calls++
	return t.err
}

func TestPeriodicModuleCycleRetriesReconciliationWithOldestCommit(t *testing.T) {
	ctx := context.Background()
	f, sm, first := newUpstreamFixture(t)
	legacyKey := templates.NseScriptKey("one")
	kv := &moduleCatalogStore{fakeKVStore: &fakeKVStore{data: map[string]string{
		legacyKey: "-- one v1\n",
	}}}
	sm.nseSync = nse.NewSyncManager(sm.nseSync.Repo(), kv)
	mc := sm.moduleState()
	templateFailure := errors.New("template store unavailable")
	tmpl := &moduleTemplateInitializer{err: templateFailure}
	mc.templates = tmpl
	valkeyFailure := errors.New("catalog store unavailable")
	kv.publishErr = valkeyFailure

	for _, body := range []string{"-- one v2\n", "-- one v3\n"} {
		head := f.commit(map[string]string{"scripts/one.nse": body})
		err := mc.runCycle(ctx, cyclePeriod)
		if !errors.Is(err, valkeyFailure) || mc.pendingPrevCommit != first || mc.nseSyncedCommit == head {
			t.Fatalf("after %s: pending=%s synced=%s, error=%v", head, mc.pendingPrevCommit, mc.nseSyncedCommit, err)
		}
	}
	kv.publishErr = nil
	if err := mc.runCycle(ctx, cyclePeriod); !errors.Is(err, templateFailure) {
		t.Fatalf("retry error = %v", err)
	}
	head := f.git(f.clone, "rev-parse", "HEAD")
	record, err := kv.GetValue(ctx, legacyKey)
	if err != nil || !strings.Contains(record.Message.Value, `"content":"-- one v3\n"`) || mc.pendingPrevCommit != "" || mc.nseSyncedCommit != head {
		t.Fatalf("unchanged HEAD did not reconcile from oldest SHA: record=%q pending=%q synced=%q error=%v",
			record.Message.Value, mc.pendingPrevCommit, mc.nseSyncedCommit, err)
	}

	tmpl.err = nil
	if err := mc.runCycle(ctx, cyclePeriod); err != nil || tmpl.calls != 4 || !mc.templatesSynced {
		t.Fatalf("templates not retried at unchanged HEAD: calls=%d synced=%v error=%v", tmpl.calls, mc.templatesSynced, err)
	}
	if err := mc.runCycle(ctx, cyclePeriod); err != nil || tmpl.calls != 4 {
		t.Fatalf("reconciled HEAD reran setup: calls=%d error=%v", tmpl.calls, err)
	}
}

func TestModuleGateAdmissionsYieldAfterActiveScansDrain(t *testing.T) {
	g := newModuleGate()
	scanDone := g.enterScan()
	defer scanDone()
	earlyAdmissionDone := g.enterAdmission()
	defer earlyAdmissionDone()

	acquired := make(chan bool, 1)
	go func() { acquired <- g.lockForUpdate(context.Background(), 3*time.Second) }()
	deadline := time.Now().Add(time.Second)
	for {
		g.mu.Lock()
		pending := g.pending > 0
		g.mu.Unlock()
		if pending {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("writer never queued")
		}
		time.Sleep(time.Millisecond)
	}
	scanDone()

	entered := make(chan struct{})
	go func() {
		release := g.enterAdmission()
		close(entered)
		release()
	}()
	select {
	case <-entered:
		t.Fatal("new admission bypassed a writer with no active scans")
	case <-time.After(50 * time.Millisecond):
	}

	earlyAdmissionDone()
	if !<-acquired {
		t.Fatal("writer did not acquire gate when admissions drained")
	}
	g.unlockUpdate()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("admission did not resume after rewrite")
	}
}

type rollbackModuleRepo struct {
	*scriptedRepo
	owner      context.Context
	activation chan struct{}
	rollback   chan error
	resume     chan struct{}
}

func (r *rollbackModuleRepo) ResetTo(ctx context.Context, commit string) error {
	if commit == r.target {
		close(r.activation)
		<-r.owner.Done()
		if err := ctx.Err(); err != nil {
			return err
		}
		_ = r.scriptedRepo.ResetTo(ctx, commit)
		return errors.New("fixture reset failed after writing HEAD")
	}
	r.rollback <- ctx.Err()
	<-r.resume
	return r.scriptedRepo.ResetTo(ctx, commit)
}

func TestShutdownWaitsForModuleRollback(t *testing.T) {
	sm, old := moduleFixture(t)
	sm.ctx, sm.cancel = context.WithCancel(context.Background())
	t.Cleanup(sm.cancel)
	sm.workerPool = NewWorkerPool(0, sm)
	repo := &rollbackModuleRepo{
		scriptedRepo: &scriptedRepo{head: old, target: strings.Repeat("b", 40), fetchGo: make(chan struct{})},
		owner:        sm.ctx, activation: make(chan struct{}), rollback: make(chan error, 1), resume: make(chan struct{}),
	}
	mc := sm.moduleState()
	mc.repo = repo
	// Run the loop against a controlled fetch so shutdown happens once the
	// update is inside the gate and has begun changing the tree.
	mc.startWorker(func() { mc.loop(sm.ctx, 0) })
	close(repo.fetchGo)
	sm.TriggerModuleSync()
	select {
	case <-repo.activation:
	case <-time.After(3 * time.Second):
		t.Fatal("reset did not start")
	}

	done := make(chan struct{})
	go func() { sm.Shutdown(); close(done) }()
	defer close(repo.resume)
	select {
	case err := <-repo.rollback:
		if err != nil {
			t.Fatalf("rollback context cancelled during shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown interrupted rollback")
	}
	select {
	case <-done:
		t.Fatal("shutdown returned before rollback")
	case <-time.After(50 * time.Millisecond):
	}
	repo.resume <- struct{}{}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown did not join module loop")
	}
	if head, _ := repo.HeadCommit(context.Background()); head != old {
		t.Fatalf("rollback left HEAD at %s, want %s", head, old)
	}
}
