package scan

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/nse"
)

func TestControlMessageAcceptsSyncModulesWithoutScanID(t *testing.T) {
	raw := `{"action":"sync_modules","timestamp":"2026-12-10T12:00:00Z"}`
	cmd, err := decodeControlMessage([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if cmd.Action != ControlActionSyncModules || cmd.ScanID != "" || cmd.Timestamp == "" {
		t.Fatalf("decoded %+v", cmd)
	}
	sm := &ScanManager{}
	sm.handleControlMessage(raw)
	sm.handleControlMessage(raw) // coalesced, never blocks
	if pending := len(sm.moduleState().trigger); pending != 1 {
		t.Fatalf("pending triggers = %d, want 1", pending)
	}
	// A cancel without scan_id is still ignored and does not trigger a sync.
	<-sm.moduleState().trigger
	sm.handleControlMessage(`{"action":"cancel","timestamp":"2026-12-10T12:00:00Z"}`)
	if pending := len(sm.moduleState().trigger); pending != 0 {
		t.Fatal("cancel triggered a module sync")
	}
}

func TestModuleGateExcludesScansAndUpdates(t *testing.T) {
	g := newModuleGate()
	release := g.enterScan()
	if g.lockForUpdate(context.Background(), 30*time.Millisecond, 5*time.Millisecond) {
		t.Fatal("update locked while a scan was executing")
	}
	release()
	release() // idempotent
	if !g.lockForUpdate(context.Background(), time.Second, 5*time.Millisecond) {
		t.Fatal("update could not lock an idle gate")
	}
	var entered atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.waitIdle()
		r := g.enterScan()
		entered.Store(true)
		r()
	}()
	time.Sleep(30 * time.Millisecond)
	if entered.Load() {
		t.Fatal("scan entered during the update critical section")
	}
	g.unlockUpdate()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("scan admission never resumed")
	}
}

func moduleFixture(t *testing.T) (*ScanManager, string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := filepath.Join(t.TempDir(), "sirius-nse")
	os.MkdirAll(filepath.Join(dir, "scripts"), 0o755)
	os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{"name":"fixture","scripts":{"one":{"name":"one","path":"scripts/one.nse","protocol":"*"}}}`), 0o644)
	os.WriteFile(filepath.Join(dir, "scripts", "one.nse"), []byte("-- neutral fixture\n"), 0o644)
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-c", "user.name=f", "-c", "user.email=f@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("add", "-A")
	git("commit", "-q", "-m", "fixture")
	repo := nse.NewRepoManager(dir, "")
	repo.AutoUpdate = false
	kv := &fakeKVStore{data: map[string]string{}, expires: map[string]int{}}
	return &ScanManager{nseSync: nse.NewSyncManager(repo, kv)}, git("rev-parse", "HEAD")
}

func TestModuleCycleRunsHooksAndSurvivesPanics(t *testing.T) {
	sm, head := moduleFixture(t)
	var calls atomic.Int32
	sm.RegisterModuleSyncHook(func(context.Context) { panic("hook failure") })
	sm.RegisterModuleSyncHook(func(context.Context) { calls.Add(1) })
	mc := sm.moduleState()
	// The fake store lacks atomic updates, so the catalog sync itself fails;
	// the cycle must still complete and run hooks.
	_ = mc.runCycle(context.Background(), cycleManual)
	_ = mc.runCycle(context.Background(), cyclePeriod)
	if calls.Load() != 2 {
		t.Fatalf("hooks ran %d times, want 2", calls.Load())
	}
	short, full := sm.ModuleRepoCommit()
	if full != head || short != head[:12] {
		t.Fatalf("commit accessor = %q/%q, want %q", short, full, head)
	}
}

func TestModuleCycleDefersWhileScanRunning(t *testing.T) {
	sm, _ := moduleFixture(t)
	var calls atomic.Int32
	sm.RegisterModuleSyncHook(func(context.Context) { calls.Add(1) })
	mc := sm.moduleState()
	mc.busyWait, mc.busyPoll = 30*time.Millisecond, 5*time.Millisecond
	release := sm.enterModuleGate()
	err := mc.runCycle(context.Background(), cycleManual)
	release()
	if err == nil || !strings.Contains(err.Error(), "deferred") {
		t.Fatalf("expected deferral, got %v", err)
	}
	if calls.Load() != 0 {
		t.Fatal("hooks ran for a deferred cycle")
	}
}
