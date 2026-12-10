package scan

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"github.com/SiriusScan/app-scanner/internal/nse"
)

// Module channel: keeps the scan-module repository (NSE_BASE_PATH, a git
// checkout of sirius-nse) current at runtime and republishes the catalogs.
//
// A cycle fetches the configured ref (network, never under the gate),
// validates the fetched revision from the object store (root manifest.json
// and, when present, scribe/manifest.json must parse), and only then, while
// no per-host scan is executing in this process, resets the tree, re-syncs
// the NSE catalog into ValKey, re-initializes system templates and runs the
// registered module-sync hooks (the Scribe catalog refresh). Every failure is
// logged as a warning and the last good revision stays in service; nothing
// here is fatal.

const (
	// moduleBusyWait bounds how long an update waits for executing per-host
	// scans to finish. While it waits, no new per-host scan starts (the gate
	// prefers the update), so at most this long is added to any host.
	moduleBusyWait = 5 * time.Minute
	// moduleStartupWait bounds how long startup waits for the first fetch
	// before the scan queue starts listening on the installed revision.
	moduleStartupWait = 20 * time.Second
	// moduleHookTimeout bounds each module-sync hook.
	moduleHookTimeout = 2 * time.Minute
)

type cycleTrigger string

const (
	cycleStartup     cycleTrigger = "startup"
	cycleStartupLate cycleTrigger = "startup_late"
	cyclePeriod      cycleTrigger = "interval"
	cycleManual      cycleTrigger = "sync_modules"
)

// errFetchPending marks a startup cycle that runs on the installed revision
// while the first fetch is still in flight.
var errFetchPending = errors.New("module repository fetch still running")

// errUpdateDeferred is returned when executing scans did not drain in time.
var errUpdateDeferred = errors.New("module update deferred: scans running")

// moduleGate lets scans and module-tree rewrites exclude each other. Per-host
// scans share the gate; an update holds it exclusively for the brief
// reset+sync. A waiting update blocks new per-host scans (writer preference)
// so a continuous stream of hosts cannot starve it, but only for at most the
// update's bounded wait.
type moduleGate struct {
	mu       sync.Mutex
	cond     *sync.Cond
	active   int // per-host scans and admissions inside the gate
	pending  int // updates waiting for active to drain
	updating bool
}

func newModuleGate() *moduleGate {
	g := &moduleGate{}
	g.cond = sync.NewCond(&g.mu)
	return g
}

func (g *moduleGate) enter(yieldToPending bool) func() {
	g.mu.Lock()
	for g.updating || (yieldToPending && g.pending > 0) {
		g.cond.Wait()
	}
	g.active++
	g.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			g.active--
			g.cond.Broadcast()
			g.mu.Unlock()
		})
	}
}

// enterScan blocks while an update rewrites the tree or waits to, and
// returns the release function for the executing per-host scan.
func (g *moduleGate) enterScan() func() { return g.enter(true) }

// enterAdmission is for short readers of the tree (plan resolution). It
// waits only for a running rewrite, never for a pending one, so admission
// cannot deadlock behind an update that is itself waiting for scans.
func (g *moduleGate) enterAdmission() func() { return g.enter(false) }

// waitIdle blocks while an update's critical section runs.
func (g *moduleGate) waitIdle() {
	g.mu.Lock()
	for g.updating {
		g.cond.Wait()
	}
	g.mu.Unlock()
}

// lockForUpdate waits up to maxWait for executing scans to finish and then
// holds the gate exclusively. While it waits, new per-host scans are held.
// It returns false (and releases held scans) when scans kept running.
func (g *moduleGate) lockForUpdate(ctx context.Context, maxWait time.Duration) bool {
	wake := func() {
		g.mu.Lock()
		g.cond.Broadcast()
		g.mu.Unlock()
	}
	timer := time.AfterFunc(maxWait, wake)
	defer timer.Stop()
	stop := context.AfterFunc(ctx, wake)
	defer stop()
	deadline := time.Now().Add(maxWait)

	g.mu.Lock()
	defer g.mu.Unlock()
	g.pending++
	for (g.active > 0 || g.updating) && ctx.Err() == nil && time.Now().Before(deadline) {
		g.cond.Wait()
	}
	g.pending--
	acquired := g.active == 0 && !g.updating && ctx.Err() == nil
	if acquired {
		g.updating = true
	}
	g.cond.Broadcast()
	return acquired
}

func (g *moduleGate) unlockUpdate() {
	g.mu.Lock()
	g.updating = false
	g.cond.Broadcast()
	g.mu.Unlock()
}

type templateInitializer interface {
	InitializeSystemTemplates(ctx context.Context) error
}

// moduleRepo is the part of *nse.RepoManager a cycle uses.
type moduleRepo interface {
	HeadCommit(ctx context.Context) (string, error)
	Fetch(ctx context.Context) (string, error)
	ValidateRevision(ctx context.Context, commit string) error
	ResetTo(ctx context.Context, commit string) error
}

type fetchOutcome struct {
	target string
	err    error
}

type moduleChannel struct {
	sync      *nse.SyncManager
	repo      moduleRepo
	templates templateInitializer
	gate      *moduleGate
	busyWait  time.Duration

	cycleMu sync.Mutex // one cycle at a time
	trigger chan struct{}

	hooksMu sync.Mutex
	hooks   []func(context.Context)

	commitMu sync.RWMutex
	commit   string

	loopOnce sync.Once
}

func newModuleChannel(syncManager *nse.SyncManager, templates templateInitializer) *moduleChannel {
	mc := &moduleChannel{
		sync:      syncManager,
		templates: templates,
		gate:      newModuleGate(),
		busyWait:  moduleBusyWait,
		trigger:   make(chan struct{}, 1),
	}
	if syncManager != nil {
		mc.repo = syncManager.Repo()
	}
	return mc
}

// moduleState lazily attaches the module channel to the coordinating manager.
// Run snapshots carry the coordinator's channel (executionSnapshot), so every
// scan in the process shares one gate.
func (sm *ScanManager) moduleState() *moduleChannel {
	sm.modulesOnce.Do(func() {
		if sm.modules != nil {
			return
		}
		var templates templateInitializer
		if sm.templateManager != nil {
			templates = sm.templateManager
		}
		sm.modules = newModuleChannel(sm.nseSync, templates)
	})
	return sm.modules
}

// enterModuleGate is called by workers around each per-host scan execution
// (enumeration, fingerprinting, nmap and the Scribe phase).
func (sm *ScanManager) enterModuleGate() func() {
	if sm == nil {
		return func() {}
	}
	return sm.moduleState().gate.enterScan()
}

// enterModuleAdmission is held while admission reads the module tree.
func (sm *ScanManager) enterModuleAdmission() func() {
	if sm == nil {
		return func() {}
	}
	return sm.moduleState().gate.enterAdmission()
}

// RegisterModuleSyncHook adds fn to the hooks run after every completed
// module update+sync cycle (startup, periodic and manual sync_modules). Hooks
// run sequentially on the cycle goroutine inside the update's critical
// section, each bounded by moduleHookTimeout; a panic cannot break the cycle.
// Register hooks before ListenForScans.
func (sm *ScanManager) RegisterModuleSyncHook(fn func(context.Context)) {
	if fn == nil {
		return
	}
	mc := sm.moduleState()
	mc.hooksMu.Lock()
	mc.hooks = append(mc.hooks, fn)
	mc.hooksMu.Unlock()
}

// ModuleRepoCommit returns the module repository commit currently checked
// out, as a 12-character short SHA and the full SHA ("" when unknown).
func (sm *ScanManager) ModuleRepoCommit() (short, full string) {
	mc := sm.moduleState()
	mc.commitMu.RLock()
	full = mc.commit
	mc.commitMu.RUnlock()
	if full == "" && mc.repo != nil {
		if head, err := mc.repo.HeadCommit(context.Background()); err == nil {
			full = head
		}
	}
	return nse.ShortCommit(full), full
}

// TriggerModuleSync requests an immediate module update+sync. It never blocks:
// a request while one is already pending is coalesced.
func (sm *ScanManager) TriggerModuleSync() {
	select {
	case sm.moduleState().trigger <- struct{}{}:
	default:
		slog.Info("Module sync already pending")
	}
}

// startModuleChannel runs the startup cycle, waiting at most
// moduleStartupWait for the first fetch, and then serves periodic and manual
// triggers. Scans that arrive while a slow first fetch is still running use
// the installed revision; the fetched one is activated when it arrives.
func (sm *ScanManager) startModuleChannel(ctx context.Context) {
	mc := sm.moduleState()
	mc.startup(ctx, moduleStartupWait)
	mc.loopOnce.Do(func() { go mc.loop(ctx, nse.NSESyncInterval()) })
}

func (mc *moduleChannel) fetch(ctx context.Context) fetchOutcome {
	target, err := mc.repo.Fetch(ctx)
	return fetchOutcome{target: target, err: err}
}

// startup applies the first fetch when it completes within wait. Otherwise it
// syncs the installed revision (catalogs, templates, hooks) so admission is
// ready, returns, and activates the fetched revision in the background. The
// cycle lock is held until that background activation finishes.
func (mc *moduleChannel) startup(ctx context.Context, wait time.Duration) {
	if mc.sync == nil || mc.repo == nil {
		return
	}
	mc.cycleMu.Lock()
	result := make(chan fetchOutcome, 1)
	go func() { result <- mc.fetch(ctx) }()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case outcome := <-result:
		_ = mc.apply(ctx, cycleStartup, outcome)
		mc.cycleMu.Unlock()
	case <-timer.C:
		slog.Warn("Module repository fetch still running; accepting scans on the installed revision",
			"waited", wait.String())
		_ = mc.apply(ctx, cycleStartup, fetchOutcome{err: errFetchPending})
		go func() {
			defer mc.cycleMu.Unlock()
			select {
			case outcome := <-result:
				_ = mc.apply(ctx, cycleStartupLate, outcome)
			case <-ctx.Done():
			}
		}()
	case <-ctx.Done():
		mc.cycleMu.Unlock()
	}
}

func (mc *moduleChannel) loop(ctx context.Context, interval time.Duration) {
	var tick <-chan time.Time
	if interval > 0 {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		tick = ticker.C
		slog.Info("Module repository periodic check enabled", "interval", interval.String())
	} else {
		slog.Info("Module repository periodic check disabled (NSE_SYNC_INTERVAL=0)")
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			_ = mc.runCycle(ctx, cyclePeriod)
		case <-mc.trigger:
			_ = mc.runCycle(ctx, cycleManual)
		}
	}
}

// runCycle performs one update+sync cycle. It returns the cycle error for
// tests; callers only log.
func (mc *moduleChannel) runCycle(ctx context.Context, trigger cycleTrigger) error {
	mc.cycleMu.Lock()
	defer mc.cycleMu.Unlock()
	if mc.sync == nil || mc.repo == nil {
		return errors.New("module sync is not configured")
	}
	return mc.apply(ctx, trigger, mc.fetch(ctx))
}

// apply activates a fetched revision (after validating it) and re-syncs.
// The caller holds cycleMu.
func (mc *moduleChannel) apply(ctx context.Context, trigger cycleTrigger, outcome fetchOutcome) error {
	started := time.Now()
	oldCommit, _ := mc.repo.HeadCommit(ctx)
	newCommit := oldCommit
	target, fetchErr := outcome.target, outcome.err
	switch {
	case fetchErr == nil:
	case errors.Is(fetchErr, nse.ErrAutoUpdateDisabled):
		slog.Info("Module repository auto-update disabled; using installed tree", "commit", nse.ShortCommit(oldCommit))
		fetchErr = nil
	case errors.Is(fetchErr, errFetchPending):
		fetchErr = nil
	default:
		slog.Warn("Module repository update failed; keeping installed revision", "trigger", string(trigger),
			"commit", nse.ShortCommit(oldCommit), "error", fetchErr)
	}
	moved := outcome.err == nil && target != "" && target != oldCommit
	var validateErr error
	if moved {
		if validateErr = mc.repo.ValidateRevision(ctx, target); validateErr != nil {
			slog.Warn("Fetched module revision failed validation; keeping installed revision until the next check",
				"trigger", string(trigger), "installed_commit", oldCommit, "fetched_commit", target, "error", validateErr)
			moved = false
		}
	}

	// Nothing to activate and the installed revision is already synced.
	if !moved && (trigger == cyclePeriod || trigger == cycleStartupLate) {
		mc.setCommit(oldCommit)
		slog.Info("Module repository cycle complete", "trigger", string(trigger),
			"commit", nse.ShortCommit(oldCommit), "changed", false,
			"duration", time.Since(started).Round(time.Millisecond).String())
		mc.runHooks(ctx)
		return errors.Join(fetchErr, validateErr)
	}

	if !mc.gate.lockForUpdate(ctx, mc.busyWait) {
		slog.Warn("Scans still running; deferring module update until the next check",
			"trigger", string(trigger), "fetched_commit", nse.ShortCommit(target), "waited", mc.busyWait.String())
		return errUpdateDeferred
	}
	var cycleErr error
	func() {
		defer mc.gate.unlockUpdate()
		if moved {
			if err := mc.repo.ResetTo(ctx, target); err != nil {
				slog.Warn("Module repository reset failed; restoring the installed revision",
					"installed_commit", oldCommit, "fetched_commit", target, "error", err)
				cycleErr = err
				if oldCommit != "" {
					if restoreErr := mc.repo.ResetTo(ctx, oldCommit); restoreErr != nil {
						slog.Error("Module repository restore failed", "commit", oldCommit, "error", restoreErr)
						cycleErr = errors.Join(cycleErr, restoreErr)
					}
				}
			}
		}
		if head, err := mc.repo.HeadCommit(ctx); err == nil {
			newCommit = head
		}
		if newCommit != oldCommit {
			// One audit line per activation, with full SHAs.
			slog.Info("Module repository revision activated", "trigger", string(trigger),
				"old_commit", oldCommit, "new_commit", newCommit)
		}
		base := filepath.Clean(mc.sync.Repo().BasePath)
		opts := nse.SyncOptions{FreshRepos: map[string]bool{base: outcome.err == nil && target != "" && newCommit == target}}
		if oldCommit != "" && newCommit != oldCommit {
			opts.PreviousCommits = map[string]string{base: oldCommit}
		}
		report, err := mc.sync.SyncWithOptions(ctx, opts)
		if err != nil {
			slog.Warn("Failed to sync NSE scripts", "error", err)
			cycleErr = errors.Join(cycleErr, err)
		}
		if report.Kept > 0 || report.Retained > 0 {
			slog.Info("NSE catalog kept user-modified scripts",
				"kept_over_repository", report.Kept, "kept_removed_upstream", report.Retained, "scripts", report.KeptNotes)
		}
		if mc.templates != nil {
			if templateErr := mc.templates.InitializeSystemTemplates(ctx); templateErr != nil {
				slog.Warn("Failed to initialize system templates", "error", templateErr)
			}
		}
		mc.setCommit(newCommit)
		mc.runHooks(ctx)
		slog.Info("Module repository cycle complete",
			"trigger", string(trigger),
			"old_commit", nse.ShortCommit(oldCommit),
			"new_commit", nse.ShortCommit(newCommit),
			"changed", newCommit != oldCommit,
			"scripts_added", report.Added,
			"scripts_updated", report.Updated,
			"scripts_kept_user_edits", report.Kept,
			"scripts_removed", report.Removed,
			"scripts_skipped", report.Skipped,
			"duration", time.Since(started).Round(time.Millisecond).String())
	}()
	return errors.Join(fetchErr, validateErr, cycleErr)
}

func (mc *moduleChannel) setCommit(commit string) {
	mc.commitMu.Lock()
	mc.commit = commit
	mc.commitMu.Unlock()
}

func (mc *moduleChannel) runHooks(ctx context.Context) {
	mc.hooksMu.Lock()
	hooks := append([]func(context.Context){}, mc.hooks...)
	mc.hooksMu.Unlock()
	for i, hook := range hooks {
		func() {
			hookCtx, cancel := context.WithTimeout(ctx, moduleHookTimeout)
			defer cancel()
			defer func() {
				if r := recover(); r != nil {
					slog.Warn("Module sync hook panicked", "hook", i, "panic", fmt.Sprint(r))
				}
			}()
			hook(hookCtx)
		}()
	}
}
