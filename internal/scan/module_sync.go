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
// A cycle fetches the configured ref (network, outside any lock), then, only
// while no scan is executing in this process, resets the tree, re-syncs the
// NSE catalog into ValKey, re-initializes system templates and runs the
// registered module-sync hooks. Every failure is logged as a warning and the
// existing tree stays usable; nothing here is fatal.

const (
	// moduleBusyWait bounds how long a cycle waits for running scans to drain
	// before giving up until the next trigger.
	moduleBusyWait = 2 * time.Minute
	// moduleBusyPoll is the retry interval while scans are running.
	moduleBusyPoll = 5 * time.Second
)

type cycleTrigger string

const (
	cycleStartup cycleTrigger = "startup"
	cyclePeriod  cycleTrigger = "interval"
	cycleManual  cycleTrigger = "sync_modules"
)

// moduleGate lets scans and module-tree rewrites exclude each other. Scans
// share the gate; an update holds it exclusively for the brief reset+sync.
type moduleGate struct {
	mu       sync.Mutex
	cond     *sync.Cond
	active   int
	updating bool
}

func newModuleGate() *moduleGate {
	g := &moduleGate{}
	g.cond = sync.NewCond(&g.mu)
	return g
}

// enterScan blocks while an update is rewriting the tree and returns the
// release function for the executing scan.
func (g *moduleGate) enterScan() func() {
	g.mu.Lock()
	for g.updating {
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

// waitIdle blocks new scan admission during an update's critical section.
func (g *moduleGate) waitIdle() {
	g.mu.Lock()
	for g.updating {
		g.cond.Wait()
	}
	g.mu.Unlock()
}

// lockForUpdate waits up to maxWait for executing scans to finish and then
// holds the gate exclusively. It returns false when scans kept running.
func (g *moduleGate) lockForUpdate(ctx context.Context, maxWait, poll time.Duration) bool {
	deadline := time.Now().Add(maxWait)
	for {
		g.mu.Lock()
		if g.active == 0 && !g.updating {
			g.updating = true
			g.mu.Unlock()
			return true
		}
		g.mu.Unlock()
		if !time.Now().Before(deadline) {
			return false
		}
		timer := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-timer.C:
		}
	}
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

type moduleChannel struct {
	sync      *nse.SyncManager
	templates templateInitializer
	gate      *moduleGate
	busyWait  time.Duration
	busyPoll  time.Duration

	cycleMu sync.Mutex // one cycle at a time
	trigger chan struct{}

	hooksMu sync.Mutex
	hooks   []func(context.Context)

	commitMu sync.RWMutex
	commit   string

	loopOnce sync.Once
}

func newModuleChannel(syncManager *nse.SyncManager, templates templateInitializer) *moduleChannel {
	return &moduleChannel{
		sync:      syncManager,
		templates: templates,
		gate:      newModuleGate(),
		busyWait:  moduleBusyWait,
		busyPoll:  moduleBusyPoll,
		trigger:   make(chan struct{}, 1),
	}
}

// moduleState lazily attaches the module channel to the coordinating manager.
func (sm *ScanManager) moduleState() *moduleChannel {
	sm.modulesOnce.Do(func() {
		var templates templateInitializer
		if sm.templateManager != nil {
			templates = sm.templateManager
		}
		sm.modules = newModuleChannel(sm.nseSync, templates)
	})
	return sm.modules
}

// enterModuleGate is called by workers around each per-host scan execution.
func (sm *ScanManager) enterModuleGate() func() {
	if sm == nil {
		return func() {}
	}
	return sm.moduleState().gate.enterScan()
}

// RegisterModuleSyncHook adds fn to the hooks run after every completed
// module update+sync cycle (startup, periodic and manual sync_modules). Hooks
// run sequentially on the cycle goroutine; a panic or slow hook cannot break
// the cycle, but hooks should honour ctx.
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
	if full == "" && mc.sync != nil {
		if head, err := mc.sync.Repo().HeadCommit(context.Background()); err == nil {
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

// startModuleChannel runs the startup cycle synchronously (bounded by the
// fetch timeout) and then serves periodic and manual triggers.
func (sm *ScanManager) startModuleChannel(ctx context.Context) {
	mc := sm.moduleState()
	mc.runCycle(ctx, cycleStartup)
	mc.loopOnce.Do(func() { go mc.loop(ctx, nse.NSESyncInterval()) })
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
			mc.runCycle(ctx, cyclePeriod)
		case <-mc.trigger:
			mc.runCycle(ctx, cycleManual)
		}
	}
}

// runCycle performs one update+sync cycle. It returns the cycle error for
// tests; callers only log.
func (mc *moduleChannel) runCycle(ctx context.Context, trigger cycleTrigger) error {
	mc.cycleMu.Lock()
	defer mc.cycleMu.Unlock()
	if mc.sync == nil {
		return errors.New("module sync is not configured")
	}
	started := time.Now()
	repo := mc.sync.Repo()
	oldCommit, _ := repo.HeadCommit(ctx)
	newCommit := oldCommit

	target, fetchErr := repo.Fetch(ctx)
	switch {
	case errors.Is(fetchErr, nse.ErrAutoUpdateDisabled):
		slog.Info("Module repository auto-update disabled; using installed tree", "commit", nse.ShortCommit(oldCommit))
	case fetchErr != nil:
		slog.Warn("Module repository update failed; keeping installed tree", "trigger", string(trigger), "commit", nse.ShortCommit(oldCommit), "error", fetchErr)
	}
	moved := fetchErr == nil && target != "" && target != oldCommit
	if !moved && trigger == cyclePeriod {
		mc.setCommit(oldCommit)
		slog.Info("Module repository cycle complete", "trigger", string(trigger), "old_commit", nse.ShortCommit(oldCommit), "new_commit", nse.ShortCommit(newCommit), "changed", false, "duration", time.Since(started).Round(time.Millisecond).String())
		mc.runHooks(ctx)
		return fetchErr
	}

	if !mc.gate.lockForUpdate(ctx, mc.busyWait, mc.busyPoll) {
		slog.Warn("Scans still running; deferring module update until the next check", "trigger", string(trigger), "fetched_commit", nse.ShortCommit(target))
		return fmt.Errorf("module update deferred: scans running")
	}
	var cycleErr error
	func() {
		defer mc.gate.unlockUpdate()
		if moved {
			if err := repo.ResetTo(ctx, target); err != nil {
				slog.Warn("Module repository reset failed; keeping installed tree", "target", nse.ShortCommit(target), "error", err)
				cycleErr = err
			}
		}
		if head, err := repo.HeadCommit(ctx); err == nil {
			newCommit = head
		}
		base := filepath.Clean(repo.BasePath)
		opts := nse.SyncOptions{FreshRepos: map[string]bool{base: fetchErr == nil}}
		if oldCommit != "" && newCommit != oldCommit {
			opts.PreviousCommits = map[string]string{base: oldCommit}
		}
		report, err := mc.sync.SyncWithOptions(ctx, opts)
		if err != nil {
			slog.Warn("Failed to sync NSE scripts", "error", err)
			cycleErr = errors.Join(cycleErr, err)
		}
		if mc.templates != nil {
			if templateErr := mc.templates.InitializeSystemTemplates(ctx); templateErr != nil {
				slog.Warn("Failed to initialize system templates", "error", templateErr)
			}
		}
		slog.Info("Module repository cycle complete",
			"trigger", string(trigger),
			"old_commit", nse.ShortCommit(oldCommit),
			"new_commit", nse.ShortCommit(newCommit),
			"changed", newCommit != oldCommit,
			"scripts_added", report.Added,
			"scripts_updated", report.Updated,
			"scripts_kept_user_edits", report.Kept,
			"scripts_skipped", report.Skipped,
			"duration", time.Since(started).Round(time.Millisecond).String())
	}()
	mc.setCommit(newCommit)
	mc.runHooks(ctx)
	return errors.Join(fetchErrIfReal(fetchErr), cycleErr)
}

func fetchErrIfReal(err error) error {
	if errors.Is(err, nse.ErrAutoUpdateDisabled) {
		return nil
	}
	return err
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
			defer func() {
				if r := recover(); r != nil {
					slog.Warn("Module sync hook panicked", "hook", i, "panic", fmt.Sprint(r))
				}
			}()
			hook(ctx)
		}()
	}
}
