package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/app-scanner/modules/nmap"
	"github.com/SiriusScan/go-api/sirius"
)

type scribeFixtureModule struct {
	source   string
	defaults bool
	extra    map[string]any
}

// writeScribeModules writes scribe/manifest.json and one .lua per module into
// an existing module repo base.
func writeScribeModules(t *testing.T, base string, modules map[string]scribeFixtureModule) {
	t.Helper()
	dir := filepath.Join(base, scribe.ModuleDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	entries := map[string]any{}
	for id, module := range modules {
		if err := os.WriteFile(filepath.Join(dir, id+".lua"), []byte(module.source), 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(module.source))
		entry := map[string]any{"id": id, "path": "scribe/" + id + ".lua", "sha256": hex.EncodeToString(sum[:]),
			"dialect": "sirius", "min_api_version": 1, "title": "Fixture " + id, "description": "Fixture module " + id + ".",
			"severity": "medium", "capabilities": []string{"http.get"}, "enabled_by_default": module.defaults}
		for k, v := range module.extra {
			entry[k] = v
		}
		entries[id] = entry
	}
	data, err := json.Marshal(map[string]any{"schema_version": 1, "name": "sirius-scribe", "version": "0.0.1", "modules": entries})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, scribe.ManifestFile), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func fixtureWidgetSource(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "scribe", "testdata", "fixture-widget-review.lua"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

const idleScribeModule = `return { api_version = 1, action = function(target, args) return { data = { ok = true } } end }`

// moduleTestRepo is a module repo with NSE scripts, defaults.json and Scribe
// modules: widget-default is enabled by default, widget-extra is not.
func moduleTestRepo(t *testing.T) (string, *scribeRuntime) {
	t.Helper()
	base := useModuleRepo(t, "http-title", "fixture-default", "fixture-other")
	writeModuleDefaults(t, base, "fixture-default")
	writeScribeModules(t, base, map[string]scribeFixtureModule{
		"widget-default": {source: idleScribeModule, defaults: true},
		"widget-extra":   {source: idleScribeModule},
	})
	catalog := scribe.NewCatalog(base, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	return base, &scribeRuntime{catalog: catalog}
}

func admit(t *testing.T, template Template, resolver scribeSelectionResolver) admittedScanPlan {
	t.Helper()
	template.ID = "profile"
	if template.Type == "" {
		template.Type = CustomTemplate
	}
	template.ScanOptions.ScanTypes = []string{"vulnerability"}
	plan, err := resolveScanPlanWithModules(context.Background(), ScanOptions{TemplateID: "profile"},
		func(context.Context, string) (*Template, error) { return &template, nil }, resolver, nil)
	if err != nil {
		t.Fatalf("admission failed: %v", err)
	}
	return plan
}

func TestSiriusDefaultsSelectsDefaultModules(t *testing.T) {
	_, runtime := moduleTestRepo(t)
	for _, tc := range []struct {
		name       string
		template   Template
		wantNSE    []string
		wantScribe []string
		defaults   bool
	}{
		{"custom with sirius:defaults", Template{EnabledScripts: []string{"http-title", "sirius:defaults"}},
			[]string{"http-title", "fixture-default"}, []string{"widget-default"}, true},
		{"custom without it runs exactly its list", Template{EnabledScripts: []string{"http-title", "scribe:widget-extra"}},
			[]string{"http-title"}, []string{"widget-extra"}, false},
		{"sirius:defaults alone runs only the defaults", Template{EnabledScripts: []string{"sirius:defaults"}},
			[]string{"fixture-default"}, []string{"widget-default"}, true},
		{"explicit and defaults deduplicated in stable order", Template{EnabledScripts: []string{"scribe:widget-extra", "scribe:widget-default", "sirius:defaults"}},
			nil, []string{"widget-extra", "widget-default"}, true},
		{"system template", Template{Type: SystemTemplate, EnabledScripts: []string{"http-title"}},
			[]string{"http-title", "fixture-default"}, []string{"widget-default"}, true},
		{"wildcard", Template{EnabledScripts: []string{"*"}}, nil, []string{"widget-default"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := admit(t, tc.template, runtime)
			if tc.wantNSE != nil && !slices.Equal(plan.scriptSelection, tc.wantNSE) {
				t.Fatalf("nse = %q, want %q", plan.scriptSelection, tc.wantNSE)
			}
			if !slices.Equal(plan.scribeSelection, tc.wantScribe) || plan.includeDefaultModules != tc.defaults {
				t.Fatalf("scribe = %q defaults = %v", plan.scribeSelection, plan.includeDefaultModules)
			}
			for _, entry := range append(slices.Clone(plan.scriptSelection), plan.scribeSelection...) {
				if strings.Contains(entry, ":") {
					t.Fatalf("reserved entry leaked into a selection: %q", entry)
				}
			}
		})
	}
	with := admit(t, Template{EnabledScripts: []string{"http-title", "sirius:defaults"}}, runtime)
	without := admit(t, Template{EnabledScripts: []string{"http-title"}}, runtime)
	if with.digest == without.digest {
		t.Fatal("sirius:defaults is not reflected in the plan digest")
	}
}

func TestAdmissionDropsUnsafeEntriesWithoutFailing(t *testing.T) {
	_, runtime := moduleTestRepo(t)
	long := strings.Repeat("a", 129)
	plan := admit(t, Template{EnabledScripts: []string{
		"http-title", "a,b", "default and safe", "--script-args=x", "../x", long, "vuln",
		"scribe:Bad Id", "scribe:not-in-catalog", "scribe:widget-extra",
	}}, runtime)
	if !slices.Equal(plan.scriptSelection, []string{"http-title"}) {
		t.Fatalf("nse = %q", plan.scriptSelection)
	}
	if !slices.Equal(plan.droppedNSE, []string{"a,b", "default and safe", "--script-args=x", "../x", long, "vuln"}) {
		t.Fatalf("dropped nse = %q", plan.droppedNSE)
	}
	if !slices.Equal(plan.scribeSelection, []string{"widget-extra"}) || !slices.Equal(plan.droppedScribe, []string{"Bad Id", "not-in-catalog"}) {
		t.Fatalf("scribe = %q dropped = %q", plan.scribeSelection, plan.droppedScribe)
	}
	// Exactly one verified name reaches nmap.
	config := capturedNmapConfig(t, plan)
	if !slices.Equal(config.ScriptList, []string{"http-title"}) || config.ServiceDetectionOnly {
		t.Fatalf("nmap config = %+v", config)
	}
}

func capturedNmapConfig(t *testing.T, plan admittedScanPlan) nmap.ScanConfig {
	t.Helper()
	factory := NewScanToolFactory()
	factory.SetOptions(plan.currentScanOptions)
	strategy := factory.CreateTool("vulnerability").(*NmapStrategy)
	plan.configureNmap(strategy)
	var got nmap.ScanConfig
	if _, err := strategy.executeWithContext(context.Background(), "192.0.2.1", func(c nmap.ScanConfig) (sirius.Host, error) {
		got = c
		return sirius.Host{}, nil
	}); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestTemplateWithoutModulesNeverRunsEverything(t *testing.T) {
	_, runtime := moduleTestRepo(t)
	// No entries at all: admitted fail-open as service detection only (never widened to wildcard).
	template := Template{ID: "empty", Type: CustomTemplate, ScanOptions: TemplateOptions{ScanTypes: []string{"vulnerability"}}}
	emptyPlan, err := resolveScanPlanWithModules(context.Background(), ScanOptions{TemplateID: "empty"},
		func(context.Context, string) (*Template, error) { return &template, nil }, runtime, nil)
	if err != nil {
		t.Fatalf("empty custom template should fail open: %v", err)
	}
	if cfg := capturedNmapConfig(t, emptyPlan); !cfg.ServiceDetectionOnly || len(cfg.ScriptList) != 0 || len(cfg.Protocols) != 0 {
		t.Fatalf("empty selection widened: %+v", cfg)
	}
	// Only entries that all get dropped: service detection only, no Scribe.
	plan := admit(t, Template{EnabledScripts: []string{"fixture-unknown", "vuln", "scribe:missing"}}, runtime)
	if len(plan.scriptSelection) != 0 || len(plan.scribeSelection) != 0 || plan.includeDefaultModules {
		t.Fatalf("plan = %+v", plan)
	}
	config := capturedNmapConfig(t, plan)
	if !config.ServiceDetectionOnly || len(config.ScriptList) != 0 || len(config.Protocols) != 0 {
		t.Fatalf("emptied selection widened: %+v", config)
	}
}

// End to end: a template that lists only a Scribe module runs nmap as -sV
// with no scripts, then the module. nmap reports the port as service "http"
// with an ssl tunnel; the module's rule accepts it and its HTTPS request to a
// self-signed server succeeds, so the review record is submitted.
func TestScribeOnlyTemplateRunsServiceDetectionThenScribeOverTLS(t *testing.T) {
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "test-key")
	var probes sync.Map
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probes.Store(r.URL.Path, r.TLS != nil)
		w.Header().Set("X-Fixture-Widget-Channel", "legacy")
		w.Header().Set("X-Fixture-Widget-Build", "7")
		_, _ = w.Write([]byte("<html>fixture-widget-console</html>"))
	}))
	defer target.Close()
	ip, portText, _ := net.SplitHostPort(target.Listener.Addr().String())
	port, _ := strconv.Atoi(portText)

	var mu sync.Mutex
	var submitted []SourcedHostRequest
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request SourcedHostRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		submitted = append(submitted, request)
		mu.Unlock()
	}))
	defer api.Close()

	base := useModuleRepo(t, "http-title")
	writeScribeModules(t, base, map[string]scribeFixtureModule{"fixture-widget": {source: fixtureWidgetSource(t), extra: map[string]any{
		"cve": []string{"CVE-2099-0042"}, "severity": "high", "review": map[string]any{"path": "confidence.stack.score", "min": 2},
	}}})
	catalog := scribe.NewCatalog(base, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	runtime := &scribeRuntime{catalog: catalog, runner: runner}

	plan := admit(t, Template{EnabledScripts: []string{"scribe:fixture-widget"}}, runtime)
	var config nmap.ScanConfig
	previous := nmapScanWithConfig
	nmapScanWithConfig = func(c nmap.ScanConfig) (sirius.Host, error) {
		config = c
		xml := fmt.Sprintf(`<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="%s" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="%d"><state state="open"/><service name="http" product="FixtureWidget" tunnel="ssl"/></port>
</ports></host></nmaprun>`, ip, port)
		return nmap.ParseScanOutput(c.Ctx, xml)
	}
	t.Cleanup(func() { nmapScanWithConfig = previous })

	kv := &fakeKVStore{data: map[string]string{"scan:a": encodeTestScan(t, activeTestScan("a", 1))}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	factory := NewScanToolFactory()
	factory.SetOptions(plan.currentScanOptions)
	sm := &ScanManager{
		ctx: ctx, cancel: cancel, currentScanID: "a", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
		scribe: runtime, admittedScanPlan: plan, toolFactory: factory,
	}
	reports := inventoryReportTally{}
	if err := sm.runVulnerabilityPhase(ctx, ip, "", nil, &reports); err != nil {
		t.Fatal(err)
	}
	if !config.ServiceDetectionOnly || len(config.ScriptList) != 0 {
		t.Fatalf("nmap did not run service detection only: %+v", config)
	}
	if overTLS, ok := probes.Load("/fixture-widget/status"); !ok || overTLS != true {
		t.Fatal("module did not reach the self-signed HTTPS endpoint")
	}
	mu.Lock()
	defer mu.Unlock()
	var scribeHost *SourcedHostRequest
	for i := range submitted {
		if submitted[i].Source.Name == scribe.SourceName {
			scribeHost = &submitted[i]
		}
	}
	if scribeHost == nil || len(scribeHost.Host.Vulnerabilities) != 1 {
		t.Fatalf("scribe submission = %+v (all %d)", scribeHost, len(submitted))
	}
	vuln := scribeHost.Host.Vulnerabilities[0]
	if vuln.VID != "SIRIUS-REVIEW-CVE-2099-0042" || vuln.Metadata["service"] != "http" || vuln.Metadata["port"] != float64(port) {
		t.Fatalf("record = %+v", vuln)
	}
}

func TestScribeCatalogCommitMatchesModuleChannel(t *testing.T) {
	sm, head := moduleFixture(t)
	dir := sm.nseSync.Repo().BasePath
	writeScribeModules(t, dir, map[string]scribeFixtureModule{"widget-default": {source: idleScribeModule, defaults: true}})
	kv := &fakeKVStore{data: map[string]string{}, expires: map[string]int{}}
	sm.scribe = &scribeRuntime{catalog: scribe.NewCatalog(dir, kv)}
	sm.wireScribeModuleSync()
	_ = sm.moduleState().runCycle(context.Background(), cycleManual)

	raw, ok := kv.data[scribe.ValKeyManifestKey]
	if !ok {
		t.Fatal("module sync did not publish scribe:manifest")
	}
	var manifest struct {
		Commit  string                     `json:"commit"`
		Modules map[string]json.RawMessage `json:"modules"`
	}
	if err := json.Unmarshal([]byte(raw), &manifest); err != nil {
		t.Fatal(err)
	}
	_, full := sm.ModuleRepoCommit()
	if manifest.Commit != full || full != head || len(manifest.Modules) != 1 {
		t.Fatalf("scribe commit %q, channel commit %q, head %q, modules %d", manifest.Commit, full, head, len(manifest.Modules))
	}
	if _, ok := kv.data[scribe.ValKeyModulePrefix+"widget-default"]; !ok {
		t.Fatal("module key not published")
	}
}

func TestVulnerabilityTemplateIgnoresBlankEntries(t *testing.T) {
	_, runtime := moduleTestRepo(t)
	plan := admit(t, Template{EnabledScripts: []string{"http-title", " "}}, runtime)
	if !slices.Equal(plan.scriptSelection, []string{"http-title"}) || len(plan.droppedNSE) != 0 {
		t.Fatalf("admitted selection = %q, dropped = %q", plan.scriptSelection, plan.droppedNSE)
	}
	for _, scripts := range [][]string{nil, {" "}} {
		if err := validateNamedNetworkPlan([]string{"vulnerability"}, scripts); err == nil {
			t.Fatalf("empty vulnerability selection accepted: %q", scripts)
		}
	}
}

func TestHighRiskTemplateSelectsCuratedScriptsAndDefaultScribeModule(t *testing.T) {
	base := useModuleRepo(t, "rsa-vuln-roca", "smb2-security-mode", "sshv1", "ssl-dh-params", "ssl-poodle")
	writeModuleDefaults(t, base)
	writeScribeModules(t, base, map[string]scribeFixtureModule{
		"cve-2026-142748": {source: idleScribeModule, defaults: true, extra: map[string]any{
			"review": map[string]any{"path": "confidence.stack.score", "min": 1},
		}},
	})
	catalog := scribe.NewCatalog(base, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	module, ok := catalog.Lookup("cve-2026-142748")
	if !ok {
		t.Fatal("cve-2026-142748 not loaded from scribe/manifest.json")
	}
	if !module.EnabledByDefault {
		t.Fatal("cve-2026-142748 EnabledByDefault = false, want true")
	}
	if module.Review == nil || module.Review.Path != "confidence.stack.score" || module.Review.Min == nil || *module.Review.Min != 1 {
		t.Fatalf("cve-2026-142748 Review = %+v, want Path=confidence.stack.score Min=1", module.Review)
	}
	plan := admit(t, Template{Type: SystemTemplate, EnabledScripts: []string{"*"}}, &scribeRuntime{catalog: catalog})
	wantNSE := []string{"rsa-vuln-roca", "smb2-security-mode", "sshv1", "ssl-dh-params", "ssl-poodle"}
	if !slices.Equal(plan.scriptSelection, wantNSE) {
		t.Fatalf("high-risk scriptSelection = %q, want %q", plan.scriptSelection, wantNSE)
	}
	if !slices.Equal(plan.scribeSelection, []string{"cve-2026-142748"}) {
		t.Fatalf("high-risk scribeSelection = %q, want [cve-2026-142748]", plan.scribeSelection)
	}
	if len(plan.droppedNSE) != 0 || len(plan.droppedScribe) != 0 {
		t.Fatalf("dropped nse=%q scribe=%q, want none", plan.droppedNSE, plan.droppedScribe)
	}
}

func TestAdmissionTemplateLookupDoesNotHoldModuleGate(t *testing.T) {
	ctx := context.Background()
	gate := newModuleGate()
	started, unblock := make(chan struct{}), make(chan struct{})
	done := make(chan struct{})
	defer func() {
		close(unblock)
		<-done
	}()
	go func() {
		defer close(done)
		_, _ = resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: "fixture"}, func(context.Context, string) (*Template, error) {
			close(started)
			<-unblock
			return nil, nil
		}, nil, gate)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("template lookup did not start")
	}
	if !gate.lockForUpdate(ctx, 100*time.Millisecond) {
		t.Fatal("slow template lookup held the gate")
	}
	gate.unlockUpdate()
}
