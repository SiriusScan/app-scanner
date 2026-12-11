package scribe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// reviewModule reports a patch-review candidate when the fixture build header
// is present, and an inconclusive result otherwise.
const reviewModule = `
return {
  api_version = 1,
  rule = function(target, args)
    return target.protocol == "tcp" and target.port > 0
  end,
  action = function(target, args)
    local response = sirius.call("http.get", "/")
    local build = response.headers["x-fixture-build"]
    if build ~= nil then
      return { verdict = "unknown", data = { patch_review_candidate = true, cve = "CVE-2099-0002", build = build[1], status = response.status } }
    end
    return { verdict = "unknown", data = { status = response.status } }
  end
}`

// findingModule reports one neutral finding when the body has a marker.
const findingModule = `
return {
  api_version = 1,
  action = function(target, args)
    local response = sirius.call("http.head", "/")
    local body = sirius.call("http.get", "/marker").body
    if string.find(body, "fixture-marker", 1, true) then
      return { verdict = "vulnerable", findings = { {
        id = "marker-exposed", title = "Fixture marker exposed", severity = "low",
        evidence = "marker found on " .. target.service, references = { "https://example.test/fixture" }
      } } }
    end
    return { verdict = "not_vulnerable" }
  end
}`

const loopModule = `return { api_version = 1, action = function(target, args) while true do end end }`

const undeclaredCapabilityModule = `return { api_version = 1, action = function(target, args) return { data = { r = sirius.call("http.get", "/").status } } end }`

func newTestRunner(t *testing.T, c *Catalog, options Options) *Runner {
	t.Helper()
	runner, err := NewRunner(c, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runner.Close)
	return runner
}

func TestRunForHostEndToEnd(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Fixture-Build", "7.1")
		if r.URL.Path == "/marker" {
			_, _ = w.Write([]byte("<html>fixture-marker</html>"))
		}
	}))
	defer server.Close()
	ip, port := endpoint(t, server)

	repo := newFixtureRepo(t)
	repo.add("review-fixture", reviewModule, map[string]any{"title": "Review fixture", "cve": []string{"CVE-2099-0002"}, "enabled_by_default": true})
	repo.add("finding-fixture", findingModule, map[string]any{"capabilities": []string{"http.get", "http.head"}})
	repo.add("idle-fixture", neutralModule, nil)
	runner := newTestRunner(t, repo.catalog(nil), Options{})

	facts := HostFacts{IP: ip, Ports: []PortFact{
		{Port: int(port), Protocol: "tcp", State: "open", Service: "https", Product: "FixtureServer", Version: "7.1", TLS: true},
		{Port: 1, Protocol: "udp", State: "open"},     // open UDP is passed to rules
		{Port: 2, Protocol: "tcp", State: "filtered"}, // not open: no target
	}}
	records, summary, err := runner.RunForHost(context.Background(), facts, Selection{IDs: []string{"finding-fixture", "missing-fixture"}, IncludeDefaults: true})
	if err != nil {
		t.Fatal(err)
	}
	// finding-fixture has no rule so it attempts both TCP and UDP targets; review-fixture's rule skips UDP.
	if summary.Modules != 2 || summary.Targets != 2 || summary.Tasks != 4 || summary.Completed != 2 || summary.Skipped != 1 || summary.Failed != 1 ||
		!slices.Equal(summary.Missing, []string{"missing-fixture"}) || summary.Records != 2 {
		t.Fatalf("summary = %+v", summary)
	}
	byVID := map[string]int{}
	for i, r := range records {
		byVID[r.VID] = i
	}
	review, ok := byVID["SIRIUS-REVIEW-CVE-2099-0002"]
	if !ok {
		t.Fatalf("no review record in %v", records)
	}
	rr := records[review]
	if rr.RiskScore != 0 || rr.Confidence != 0.3 || rr.Title != "Review fixture: patch review candidate" || rr.Metadata["port"] != int(port) {
		t.Fatalf("review record = %+v", rr)
	}
	if data, isMap := rr.Metadata["data"].(map[string]any); !isMap || data["build"] != "7.1" {
		t.Fatalf("review data = %#v", rr.Metadata["data"])
	}
	finding, ok := byVID["SCRIBE-FINDING-FIXTURE-MARKER-EXPOSED"]
	if !ok {
		t.Fatalf("no finding record in %v", records)
	}
	fr := records[finding]
	if fr.Confidence != 0.9 || fr.RiskScore != 2.0 || fr.Metadata["evidence"] != "marker found on https" || fr.Metadata["module_sha256"] == "" {
		t.Fatalf("finding record = %+v", fr)
	}
}

func TestRunForHostFallbackFactsUseModuleRules(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Fixture-Build", "1")
	}))
	defer server.Close()
	ip, port := endpoint(t, server)
	repo := newFixtureRepo(t)
	repo.add("review-fixture", reviewModule, nil)
	runner := newTestRunner(t, repo.catalog(nil), Options{})

	// Enumeration-only facts: open port, no service identity.
	records, summary, err := runner.RunForHost(context.Background(), HostFacts{IP: ip, Ports: []PortFact{{Port: int(port)}}}, Selection{IDs: []string{"scribe:review-fixture"}})
	if err != nil || summary.Completed != 1 || len(records) != 1 || records[0].Metadata["service"] != nil {
		t.Fatalf("err=%v summary=%+v records=%+v", err, summary, records)
	}
}

func TestRunForHostLimitsAndGrantsDoNotFailTheRun(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Fixture-Build", "1")
	}))
	defer server.Close()
	ip, port := endpoint(t, server)
	repo := newFixtureRepo(t)
	repo.add("loop-fixture", loopModule, nil)
	repo.add("undeclared-fixture", undeclaredCapabilityModule, map[string]any{"capabilities": []string{}})
	repo.add("review-fixture", reviewModule, nil)
	runner := newTestRunner(t, repo.catalog(nil), Options{})

	start := time.Now()
	records, summary, err := runner.RunForHost(context.Background(),
		HostFacts{IP: ip, Ports: []PortFact{{Port: int(port), Service: "http"}}},
		Selection{IDs: []string{"loop-fixture", "undeclared-fixture", "review-fixture"}})
	if err != nil {
		t.Fatalf("a failing module must not fail the run: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Fatalf("infinite loop was not cut off (%s)", elapsed)
	}
	if summary.Failed != 1 || summary.Completed != 2 || len(records) != 1 {
		t.Fatalf("summary=%+v records=%+v", summary, records)
	}
	joined := strings.Join(summary.Failures, "\n")
	if !strings.Contains(joined, "loop-fixture") {
		t.Fatalf("failures = %v", summary.Failures)
	}
}

func TestRunForHostWithoutSelectionOrFactsDoesNothing(t *testing.T) {
	repo := newFixtureRepo(t)
	repo.add("review-fixture", reviewModule, map[string]any{"enabled_by_default": true})
	runner := newTestRunner(t, repo.catalog(nil), Options{})
	for _, tc := range []struct {
		facts HostFacts
		sel   Selection
	}{
		{HostFacts{IP: "127.0.0.1", Ports: []PortFact{{Port: 80}}}, Selection{}},
		{HostFacts{IP: "127.0.0.1"}, Selection{IncludeDefaults: true}},
		{HostFacts{IP: "not-an-ip", Ports: []PortFact{{Port: 80}}}, Selection{IncludeDefaults: true}},
	} {
		records, summary, err := runner.RunForHost(context.Background(), tc.facts, tc.sel)
		if err != nil || summary.Tasks != 0 || len(records) != 0 {
			t.Errorf("%+v: err=%v summary=%+v", tc, err, summary)
		}
	}
}

func TestRunnerHTTPTimeoutLeavesBudgetAfterFirstSlowRequest(t *testing.T) {
	if def := (Options{}).withDefaults().ScriptTimeout; def < 20*time.Second {
		t.Fatalf("default ScriptTimeout = %s, want >= 20s", def)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			time.Sleep(1500 * time.Millisecond)
			return
		}
		w.Header().Set("X-Fixture-Build", "1")
	}))
	defer server.Close()
	ip, port := endpoint(t, server)
	source := `
return {
  api_version = 1,
  action = function(target, args)
    local ok1 = pcall(sirius.call, "http.get", "/slow")
    local ok2, r2 = pcall(sirius.call, "http.get", "/fast")
    if ok2 and r2.headers["x-fixture-build"] ~= nil then
      return { verdict = "unknown", data = { patch_review_candidate = true, slow_ok = ok1, fast_status = r2.status } }
    end
    return { verdict = "unknown" }
  end
}`
	repo := newFixtureRepo(t)
	repo.add("budget-fixture", source, map[string]any{"title": "Budget fixture", "cve": []string{"CVE-2099-0009"}})
	runner := newTestRunner(t, repo.catalog(nil), Options{ScriptTimeout: 2 * time.Second})
	records, summary, err := runner.RunForHost(context.Background(), HostFacts{IP: ip, Ports: []PortFact{{Port: int(port), Service: "http"}}}, Selection{IDs: []string{"budget-fixture"}})
	if err != nil || summary.Completed != 1 || len(records) != 1 {
		t.Fatalf("err=%v summary=%+v records=%+v", err, summary, records)
	}
	if data, _ := records[0].Metadata["data"].(map[string]any); data["slow_ok"] != false {
		t.Fatalf("expected slow request to fail cleanly inside pcall, got data=%v", data)
	}
}

func TestSourceVersionIncludesModuleCommit(t *testing.T) {
	repo := newFixtureRepo(t)
	c := repo.catalog(nil)
	runner := newTestRunner(t, c, Options{})
	if got := runner.SourceVersion(); got != EngineVersion() || !strings.HasPrefix(got, "v") {
		t.Fatalf("source version = %q", got)
	}
	c.snap.commit = strings.Repeat("c", 40)
	if got := runner.SourceVersion(); got != EngineVersion()+"+cccccccccccc" {
		t.Fatalf("source version = %q", got)
	}
}

func TestHostObservationsHaveNoCapabilityGrants(t *testing.T) {
	repo := newFixtureRepo(t)
	const script = `return {api_version=1,action=function() sirius.call("http.head") end}`
	repo.add("offline", script, map[string]any{"target_scope": "host", "capabilities": []string{}})
	repo.add("misconfigured", script, map[string]any{"target_scope": "host", "capabilities": []string{"http.head"}})
	repo.add("typo", script, map[string]any{"target_scope": "hsot"})
	repo.add("bad-input", script, map[string]any{"target_scope": "host", "host_input": "unknown"})
	repo.add("endpoint-input", script, map[string]any{"host_input": "clock_samples"})
	cat := repo.catalog(nil)
	for _, id := range []string{"misconfigured", "typo", "bad-input", "endpoint-input"} {
		if _, ok := cat.Lookup(id); ok {
			t.Fatalf("admitted %s", id)
		}
	}
	runner := newTestRunner(t, cat, Options{})
	_, summary, err := runner.RunForHost(context.Background(), HostFacts{IP: "192.0.2.77", Ports: []PortFact{{Port: 22, State: "open"}}}, Selection{IDs: []string{"offline"}})
	if err != nil || summary.Tasks != 1 || summary.Targets != 1 || summary.Failed != 1 || len(summary.Failures) != 1 || !strings.Contains(summary.Failures[0], "denied") {
		t.Fatalf("expected capability denial before HTTP argument processing, got %+v, %v", summary, err)
	}
}

func TestScanScopeSeparatesInputsAndDeniesCapabilities(t *testing.T) {
	repo := newFixtureRepo(t)
	const scanSource = `return {api_version=1, action=function(t,a)
		assert(t.host=="scan" and t.port==0 and a.port_index and not a.mac_groups)
		return {verdict="unknown", data={count=a.port_index.count}}
	end}`
	const blocked = `return {api_version=1, action=function() sirius.call("http.head") end}`
	entry := func(input string) map[string]any {
		return map[string]any{"target_scope": "scan", "capabilities": []string{}, "scan_input": input}
	}
	repo.add("scan-index", scanSource, entry("port_index"))
	repo.add("scan-denied", blocked, entry("mac_groups"))
	repo.add("bad-scan-input", scanSource, entry("unknown"))
	repo.add("bad-scan-cap", blocked, map[string]any{"target_scope": "scan", "scan_input": "port_index", "capabilities": []string{"http.head"}})
	c := repo.catalog(nil)
	for _, id := range []string{"bad-scan-input", "bad-scan-cap"} {
		if _, ok := c.Lookup(id); ok {
			t.Fatalf("accepted %s", id)
		}
	}
	r := newTestRunner(t, c, Options{})
	selection := Selection{IDs: []string{"scan-index", "scan-denied"}}
	if _, summary, err := r.RunForHost(context.Background(), HostFacts{IP: "192.0.2.1", Ports: []PortFact{{Port: 80}}}, selection); err != nil || summary.Tasks != 0 {
		t.Fatalf("scan module dispatched per host: %+v, %v", summary, err)
	}
	modules, _ := r.Resolve(selection)
	got, err := r.RunForScan(context.Background(), modules, map[string]any{"port_index": map[string]any{"count": 3}, "mac_groups": map[string]any{}})
	counter, _ := got["scan-index"].(map[string]any)
	denied, _ := got["scan-denied"].(map[string]any)
	if err == nil || counter["count"] != int64(3) || denied["status"] != "error" {
		t.Fatalf("scan results %+v, error %v", got, err)
	}
}
