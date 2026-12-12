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

// verdictModule reports a vulnerable verdict when the fixture build header
// is present, and an inconclusive result otherwise.
const verdictModule = `
return {
  api_version = 1,
  rule = function(target, args)
    return target.protocol == "tcp" and target.port > 0
  end,
  action = function(target, args)
    local response = sirius.call("http.get", "/")
    local build = response.headers["x-fixture-build"]
    if build ~= nil then
      return { verdict = "vulnerable", data = { cve = "CVE-2099-0002", build = build[1], status = response.status } }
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
	repo.add("verdict-fixture", verdictModule, map[string]any{"title": "Verdict fixture", "cve": []string{"CVE-2099-0002"}, "severity": "high", "enabled_by_default": true})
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
	// finding-fixture has no rule so it attempts both TCP and UDP targets; verdict-fixture's rule skips UDP.
	if summary.Modules != 2 || summary.Targets != 2 || summary.Tasks != 4 || summary.Completed != 2 || summary.Skipped != 1 || summary.Failed != 1 ||
		!slices.Equal(summary.Missing, []string{"missing-fixture"}) || summary.Records != 2 {
		t.Fatalf("summary = %+v", summary)
	}
	byVID := map[string]int{}
	for i, r := range records {
		byVID[r.VID] = i
	}
	verdictIdx, ok := byVID["CVE-2099-0002"]
	if !ok {
		t.Fatalf("no verdict record in %v", records)
	}
	vr := records[verdictIdx]
	if vr.RiskScore != 7.5 || vr.Confidence != 0.9 || vr.Title != "Verdict fixture" || vr.Metadata["port"] != int(port) {
		t.Fatalf("verdict record = %+v", vr)
	}
	if data, isMap := vr.Metadata["data"].(map[string]any); !isMap || data["build"] != "7.1" {
		t.Fatalf("verdict data = %#v", vr.Metadata["data"])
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
	repo.add("verdict-fixture", verdictModule, nil)
	runner := newTestRunner(t, repo.catalog(nil), Options{})

	// Enumeration-only facts: open port, no service identity.
	records, summary, err := runner.RunForHost(context.Background(), HostFacts{IP: ip, Ports: []PortFact{{Port: int(port)}}}, Selection{IDs: []string{"scribe:verdict-fixture"}})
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
	repo.add("verdict-fixture", verdictModule, nil)
	runner := newTestRunner(t, repo.catalog(nil), Options{})

	start := time.Now()
	records, summary, err := runner.RunForHost(context.Background(),
		HostFacts{IP: ip, Ports: []PortFact{{Port: int(port), Service: "http"}}},
		Selection{IDs: []string{"loop-fixture", "undeclared-fixture", "verdict-fixture"}})
	if err != nil {
		t.Fatalf("a failing module must not fail the run: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Fatalf("infinite loop was not cut off (%s)", elapsed)
	}
	if summary.Failed != 2 || summary.Completed != 1 || len(records) != 1 {
		t.Fatalf("summary=%+v records=%+v", summary, records)
	}
	joined := strings.Join(summary.Failures, "\n")
	if !strings.Contains(joined, "loop-fixture") || !strings.Contains(joined, "undeclared-fixture") || !strings.Contains(joined, "denied") {
		t.Fatalf("failures = %v", summary.Failures)
	}
}

func TestRunForHostWithoutSelectionOrFactsDoesNothing(t *testing.T) {
	repo := newFixtureRepo(t)
	repo.add("verdict-fixture", verdictModule, map[string]any{"enabled_by_default": true})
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
      return { verdict = "vulnerable", data = { slow_ok = ok1, fast_status = r2.status } }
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
