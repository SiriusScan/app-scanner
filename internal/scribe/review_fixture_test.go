package scribe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdk "github.com/SiriusScan/scribe"
)

// fixtureWidgetSource is a neutral module with the output shape of a
// manifest-driven patch-review module (see testdata/fixture-widget-review.lua).
func fixtureWidgetSource(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "fixture-widget-review.lua"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

var fixtureWidgetReview = map[string]any{"path": "confidence.stack.score", "min": 2}

func fixtureWidgetEntry(review any) map[string]any {
	entry := map[string]any{
		"title": "Fixture widget check", "description": "Fixture widget release check.",
		"cve": []string{"CVE-2099-0042"}, "severity": "high", "capabilities": []string{"http.get"},
	}
	if review != nil {
		entry["review"] = review
	}
	return entry
}

func TestParseReviewRule(t *testing.T) {
	for _, tc := range []struct {
		raw     string
		valid   bool
		wantMin *float64
	}{
		{raw: `{"path":"confidence.stack.score","min":2}`, valid: true, wantMin: ptr(2)},
		{raw: `{"path":"flag"}`, valid: true},
		{raw: `{"path":"a.b.c.d.e.f.g.h","min":-1.5}`, valid: true, wantMin: ptr(-1.5)},
		{raw: `{"path":"a.b.c.d.e.f.g.h.i"}`},
		{raw: `{"path":""}`},
		{raw: `{"path":"a..b"}`},
		{raw: `{"path":"a-b"}`},
		{raw: `{"path":"` + strings.Repeat("a", 65) + `"}`},
		{raw: `{"path":"a","min":"2"}`},
		{raw: `{"path":"a","min":1e999}`},
		{raw: `{"min":2}`},
		{raw: `"confidence.stack.score"`},
	} {
		rule, err := parseReviewRule(json.RawMessage(tc.raw))
		if tc.valid != (err == nil) {
			t.Errorf("%s: err = %v, want valid=%v", tc.raw, err, tc.valid)
			continue
		}
		if tc.valid && (tc.wantMin == nil) != (rule.Min == nil) || tc.wantMin != nil && rule != nil && rule.Min != nil && *rule.Min != *tc.wantMin {
			t.Errorf("%s: rule = %+v", tc.raw, rule)
		}
	}
}

func ptr(v float64) *float64 { return &v }

func TestInvalidReviewRuleIsIgnoredNotFatal(t *testing.T) {
	repo := newFixtureRepo(t)
	repo.add("fixture-widget", fixtureWidgetSource(t), fixtureWidgetEntry(map[string]any{"path": "bad path!", "min": 2}))
	repo.add("fixture-flag", neutralModule, fixtureWidgetEntry(map[string]any{"path": "flag"}))
	c := repo.catalog(nil)
	widget, ok := c.Lookup("fixture-widget")
	if !ok || widget.Review != nil {
		t.Fatalf("module with an invalid review rule must load without it: ok=%v review=%+v", ok, widget.Review)
	}
	flag, ok := c.Lookup("fixture-flag")
	if !ok || flag.Review == nil || flag.Review.Path != "flag" || flag.Review.Min != nil {
		t.Fatalf("valid review rule not loaded: %+v", flag.Review)
	}
}

func TestIsReviewCandidate(t *testing.T) {
	two := 2.0
	numeric := Module{ManifestEntry: ManifestEntry{ID: "m", Review: &ReviewRule{Path: "confidence.stack.score", Min: &two}}}
	boolean := Module{ManifestEntry: ManifestEntry{ID: "m", Review: &ReviewRule{Path: "flags.review"}}}
	none := Module{ManifestEntry: ManifestEntry{ID: "m"}}
	stack := func(score any) map[string]any {
		return map[string]any{"confidence": map[string]any{"stack": map[string]any{"score": score, "basis": "x"}}}
	}
	for _, tc := range []struct {
		name   string
		module Module
		data   map[string]any
		want   bool
	}{
		{"flag without rule", none, map[string]any{"patch_review_candidate": true}, true},
		{"flag false", none, map[string]any{"patch_review_candidate": false}, false},
		{"flag string", none, map[string]any{"patch_review_candidate": "true"}, false},
		{"flag overrides rule", numeric, map[string]any{"patch_review_candidate": true}, true},
		{"rule int at threshold", numeric, stack(int64(2)), true},
		{"rule float above", numeric, stack(3.5), true},
		{"rule below threshold", numeric, stack(int64(1)), false},
		{"rule wrong type string", numeric, stack("3"), false},
		{"rule wrong type bool", numeric, stack(true), false},
		{"rule missing path", numeric, map[string]any{"confidence": map[string]any{"detection": map[string]any{"score": int64(5)}}}, false},
		{"rule path through non-object", numeric, map[string]any{"confidence": "high"}, false},
		{"rule nil data", numeric, nil, false},
		{"bool rule true", boolean, map[string]any{"flags": map[string]any{"review": true}}, true},
		{"bool rule number", boolean, map[string]any{"flags": map[string]any{"review": int64(1)}}, false},
		{"no rule, no flag", none, stack(int64(9)), false},
	} {
		if got := IsReviewCandidate(tc.module, tc.data); got != tc.want {
			t.Errorf("%s: IsReviewCandidate = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// widgetServer answers the fixture module's probe with the given build and
// channel headers; an empty build omits the console marker and header.
func widgetServer(t *testing.T, tlsServer bool, build, channel string) *httptest.Server {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/fixture-widget/status" {
			http.NotFound(w, r)
			return
		}
		if channel != "" {
			w.Header().Set("X-Fixture-Widget-Channel", channel)
		}
		if build != "" {
			w.Header().Set("X-Fixture-Widget-Build", build)
			_, _ = w.Write([]byte("<html>fixture-widget-console</html>"))
		}
	})
	var server *httptest.Server
	if tlsServer {
		server = httptest.NewTLSServer(handler)
	} else {
		server = httptest.NewServer(handler)
	}
	t.Cleanup(server.Close)
	return server
}

func TestFixtureWidgetModuleMappingRules(t *testing.T) {
	source := fixtureWidgetSource(t)
	for _, tc := range []struct {
		name           string
		review         any
		build, channel string
		wantVerdict    sdk.Verdict
		wantVID        string // "" means no record
	}{
		{name: "b: vulnerable verdict without findings", review: fixtureWidgetReview, build: "broken-1", channel: "legacy", wantVerdict: sdk.Vulnerable, wantVID: "CVE-2099-0042"},
		{name: "c: manifest rule at threshold", review: fixtureWidgetReview, build: "7", channel: "legacy", wantVerdict: sdk.Unknown, wantVID: "SIRIUS-REVIEW-CVE-2099-0042"},
		{name: "c: below threshold", review: fixtureWidgetReview, build: "7", channel: "current", wantVerdict: sdk.Unknown},
		{name: "c: wrong value type", review: map[string]any{"path": "confidence.stack.basis", "min": 2}, build: "7", channel: "legacy", wantVerdict: sdk.Unknown},
		{name: "c: missing path", review: map[string]any{"path": "confidence.patch.score", "min": 2}, build: "7", channel: "legacy", wantVerdict: sdk.Unknown},
		{name: "c: no review rule", build: "7", channel: "legacy", wantVerdict: sdk.Unknown},
		{name: "d: not vulnerable", review: fixtureWidgetReview, build: "fixed-2", channel: "legacy", wantVerdict: sdk.NotVulnerable},
		{name: "d: nothing detected", review: fixtureWidgetReview, wantVerdict: sdk.NotVulnerable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := widgetServer(t, false, tc.build, tc.channel)
			ip, port := endpoint(t, server)
			repo := newFixtureRepo(t)
			repo.add("fixture-widget", source, fixtureWidgetEntry(tc.review))
			runner := newTestRunner(t, repo.catalog(nil), Options{})
			module, _ := runner.Catalog().Lookup("fixture-widget")
			var results []sdk.Result
			// Run through the engine directly to observe the verdict too.
			tasks := []sdk.Task{{Script: sdk.Script{ID: module.ID, Dialect: sdk.Sirius, Source: module.Source, Args: map[string]any{}},
				Target: Targets(HostFacts{IP: ip, Ports: []PortFact{{Port: int(port), Service: "http"}}})[0], Capabilities: []string{"http.get"}}}
			_ = runner.engine.Run(context.Background(), tasks, func(r sdk.Result) error { results = append(results, r); return nil })
			if len(results) != 1 || results[0].Status != sdk.Completed || results[0].Verdict != tc.wantVerdict {
				t.Fatalf("results = %+v", results)
			}
			data, _ := results[0].Output.Data.(map[string]any)
			if data["cve"] != "CVE-2099-0042" || data["summary"] == nil || len(results[0].Output.Findings) != 0 {
				t.Fatalf("fixture output shape changed: %+v", results[0].Output)
			}

			records, summary, err := runner.RunForHost(context.Background(),
				HostFacts{IP: ip, Ports: []PortFact{{Port: int(port), Protocol: "tcp", State: "open", Service: "http"}}},
				Selection{IDs: []string{"fixture-widget"}})
			if err != nil || summary.Completed != 1 || summary.Failed != 0 {
				t.Fatalf("err=%v summary=%+v", err, summary)
			}
			if tc.wantVID == "" {
				if len(records) != 0 {
					t.Fatalf("expected no record, got %+v", records)
				}
				return
			}
			if len(records) != 1 || records[0].VID != tc.wantVID {
				t.Fatalf("records = %+v", records)
			}
			r := records[0]
			if !strings.HasPrefix(r.Description, "Fixture widget release check.\n\nFixture widget build ") {
				t.Fatalf("description = %q", r.Description)
			}
			meta := r.Metadata
			if meta["engine"] != "scribe" || meta["module_id"] != "fixture-widget" || meta["module_sha256"] == "" ||
				meta["verdict"] != string(tc.wantVerdict) || meta["related_cve"] != "CVE-2099-0042" || meta["data"] == nil {
				t.Fatalf("metadata = %v", meta)
			}
			switch tc.wantVerdict {
			case sdk.Vulnerable:
				if r.CVEID != "CVE-2099-0042" || r.RiskScore != 7.5 || meta["review"] != false {
					t.Fatalf("vulnerable record = %+v", r)
				}
			case sdk.Unknown:
				if r.CVEID != "" || r.RiskScore != 0 || r.Confidence != 0.3 || meta["review"] != true ||
					len(r.Tags) != 2 || r.Tags[0] != "scribe" || r.Tags[1] != "patch-review" {
					t.Fatalf("review record = %+v", r)
				}
			}
		})
	}
}

// The fixture's rule accepts HTTP service names and, for unidentified
// services, only its fallback ports.
func TestFixtureWidgetRuleTargets(t *testing.T) {
	server := widgetServer(t, false, "7", "legacy")
	ip, port := endpoint(t, server)
	repo := newFixtureRepo(t)
	repo.add("fixture-widget", fixtureWidgetSource(t), fixtureWidgetEntry(fixtureWidgetReview))
	runner := newTestRunner(t, repo.catalog(nil), Options{})
	for _, tc := range []struct {
		service string
		want    int // completed tasks (rule matched)
	}{
		{"http", 1}, {"HTTPS", 1}, {"http-proxy", 1}, {"ssl/http", 1}, {"ssh", 0}, {"", 0}, {"unknown", 0},
	} {
		_, summary, err := runner.RunForHost(context.Background(),
			HostFacts{IP: ip, Ports: []PortFact{{Port: int(port), Service: tc.service}}}, Selection{IDs: []string{"fixture-widget"}})
		if err != nil || summary.Completed+summary.Failed != tc.want {
			t.Errorf("service %q: err=%v summary=%+v", tc.service, err, summary)
		}
	}
}

func TestCatalogAlwaysPublishesManifest(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, base string)
	}{
		{"no scribe directory", func(t *testing.T, base string) { os.RemoveAll(filepath.Join(base, ModuleDir)) }},
		{"unparsable manifest", func(t *testing.T, base string) {
			os.WriteFile(filepath.Join(base, ModuleDir, ManifestFile), []byte("{not json"), 0o644)
		}},
		{"manifest is a directory", func(t *testing.T, base string) {
			os.MkdirAll(filepath.Join(base, ModuleDir, ManifestFile), 0o755)
		}},
		{"scribe path is a file", func(t *testing.T, base string) {
			os.RemoveAll(filepath.Join(base, ModuleDir))
			os.WriteFile(filepath.Join(base, ModuleDir), []byte("x"), 0o644)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			os.MkdirAll(filepath.Join(base, ModuleDir), 0o755)
			tc.setup(t, base)
			kv := newMemKV()
			c := NewCatalog(base, kv)
			c.SetCommitSource(func() string { return strings.Repeat("d", 40) })
			_ = c.Refresh(context.Background())
			raw, ok := kv.get(ValKeyManifestKey)
			if !ok {
				t.Fatal("scribe:manifest not published")
			}
			var manifest map[string]json.RawMessage
			if err := json.Unmarshal([]byte(raw), &manifest); err != nil {
				t.Fatal(err)
			}
			if string(manifest["modules"]) != "{}" || len(manifest["synced_at"]) < 3 || string(manifest["commit"]) != `"`+strings.Repeat("d", 40)+`"` {
				t.Fatalf("manifest = %s", raw)
			}
		})
	}
}

func TestCatalogRequiresLuaModulePaths(t *testing.T) {
	repo := newFixtureRepo(t)
	repo.add("good", neutralModule, nil)
	entry := repo.add("text", neutralModule, nil)
	os.WriteFile(filepath.Join(repo.base, ModuleDir, "text.txt"), []byte(neutralModule), 0o644)
	entry["path"] = "scribe/text.txt"
	gitEntry := repo.add("dotgit", neutralModule, nil)
	os.MkdirAll(filepath.Join(repo.base, ModuleDir, ".git"), 0o755)
	os.WriteFile(filepath.Join(repo.base, ModuleDir, ".git", "hidden.lua"), []byte(neutralModule), 0o644)
	gitEntry["path"] = "scribe/.git/hidden.lua"
	bareEntry := repo.add("barelua", neutralModule, nil)
	os.WriteFile(filepath.Join(repo.base, ModuleDir, ".lua"), []byte(neutralModule), 0o644)
	bareEntry["path"] = "scribe/.lua"
	c := repo.catalog(nil)
	for _, rejected := range []string{"text", "dotgit", "barelua"} {
		if _, ok := c.Lookup(rejected); ok {
			t.Fatalf("disallowed module path %q loaded", rejected)
		}
	}
	if _, ok := c.Lookup("good"); !ok {
		t.Fatal("valid module skipped")
	}
}

func TestResolveSelectionOrderAndDefaults(t *testing.T) {
	repo := newFixtureRepo(t)
	repo.add("zeta", neutralModule, map[string]any{"enabled_by_default": true})
	repo.add("alpha", neutralModule, map[string]any{"enabled_by_default": true})
	repo.add("mid", neutralModule, nil)
	c := repo.catalog(nil)
	selected, missing := c.ResolveSelection([]string{"mid", "zeta", "absent", "mid"}, true)
	if strings.Join(selected, ",") != "mid,zeta,alpha" || strings.Join(missing, ",") != "absent" {
		t.Fatalf("selected=%v missing=%v", selected, missing)
	}
	if selected, _ := c.ResolveSelection(nil, false); len(selected) != 0 {
		t.Fatalf("empty selection resolved to %v", selected)
	}
}

const memoryHogModule = `return { api_version = 1, action = function(target, args)
  local t = {}
  for i = 1, 100000000 do t[i] = string.rep("x", 1024) .. i end
  return { data = { n = #t } }
end }`

const slowCallModule = `return { api_version = 1, action = function(target, args)
  local r = sirius.call("http.get", "/slow")
  return { data = { status = r.status } }
end }`

func TestRunnerEnforcesCapabilitiesAndLimits(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
	}))
	defer server.Close()
	defer close(release)
	ip, port := endpoint(t, server)
	repo := newFixtureRepo(t)
	repo.add("needs-future", neutralModule, map[string]any{"capabilities": []string{"http.get", "future.cap"}})
	repo.add("memory-hog", memoryHogModule, map[string]any{"capabilities": []string{}})
	repo.add("slow-call", slowCallModule, nil)
	runner := newTestRunner(t, repo.catalog(nil), Options{ScriptTimeout: 500 * time.Millisecond, Memory: 8 << 20})

	start := time.Now()
	records, summary, err := runner.RunForHost(context.Background(),
		HostFacts{IP: ip, Ports: []PortFact{{Port: int(port), Service: "http"}}},
		Selection{IDs: []string{"needs-future", "memory-hog", "slow-call"}})
	if err != nil {
		t.Fatalf("limits must not fail the run: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("wall-clock limit not enforced (%s)", elapsed)
	}
	// needs-future declares an unregistered capability: warn (tracked in Unsupported) and still run it!
	if strings.Join(summary.Unsupported, ",") != "needs-future" || summary.Tasks != 3 || summary.Completed != 1 || summary.Failed != 2 || len(records) != 0 {
		t.Fatalf("summary = %+v records = %+v", summary, records)
	}
	joined := strings.Join(summary.Failures, "\n")
	if !strings.Contains(joined, "memory-hog") || !strings.Contains(joined, "slow-call") {
		t.Fatalf("failures = %v", summary.Failures)
	}
}

func TestDefaultRunnersShareProcessHostSlots(t *testing.T) {
	c := newFixtureRepo(t).catalog(nil)
	a := newTestRunner(t, c, Options{})
	b := newTestRunner(t, c, Options{})
	if a.slots != b.slots || cap(a.slots) != DefaultMaxParallelHosts {
		t.Fatal("runners do not share the process-wide host cap")
	}
	if own := newTestRunner(t, c, Options{MaxParallelHosts: 1}); own.slots == a.slots {
		t.Fatal("explicit MaxParallelHosts must get its own limit")
	}
}
