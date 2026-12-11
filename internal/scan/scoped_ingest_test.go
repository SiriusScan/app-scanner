package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
	"github.com/SiriusScan/go-api/sirius/store"
)

func TestScopedHostUsesExplicitEndpointAndSubject(t *testing.T) {
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "test-key")
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/trusted" || r.Header.Get("X-Sirius-Resource-Subject") != "alice" || r.Header.Get("X-API-Key") != "test-key" {
			t.Errorf("incorrect scoped request: %s %q", r.URL.Path, r.Header.Get("X-Sirius-Resource-Subject"))
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	sm := &ScanManager{ctx: context.Background(), apiBaseURL: "http://127.0.0.1:1", scopedIngestURL: srv.URL + "/trusted", subjectID: "alice", apiHTTPClient: srv.Client()}
	if err := sm.submitHostWithSource(sirius.Host{IP: "192.0.2.1"}, "fixture", &inventoryReportTally{}); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("calls=%d", calls)
	}
	snapshot := sm.executionSnapshot(context.Background(), "a", ScanOptions{})
	if snapshot.subjectID != "alice" || snapshot.scopedIngestURL != sm.scopedIngestURL {
		t.Fatal("scope lost in run snapshot")
	}
}

func TestScopedHostFailureMarksScanFailed(t *testing.T) {
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "test-key")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	kv := &fakeKVStore{data: map[string]string{"scan:a": encodeScopedScan(t, "a", "alice")}}
	coordinator := &ScanManager{ctx: context.Background(), kvStore: kv, scopedIngestURL: srv.URL, apiHTTPClient: srv.Client()}
	run, err := coordinator.newKeyedRunForSubject("a", "alice")
	if err != nil {
		t.Fatal(err)
	}
	defer run.cancel()
	sm := run.forHostPorts("443")
	if err := sm.submitHostWithSource(sirius.Host{IP: "192.0.2.1"}, "fixture", &inventoryReportTally{}); err == nil {
		t.Fatal("expected scoped ingest failure")
	}
	if coordinator.keyedRuns["a"] != nil || run.ctx.Err() != context.Canceled {
		t.Fatal("failed scoped host snapshot did not clean up the keyed run")
	}

	var persisted store.ScanResult
	if err := sm.scanUpdater.UpdateForScan(context.Background(), "a", func(s *store.ScanResult) error { persisted = *s; return nil }); err != nil {
		t.Fatal(err)
	}
	summary := fixtureInventorySummary(t, persisted)
	if persisted.Status != "failed" || summary.Attempted != 1 || summary.Unknown != 1 || summary.Finalized {
		t.Fatalf("status=%q, inventory=%+v", persisted.Status, summary)
	}
}

func TestFailedScopedScribeSubmissionKeepsScanRunning(t *testing.T) {
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "test-key")
	logs := captureLogs(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("X-Sirius-Resource-Subject") != "alice" {
			t.Errorf("unexpected scoped submission: %s %q", r.Method, r.Header.Get("X-Sirius-Resource-Subject"))
		}
		http.Error(w, "fixture failure", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	kv := &fakeKVStore{data: map[string]string{"scan:a": encodeScopedScan(t, "a", "alice")}}
	coordinator := &ScanManager{ctx: context.Background(), kvStore: kv, scopedIngestURL: srv.URL, apiHTTPClient: srv.Client()}
	run, err := coordinator.newKeyedRunForSubject("a", "alice")
	if err != nil {
		t.Fatal(err)
	}
	defer run.finishKeyedRun()
	var reports inventoryReportTally
	host := sirius.Host{IP: "192.0.2.1", Vulnerabilities: []sirius.Vulnerability{{VID: "fixture-finding"}}}
	if err := run.forHostPorts("443").recordVulnerabilityResults(host.IP, host, scribe.SourceName, &reports); err != nil {
		t.Fatal(err)
	}
	var persisted store.ScanResult
	if err := run.scanUpdater.UpdateForScan(context.Background(), "a", func(s *store.ScanResult) error { persisted = *s; return nil }); err != nil {
		t.Fatal(err)
	}
	if persisted.Status != "running" || run.ctx.Err() != nil || coordinator.keyedRuns["a"] != run {
		t.Fatalf("Scribe submission interrupted scan: status=%q context=%v", persisted.Status, run.ctx.Err())
	}
	if reports[inventoryReportHTTPUnconfirmed] != 1 || !strings.Contains(logs.String(), "API returned status 503") ||
		len(persisted.Vulnerabilities) != 1 || persisted.Vulnerabilities[0].ID != "fixture-finding" {
		t.Fatalf("failed POST or local finding was not recorded: tallies=%v findings=%+v logs=%s", reports, persisted.Vulnerabilities, logs)
	}
}
