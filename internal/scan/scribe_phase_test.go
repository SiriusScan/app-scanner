package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/app-scanner/modules/nmap"
	"github.com/SiriusScan/go-api/sirius"
	"github.com/SiriusScan/go-api/sirius/store"
)

func TestScribeHostFactsFromNmapAndFallback(t *testing.T) {
	host := sirius.Host{IP: "192.0.2.9", Ports: []sirius.Port{
		{Number: 443, Protocol: "tcp", State: "open", ServiceName: "http", ServiceProduct: "FixtureServer", ServiceVersion: "1.0"},
		{Number: 8443, Protocol: "tcp", State: "open", ServiceName: "https"},
		{Number: 9443, Protocol: "tcp", State: "open", ServiceName: "ssl/fixture"},
		{Number: 80, Protocol: "tcp", State: "open", ServiceName: "http"},
		{Number: 81, Protocol: "tcp", State: "closed", ServiceName: "http"},
		{Number: 53, Protocol: "udp", State: "open", ServiceName: "domain"},
	}}
	details := []nmap.PortDetail{{Port: 443, Protocol: "tcp", Tunnel: "ssl", CPEs: []string{"cpe:/a:fixture:server:1.0"}}}
	facts := scribeHostFacts("192.0.2.9", host, details, []int{22})
	tls := map[int]bool{}
	for _, port := range facts.Ports {
		tls[port.Port] = port.TLS
	}
	if len(facts.Ports) != 5 || !tls[443] || !tls[8443] || !tls[9443] || tls[80] || tls[53] {
		t.Fatalf("facts = %+v", facts.Ports)
	}
	if facts.Ports[0].Product != "FixtureServer" || !slices.Equal(facts.Ports[0].CPE, []string{"cpe:/a:fixture:server:1.0"}) {
		t.Fatalf("first port = %+v", facts.Ports[0])
	}

	fallback := scribeHostFacts("192.0.2.9", sirius.Host{Hostname: "ptr.invalid"}, nil, []int{22, 443, 8080, 8443, 8531, 9443})
	if len(fallback.Ports) != 6 || fallback.Ports[1].TLS != true || fallback.Ports[2].TLS != false || fallback.Ports[3].TLS != true || fallback.Ports[4].TLS != true || fallback.Ports[5].TLS != true {
		t.Fatalf("fallback = %+v", fallback.Ports)
	}
}

func TestScribeResolverNilWithoutRunnerAndPrefersTargetHostname(t *testing.T) {
	sm := &ScanManager{scribe: &scribeRuntime{catalog: scribe.NewCatalog(t.TempDir(), nil)}}
	if sm.scribeResolver() != nil {
		t.Fatal("expected nil resolver when runner is nil")
	}

	var seenHost string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHost = r.Host
		w.Header().Set("X-Fixture-Build", "1")
	}))
	defer server.Close()
	ip, portText, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portText)
	catalog := scribe.NewCatalog(writeScribeFixtureRepo(t, "scan-fixture", scanFixtureModule), nil)
	if err = catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	kv := &fakeKVStore{data: map[string]string{"scan:a": encodeTestScan(t, activeTestScan("a", 1))}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sm = &ScanManager{
		ctx: ctx, cancel: cancel, currentScanID: "a", kvStore: kv, scanUpdater: &ScanUpdater{kvStore: kv, keyed: true},
		logger: &memoryScanLogger{}, scribe: &scribeRuntime{catalog: catalog, runner: runner},
		targetHostnames: map[string]string{ip: "vhost.example.test"},
	}
	sm.scribeSelection = []string{"scan-fixture"}
	host := sirius.Host{IP: ip, Hostname: "ptr.internal", Ports: []sirius.Port{{Number: port, Protocol: "tcp", State: "open", ServiceName: "http"}}}
	reports := inventoryReportTally{}
	sm.forHostPorts("").runScribePhase(ctx, ip, host, nil, nil, &reports)
	if !strings.HasPrefix(seenHost, "vhost.example.test:") {
		t.Fatalf("expected target hostname to override PTR, got Host=%q", seenHost)
	}
}

const scanFixtureModule = `
return {
  api_version = 1,
  action = function(target, args)
    local response = sirius.call("http.get", "/")
    if response.headers["x-fixture-build"] ~= nil then
      return { verdict = "unknown", data = { patch_review_candidate = true } }
    end
    return { verdict = "unknown" }
  end
}`

func writeScribeFixtureRepo(t *testing.T, id, source string) string {
	t.Helper()
	base := t.TempDir()
	dir := filepath.Join(base, scribe.ModuleDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, id+".lua"), []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(source))
	manifest, err := json.Marshal(map[string]any{"schema_version": 1, "name": "sirius-scribe", "version": "0.0.1", "modules": map[string]any{
		id: map[string]any{"id": id, "path": "scribe/" + id + ".lua", "sha256": hex.EncodeToString(sum[:]), "title": "Scan fixture",
			"cve": []string{"CVE-2099-0003"}, "severity": "high", "capabilities": []string{"http.get"}, "enabled_by_default": true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, scribe.ManifestFile), manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	return base
}

func TestRunScribePhaseSubmitsUnderScribeSource(t *testing.T) {
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "test-key")

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Fixture-Build", "1")
	}))
	defer target.Close()
	ip, portText, err := net.SplitHostPort(target.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var submitted []SourcedHostRequest
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request SourcedHostRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&request); decodeErr != nil {
			http.Error(w, decodeErr.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		submitted = append(submitted, request)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()

	catalog := scribe.NewCatalog(writeScribeFixtureRepo(t, "scan-fixture", scanFixtureModule), nil)
	if err = catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	kv := &fakeKVStore{data: map[string]string{"scan:a": encodeTestScan(t, activeTestScan("a", 1))}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sm := &ScanManager{
		ctx: ctx, cancel: cancel, currentScanID: "a", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}
	sm.scribeSelection = []string{"scan-fixture"}

	host := sirius.Host{IP: ip, Ports: []sirius.Port{{Number: port, Protocol: "tcp", State: "open", ServiceName: "http"}}}
	reports := inventoryReportTally{}
	sm.forHostPorts("").runScribePhase(ctx, ip, host, nil, nil, &reports)

	mu.Lock()
	got := append([]SourcedHostRequest(nil), submitted...)
	submitted = nil
	mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("submissions = %d", len(got))
	}
	request := got[0]
	if request.Source.Name != "scribe" || !strings.HasPrefix(request.Source.Version, scribe.EngineVersion()) {
		t.Fatalf("source = %+v", request.Source)
	}
	if len(request.Host.Ports) != 0 || len(request.Host.Vulnerabilities) != 1 {
		t.Fatalf("host = %+v", request.Host)
	}
	vuln := request.Host.Vulnerabilities[0]
	if vuln.VID != "SIRIUS-REVIEW-CVE-2099-0003" || vuln.Metadata["engine"] != "scribe" || vuln.Metadata["review"] != true {
		t.Fatalf("vulnerability = %+v", vuln)
	}
	var persisted store.ScanResult
	if err := sm.scanUpdater.UpdateForScan(context.Background(), "a", func(s *store.ScanResult) error { persisted = *s; return nil }); err != nil {
		t.Fatal(err)
	}
	if len(persisted.Vulnerabilities) != 1 || persisted.Vulnerabilities[0].ID != vuln.VID || persisted.Vulnerabilities[0].Port != port {
		t.Fatalf("scan summaries = %+v", persisted.Vulnerabilities)
	}

	// Without a selection, nothing runs or is submitted.
	sm.scribeSelection = nil
	sm.runScribePhase(ctx, ip, host, nil, nil, &reports)
	mu.Lock()
	defer mu.Unlock()
	if len(submitted) != 0 {
		t.Fatalf("unselected phase submitted %d hosts", len(submitted))
	}
}
