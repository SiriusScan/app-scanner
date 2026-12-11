package scan

import (
	"context"
	"net/http"
	"os"
	"reflect"
	"testing"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/app-scanner/modules/nmap"
	"github.com/SiriusScan/go-api/sirius"
)

func TestHostObservationReceivesMeasuredTraceHops(t *testing.T) {
	const source = `return {api_version=1, action=function(target,args)
		assert(target.port==0 and target.ip=="192.0.2.77")
		assert(next(args)=="trace_hops" and next(args,"trace_hops")==nil)
		return {verdict="unknown", data=args.trace_hops}
	end}`
	const id = "trace-inventory"
	base := useModuleRepo(t)
	writeScribeModules(t, base, map[string]scribeFixtureModule{
		id: {source: source, extra: map[string]any{"target_scope": "host", "host_input": "trace_hops", "capabilities": []string{}}},
	})
	ctx := context.Background()
	catalog := scribe.NewCatalog(base, nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	rt := &scribeRuntime{catalog: catalog, runner: runner}
	plan := admit(t, Template{EnabledScripts: []string{"scribe:" + id}}, rt)
	xml, err := os.ReadFile("../../modules/nmap/testdata/traceroute.xml")
	if err != nil {
		t.Fatal(err)
	}
	previous := nmapScanWithConfig
	nmapScanWithConfig = func(config nmap.ScanConfig) (sirius.Host, error) {
		if config.Target != "192.0.2.77" || !config.ServiceDetectionOnly || len(config.ScriptList) != 0 {
			t.Fatalf("unexpected Nmap configuration: %+v", config)
		}
		return nmap.ParseScanOutput(config.Ctx, string(xml))
	}
	t.Cleanup(func() { nmapScanWithConfig = previous })
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "test-key")
	kv := &fakeKVStore{data: map[string]string{"scan:a": encodeTestScan(t, activeTestScan("a", 1))}}
	factory := NewScanToolFactory()
	factory.SetOptions(plan.currentScanOptions)
	logger := &hostObservationLogger{}
	sm := &ScanManager{
		ctx: ctx, currentScanID: "a", apiBaseURL: "http://fixture.invalid",
		apiHTTPClient: inventoryFixtureClient(http.StatusOK, "{}"),
		scanUpdater:   &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv,
		logger: logger, scribe: rt, admittedScanPlan: plan, toolFactory: factory,
		targetHostnames: map[string]string{"192.0.2.77": "operator-target.example"},
	}
	if err := sm.runVulnerabilityPhase(ctx, "192.0.2.77", "443", nil, &inventoryReportTally{}); err != nil {
		t.Fatal(err)
	}
	meta := logger.metadata
	if meta["completed"] != 1 || meta["failed"] != 0 || meta["records"] != 0 {
		t.Fatalf("unexpected execution: %v", meta)
	}
	want := map[string]any{id: map[string]any{"count": int64(2), "complete": false}}
	if got := meta["host_observations"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("host observations = %#v, want %#v", got, want)
	}
}
