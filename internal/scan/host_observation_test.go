package scan

import (
	"context"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/app-scanner/modules/nmap"
	"github.com/SiriusScan/go-api/sirius"
)

type hostObservationLogger struct {
	memoryScanLogger
	metadata map[string]any
}

func (l *hostObservationLogger) LogToolExecution(_, _, tool string, _ time.Duration, _ bool, metadata map[string]any) {
	if tool == scribe.SourceName {
		l.metadata = metadata
	}
}

func TestHostObservationReceivesOnlyMeasuredPortStates(t *testing.T) {
	const hostSource = `return {api_version=1, action=function(target,args)
		assert(target.port==0, "expected host task")
		return {verdict="unknown", data=args.port_states or {available=false}}
	end}`
	const endpointSource = `return {api_version=1, action=function(target,args)
		assert(target.port>0 and target.state=="open" and next(args)==nil)
		return {verdict="unknown"}
	end}`
	base := useModuleRepo(t)
	writeScribeModules(t, base, map[string]scribeFixtureModule{
		"host-inventory":     {source: hostSource, extra: map[string]any{"target_scope": "host", "capabilities": []string{}}},
		"endpoint-inventory": {source: endpointSource},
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

	const closed = `<port protocol="tcp" portid="23"><state state="closed"/></port>`
	const extra = `<extraports state="filtered" count="2"><extrareasons count="2" proto="tcp" ports="24,28"/></extraports>
	<extraports state="closed" count="2"><extrareasons count="2" proto="tcp" ports="26-27"/></extraports>`
	const open = `<port protocol="tcp" portid="22"><state state="open"/></port><port protocol="udp" portid="53"><state state="open"/></port>`
	row := func(p, s, r string) any { return map[string]any{"protocol": p, "state": s, "ports": r} }
	for _, tc := range []struct {
		name, address, ports string
		endpoints            int
		expected             any
	}{
		{"mixed", "192.0.2.77", open + closed + extra, 2, map[string]any{"complete": true, "rows": []any{row("tcp", "open", "22"), row("tcp", "closed", "23,26-27"), row("tcp", "filtered", "24,28"), row("udp", "open", "53")}}},
		{"only closed", "192.0.2.77", closed, 0, map[string]any{"complete": true, "rows": []any{row("tcp", "closed", "23")}}},
		{"no port measurement", "192.0.2.77", "", 0, map[string]any{"available": false}},
		{"different XML host", "192.0.2.99", open, 0, map[string]any{"available": false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const ip = "192.0.2.77"
			plan := admit(t, Template{EnabledScripts: []string{"scribe:host-inventory", "scribe:endpoint-inventory"}}, rt)
			previous := nmapScanWithConfig
			nmapScanWithConfig = func(c nmap.ScanConfig) (sirius.Host, error) {
				if c.Target != ip || c.PortRange != "22-24,26-28,53" || !c.ServiceDetectionOnly {
					t.Fatalf("unexpected Nmap configuration %+v", c)
				}
				return nmap.ParseScanOutput(c.Ctx, `<nmaprun><host><address addr="`+tc.address+`" addrtype="ipv4"/><ports>`+tc.ports+`</ports></host></nmaprun>`)
			}
			t.Cleanup(func() { nmapScanWithConfig = previous })
			t.Setenv("SIRIUS_API_KEY_FILE", "")
			t.Setenv("SIRIUS_API_KEY", "test-key")
			kv := &fakeKVStore{data: map[string]string{"scan:a": encodeTestScan(t, activeTestScan("a", 1))}}
			factory := NewScanToolFactory()
			factory.SetOptions(plan.currentScanOptions)
			logger := &hostObservationLogger{}
			sm := &ScanManager{ctx: ctx, currentScanID: "a", apiBaseURL: "http://fixture.invalid", apiHTTPClient: inventoryFixtureClient(http.StatusOK, "{}"), scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger, scribe: rt, admittedScanPlan: plan, toolFactory: factory}
			var reports inventoryReportTally
			err := sm.runVulnerabilityPhase(ctx, ip, "22-24,26-28,53", nil, &reports)
			if (err != nil) != (tc.address != ip) {
				t.Fatalf("scan %s with report for %s: %v", ip, tc.address, err)
			}
			meta := logger.metadata
			if meta["completed"] != 1+tc.endpoints || meta["targets"] != 1+tc.endpoints || meta["failed"] != 0 || meta["skipped"] != 0 || meta["records"] != 0 {
				t.Fatalf("unexpected execution: %v", meta)
			}
			want := map[string]any{"host-inventory": tc.expected}
			if !reflect.DeepEqual(meta["host_observations"], want) {
				t.Fatalf("observations=%+v want %+v", meta["host_observations"], want)
			}
		})
	}
}
