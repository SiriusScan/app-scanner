package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/app-scanner/modules/nmap"
	"github.com/SiriusScan/go-api/sirius"
	"github.com/SiriusScan/go-api/sirius/store"
)

const fixtureMAC = "02:aa:bb:cc:dd:ee"

func scanObservationTestRuntime(t *testing.T) (*scribeRuntime, admittedScanPlan) {
	t.Helper()
	base := useModuleRepo(t)
	modules := make(map[string]scribeFixtureModule)
	for id, input := range map[string]string{"test-index": "port_index", "test-mac": "mac_groups", "test-xml": "xml_address_counts"} {
		modules[id] = scribeFixtureModule{
			source: fmt.Sprintf(`return {api_version=1, action=function(target,args)
				assert(target.host=="scan")
				return {data=args.%s or {available=false}}
			end}`, input),
			extra: map[string]any{"target_scope": "scan", "scan_input": input, "capabilities": []string{}},
		}
	}
	writeScribeModules(t, base, modules)
	catalog := scribe.NewCatalog(base, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { runner.Close() })
	rt := &scribeRuntime{catalog: catalog, runner: runner}
	plan := admit(t, Template{EnabledScripts: []string{"scribe:test-index", "scribe:test-mac"}}, rt)
	plan.currentScanOptions.PortRange = "22,53"
	return rt, plan
}

type scanObservationTestLogger struct {
	memoryScanLogger
	hostScribeCalls int
}

func (l *scanObservationTestLogger) LogToolExecution(_, _, tool string, _ time.Duration, _ bool, _ map[string]any) {
	if tool == scribe.SourceName {
		l.hostScribeCalls++
	}
}

func TestSavedReportKeepsPreparedWorklist(t *testing.T) {
	rt, plan := scanObservationTestRuntime(t)
	sm, kv, _ := testManager(t, activeTestScan("test", 0))
	sm.scribe, sm.admittedScanPlan = rt, plan
	sm.scribeSelection = []string{"test-xml"}
	sm.scribe.savedReport = &scribe.XMLAddressCounts{IPv4: 7}
	targets := []string{"192.0.2.77", "::ffff:192.0.2.77", "2001:db8::1", "2001:0db8::1"}
	sm.scheduleTargets(targets)
	if len(sm.workerPool.tasks) != len(targets) {
		t.Fatalf("scheduled %d of %d prepared targets", len(sm.workerPool.tasks), len(targets))
	}
	for i, ip := range targets {
		task := <-sm.workerPool.tasks
		if task.IP != ip {
			t.Fatalf("target %d = %q, want %q", i, task.IP, ip)
		}
		if err := task.run.markHostComplete(task.IP, inventoryReportTally{}); err != nil {
			t.Fatal(err)
		}
		state := readTestScan(t, kv)
		if state.HostsCompleted != i+1 {
			t.Fatalf("host progress = %d, want %d", state.HostsCompleted, i+1)
		}
		if i+1 == len(targets) {
			assertScanObservations(t, scanObservationMetadataForTest(t, state), `{"test-xml":{"ipv4":7,"ipv6":0}}`)
		}
	}
}

func TestScanObservationNetworkCompletion(t *testing.T) {
	rt, plan := scanObservationTestRuntime(t)
	initial := activeTestScan("test", 0)
	network := initial.SubScans["network"]
	network.Metadata = json.RawMessage(`{"unrelated":{"value":2}}`)
	initial.SubScans["network"] = network
	initial.SubScans["agent"] = store.SubScan{Type: "agent", Enabled: true, Status: "running"}
	sm, kv, _ := testManager(t, initial)
	sm.scribe, sm.admittedScanPlan = rt, plan
	logger := &scanObservationTestLogger{}
	sm.logger = logger
	sm.apiBaseURL = "http://fixture.invalid"
	sm.apiHTTPClient = inventoryFixtureClient(http.StatusOK, "{}")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "test-key")

	previous := nmapScanWithConfig
	nmapScanWithConfig = func(config nmap.ScanConfig) (sirius.Host, error) {
		addr := `<address addrtype="ipv4" addr="192.0.2.20"/>`
		specific := `<port protocol="udp" portid="53"><state state="open|filtered"/></port>`
		if config.Target == "2001:db8:0:0::1" {
			addr = `<address addrtype="ipv6" addr="2001:db8::1"/>`
			specific = `<port protocol="tcp" portid="80"><state state="closed"/></port>`
		}
		return nmap.ParseScanOutput(config.Ctx, `<nmaprun><host>`+addr+
			`<address addrtype="mac" addr="`+fixtureMAC+`"/><ports>
			<port protocol="tcp" portid="22"><state state="open"/></port>`+specific+
			`</ports></host></nmaprun>`)
	}
	t.Cleanup(func() { nmapScanWithConfig = previous })
	sm.scheduleTargets([]string{"192.0.2.20", "::ffff:192.0.2.20", "2001:db8:0:0::1"})
	first, last := <-sm.workerPool.tasks, <-sm.workerPool.tasks
	if len(sm.workerPool.tasks) != 0 || first.run.observations != last.run.observations ||
		first.run.forHostPorts("22").observations != sm.observations {
		t.Fatal("expected two distinct targets sharing one collector")
	}
	// Complete the second target first to exercise stable ordinals.
	last.run.scanIP(sm.ctx, last.IP)
	if meta := scanObservationMetadataForTest(t, readTestScan(t, kv)); meta[scanObservationsKey] != nil {
		t.Fatalf("observations published before network completion: %v", meta)
	}
	if err := sm.markHostComplete("2001:db8::1", inventoryReportTally{}); err != nil {
		t.Fatal(err)
	}
	// A CAS retry must retain both the new metadata and the original reduction.
	conflict := &contendedStore{fakeKVStore: kv}
	conflict.beforeCAS = func() {
		scan := readTestScan(t, kv)
		sub := scan.SubScans["network"]
		meta := scanObservationMetadataForTest(t, scan)
		meta["concurrent"] = json.RawMessage(`"kept"`)
		sub.Metadata, _ = json.Marshal(meta)
		scan.SubScans["network"] = sub
		_ = kv.SetValue(sm.ctx, "currentScan", encodeTestScan(t, scan))
	}
	var reports inventoryReportTally
	if err := first.run.runVulnerabilityPhase(sm.ctx, first.IP, "22,53", nil, &reports); err != nil {
		t.Fatal(err)
	}
	first.run.scanUpdater = NewScanUpdater(conflict)
	if err := first.run.markHostComplete(first.IP, reports); err != nil {
		t.Fatal(err)
	}
	got := readTestScan(t, kv)
	if got.Status != "running" || got.SubScans["network"].Status != "completed" ||
		got.HostsCompleted != 2 || got.SubScans["agent"].Status != "running" || conflict.attempts != 2 {
		t.Fatalf("unexpected completion or contention: %+v, attempts=%d", got, conflict.attempts)
	}
	meta := scanObservationMetadataForTest(t, got)
	assertScanObservations(t, meta, `{
		"test-index":{"expected_hosts":2,"hosts":[
			{"id":1,"complete":true,"rows":[{"protocol":"tcp","ports":"22"},{"protocol":"udp","ports":"53"}]},
			{"id":2,"complete":true,"rows":[{"protocol":"tcp","ports":"22"}]}]},
		"test-mac":{"expected_hosts":2,"hosts":[{"id":1,"group":1},{"id":2,"group":1}]}
	}`)
	report, valid := decodeInventoryReportSummary(meta[inventoryReportMetadataKey])
	if string(meta["unrelated"]) != `{"value":2}` || string(meta["concurrent"]) != `"kept"` ||
		meta[scanObservationsRunKey] != nil || !valid || !report.Finalized || report.Attempted != 2 ||
		logger.hostScribeCalls != 0 {
		t.Fatalf("metadata=%s reports=%+v per-host scribe calls=%d", got.SubScans["network"].Metadata, report, logger.hostScribeCalls)
	}

	replay, _, _ := testManager(t, initial)
	// Replay after the selected catalog modules are no longer available.
	replay.scribe = nil
	replay.scanUpdater = NewScanUpdater(kv)
	replay.scheduleTargets([]string{"192.0.2.20", "2001:db8::1"})
	if len(replay.workerPool.tasks) != 0 || !reflect.DeepEqual(readTestScan(t, kv), got) {
		t.Fatal("replay restarted the already completed network subscan")
	}
}

func TestScanObservationReplacementAndMissingMeasurements(t *testing.T) {
	rt, plan := scanObservationTestRuntime(t)
	initial := activeTestScan("same-id", 0)
	sm, kv, _ := testManager(t, initial)
	sm.scribe, sm.admittedScanPlan = rt, plan
	sm.scheduleTargets([]string{"192.0.2.1"})
	old := (<-sm.workerPool.tasks).run
	old.observations.record(old.ctx, "192.0.2.1", "192.0.2.1", measuredScanFixture("22"))

	// Simulate a separate process restarting the same active scan ID.
	run, _, _ := testManager(t, initial)
	run.scanUpdater, run.kvStore = NewScanUpdater(kv), kv
	run.scribe, run.admittedScanPlan = rt, plan
	run.scheduleTargets([]string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"})
	if err := old.markHostComplete("192.0.2.1", inventoryReportTally{}); err != nil {
		t.Fatal(err)
	}
	if got := readTestScan(t, kv); got.HostsCompleted != 0 || run.observations == old.observations {
		t.Fatalf("stale completion touched the new run: %+v", got)
	}

	run.apiBaseURL = "http://fixture.invalid"
	run.apiHTTPClient = inventoryFixtureClient(http.StatusOK, "{}")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "test-key")
	prev := nmapScanWithConfig
	nmapScanWithConfig = func(config nmap.ScanConfig) (sirius.Host, error) {
		ip := config.Target
		if ip == "192.0.2.2" {
			ip = "192.0.2.200"
		}
		host, err := nmap.ParseScanOutput(config.Ctx, `<nmaprun><host><address addrtype="ipv4" addr="`+ip+`"/>
			<address addrtype="mac" addr="`+fixtureMAC+`"/><ports>
			<port protocol="tcp" portid="22"><state state="closed"/></port></ports></host></nmaprun>`)
		if ip == "192.0.2.3" {
			return host, errors.New("simulated failure after XML was read")
		}
		return host, err
	}
	t.Cleanup(func() { nmapScanWithConfig = prev })

	// Host 1 skips Nmap on its retry. Hosts 2 and 3 fail the identity and
	// success checks. Host 4 measures an empty eligible port set.
	for range 4 {
		task := <-run.workerPool.tasks
		var reports inventoryReportTally
		switch task.IP {
		case "192.0.2.1":
			run.observations.record(run.ctx, task.IP, task.IP, measuredScanFixture("53"))
			task.run.currentScanOptions.PortRange = ""
			task.run.scanIP(run.ctx, task.IP)
			task.run.currentScanOptions.PortRange = "22,53"
			continue
		case "192.0.2.3":
			run.observations.record(run.ctx, task.IP, task.IP, measuredScanFixture("22"))
		}
		_ = task.run.runVulnerabilityPhase(run.ctx, task.IP, "22,53", nil, &reports)
		if err := task.run.markHostComplete(task.IP, reports); err != nil {
			t.Fatal(err)
		}
	}
	got := readTestScan(t, kv)
	meta := scanObservationMetadataForTest(t, got)
	assertScanObservations(t, meta, `{
		"test-index":{"expected_hosts":4,"hosts":[{"id":4,"complete":true,"rows":{}}]},
		"test-mac":{"expected_hosts":4,"hosts":[{"id":4,"group":1}]}
	}`)
	report, valid := decodeInventoryReportSummary(meta[inventoryReportMetadataKey])
	if got.Status != "completed" || !valid || !report.Interrupted || report.Finalized {
		t.Fatalf("restarted scan accounting: %+v, report=%+v", got, report)
	}
}

func TestScanObservationCancellationDuringCompletion(t *testing.T) {
	rt, plan := scanObservationTestRuntime(t)
	sm, kv, _ := testManager(t, activeTestScan("cancel", 0))
	sm.scribe, sm.admittedScanPlan = rt, plan
	sm.scheduleTargets([]string{"192.0.2.1"})
	task := <-sm.workerPool.tasks
	task.run.observations.record(sm.ctx, task.IP, task.IP, measuredScanFixture("22"))
	conflict := &contendedStore{fakeKVStore: kv}
	conflict.beforeCAS = func() {
		scan := readTestScan(t, kv)
		scan.Status = "cancelled"
		_ = kv.SetValue(sm.ctx, "currentScan", encodeTestScan(t, scan))
		sm.cancel()
	}
	task.run.scanUpdater = NewScanUpdater(conflict)
	if err := task.run.markHostComplete(task.IP, inventoryReportTally{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("completion error=%v", err)
	}
	got := readTestScan(t, kv)
	if got.Status != "cancelled" || got.HostsCompleted != 0 || scanObservationMetadataForTest(t, got)[scanObservationsKey] != nil {
		t.Fatalf("cancelled run published progress or observations: %+v", got)
	}
}

func TestScanObservationConcurrentPinnedModules(t *testing.T) {
	rt, plan := scanObservationTestRuntime(t)
	sm, kv, _ := testManager(t, activeTestScan("concurrent", 0))
	sm.scribe, sm.admittedScanPlan = rt, plan
	sm.scheduleTargets([]string{"192.0.2.1", "192.0.2.2"})

	writeScribeModules(t, moduleRepoPath(), map[string]scribeFixtureModule{})
	if err := rt.catalog.ForceRefresh(sm.ctx); err != nil {
		t.Fatal(err)
	}
	if modules, _ := rt.runner.Resolve(scribe.Selection{IDs: plan.scribeSelection}); len(modules) != 0 {
		t.Fatalf("fixture catalog did not replace the scheduled modules: %v", modules)
	}
	const hosts = 2
	errs := make(chan error, hosts)
	for range hosts {
		task := <-sm.workerPool.tasks
		go func() {
			task.run.observations.record(sm.ctx, task.IP, task.IP, measuredScanFixture("22"))
			errs <- task.run.markHostComplete(task.IP, inventoryReportTally{})
		}()
	}
	for range hosts {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	got := readTestScan(t, kv)
	if got.HostsCompleted != hosts || got.Status != "completed" {
		t.Fatalf("unexpected progress: %+v", got)
	}
	assertScanObservations(t, scanObservationMetadataForTest(t, got), `{
		"test-index":{"expected_hosts":2,"hosts":[
			{"id":1,"complete":true,"rows":[{"protocol":"tcp","ports":"22"}]},
			{"id":2,"complete":true,"rows":[{"protocol":"tcp","ports":"22"}]}]},
		"test-mac":{"expected_hosts":2,"hosts":[{"id":1,"group":1},{"id":2,"group":1}]}
	}`)
}

func TestScanObservationInputBounds(t *testing.T) {
	rt, plan := scanObservationTestRuntime(t)
	sm := &ScanManager{scribe: rt, admittedScanPlan: plan}
	targets := make([]string, maxScanMeasuredHosts+1)
	for i := range targets {
		targets[i] = fmt.Sprintf("2001:db8::%x", i+1)
	}
	ctx := context.Background()
	_, o := sm.prepareScanObservations(targets)
	for _, ip := range targets[:maxScanMeasuredHosts] {
		o.record(ctx, ip, ip, measuredScanFixture("22"))
	}
	if o.portIndex == nil || o.macGroups == nil {
		t.Fatal("dropped input within the host limit")
	}
	last := targets[len(targets)-1]
	o.record(ctx, last, last, measuredScanFixture("22"))
	limit := map[string]any{"input_limit": true}
	if !reflect.DeepEqual(o.inputs(), map[string]any{"mac_groups": limit, "port_index": limit}) {
		t.Fatal("published truncated inputs over the host limit")
	}

	_, o = sm.prepareScanObservations(targets[:2])
	large := strings.Repeat("22,", 12000) + "22"
	o.record(ctx, targets[0], targets[0], measuredScanFixture(large))
	o.record(ctx, targets[1], targets[1], measuredScanFixture("22"))
	if raw, err := json.Marshal(o.inputs()["port_index"]); err != nil || len(raw) > maxScanPortIndexBytes || o.portIndex == nil {
		t.Fatalf("accepted size=%d error=%v", len(raw), err)
	}
	// Replacing an uncommitted measurement adjusts the aggregate byte limit.
	o.record(ctx, targets[1], targets[1], measuredScanFixture(large))
	inputs := o.inputs()
	if !reflect.DeepEqual(inputs["port_index"], limit) || inputs["mac_groups"] == nil {
		t.Fatal("oversized port input was truncated or affected independent MAC membership")
	}
}

func measuredScanFixture(ports string) map[string]any {
	return map[string]any{
		"port_index": map[string]any{"complete": true, "rows": []any{map[string]any{"protocol": "tcp", "ports": ports}}},
		"mac_groups": fixtureMAC,
	}
}

func scanObservationMetadataForTest(t *testing.T, scan store.ScanResult) map[string]json.RawMessage {
	t.Helper()
	meta, ok := scanObservationMetadata(scan.SubScans["network"])
	if !ok {
		t.Fatalf("invalid network metadata: %s", scan.SubScans["network"].Metadata)
	}
	return meta
}

func assertScanObservations(t *testing.T, metadata map[string]json.RawMessage, expected string) {
	t.Helper()
	raw := metadata[scanObservationsKey]
	var got, want any
	if json.Unmarshal(raw, &got) != nil || json.Unmarshal([]byte(expected), &want) != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("observations=%s, want %s", raw, expected)
	}
}

func TestScanObservationRetainsSuccessfulSibling(t *testing.T) {
	rt, plan := scanObservationTestRuntime(t)
	sm := &ScanManager{scribe: rt, admittedScanPlan: plan}
	_, obs := sm.prepareScanObservations([]string{"192.0.2.1"})
	for i := range obs.modules {
		if obs.modules[i].ID == "test-mac" {
			obs.modules[i].Source = []byte(`return {api_version=1,action=function() error("fixture") end}`)
		}
	}
	obs.reduce(context.Background(), rt.runner, "fixture")
	var results map[string]json.RawMessage
	if err := json.Unmarshal(obs.result, &results); err != nil {
		t.Fatal(err)
	}
	if len(results["test-index"]) == 0 || string(results["test-mac"]) != `{"status":"error"}` {
		t.Fatalf("expected successful sibling and failure status: %s", obs.result)
	}
}

type lostScanAckStore struct {
	*fakeKVStore
	loseNext bool
}

func (s *lostScanAckStore) CompareAndSetValue(ctx context.Context, key, expected, value string) (bool, error) {
	swapped, err := s.fakeKVStore.CompareAndSetValue(ctx, key, expected, value)
	if swapped && s.loseNext {
		s.loseNext = false
		return false, errors.New("lost acknowledgement after write")
	}
	return swapped, err
}

func TestScanObservationLostWriteAcknowledgement(t *testing.T) {
	rt, plan := scanObservationTestRuntime(t)
	sm, kv, _ := testManager(t, activeTestScan("lost-ack", 0))
	sm.scribe, sm.admittedScanPlan = rt, plan
	sm.scheduleTargets([]string{"192.0.2.1", "192.0.2.2"})
	store := &lostScanAckStore{fakeKVStore: kv}
	sm.scanUpdater = NewScanUpdater(store)
	for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
		store.loseNext = true
		if err := sm.markHostComplete(ip, inventoryReportTally{inventoryReportAccepted: 1}); err != nil {
			t.Fatal(err)
		}
	}
	result := readTestScan(t, kv)
	if result.HostsCompleted != 2 || result.SubScans["network"].Status != "completed" || sm.observations.finished != 2 {
		t.Fatalf("completion not reconciled: %+v", result)
	}
}
