package scan

import (
	"context"
	"errors"
	"net"
	"reflect"
	"slices"
	"testing"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/app-scanner/modules/nmap"
	"github.com/SiriusScan/go-api/sirius"
)

func TestDNSResolutionUsesFirstHostnameAndExistingSchedule(t *testing.T) {
	base := useModuleRepo(t)
	writeScribeModules(t, base, map[string]scribeFixtureModule{
		"dns-inventory": {source: scanFixtureModule, extra: map[string]any{"target_scope": "host", "host_input": "dns_resolution", "capabilities": []string{}}},
	})
	catalog := scribe.NewCatalog(base, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	sm := &ScanManager{ctx: context.Background(), scribe: &scribeRuntime{catalog: catalog}}
	sm.scribeSelection = []string{"dns-inventory"}
	answers := map[string][]net.IP{
		"first.example.test": testDNSIPs("192.0.2.1", "192.0.2.2", "::ffff:192.0.2.2", "2001:db8::1", "2001:db8::2", "2001:0db8::2", "2001:db8::3"),
		"alias.example.test": testDNSIPs("192.0.2.1", "192.0.2.3", "192.0.2.4", "2001:db8::1"),
		"dual.example.test":  testDNSIPs("192.0.2.5", "2001:db8::5"),
		"192.0.2.6":          testDNSIPs("192.0.2.6"),
		"fe80::6%fixture":    testDNSIPs("fe80::6"),
		"empty.example.test": nil,
	}
	var lookedUp []string
	lookup := func(name string) ([]net.IP, error) {
		lookedUp = append(lookedUp, name)
		if answer, ok := answers[name]; ok {
			return answer, nil
		}
		return testDNSIPs("192.0.2.7"), errors.New("synthetic resolution failure")
	}
	ips, err := sm.prepareScanTargetsWithLookup([]Target{
		{Type: SingleIP, Value: "192.0.2.1"},
		{Type: DNSName, Value: "first.example.test"},
		{Type: DNSName, Value: "alias.example.test"},
		{Type: DNSName, Value: "dual.example.test"},
		{Type: DNSName, Value: "192.0.2.6"},
		{Type: DNSName, Value: "fe80::6%fixture"},
		{Type: DNSName, Value: "empty.example.test"},
		{Type: DNSName, Value: "failed.example.test"},
		{Type: SingleIP, Value: "192.0.2.7"},
		{Type: CIDR, Value: "192.0.2.8/30"},
	}, lookup)
	if err != nil {
		t.Fatal(err)
	}
	wantLookups := []string{"first.example.test", "alias.example.test", "dual.example.test", "192.0.2.6", "fe80::6%fixture", "empty.example.test", "failed.example.test"}
	if !slices.Equal(lookedUp, wantLookups) {
		t.Fatalf("lookups = %v, want %v", lookedUp, wantLookups)
	}
	wantIPs := []string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2", "2001:db8::3", "192.0.2.3", "192.0.2.4", "192.0.2.5", "2001:db8::5", "192.0.2.6", "fe80::6", "192.0.2.7", "192.0.2.9", "192.0.2.10"}
	if !slices.Equal(ips, wantIPs) {
		t.Fatalf("schedule = %v, want %v", ips, wantIPs)
	}
	wantCounts := map[string]int{
		"192.0.2.1": 1, "192.0.2.2": 1, "192.0.2.3": 2, "192.0.2.4": 2, "192.0.2.5": 0,
		"2001:db8::1": 2, "2001:db8::2": 2, "2001:db8::3": 2, "2001:db8::5": 0,
	}
	if !reflect.DeepEqual(sm.targetDNSOtherAddresses, wantCounts) {
		t.Fatalf("counts = %v, want %v", sm.targetDNSOtherAddresses, wantCounts)
	}
	if sm.targetHostnames["192.0.2.1"] != "first.example.test" || sm.targetHostnames["192.0.2.3"] != "alias.example.test" {
		t.Fatalf("names = %v", sm.targetHostnames)
	}
	sm.scribeSelection = nil
	unselected, err := sm.prepareScanTargetsWithLookup([]Target{{Type: DNSName, Value: "first.example.test"}}, lookup)
	if err != nil || len(unselected) != 5 || sm.targetDNSOtherAddresses != nil {
		t.Fatalf("unselected resolver observation: targets=%v counts=%v err=%v", unselected, sm.targetDNSOtherAddresses, err)
	}
}

func TestDNSResolutionHostPhaseAndRunIsolation(t *testing.T) {
	const hostSource = `return {api_version=1, action=function(target,args)
		assert(target.port==0)
		local input = args.dns_resolution
		if not input then
			assert(next(args)==nil)
			return {verdict="unknown", data={available=false}}
		end
		assert(next(args)=="dns_resolution" and next(args, "dns_resolution")==nil)
		assert(next(input)=="other_address_count" and next(input, "other_address_count")==nil)
		return {verdict="unknown", data=input}
	end}`
	const portSource = `return {api_version=1, action=function(target,args)
		assert(target.port==0 and args.port_states.complete and not args.dns_resolution)
		return {verdict="unknown", data={available=true}}
	end}`
	const endpointSource = `return {api_version=1, action=function(target,args)
		assert(target.port==22 and next(args)==nil)
		return {verdict="unknown"}
	end}`
	base := useModuleRepo(t)
	writeScribeModules(t, base, map[string]scribeFixtureModule{
		"dns-inventory": {source: hostSource, extra: map[string]any{"target_scope": "host", "host_input": "dns_resolution", "capabilities": []string{}}},
		"port-facts":    {source: portSource, extra: map[string]any{"target_scope": "host", "host_input": "port_states", "capabilities": []string{}}},
		"endpoint":      {source: endpointSource},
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
	logger := &hostObservationLogger{}
	const ip = "2001:0db8::1"
	const canonicalIP = "2001:db8::1"
	coordinator := &ScanManager{ctx: ctx, logger: logger, scribe: &scribeRuntime{catalog: catalog, runner: runner}}
	older := coordinator.executionSnapshot(ctx, "first", ScanOptions{})
	older.scribeSelection = []string{"dns-inventory"}
	newer := coordinator.executionSnapshot(ctx, "second", ScanOptions{})
	if _, err := older.prepareScanTargetsWithLookup([]Target{{Type: DNSName, Value: "private.example.test"}}, func(string) ([]net.IP, error) {
		return testDNSIPs(canonicalIP), nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := newer.prepareScanTargetsWithLookup([]Target{{Type: SingleIP, Value: ip}}, func(string) ([]net.IP, error) {
		t.Fatal("literal target invoked resolver")
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}

	measurementCtx := nmap.WithHostInputCapture(ctx, []string{"port_states"})
	nmapHost, err := nmap.ParseScanOutput(measurementCtx, `<nmaprun><host><address addr="2001:db8::1" addrtype="ipv6"/><ports><port protocol="tcp" portid="22"><state state="open"/></port></ports></host></nmaprun>`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		run  *ScanManager
		data map[string]any
	}{
		{newer, map[string]any{"available": false}},
		{older, map[string]any{"other_address_count": int64(0)}},
	} {
		t.Run(tc.run.currentScanID, func(t *testing.T) {
			tc.run.scribeSelection = []string{"dns-inventory", "port-facts", "endpoint"}
			var reports inventoryReportTally
			tc.run.forHostPorts("").runScribePhase(measurementCtx, ip, nmapHost, nil, nil, &reports)
			meta := logger.metadata
			if meta["completed"] != 3 || meta["failed"] != 0 || meta["records"] != 0 {
				t.Fatalf("unexpected execution: %v", meta)
			}
			want := map[string]any{"dns-inventory": tc.data, "port-facts": map[string]any{"available": true}}
			if !reflect.DeepEqual(meta["host_observations"], want) {
				t.Fatalf("observations = %#v, want %#v", meta["host_observations"], want)
			}
			if _, ok := nmap.MeasuredHostInputs(measurementCtx)["dns_resolution"]; ok {
				t.Fatal("Scribe mutated Nmap measurements")
			}
		})
	}

	var reports inventoryReportTally
	older.scribeSelection = []string{"dns-inventory"}
	older.forHostPorts("").runScribePhase(ctx, canonicalIP, sirius.Host{}, nil, nil, &reports)
	want := map[string]any{"dns-inventory": map[string]any{"other_address_count": int64(0)}}
	if !reflect.DeepEqual(logger.metadata["host_observations"], want) {
		t.Fatalf("observations without Nmap = %#v, want %#v", logger.metadata["host_observations"], want)
	}
}

func testDNSIPs(addresses ...string) []net.IP {
	ips := make([]net.IP, len(addresses))
	for i, address := range addresses {
		ips[i] = net.ParseIP(address)
	}
	return ips
}
