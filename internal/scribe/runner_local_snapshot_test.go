package scribe

import (
	"context"
	"reflect"
	"testing"
)

func TestRunnerLocalSnapshotInputs(t *testing.T) {
	repo := newFixtureRepo(t)
	const source = `return {api_version=1, action=function(target, args)
		assert(target.port == 0 and target.host == target.ip)
		local snapshot = args.crtsh_snapshot
		if snapshot then
			for key in pairs(snapshot) do assert(key == "subdomain_count") end
		end
		local count = snapshot and snapshot.subdomain_count or "absent"
		local rir = args.rir_allocation
		return {verdict="unknown", data={count=count, registry=rir and rir.registry or "absent"}}
	end}`
	for _, id := range []string{"rir_allocation", "crtsh_snapshot"} {
		repo.add(id, source, map[string]any{"target_scope": "host", "host_input": id, "capabilities": []string{}})
	}
	runner := newTestRunner(t, repo.catalog(nil), Options{})
	selection := Selection{IDs: []string{"rir_allocation", "crtsh_snapshot"}}
	facts := HostFacts{
		IP:       "192.0.2.77",
		Hostname: "untrusted.example",
		HostInputs: map[string]any{
			"rir_allocation": map[string]any{"registry": "arin", "snapshot_date": "2026-12-11"},
			"crtsh_snapshot": map[string]any{"subdomain_count": 9, "subject": "untrusted"},
		},
	}
	check := func(count any) {
		t.Helper()
		records, summary, err := runner.RunForHost(context.Background(), facts, selection)
		want := map[string]any{
			"rir_allocation": map[string]any{"count": "absent", "registry": "absent"},
			"crtsh_snapshot": map[string]any{"count": count, "registry": "absent"},
		}
		if err != nil || len(records) != 0 || summary.Tasks != 2 || summary.Completed != 2 ||
			!reflect.DeepEqual(summary.HostObservations, want) {
			t.Fatalf("RunForHost = %v, %+v, %v, want observations %v", records, summary, err, want)
		}
	}
	check("absent")
	count := 0
	facts.CRTShSubdomainCount = &count
	check(int64(0))
}
