package scribe

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestRunnerASNInput(t *testing.T) {
	repo := newFixtureRepo(t)
	const observeASN = `return {api_version=1, action=function(target, args)
		assert(target.port == 0 and target.host == target.ip)
		for key in pairs(args) do assert(key == "ip_asn") end
		local input = args.ip_asn
		if input then
			for key in pairs(input) do assert(key == "autonomous_system_number") end
			assert(type(input.autonomous_system_number) == "number")
		end
		return {verdict="unknown", data={asn=input and input.autonomous_system_number or "absent"}}
	end}`
	const observeCountry = `return {api_version=1, action=function(_, args)
		assert(not args.ip_asn)
		return {verdict="unknown", data={country=args.ip_country and args.ip_country.country_iso_code or "absent"}}
	end}`
	const other = `return {api_version=1, action=function(_, args)
		assert(not args.ip_asn and not args.ip_country)
		return {verdict="unknown"}
	end}`
	repo.add("asn-one", observeASN, map[string]any{"target_scope": "host", "host_input": "ip_asn", "capabilities": []string{}})
	repo.add("asn-two", observeASN, map[string]any{"target_scope": "host", "host_input": "ip_asn", "capabilities": []string{}})
	repo.add("country", observeCountry, map[string]any{"target_scope": "host", "host_input": "ip_country", "capabilities": []string{}})
	repo.add("other-host", other, map[string]any{"target_scope": "host", "capabilities": []string{}})
	repo.add("endpoint", other, nil)
	repo.add("endpoint-asn", other, map[string]any{"host_input": "ip_asn"})
	catalog := repo.catalog(nil)
	if _, ok := catalog.Lookup("endpoint-asn"); ok {
		t.Fatal("admitted endpoint ASN input")
	}

	data, err := os.ReadFile(asnFixture)
	if err != nil {
		t.Fatal(err)
	}
	path := writeASNTestFile(t, data)
	both := newTestRunner(t, catalog, Options{ASNDBPath: path, CountryDBPath: countryFixture})
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(t.TempDir(), "missing.mmdb")
	countryOnly := newTestRunner(t, catalog, Options{ASNDBPath: missing, CountryDBPath: countryFixture})
	asnOnly := newTestRunner(t, catalog, Options{ASNDBPath: asnFixture, CountryDBPath: asnFixture})
	disabled := newTestRunner(t, catalog, Options{})
	closed := newTestRunner(t, catalog, Options{ASNDBPath: asnFixture, CountryDBPath: countryFixture})
	closed.Close()
	selection := Selection{IDs: []string{"asn-one", "asn-two", "country", "other-host", "endpoint"}}
	callerInputs := map[string]any{"ip_asn": map[string]any{asnField: 42, "path": asnFixture}}
	facts := HostFacts{
		Hostname: "81.2.69.142", Ports: []PortFact{{Port: 443}},
		HostInputs: callerInputs,
	}
	for _, tc := range []struct {
		name    string
		runner  *Runner
		ip      string
		asn     any
		country string
	}{
		{"ASN and Country loaded, ASN snapshot survives removal", both, "1.0.0.1", int64(15169), "absent"},
		{"IPv6 ASN and Country loaded", both, "2001:1700::1", int64(6730), "absent"},
		{"ASN not covered", both, "81.2.69.142", "absent", "GB"},
		{"invalid ASN config with valid Country", countryOnly, "81.2.69.142", "absent", "GB"},
		{"invalid Country config with valid ASN", asnOnly, "1.0.0.1", int64(15169), "absent"},
		{"unconfigured databases", disabled, "1.0.0.1", "absent", "absent"},
		{"closed databases", closed, "1.0.0.1", "absent", "absent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			facts.IP = tc.ip
			records, summary, err := tc.runner.RunForHost(context.Background(), facts, selection)
			want := map[string]any{
				"asn-one": map[string]any{"asn": tc.asn},
				"asn-two": map[string]any{"asn": tc.asn},
				"country": map[string]any{"country": tc.country},
			}
			if err != nil || len(records) != 0 || summary.Completed != 5 || !reflect.DeepEqual(summary.HostObservations, want) {
				t.Fatalf("RunForHost = %v, %+v, %v, want observations %v", records, summary, err, want)
			}
		})
	}
	if want := (map[string]any{"ip_asn": map[string]any{asnField: 42, "path": asnFixture}}); !reflect.DeepEqual(facts.HostInputs, want) {
		t.Fatalf("caller inputs changed: %v", facts.HostInputs)
	}

	facts.IP, facts.Hostname = "scanner-fixture.invalid", "1.0.0.1"
	if _, summary, err := both.RunForHost(context.Background(), facts, selection); err != nil || summary.Tasks != 0 {
		t.Fatalf("nonliteral target ran tasks: %+v, %v", summary, err)
	}
	facts.IP = "1.0.0.1"
	if _, summary, err := both.RunForHost(context.Background(), facts, Selection{IncludeDefaults: true}); err != nil || summary.Tasks != 0 {
		t.Fatalf("default selection ran tasks: %+v, %v", summary, err)
	}
}
