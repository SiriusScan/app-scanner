package scribe

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRunnerCountryInput(t *testing.T) {
	repo := newFixtureRepo(t)
	const observe = `return {api_version=1, action=function(_, args)
		for key in pairs(args) do assert(key == "ip_country") end
		local input = args.ip_country
		if input then
			for key in pairs(input) do assert(key == "country_iso_code") end
		end
		return {verdict="unknown", data={country=input and input.country_iso_code or "absent"}}
	end}`
	const otherHost = `return {api_version=1, action=function(_, args)
		assert(not args.ip_country and args.port_states.complete)
		return {verdict="unknown", data={complete=true}}
	end}`
	const endpoint = `return {api_version=1, action=function(_, args)
		assert(next(args) == nil)
		return {verdict="unknown"}
	end}`
	repo.add("country-one", observe, map[string]any{"target_scope": "host", "host_input": "ip_country", "capabilities": []string{}})
	repo.add("country-two", observe, map[string]any{"target_scope": "host", "host_input": "ip_country", "capabilities": []string{}})
	repo.add("other-host", otherHost, map[string]any{"target_scope": "host", "capabilities": []string{}})
	repo.add("endpoint", endpoint, nil)
	repo.add("endpoint-country", endpoint, map[string]any{"host_input": "ip_country"})
	catalog := repo.catalog(nil)
	if _, ok := catalog.Lookup("endpoint-country"); ok {
		t.Fatal("admitted endpoint country input")
	}

	data, err := os.ReadFile(countryFixture)
	if err != nil {
		t.Fatal(err)
	}
	path := writeCountryTestFile(t, data)
	configured := newTestRunner(t, catalog, Options{CountryDBPath: path})
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })
	invalid := newTestRunner(t, catalog, Options{CountryDBPath: filepath.Join(t.TempDir(), "missing.mmdb")})
	selection := Selection{IDs: []string{"country-one", "country-two", "other-host", "endpoint"}}
	facts := HostFacts{
		IP: "81.2.69.142", Hostname: "2001:220::", Ports: []PortFact{{Port: 443}},
		HostInputs: map[string]any{
			"ip_country":  map[string]any{"country_iso_code": "US", "path": countryFixture, "ip": "2001:220::"},
			"port_states": map[string]any{"complete": true},
		},
	}
	for _, tt := range []struct {
		name   string
		runner *Runner
		want   string
	}{
		{"startup snapshot", configured, "GB"},
		{"invalid database", invalid, "absent"},
		{"repeat with invalid database", invalid, "absent"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			records, summary, err := tt.runner.RunForHost(context.Background(), facts, selection)
			want := map[string]any{
				"country-one": map[string]any{"country": tt.want},
				"country-two": map[string]any{"country": tt.want},
				"other-host":  map[string]any{"complete": true},
			}
			if err != nil || len(records) != 0 || summary.Completed != 4 || !reflect.DeepEqual(summary.HostObservations, want) {
				t.Fatalf("RunForHost = %v, %+v, %v; want observations %v", records, summary, err, want)
			}
		})
	}
	if count := strings.Count(logs.String(), "Scribe country lookup unavailable"); count != 1 {
		t.Fatalf("startup warning count = %d, want 1; logs: %s", count, &logs)
	}
	wantInputs := map[string]any{
		"ip_country":  map[string]any{"country_iso_code": "US", "path": countryFixture, "ip": "2001:220::"},
		"port_states": map[string]any{"complete": true},
	}
	if !reflect.DeepEqual(facts.HostInputs, wantInputs) {
		t.Fatalf("caller inputs changed: %v", facts.HostInputs)
	}

	facts.IP, facts.Hostname = "scanner-fixture.invalid", "81.2.69.142"
	if _, summary, err := configured.RunForHost(context.Background(), facts, selection); err != nil || summary.Tasks != 0 {
		t.Fatalf("nonliteral target ran tasks: %+v, %v", summary, err)
	}
}
