package scribe

import (
	"context"
	"encoding/json"
	"testing"

	sdk "github.com/SiriusScan/scribe"
)

func TestRunnerEndpointObservationOptIn(t *testing.T) {
	repo := newFixtureRepo(t)
	const result = `return {api_version=1, action=function()
		return {verdict="unknown", data={assessment={
			outcome="inconclusive", summary="private summary",
			observations={reply_observed=false, banner="private banner"},
		}}}
	end}`
	repo.add("declared", result, map[string]any{"endpoint_observation": "reply_observed"})
	repo.add("undeclared", result, nil)
	repo.add("invalid-field", result, map[string]any{"endpoint_observation": "assessment.observations"})
	repo.add("invalid-scope", result, map[string]any{
		"target_scope": "host", "capabilities": []string{}, "endpoint_observation": "reply_observed",
	})
	catalog := repo.catalog(nil)
	for _, id := range []string{"invalid-field", "invalid-scope"} {
		if _, ok := catalog.Lookup(id); ok {
			t.Fatalf("admitted %s", id)
		}
	}
	runner := newTestRunner(t, catalog, Options{})
	records, summary, err := runner.RunForHost(context.Background(),
		HostFacts{IP: "192.0.2.77", Ports: []PortFact{{Port: 113, Protocol: "tcp", State: "open"}}},
		Selection{IDs: []string{"declared", "undeclared"}})
	if err != nil || len(records) != 0 || summary.Completed != 2 || summary.EndpointObservationsTruncated {
		t.Fatalf("RunForHost = %v, %+v, %v", records, summary, err)
	}
	data, err := json.Marshal(summary.EndpointObservations)
	const want = `[{"module_id":"declared","port":113,"protocol":"tcp","outcome":"inconclusive","observations":{"reply_observed":false}}]`
	if err != nil || string(data) != want {
		t.Fatalf("endpoint observations = %s, %v, want %s", data, err, want)
	}
}

func TestEndpointObservationTruncation(t *testing.T) {
	var summary Summary
	result := sdk.Result{
		ScriptID: "fixture",
		Target:   sdk.Target{Protocol: "tcp", Port: 113},
		Output: sdk.Output{Data: map[string]any{"assessment": map[string]any{
			"outcome": "observed", "observations": map[string]any{"reply_observed": "not a boolean"},
		}}},
	}
	for i := range maxEndpointObservations + 1 {
		result.Target.Port = uint16(i + 1)
		summary.addEndpointObservation("reply_observed", result)
		if summary.EndpointObservationsTruncated != (i == maxEndpointObservations) {
			t.Fatalf("truncated after %d observations = %t", i+1, summary.EndpointObservationsTruncated)
		}
	}
	if len(summary.EndpointObservations) != maxEndpointObservations {
		t.Fatalf("retained %d observations, want %d", len(summary.EndpointObservations), maxEndpointObservations)
	}
	for i, got := range summary.EndpointObservations {
		if got.Port != i+1 || got.Observations != nil {
			t.Fatalf("unexpected observation %d: %+v", i, got)
		}
	}
}

func TestEndpointObservationRetainsLaterMeasurement(t *testing.T) {
	var summary Summary
	assessment := map[string]any{"outcome": "inconclusive"}
	result := sdk.Result{
		ScriptID: "fixture",
		Target:   sdk.Target{Protocol: "tcp"},
		Output:   sdk.Output{Data: map[string]any{"assessment": assessment}},
	}
	for i := range maxEndpointObservations {
		result.Target.Port = uint16(i + 1)
		summary.addEndpointObservation("reply_observed", result)
	}
	assessment["outcome"] = "observed"
	assessment["observations"] = map[string]any{"reply_observed": true}
	result.Target.Port = 50000
	summary.addEndpointObservation("reply_observed", result)
	if !summary.EndpointObservationsTruncated || len(summary.EndpointObservations) != maxEndpointObservations {
		t.Fatal("overflow must retain the bound and mark the observations truncated")
	}
	for _, row := range summary.EndpointObservations {
		if row.Port == 50000 && row.Outcome == "observed" && row.Observations["reply_observed"] {
			return
		}
	}
	t.Fatal("later measured value was lost")
}
