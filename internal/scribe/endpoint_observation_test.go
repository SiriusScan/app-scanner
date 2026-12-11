package scribe

import (
	"context"
	"encoding/json"
	"math"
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
	repo.add("declared-bool", result, map[string]any{"endpoint_observation": "reply_observed", "endpoint_observation_type": "boolean"})
	repo.add("undeclared", result, nil)
	repo.add("invalid-field", result, map[string]any{"endpoint_observation": "assessment.observations"})
	repo.add("invalid-scope", result, map[string]any{
		"target_scope": "host", "capabilities": []string{}, "endpoint_observation": "reply_observed",
	})
	repo.add("invalid-type", result, map[string]any{"endpoint_observation": "reply_observed", "endpoint_observation_type": "string"})
	repo.add("orphan-type", result, map[string]any{"endpoint_observation_type": "integer"})
	catalog := repo.catalog(nil)
	for _, id := range []string{"invalid-field", "invalid-scope", "invalid-type", "orphan-type"} {
		if _, ok := catalog.Lookup(id); ok {
			t.Fatalf("admitted %s", id)
		}
	}
	for _, id := range []string{"declared", "declared-bool"} {
		mod, ok := catalog.Lookup(id)
		if !ok || mod.EndpointObservationType != "boolean" {
			t.Fatalf("%s EndpointObservationType = %q (ok=%t), want boolean", id, mod.EndpointObservationType, ok)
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
		summary.addEndpointObservation("reply_observed", "boolean", result)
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
		summary.addEndpointObservation("reply_observed", "boolean", result)
	}
	assessment["outcome"] = "observed"
	assessment["observations"] = map[string]any{"reply_observed": true}
	result.Target.Port = 50000
	summary.addEndpointObservation("reply_observed", "boolean", result)
	if !summary.EndpointObservationsTruncated || len(summary.EndpointObservations) != maxEndpointObservations {
		t.Fatal("overflow must retain the bound and mark the observations truncated")
	}
	for _, row := range summary.EndpointObservations {
		if row.Port == 50000 && row.Outcome == "observed" && row.Observations["reply_observed"] == true {
			return
		}
	}
	t.Fatal("later measured value was lost")
}

func TestEndpointObservationCounts(t *testing.T) {
	var summary Summary
	for i, val := range []any{int64(0), 3, int64(maxEndpointObservationCount)} {
		result := sdk.Result{
			ScriptID: "count-fixture",
			Target:   sdk.Target{Protocol: "tcp", Port: uint16(389 + i)},
			Output: sdk.Output{Data: map[string]any{"assessment": map[string]any{
				"outcome": "observed", "observations": map[string]any{"naming_contexts_count": val},
			}}},
		}
		summary.addEndpointObservation("naming_contexts_count", "integer", result)
	}
	for i, invalid := range []any{
		true, false, float64(7), 1.5, math.NaN(), math.Inf(1), math.Inf(-1),
		-1, int64(-5), int64(maxEndpointObservationCount + 1), int64(math.MaxInt64),
		uint64(1), uint64(math.MaxUint64), json.Number("7"), "3", map[string]any{},
	} {
		result := sdk.Result{
			ScriptID: "bad-count-fixture",
			Target:   sdk.Target{Protocol: "tcp", Port: uint16(5000 + i)},
			Output: sdk.Output{Data: map[string]any{"assessment": map[string]any{
				"outcome": "observed", "observations": map[string]any{"naming_contexts_count": invalid},
			}}},
		}
		summary.addEndpointObservation("naming_contexts_count", "integer", result)
	}
	for i, invalidBool := range []any{int64(1), 0, float64(1), "true"} {
		result := sdk.Result{
			ScriptID: "bool-fixture",
			Target:   sdk.Target{Protocol: "tcp", Port: uint16(6000 + i)},
			Output: sdk.Output{Data: map[string]any{"assessment": map[string]any{
				"outcome": "observed", "observations": map[string]any{"reply_observed": invalidBool},
			}}},
		}
		summary.addEndpointObservation("reply_observed", "boolean", result)
	}
	data, err := json.Marshal(summary.EndpointObservations)
	if err != nil {
		t.Fatal(err)
	}
	const wantPrefix = `[{"module_id":"count-fixture","port":389,"protocol":"tcp","outcome":"observed","observations":{"naming_contexts_count":0}},{"module_id":"count-fixture","port":390,"protocol":"tcp","outcome":"observed","observations":{"naming_contexts_count":3}},{"module_id":"count-fixture","port":391,"protocol":"tcp","outcome":"observed","observations":{"naming_contexts_count":1048576}}`
	if len(summary.EndpointObservations) != 23 || string(data[:len(wantPrefix)]) != wantPrefix {
		t.Fatalf("unexpected count endpoint observations (%d): %s", len(summary.EndpointObservations), data)
	}
	for _, row := range summary.EndpointObservations[3:] {
		if row.Observations != nil {
			t.Fatalf("expected invalid count to be omitted, got %+v", row)
		}
	}
}
