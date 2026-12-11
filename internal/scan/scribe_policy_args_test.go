package scan

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/SiriusScan/app-scanner/internal/scribe"
)

const policyFixture = `
return {
  api_version = 1,
  action = function(target, args)
    if args.require_private and math.type(args.threshold) == "integer" and args.threshold == 42 then
      return { findings = {{id = "policy", title = "Policy fixture", severity = "info"}} }
    end
    return {}
  end,
}`

func TestScribePolicyArgsFromProfile(t *testing.T) {
	base := t.TempDir()
	writeScribeModules(t, base, map[string]scribeFixtureModule{
		"fixture-default": {source: policyFixture, defaults: true, extra: map[string]any{
			"policy_args": map[string]any{
				"require_private": map[string]any{"type": "boolean"},
				"threshold":       map[string]any{"type": "integer", "min": 1, "max": 100},
			},
		}},
		"fixture-extra": {source: idleScribeModule},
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
	resolver := &scribeRuntime{catalog: catalog, runner: runner}

	var profile Template
	if err := json.Unmarshal([]byte(`{
	  "id":"profile", "enabled_scripts":["sirius:defaults"],
	  "scribe_policy_args":{"fixture-default":{"require_private":true,"threshold":42}}
	}`), &profile); err != nil {
		t.Fatal(err)
	}
	plan := admit(t, profile, resolver)
	currentArgs := profile.ScribePolicyArgs["fixture-default"]
	currentArgs["threshold"][0] = '5' // The admitted plan keeps an independent copy.
	changedPlan := admit(t, profile, resolver)
	if changedPlan.digest == plan.digest {
		t.Fatal("policy argument change did not change plan digest")
	}
	selection := scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs}
	facts := scribe.HostFacts{IP: "127.0.0.1", Ports: []scribe.PortFact{{Port: 80, Protocol: "tcp", State: "open"}}}
	records, summary, err := runner.RunForHost(ctx, facts, selection)
	if err != nil || summary.Completed != 1 || len(records) != 1 || records[0].VID != "SCRIBE-FIXTURE-DEFAULT-POLICY" {
		t.Fatalf("results=%v summary=%+v err=%v", records, summary, err)
	}
	profile.ScribePolicyArgs = nil
	without := admit(t, profile, resolver)
	records, summary, err = runner.RunForHost(ctx, facts, scribe.Selection{IDs: without.scribeSelection})
	if err != nil || summary.Completed != 1 || len(records) != 0 {
		t.Fatalf("omitted config changed default run: %+v %+v %v", records, summary, err)
	}
}

func TestScribePolicyArgsAdmissionRejectsUntrustedValues(t *testing.T) {
	base := t.TempDir()
	writeScribeModules(t, base, map[string]scribeFixtureModule{
		"fixture": {source: idleScribeModule, extra: map[string]any{
			"policy_args": map[string]any{"threshold": map[string]any{"type": "integer", "min": 1, "max": 100}},
		}},
	})
	ctx := context.Background()
	catalog := scribe.NewCatalog(base, nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, modules, args, want string
	}{
		{"selection", `["sirius:defaults"]`, `{"threshold":42}`, "selected catalog module"},
		{"nested evidence", `["scribe:fixture"]`, `{"threshold":{"observed":42}}`, "invalid value"},
		{"spoofed version", `["scribe:fixture"]`, `{"version":"fixture-secret"}`, "undeclared policy argument"},
		{"fractional", `["scribe:fixture"]`, `{"threshold":4.2}`, "invalid value"},
		{"too large", `["scribe:fixture"]`, `{"threshold":101}`, "invalid value"},
		{"empty", `["scribe:fixture"]`, `{}`, "must contain settings"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var profile Template
			content := `{"id":"profile","enabled_scripts":` + tc.modules + `,"scribe_policy_args":{"fixture":` + tc.args + `}}`
			if err := json.Unmarshal([]byte(content), &profile); err != nil {
				t.Fatal(err)
			}
			_, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: "profile"},
				func(context.Context, string) (*Template, error) { return &profile, nil }, &scribeRuntime{catalog: catalog}, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "fixture-secret") {
				t.Fatalf("admission error = %v; want %q", err, tc.want)
			}
		})
	}
}
