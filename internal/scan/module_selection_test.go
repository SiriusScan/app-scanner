package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/SiriusScan/app-scanner/internal/nse"
	"github.com/SiriusScan/app-scanner/modules/nmap"
	"github.com/SiriusScan/go-api/sirius"
)

// useModuleRepo points admission at a temporary module repo holding neutral
// placeholder scripts, and returns its base path.
func useModuleRepo(t *testing.T, scripts ...string) string {
	t.Helper()
	base := t.TempDir()
	dir := nse.ScriptsDir(base)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range scripts {
		if err := os.WriteFile(filepath.Join(dir, name+".nse"), []byte("-- fixture\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	previous := moduleRepoPath
	moduleRepoPath = func() string { return base }
	t.Cleanup(func() { moduleRepoPath = previous })
	return base
}

func writeModuleDefaults(t *testing.T, base string, scripts ...string) {
	t.Helper()
	doc := map[string]any{"schema_version": 1, "nse": map[string]any{"default_scripts": scripts}}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, nse.DefaultsFile), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSplitModuleSelection(t *testing.T) {
	split := splitModuleSelection([]string{
		"fixture-a", "scribe:module-one", " fixture-b.nse ", "", "SCRIBE:module-two", "scribe:", "scribe:  ", "*",
		"sirius:defaults", "SIRIUS:DEFAULTS", "scribe:Bad Id", "scribe:module-one",
	})
	if !slices.Equal(split.nse, []string{"fixture-a", "fixture-b.nse", "*"}) {
		t.Fatalf("nse = %q", split.nse)
	}
	if !slices.Equal(split.scribe, []string{"module-one", "module-two"}) {
		t.Fatalf("scribe = %q", split.scribe)
	}
	if !slices.Equal(split.invalidScribe, []string{"Bad Id"}) || !split.defaults || !split.wildcard {
		t.Fatalf("split = %+v", split)
	}
	if empty := splitModuleSelection(nil); empty.nse != nil || empty.scribe != nil || empty.defaults || empty.wildcard {
		t.Fatal("empty input must give empty lists")
	}
}

func TestResolveScanPlanModuleSelection(t *testing.T) {
	curated := nse.CuratedWildcardScripts()
	for _, tc := range []struct {
		name         string
		template     Template
		defaults     []string
		wantScripts  []string
		wantScribe   []string
		wantDefaults bool
	}{
		{
			name:         "system template gets defaults appended once",
			template:     Template{Type: SystemTemplate, EnabledScripts: []string{"fixture-a", "fixture-default.nse"}},
			defaults:     []string{"fixture-default", "fixture-new"},
			wantScripts:  []string{"fixture-a", "fixture-default", "fixture-new"},
			wantDefaults: true,
		},
		{
			name:        "custom template runs exactly what it lists",
			template:    Template{Type: CustomTemplate, EnabledScripts: []string{"fixture-a", "scribe:module-one"}},
			defaults:    []string{"fixture-new"},
			wantScripts: []string{"fixture-a"},
			wantScribe:  []string{"module-one"},
		},
		{
			name:         "custom wildcard expands to curated set plus defaults",
			template:     Template{Type: CustomTemplate, EnabledScripts: []string{"*"}},
			defaults:     []string{"fixture-new"},
			wantScripts:  append(slices.Clone(curated), "fixture-new"),
			wantDefaults: true,
		},
		{
			name:        "unknown names, expressions and lists are dropped while safe globs expand",
			template:    Template{EnabledScripts: []string{"fixture-a", "fixture-unknown", "../fixture-a", "vuln", "fixture-*", "default and safe", "fixture-a.nse,fixture-b"}},
			wantScripts: []string{"fixture-a", "fixture-b", "fixture-default", "fixture-new"},
		},
		{
			name:         "sirius:defaults opts a custom template into defaults",
			template:     Template{Type: CustomTemplate, EnabledScripts: []string{"fixture-a", "sirius:defaults"}},
			defaults:     []string{"fixture-new"},
			wantScripts:  []string{"fixture-a", "fixture-new"},
			wantDefaults: true,
		},
		{
			name:         "sirius:defaults alone runs only the defaults",
			template:     Template{Type: CustomTemplate, EnabledScripts: []string{"sirius:defaults"}},
			defaults:     []string{"fixture-new"},
			wantScripts:  []string{"fixture-new"},
			wantDefaults: true,
		},
		{
			name:       "scribe-only template has an empty NSE selection",
			template:   Template{EnabledScripts: []string{"scribe:module-one"}},
			defaults:   []string{"fixture-new"},
			wantScribe: []string{"module-one"},
		},
		{
			name:         "system template with only unknown names still gets defaults",
			template:     Template{Type: SystemTemplate, EnabledScripts: []string{"fixture-unknown"}},
			defaults:     []string{"fixture-new"},
			wantScripts:  []string{"fixture-new"},
			wantDefaults: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := useModuleRepo(t, append(slices.Clone(curated), "fixture-a", "fixture-b", "fixture-default", "fixture-new")...)
			if tc.defaults != nil {
				writeModuleDefaults(t, base, tc.defaults...)
			}
			template := tc.template
			template.ID = "profile"
			template.ScanOptions.ScanTypes = []string{"vulnerability"}
			plan, err := resolveScanPlan(context.Background(), ScanOptions{TemplateID: "profile"},
				func(context.Context, string) (*Template, error) { return &template, nil })
			if err != nil {
				t.Fatalf("admission failed: %v", err)
			}
			if !slices.Equal(plan.scriptSelection, tc.wantScripts) && !(len(plan.scriptSelection) == 0 && len(tc.wantScripts) == 0) {
				t.Fatalf("scriptSelection = %q, want %q", plan.scriptSelection, tc.wantScripts)
			}
			if !slices.Equal(plan.scribeSelection, tc.wantScribe) {
				t.Fatalf("scribeSelection = %q, want %q", plan.scribeSelection, tc.wantScribe)
			}
			if plan.includeDefaultModules != tc.wantDefaults {
				t.Fatalf("includeDefaultModules = %v, want %v", plan.includeDefaultModules, tc.wantDefaults)
			}
			for _, script := range plan.scriptSelection {
				if len(script) >= 7 && script[:7] == "scribe:" {
					t.Fatalf("scribe entry reached the NSE selection: %q", plan.scriptSelection)
				}
			}
		})
	}
}

func TestPlanDigestTracksResolvedModules(t *testing.T) {
	base := useModuleRepo(t, "fixture-a", "fixture-new")
	template := Template{ID: "profile", Type: SystemTemplate, EnabledScripts: []string{"fixture-a"},
		ScanOptions: TemplateOptions{ScanTypes: []string{"vulnerability"}}}
	lookup := func(context.Context, string) (*Template, error) { return &template, nil }
	resolve := func() admittedScanPlan {
		t.Helper()
		plan, err := resolveScanPlan(context.Background(), ScanOptions{TemplateID: "profile"}, lookup)
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	before := resolve()
	writeModuleDefaults(t, base, "fixture-new")
	after := resolve()
	if before.digest == after.digest || !slices.Equal(after.scriptSelection, []string{"fixture-a", "fixture-new"}) {
		t.Fatalf("defaults.json update not reflected at admission: %q", after.scriptSelection)
	}
	template.EnabledScripts = []string{"fixture-a", "scribe:module-one"}
	if withScribe := resolve(); withScribe.digest == after.digest {
		t.Fatal("scribe selection not part of the plan digest")
	}
}

func TestEmptyTemplateSelectionRunsServiceDetectionOnly(t *testing.T) {
	useModuleRepo(t)
	template := Template{ID: "scribe-only", EnabledScripts: []string{"scribe:module-one"},
		ScanOptions: TemplateOptions{ScanTypes: []string{"vulnerability"}, PortRange: "80"}}
	plan, err := resolveScanPlan(context.Background(), ScanOptions{TemplateID: template.ID},
		func(context.Context, string) (*Template, error) { return &template, nil })
	if err != nil {
		t.Fatalf("scribe-only vulnerability template rejected: %v", err)
	}

	factory := NewScanToolFactory()
	factory.SetOptions(plan.currentScanOptions)
	strategy := factory.CreateTool("vulnerability").(*NmapStrategy)
	plan.configureNmap(strategy)
	var got nmap.ScanConfig
	if _, err := strategy.executeWithContext(context.Background(), "192.0.2.1", func(c nmap.ScanConfig) (sirius.Host, error) {
		got = c
		return sirius.Host{}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if !got.ServiceDetectionOnly || len(got.ScriptList) != 0 || len(got.Protocols) != 0 {
		t.Fatalf("empty selection widened: %+v", got)
	}
}

func TestNoTemplateKeepsDefaultWildcard(t *testing.T) {
	plan, err := resolveScanPlan(context.Background(), ScanOptions{ScanTypes: []string{"vulnerability"}, PortRange: "80"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	factory := NewScanToolFactory()
	factory.SetOptions(plan.currentScanOptions)
	strategy := factory.CreateTool("vulnerability").(*NmapStrategy)
	plan.configureNmap(strategy)
	var got nmap.ScanConfig
	if _, err := strategy.executeWithContext(context.Background(), "192.0.2.1", func(c nmap.ScanConfig) (sirius.Host, error) {
		got = c
		return sirius.Host{}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if got.ServiceDetectionOnly || !slices.Equal(got.Protocols, []string{"*"}) {
		t.Fatalf("no-template default changed: %+v", got)
	}
}

func storedTemplate(t *testing.T, kv *fakeKVStore, id string) Template {
	t.Helper()
	var template Template
	raw, ok := kv.data[TemplateKeyPrefix+id]
	if !ok {
		t.Fatalf("template %q not stored", id)
	}
	if err := json.Unmarshal([]byte(raw), &template); err != nil {
		t.Fatal(err)
	}
	return template
}

func TestInitializeSystemTemplatesUpdatesExistingInstalls(t *testing.T) {
	ctx := context.Background()
	manifest := `{"scripts":{"fixture-c":{},"fixture-a":{},"fixture-b":{}}}`
	kv := &fakeKVStore{data: map[string]string{"nse:manifest": manifest}}
	tm := NewTemplateManager(kv)
	if err := tm.InitializeSystemTemplates(ctx); err != nil {
		t.Fatal(err)
	}
	all := storedTemplate(t, kv, "all")
	if !slices.Equal(all.EnabledScripts, []string{"*"}) {
		t.Fatalf("all template scripts = %q, want wildcard", all.EnabledScripts)
	}
	canonical := storedTemplate(t, kv, "high-risk")

	// Simulate an install whose stored system templates are stale.
	stale := canonical
	stale.EnabledScripts = []string{"fixture-old"}
	stale.Name = "Old Name"
	data, _ := json.Marshal(stale)
	kv.data[TemplateKeyPrefix+"high-risk"] = string(data)
	kv.data["nse:manifest"] = `{"scripts":{"fixture-d":{},"fixture-a":{}}}`

	if err := tm.InitializeSystemTemplates(ctx); err != nil {
		t.Fatal(err)
	}
	updated := storedTemplate(t, kv, "high-risk")
	if !slices.Equal(updated.EnabledScripts, canonical.EnabledScripts) || updated.Name != canonical.Name ||
		updated.Type != SystemTemplate || !updated.CreatedAt.Equal(canonical.CreatedAt) {
		t.Fatalf("stale system template not restored: %+v", updated)
	}
	if all := storedTemplate(t, kv, "all"); !slices.Equal(all.EnabledScripts, []string{"*"}) {
		t.Fatalf("all template not refreshed: %q", all.EnabledScripts)
	}

	// An unchanged manifest must not rewrite anything.
	snapshot := map[string]string{}
	for k, v := range kv.data {
		snapshot[k] = v
	}
	if err := tm.InitializeSystemTemplates(ctx); err != nil {
		t.Fatal(err)
	}
	for k, v := range snapshot {
		if kv.data[k] != v {
			t.Fatalf("unchanged definitions rewrote %q", k)
		}
	}

	// The API guard still refuses system templates.
	if err := tm.UpdateTemplate(ctx, &updated); err == nil {
		t.Fatal("UpdateTemplate modified a system template")
	}
	if err := tm.DeleteTemplate(ctx, "high-risk"); err == nil {
		t.Fatal("DeleteTemplate removed a system template")
	}
}

func TestResolveNSESelectionFiltersBlacklistedScripts(t *testing.T) {
	base := useModuleRepo(t, "ssh-hostkey", "ssh-brute", "ssh-auth-methods", "sshv1", "http-brute", "http-title")
	writeModuleDefaults(t, base, "ssh-hostkey", "http-title")

	t.Run("explicit blacklisted script is dropped", func(t *testing.T) {
		selected, dropped := resolveNSESelection("profile", []string{"ssh-hostkey", "sshv1"}, false, base)
		if !slices.Equal(selected, []string{"sshv1"}) {
			t.Fatalf("selected = %q, want [sshv1]", selected)
		}
		if !slices.Equal(dropped, []string{"ssh-hostkey"}) {
			t.Fatalf("dropped = %q, want [ssh-hostkey]", dropped)
		}
	})

	t.Run("glob expansion drops blacklisted matches", func(t *testing.T) {
		selected, dropped := resolveNSESelection("profile", []string{"ssh-*"}, false, base)
		if !slices.Equal(selected, []string{"ssh-auth-methods"}) {
			t.Fatalf("selected = %q, want [ssh-auth-methods]", selected)
		}
		for _, blocked := range []string{"ssh-brute", "ssh-hostkey"} {
			if !slices.Contains(dropped, blocked) {
				t.Fatalf("expected %q in dropped, got %q", blocked, dropped)
			}
		}
	})

	t.Run("blacklisted default script is dropped", func(t *testing.T) {
		selected, dropped := resolveNSESelection("profile", []string{"sshv1"}, true, base)
		if !slices.Equal(selected, []string{"sshv1", "http-title"}) {
			t.Fatalf("selected = %q, want [sshv1 http-title]", selected)
		}
		if !slices.Equal(dropped, []string{"ssh-hostkey"}) {
			t.Fatalf("dropped = %q, want [ssh-hostkey]", dropped)
		}
	})
}
