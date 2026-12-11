package scan

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func seedTestTemplate(t *testing.T, kv *fakeKVStore, tmpl Template) {
	t.Helper()
	raw, err := json.Marshal(tmpl)
	if err != nil {
		t.Fatalf("marshal seed template %s: %v", tmpl.ID, err)
	}
	if err := kv.SetValue(context.Background(), TemplateKeyPrefix+tmpl.ID, string(raw)); err != nil {
		t.Fatalf("store seed template %s: %v", tmpl.ID, err)
	}
}

func TestInitializeSystemTemplatesMigratesLegacySystemTemplates(t *testing.T) {
	ctx := context.Background()
	kv := &fakeKVStore{data: map[string]string{}}
	createdAt := time.Date(2026, 11, 12, 22, 57, 36, 0, time.UTC)

	legacyTemplates := []Template{
		{
			ID:             "high-risk",
			Name:           "High Risk Scan",
			Description:    "Legacy high risk scan",
			Type:           SystemTemplate,
			EnabledScripts: []string{"vulners", "smb-vuln-ms17-010.nse", "ssl-heartbleed.nse"},
			ScanOptions: TemplateOptions{
				ScanTypes:  []string{"fingerprint", "enumeration", "vulnerability"},
				PortRange:  "",
				Aggressive: true,
				MaxRetries: 2,
				Parallel:   true,
			},
			CreatedAt: createdAt,
			UpdatedAt: createdAt,
		},
		{
			ID:             "all",
			Name:           "All Scripts Scan",
			Description:    "Legacy all scripts scan",
			Type:           SystemTemplate,
			EnabledScripts: []string{"hadoop-datanode-info", "smb-security-mode", "ssl-cert"},
			ScanOptions: TemplateOptions{
				ScanTypes:  []string{"fingerprint", "enumeration", "discovery", "vulnerability"},
				PortRange:  top100Ports,
				Aggressive: true,
				MaxRetries: 3,
				Parallel:   false,
			},
			CreatedAt: createdAt,
			UpdatedAt: createdAt,
		},
		{
			ID:             "quick",
			Name:           "Quick Scan",
			Description:    "Legacy quick scan",
			Type:           SystemTemplate,
			EnabledScripts: []string{"vulners", "banner.nse", "http-title.nse", "ssl-cert.nse"},
			ScanOptions: TemplateOptions{
				ScanTypes:  []string{"fingerprint", "enumeration", "vulnerability"},
				PortRange:  top20Ports,
				Aggressive: false,
				MaxRetries: 1,
				Parallel:   true,
			},
			CreatedAt: createdAt,
			UpdatedAt: createdAt,
		},
		{
			ID:             "full-scan",
			Name:           "Full Scan (Network + Agent)",
			Description:    "Legacy full scan",
			Type:           SystemTemplate,
			EnabledScripts: []string{"vulners", "smb-vuln-ms17-010.nse", "http-shellshock.nse"},
			ScanOptions: TemplateOptions{
				ScanTypes:  []string{"fingerprint", "enumeration", "discovery", "vulnerability"},
				PortRange:  "",
				Aggressive: true,
				MaxRetries: 2,
				Parallel:   true,
				AgentScan: &AgentScanConfig{
					Enabled:     true,
					Mode:        "comprehensive",
					AgentIDs:    []string{},
					Timeout:     300,
					Concurrency: 5,
				},
			},
			CreatedAt: createdAt,
			UpdatedAt: createdAt,
		},
	}

	for _, tmpl := range legacyTemplates {
		seedTestTemplate(t, kv, tmpl)
	}

	custom := Template{
		ID:             "http-nemesiis-cve-2026-142748",
		Name:           "NemesIIS CVE-2026-142748 patch review",
		Description:    "Custom profile",
		Type:           CustomTemplate,
		EnabledScripts: []string{"http-nemesiis-cve-2026-142748"},
		ScanOptions: TemplateOptions{
			ScanTypes: []string{"enumeration", "vulnerability"},
			PortRange: "80",
		},
		CreatedAt: createdAt,
		UpdatedAt: createdAt,
	}
	seedTestTemplate(t, kv, custom)

	listJSON, _ := json.Marshal(TemplateList{Templates: []string{"high-risk", "all", "quick", "full-scan", custom.ID}})
	_ = kv.SetValue(ctx, TemplateListKey, string(listJSON))
	sysJSON, _ := json.Marshal(TemplateList{Templates: []string{"high-risk", "all", "quick", "full-scan"}})
	_ = kv.SetValue(ctx, SystemTemplatesListKey, string(sysJSON))

	tm := NewTemplateManager(kv)
	if err := tm.InitializeSystemTemplates(ctx); err != nil {
		t.Fatalf("first InitializeSystemTemplates failed: %v", err)
	}

	expectedScripts := map[string][]string{
		"high-risk":  {"*"},
		"all":        {"*"},
		"quick":      {"sshv1", "smb2-security-mode"},
		"full-scan":  {"*"},
		"agent-only": {},
	}
	for id, wantScripts := range expectedScripts {
		got, err := tm.GetTemplate(ctx, id)
		if err != nil {
			t.Fatalf("GetTemplate(%s) failed: %v", id, err)
		}
		if got.Type != SystemTemplate {
			t.Fatalf("template %s type = %q, want %q", id, got.Type, SystemTemplate)
		}
		if !equalStringSlice(got.EnabledScripts, wantScripts) {
			t.Fatalf("template %s scripts = %v, want %v", id, got.EnabledScripts, wantScripts)
		}
		if id != "agent-only" && !got.CreatedAt.Equal(createdAt) {
			t.Fatalf("template %s CreatedAt = %v, want %v", id, got.CreatedAt, createdAt)
		}
	}

	gotCustom, err := tm.GetTemplate(ctx, custom.ID)
	if err != nil {
		t.Fatalf("custom template missing: %v", err)
	}
	if gotCustom.Type != CustomTemplate || !equalStringSlice(gotCustom.EnabledScripts, custom.EnabledScripts) {
		t.Fatalf("custom template altered: %+v", gotCustom)
	}

	// Capture timestamps after first migration and verify second run is idempotent.
	updatedAtAfterFirst := make(map[string]time.Time, len(expectedScripts))
	for id := range expectedScripts {
		got, err := tm.GetTemplate(ctx, id)
		if err != nil {
			t.Fatalf("GetTemplate(%s) after first run: %v", id, err)
		}
		updatedAtAfterFirst[id] = got.UpdatedAt
	}

	if err := tm.InitializeSystemTemplates(ctx); err != nil {
		t.Fatalf("second InitializeSystemTemplates failed: %v", err)
	}
	for id, wantUpdatedAt := range updatedAtAfterFirst {
		got, err := tm.GetTemplate(ctx, id)
		if err != nil {
			t.Fatalf("GetTemplate(%s) after second run: %v", id, err)
		}
		if !got.UpdatedAt.Equal(wantUpdatedAt) {
			t.Fatalf("second InitializeSystemTemplates rewrote %s: %v != %v", id, got.UpdatedAt, wantUpdatedAt)
		}
	}
}

func TestUpdateTemplateStillRejectsSystemTemplates(t *testing.T) {
	ctx := context.Background()
	kv := &fakeKVStore{data: map[string]string{}}
	tm := NewTemplateManager(kv)

	seedTestTemplate(t, kv, Template{
		ID:             "quick",
		Name:           "Quick Scan",
		Description:    "System template",
		Type:           SystemTemplate,
		EnabledScripts: []string{"sshv1"},
		ScanOptions: TemplateOptions{
			ScanTypes: []string{"vulnerability"},
			PortRange: top20Ports,
		},
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	})

	err := tm.UpdateTemplate(ctx, &Template{
		ID:             "quick",
		Name:           "Tampered Quick Scan",
		Description:    "Should fail",
		EnabledScripts: []string{"sshv1"},
		ScanOptions: TemplateOptions{
			ScanTypes: []string{"vulnerability"},
			PortRange: top20Ports,
		},
	})
	if err == nil || !strings.Contains(err.Error(), "cannot modify system template") {
		t.Fatalf("expected cannot modify system template error, got: %v", err)
	}
}
