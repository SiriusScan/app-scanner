package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/SiriusScan/go-api/sirius/store"
)

// TemplateManager manages scan templates in ValKey
type TemplateManager struct {
	kvStore store.KVStore
}

// NewTemplateManager creates a new TemplateManager instance
func NewTemplateManager(kvStore store.KVStore) *TemplateManager {
	return &TemplateManager{
		kvStore: kvStore,
	}
}

// GetTemplate retrieves a template by ID
func (tm *TemplateManager) GetTemplate(ctx context.Context, id string) (*Template, error) {
	key := TemplateKeyPrefix + id
	resp, err := tm.kvStore.GetValue(ctx, key)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			return nil, fmt.Errorf("template '%s' not found", id)
		}
		return nil, fmt.Errorf("failed to get template: %w", err)
	}

	var template Template
	if err := json.Unmarshal([]byte(resp.Message.Value), &template); err != nil {
		return nil, fmt.Errorf("failed to unmarshal template: %w", err)
	}

	return &template, nil
}

func (tm *TemplateManager) writeTemplate(ctx context.Context, template *Template, createdAt time.Time, ensureLists bool) error {
	if err := tm.validateTemplate(template); err != nil {
		return fmt.Errorf("invalid template: %w", err)
	}

	now := time.Now()
	if createdAt.IsZero() {
		createdAt = now
	}
	template.CreatedAt = createdAt
	template.UpdatedAt = now

	templateJSON, err := json.Marshal(template)
	if err != nil {
		return fmt.Errorf("failed to marshal template: %w", err)
	}

	key := TemplateKeyPrefix + template.ID
	if err := tm.kvStore.SetValue(ctx, key, string(templateJSON)); err != nil {
		return fmt.Errorf("failed to store template: %w", err)
	}

	if ensureLists {
		if err := tm.addToTemplateList(ctx, template.ID); err != nil {
			return fmt.Errorf("failed to add template to list: %w", err)
		}
		if template.Type == SystemTemplate {
			if err := tm.addToSystemTemplatesList(ctx, template.ID); err != nil {
				return fmt.Errorf("failed to add to system templates list: %w", err)
			}
		}
	}

	return nil
}

// CreateTemplate creates a new template
func (tm *TemplateManager) CreateTemplate(ctx context.Context, template *Template) error {
	if err := tm.writeTemplate(ctx, template, time.Time{}, true); err != nil {
		return err
	}

	slog.Info("created template", "template_name", template.Name, "template_id", template.ID)
	return nil
}

// UpdateTemplate updates an existing template
func (tm *TemplateManager) UpdateTemplate(ctx context.Context, template *Template) error {
	// Check if template exists
	existing, err := tm.GetTemplate(ctx, template.ID)
	if err != nil {
		return fmt.Errorf("template not found: %w", err)
	}

	// Cannot modify system templates
	if existing.Type == SystemTemplate {
		return fmt.Errorf("cannot modify system template '%s'", template.ID)
	}

	template.Type = CustomTemplate // Ensure it stays custom
	if err := tm.writeTemplate(ctx, template, existing.CreatedAt, false); err != nil {
		return err
	}

	slog.Info("updated template", "template_name", template.Name, "template_id", template.ID)
	return nil
}

// updateSystemTemplate refreshes an existing built-in system template in place.
func (tm *TemplateManager) updateSystemTemplate(ctx context.Context, existing *Template, template *Template) error {
	template.Type = SystemTemplate
	if err := tm.writeTemplate(ctx, template, existing.CreatedAt, true); err != nil {
		return err
	}

	slog.Info("updated system template", "template_name", template.Name, "template_id", template.ID)
	return nil
}

// DeleteTemplate deletes a template (only custom templates can be deleted)
func (tm *TemplateManager) DeleteTemplate(ctx context.Context, id string) error {
	// Check if template exists
	template, err := tm.GetTemplate(ctx, id)
	if err != nil {
		return fmt.Errorf("template not found: %w", err)
	}

	// Cannot delete system templates
	if template.Type == SystemTemplate {
		return fmt.Errorf("cannot delete system template '%s'", id)
	}

	// Delete template from ValKey
	key := TemplateKeyPrefix + id
	if err := tm.kvStore.DeleteValue(ctx, key); err != nil {
		return fmt.Errorf("failed to delete template: %w", err)
	}

	// Remove from template list
	if err := tm.removeFromTemplateList(ctx, id); err != nil {
		slog.Warn("failed to remove template from list", "error", err)
	}

	slog.Info("deleted template", "template_name", template.Name, "template_id", id)
	return nil
}

// ListTemplates retrieves all templates
func (tm *TemplateManager) ListTemplates(ctx context.Context) ([]Template, error) {
	// Get template list
	resp, err := tm.kvStore.GetValue(ctx, TemplateListKey)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			// No templates yet
			return []Template{}, nil
		}
		return nil, fmt.Errorf("failed to get template list: %w", err)
	}

	var templateList TemplateList
	if err := json.Unmarshal([]byte(resp.Message.Value), &templateList); err != nil {
		return nil, fmt.Errorf("failed to unmarshal template list: %w", err)
	}

	// Retrieve each template
	templates := make([]Template, 0, len(templateList.Templates))
	for _, id := range templateList.Templates {
		template, err := tm.GetTemplate(ctx, id)
		if err != nil {
			slog.Warn("failed to get template", "template_id", id, "error", err)
			continue
		}
		templates = append(templates, *template)
	}

	return templates, nil
}

// ResolveScripts returns the list of enabled scripts for a template
func (tm *TemplateManager) ResolveScripts(ctx context.Context, templateID string) ([]string, error) {
	template, err := tm.GetTemplate(ctx, templateID)
	if err != nil {
		return nil, fmt.Errorf("failed to get template: %w", err)
	}

	return template.EnabledScripts, nil
}

// Common port sets for templates (used as fallback when discovery finds nothing)
const (
	// Top 100 most common ports - reasonable fallback for most scans
	top100Ports = "21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080," +
		"1,7,9,13,17,19,26,37,49,79,81,82,83,84,85,88,89,90,99,100,106,109,113,119,125,144,146,161,163," +
		"179,199,211,212,222,254,255,256,259,264,280,301,306,311,340,366,389,406,407,416,417,425,427,443," +
		"444,445,458,464,465,481,497,500,512,513,514,515,524,541,543,544,545,548,554,555,563,587,593,616,617,625,631,636," +
		"4443,5985,5986,8000,8008,8081,8172,8443,8530,8531,8888,9443,47001"

	// Top 20 critical ports - minimal fallback for quick scans
	top20Ports = "21,22,23,25,53,80,110,139,143,443,445,993,995,3306,3389,5432,5900,8080,8443,8888"
)

// InitializeSystemTemplates creates the default system templates if they don't exist
func (tm *TemplateManager) InitializeSystemTemplates(ctx context.Context) error {
	slog.Info("initializing system templates")

	systemTemplates := []Template{
		{
			ID:             "high-risk",
			Name:           "High Risk Scan",
			Description:    "Checks discovered services for vulnerabilities using the reviewed community catalog.",
			Type:           SystemTemplate,
			EnabledScripts: []string{"*"},
			ScanOptions: TemplateOptions{
				ScanTypes:  []string{"fingerprint", "enumeration", "vulnerability"},
				PortRange:  "", // Let discovery find open ports
				Aggressive: true,
				MaxRetries: 2,
				Parallel:   true,
			},
		},
		{
			ID:             "all",
			Name:           "All Scripts Scan",
			Description:    "Runs the reviewed community network checks against discovered ports.",
			Type:           SystemTemplate,
			EnabledScripts: []string{"*"}, // Special marker for "all scripts"
			ScanOptions: TemplateOptions{
				ScanTypes:  []string{"fingerprint", "enumeration", "discovery", "vulnerability"},
				PortRange:  top100Ports, // Fallback only if discovery finds nothing
				Aggressive: true,
				MaxRetries: 3,
				Parallel:   false, // Sequential for thoroughness
			},
		},
		{
			ID:             "quick",
			Name:           "Quick Scan",
			Description:    "Checks for legacy SSH and weak SMB signing on common service ports.",
			Type:           SystemTemplate,
			EnabledScripts: []string{"sshv1", "smb2-security-mode"},
			ScanOptions: TemplateOptions{
				ScanTypes:  []string{"fingerprint", "enumeration", "vulnerability"},
				PortRange:  top20Ports, // Small fallback for speed
				Aggressive: false,
				MaxRetries: 1,
				Parallel:   true,
			},
		},
		{
			ID:             "agent-only",
			Name:           "Agent Only Scan",
			Description:    "Runs agent-based vulnerability detection without network scanning. Requires connected agents.",
			Type:           SystemTemplate,
			EnabledScripts: []string{},
			ScanOptions: TemplateOptions{
				ScanTypes: []string{},
				AgentScan: &AgentScanConfig{
					Enabled:     true,
					Mode:        "comprehensive",
					AgentIDs:    []string{},
					Timeout:     300,
					Concurrency: 5,
				},
			},
		},
		{
			ID:             "full-scan",
			Name:           "Full Scan (Network + Agent)",
			Description:    "Combines reviewed community network checks with agent-based vulnerability detection.",
			Type:           SystemTemplate,
			EnabledScripts: []string{"*"},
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
		},
	}

	// Create or update each system template
	var created, updated, skipped int
	for _, template := range systemTemplates {
		// Check if template already exists
		existing, err := tm.GetTemplate(ctx, template.ID)
		if err == nil && existing != nil {
			needsUpdate, reasons := systemTemplateNeedsUpdate(existing, &template)
			if !needsUpdate {
				skipped++
				continue
			}

			slog.Info("updating system template to canonical definition",
				"template_id", template.ID,
				"reasons", reasons)
			// Overwrite with the canonical definition
			if err := tm.updateSystemTemplate(ctx, existing, &template); err != nil {
				return fmt.Errorf("failed to update system template %q: %w", template.ID, err)
			}
			updated++
			continue
		}

		if err := tm.CreateTemplate(ctx, &template); err != nil {
			return fmt.Errorf("failed to create system template '%s': %w", template.ID, err)
		}
		created++
	}

	slog.Info("system templates initialized", "created", created, "updated", updated, "skipped", skipped)
	return nil
}

func systemTemplateNeedsUpdate(existing *Template, canonical *Template) (bool, []string) {
	reasons := make([]string, 0)

	if existing.Name != canonical.Name {
		reasons = append(reasons, "name")
	}
	if existing.Description != canonical.Description {
		reasons = append(reasons, "description")
	}
	if existing.Type != canonical.Type {
		reasons = append(reasons, "type")
	}

	if !equalStringSlice(existing.EnabledScripts, canonical.EnabledScripts) {
		reasons = append(reasons, "enabled_scripts")
	}
	if !equalStringSlice(existing.ScanOptions.ScanTypes, canonical.ScanOptions.ScanTypes) {
		reasons = append(reasons, "scan_options.scan_types")
	}
	if existing.ScanOptions.PortRange != canonical.ScanOptions.PortRange {
		reasons = append(reasons, "scan_options.port_range")
	}
	if existing.ScanOptions.Aggressive != canonical.ScanOptions.Aggressive {
		reasons = append(reasons, "scan_options.aggressive")
	}
	if existing.ScanOptions.MaxRetries != canonical.ScanOptions.MaxRetries {
		reasons = append(reasons, "scan_options.max_retries")
	}
	if existing.ScanOptions.Parallel != canonical.ScanOptions.Parallel {
		reasons = append(reasons, "scan_options.parallel")
	}
	if !equalStringSlice(existing.ScanOptions.ExcludePorts, canonical.ScanOptions.ExcludePorts) {
		reasons = append(reasons, "scan_options.exclude_ports")
	}
	if !equalAgentScanConfig(existing.ScanOptions.AgentScan, canonical.ScanOptions.AgentScan) {
		reasons = append(reasons, "scan_options.agent_scan")
	}

	return len(reasons) > 0, reasons
}

func equalStringSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalAgentScanConfig(a, b *AgentScanConfig) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}

	if a.Enabled != b.Enabled ||
		a.Mode != b.Mode ||
		a.Timeout != b.Timeout ||
		a.Concurrency != b.Concurrency {
		return false
	}

	return equalStringSlice(a.AgentIDs, b.AgentIDs) &&
		equalStringSlice(a.TemplateFilter, b.TemplateFilter)
}

// validateTemplate validates template fields
func (tm *TemplateManager) validateTemplate(template *Template) error {
	if template.ID == "" {
		return fmt.Errorf("template ID is required")
	}
	if template.Name == "" {
		return fmt.Errorf("template name is required")
	}

	// Agent-only profiles don't require network scan scripts or scan types
	isAgentOnly := template.ScanOptions.AgentScan != nil &&
		template.ScanOptions.AgentScan.Enabled &&
		len(template.ScanOptions.ScanTypes) == 0

	if !isAgentOnly {
		if len(template.EnabledScripts) == 0 {
			return fmt.Errorf("template must have at least one enabled script")
		}
		if len(template.ScanOptions.ScanTypes) == 0 {
			return fmt.Errorf("template must have at least one scan type")
		}
	}

	// Validate agent scan config if present
	if template.ScanOptions.AgentScan != nil && template.ScanOptions.AgentScan.Enabled {
		validModes := map[string]bool{"comprehensive": true, "templates-only": true, "scripts-only": true}
		if !validModes[template.ScanOptions.AgentScan.Mode] {
			return fmt.Errorf("invalid agent scan mode: %s", template.ScanOptions.AgentScan.Mode)
		}
		if template.ScanOptions.AgentScan.Timeout <= 0 {
			template.ScanOptions.AgentScan.Timeout = 300
		}
		if template.ScanOptions.AgentScan.Concurrency <= 0 {
			template.ScanOptions.AgentScan.Concurrency = 5
		}
	}

	return nil
}

// addToTemplateList adds a template ID to the global template list
func (tm *TemplateManager) addToTemplateList(ctx context.Context, id string) error {
	// Get current list
	var templateList TemplateList
	resp, err := tm.kvStore.GetValue(ctx, TemplateListKey)
	if err != nil {
		if !strings.Contains(err.Error(), "not found") {
			return fmt.Errorf("failed to get template list: %w", err)
		}
		// List doesn't exist yet, create new
		templateList = TemplateList{Templates: []string{}}
	} else {
		if err := json.Unmarshal([]byte(resp.Message.Value), &templateList); err != nil {
			return fmt.Errorf("failed to unmarshal template list: %w", err)
		}
	}

	// Check if already in list
	for _, tid := range templateList.Templates {
		if tid == id {
			return nil // Already in list
		}
	}

	// Add to list
	templateList.Templates = append(templateList.Templates, id)

	// Save updated list
	listJSON, err := json.Marshal(templateList)
	if err != nil {
		return fmt.Errorf("failed to marshal template list: %w", err)
	}

	if err := tm.kvStore.SetValue(ctx, TemplateListKey, string(listJSON)); err != nil {
		return fmt.Errorf("failed to update template list: %w", err)
	}

	return nil
}

// removeFromTemplateList removes a template ID from the global template list
func (tm *TemplateManager) removeFromTemplateList(ctx context.Context, id string) error {
	// Get current list
	resp, err := tm.kvStore.GetValue(ctx, TemplateListKey)
	if err != nil {
		return fmt.Errorf("failed to get template list: %w", err)
	}

	var templateList TemplateList
	if err := json.Unmarshal([]byte(resp.Message.Value), &templateList); err != nil {
		return fmt.Errorf("failed to unmarshal template list: %w", err)
	}

	// Remove from list
	newList := make([]string, 0, len(templateList.Templates))
	for _, tid := range templateList.Templates {
		if tid != id {
			newList = append(newList, tid)
		}
	}
	templateList.Templates = newList

	// Save updated list
	listJSON, err := json.Marshal(templateList)
	if err != nil {
		return fmt.Errorf("failed to marshal template list: %w", err)
	}

	if err := tm.kvStore.SetValue(ctx, TemplateListKey, string(listJSON)); err != nil {
		return fmt.Errorf("failed to update template list: %w", err)
	}

	return nil
}

// addToSystemTemplatesList adds a template ID to the system templates list
func (tm *TemplateManager) addToSystemTemplatesList(ctx context.Context, id string) error {
	// Get current list
	var templateList TemplateList
	resp, err := tm.kvStore.GetValue(ctx, SystemTemplatesListKey)
	if err != nil {
		if !strings.Contains(err.Error(), "not found") {
			return fmt.Errorf("failed to get system templates list: %w", err)
		}
		// List doesn't exist yet, create new
		templateList = TemplateList{Templates: []string{}}
	} else {
		if err := json.Unmarshal([]byte(resp.Message.Value), &templateList); err != nil {
			return fmt.Errorf("failed to unmarshal system templates list: %w", err)
		}
	}

	// Check if already in list
	for _, tid := range templateList.Templates {
		if tid == id {
			return nil // Already in list
		}
	}

	// Add to list
	templateList.Templates = append(templateList.Templates, id)

	// Save updated list
	listJSON, err := json.Marshal(templateList)
	if err != nil {
		return fmt.Errorf("failed to marshal system templates list: %w", err)
	}

	if err := tm.kvStore.SetValue(ctx, SystemTemplatesListKey, string(listJSON)); err != nil {
		return fmt.Errorf("failed to update system templates list: %w", err)
	}

	return nil
}
