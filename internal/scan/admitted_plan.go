package scan

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/SiriusScan/app-scanner/internal/nse"
)

// scribeModulePrefix marks a Scribe module id in a template's enabled_scripts.
const scribeModulePrefix = "scribe:"

// moduleRepoPath returns the module repository checkout read at admission.
// Tests replace it with a temporary directory.
var moduleRepoPath = func() string { return nse.NSEBasePath }

// admittedScanPlan is set before scheduling and shared read-only by the run.
// A host's port override is applied to a copy of the original options.
type admittedScanPlan struct {
	currentScanOptions ScanOptions
	// scriptSelection holds the NSE rules passed to nmap. It never contains
	// a scribe: entry. For a template it is validated, has "*" expanded and,
	// with includeDefaultModules, the module repo's default scripts appended.
	scriptSelection []string
	// scribeSelection holds the Scribe module ids the template selected
	// explicitly, with the scribe: prefix stripped.
	scribeSelection []string
	// includeDefaultModules is true when the template is a system template or
	// selects "*": default-flagged modules then run in addition to its list.
	includeDefaultModules bool
	agentOnly             bool
	digest                string
}

type templateAdmissionError struct {
	templateID string
	cause      error
}

func (e *templateAdmissionError) Error() string {
	return fmt.Sprintf("cannot admit template %q: %v", e.templateID, e.cause)
}

func (e *templateAdmissionError) Unwrap() error { return e.cause }

type templateLookup func(context.Context, string) (*Template, error)

func resolveScanPlan(ctx context.Context, options ScanOptions, lookup templateLookup) (admittedScanPlan, error) {
	var plan admittedScanPlan
	if err := ctx.Err(); err != nil {
		return plan, err
	}
	if options.TemplateID != "" {
		template, err := lookup(ctx, options.TemplateID)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return plan, ctxErr
		}
		if err != nil {
			return plan, &templateAdmissionError{templateID: options.TemplateID, cause: err}
		}
		if template == nil || template.ID != options.TemplateID {
			return plan, &templateAdmissionError{templateID: options.TemplateID, cause: fmt.Errorf("template ID does not match the request")}
		}

		options = applyTemplateDefaults(options, template.ScanOptions)
		agent := template.ScanOptions.AgentScan
		plan.agentOnly = len(options.ScanTypes) == 0 && agent != nil && agent.Enabled
		if !plan.agentOnly {
			if err := validateNamedNetworkPlan(options.ScanTypes, template.EnabledScripts); err != nil {
				return plan, &templateAdmissionError{templateID: options.TemplateID, cause: err}
			}
		}
		plan.includeDefaultModules = template.Type == SystemTemplate || selectsAllScripts(template.EnabledScripts)
		nseEntries, scribeEntries := splitModuleSelection(template.EnabledScripts)
		plan.scribeSelection = scribeEntries
		plan.scriptSelection = resolveNSESelection(template.ID, nseEntries, plan.includeDefaultModules, moduleRepoPath())
	}
	plan.currentScanOptions = cloneScanOptions(options)

	// Use a fixed representation of the effective options and preserve slice
	// order. Descriptive metadata and the host-local port override are excluded.
	encoded, err := json.Marshal(struct {
		Options         ScanOptions `json:"options"`
		Scripts         []string    `json:"scripts"`
		AgentOnly       bool        `json:"agent_only"`
		Scribe          []string    `json:"scribe,omitempty"`
		IncludeDefaults bool        `json:"include_defaults,omitempty"`
	}{plan.currentScanOptions, plan.scriptSelection, plan.agentOnly, plan.scribeSelection, plan.includeDefaultModules})
	if err != nil {
		return admittedScanPlan{}, fmt.Errorf("encode admitted scan plan: %w", err)
	}
	plan.digest = fmt.Sprintf("sha256:%x", sha256.Sum256(encoded))
	return plan, nil
}

func applyTemplateDefaults(options ScanOptions, defaults TemplateOptions) ScanOptions {
	if options.PortRange == "" {
		options.PortRange = defaults.PortRange
	}
	if len(options.ScanTypes) == 0 {
		options.ScanTypes = defaults.ScanTypes
	}
	if len(options.ExcludePorts) == 0 {
		options.ExcludePorts = defaults.ExcludePorts
	}
	if options.MaxRetries == 0 {
		options.MaxRetries = defaults.MaxRetries
	}
	options.Aggressive = options.Aggressive || defaults.Aggressive
	options.Parallel = options.Parallel || defaults.Parallel
	return options
}

func validateNamedNetworkPlan(scanTypes, selection []string) error {
	if contains(scanTypes, "vulnerability") {
		if len(selection) == 0 {
			return fmt.Errorf("vulnerability phase requires an explicit script selection")
		}
		for _, script := range selection {
			if strings.TrimSpace(script) == "" {
				return fmt.Errorf("script selection contains a blank entry")
			}
		}
		return nil
	}
	if contains(scanTypes, "fingerprint") || contains(scanTypes, "enumeration") || contains(scanTypes, "port_scan") {
		return nil
	}
	return fmt.Errorf("template has no supported network phase")
}

// splitModuleSelection separates a template's enabled_scripts into NSE rules
// and Scribe module ids (scribe: prefix stripped). Blank entries and blank
// Scribe ids are dropped. Relative order is kept in both lists.
func splitModuleSelection(entries []string) (nse []string, scribe []string) {
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if len(entry) >= len(scribeModulePrefix) && strings.EqualFold(entry[:len(scribeModulePrefix)], scribeModulePrefix) {
			if id := strings.TrimSpace(entry[len(scribeModulePrefix):]); id != "" {
				scribe = append(scribe, id)
			}
			continue
		}
		nse = append(nse, entry)
	}
	return nse, scribe
}

func selectsAllScripts(entries []string) bool {
	for _, entry := range entries {
		if strings.TrimSpace(entry) == "*" {
			return true
		}
	}
	return false
}

// resolveNSESelection turns a template's NSE entries into the rules nmap
// receives. "*" expands to the curated wildcard set; entries nmap cannot
// resolve are dropped with a warning (they would make nmap exit and fail the
// whole run); with includeDefaults the module repo's default scripts are
// appended. The result may be empty, which means service detection only.
func resolveNSESelection(templateID string, entries []string, includeDefaults bool, basePath string) []string {
	var expanded []string
	for _, entry := range entries {
		// nmap separates top-level rules with commas.
		for _, rule := range strings.Split(entry, ",") {
			rule = strings.TrimSpace(rule)
			switch {
			case rule == "":
			case rule == "*":
				expanded = nse.AppendUniqueScripts(expanded, nse.CuratedWildcardScripts()...)
			default:
				expanded = nse.AppendUniqueScripts(expanded, rule)
			}
		}
	}

	selection := make([]string, 0, len(expanded))
	unverified := 0
	for _, rule := range expanded {
		verified, err := nse.CheckNmapScriptEntry(basePath, rule)
		if err != nil {
			reason := "script not found in module repository"
			if errors.Is(err, nse.ErrInvalidScriptName) {
				reason = "not a bare script name"
			}
			slog.Warn("dropping NSE script from scan plan", "template_id", templateID, "script", rule, "reason", reason)
			continue
		}
		if !verified {
			unverified++
		}
		selection = append(selection, rule)
	}
	if unverified > 0 {
		slog.Warn("module scripts directory unavailable; NSE names not verified",
			"template_id", templateID, "scripts_dir", nse.ScriptsDir(basePath), "unverified", unverified)
	}

	if includeDefaults {
		selection = nse.AppendUniqueScripts(selection, nse.LoadDefaultNSEScripts(basePath)...)
	}
	return selection
}

// configureNmap hands the adapter a private copy of the admitted NSE
// selection. A template-driven plan whose selection is empty runs service
// detection only; without a template the factory's default selection stays.
func (p *admittedScanPlan) configureNmap(strategy *NmapStrategy) {
	if len(p.scriptSelection) > 0 {
		strategy.ScriptList = append([]string(nil), p.scriptSelection...)
		return
	}
	if p.currentScanOptions.TemplateID != "" {
		strategy.ScriptList = nil
		strategy.ServiceDetectionOnly = true
	}
}
