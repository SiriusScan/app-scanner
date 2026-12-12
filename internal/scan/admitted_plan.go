package scan

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"

	"github.com/SiriusScan/app-scanner/internal/nse"
	"github.com/SiriusScan/app-scanner/internal/scribe"
)

const (
	// scribeModulePrefix marks a Scribe module id in a template's enabled_scripts.
	scribeModulePrefix = "scribe:"
	// defaultsSelectionEntry opts a custom template into the default-flagged
	// modules (defaults.json scripts and enabled_by_default Scribe modules)
	// without selecting "*". It is neither an NSE script nor a Scribe module.
	defaultsSelectionEntry = "sirius:defaults"
	// wildcardSelectionEntry expands to the curated NSE set plus defaults.
	wildcardSelectionEntry = "*"
)

// scribeIDPattern is the module id grammar of the Scribe manifest.
var scribeIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)

// scribeSelectionResolver resolves Scribe module ids against the loaded
// catalog at admission. *scribeRuntime implements it.
type scribeSelectionResolver interface {
	resolveScribeSelection(explicit []string, includeDefaults bool) (selected, dropped []string)
}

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
	// scribeSelection holds the Scribe module ids this scan runs: the
	// template's valid scribe: entries that exist in the catalog followed, with
	// includeDefaultModules, by the catalog's enabled_by_default modules.
	scribeSelection  []string
	scribePolicyArgs scribe.ProfilePolicyArgs
	// includeDefaultModules is true when the template is a system template or
	// lists "*" or sirius:defaults: default-flagged modules then run in
	// addition to its list.
	includeDefaultModules bool
	// droppedNSE and droppedScribe record entries removed at admission
	// (invalid, unknown or missing). They are reported, never fatal.
	droppedNSE    []string
	droppedScribe []string
	agentOnly     bool
	digest        string
}

type templateLookup func(context.Context, string) (*Template, error)

func resolveScanPlan(ctx context.Context, options ScanOptions, lookup templateLookup) (admittedScanPlan, error) {
	return resolveScanPlanWithModules(ctx, options, lookup, nil, nil)
}

// resolveScanPlanWithModules resolves the template and both module
// selections once, at admission. With a nil scribe resolver the valid
// scribe: entries are kept unverified and no default modules are added.
func resolveScanPlanWithModules(ctx context.Context, options ScanOptions, lookup templateLookup, scribeModules scribeSelectionResolver, gate *moduleGate) (admittedScanPlan, error) {
	var plan admittedScanPlan
	if err := ctx.Err(); err != nil {
		return plan, err
	}
	if options.TemplateID != "" {
		template, err := lookup(ctx, options.TemplateID)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return plan, ctxErr
		}
		if err != nil || template == nil {
			slog.Warn("Template lookup failed; failing open with default scan options and modules",
				"template_id", options.TemplateID, "error", err)
			if len(options.ScanTypes) == 0 {
				options.ScanTypes = []string{"enumeration", "vulnerability"}
			}
			plan.includeDefaultModules = true
			func() {
				if gate != nil {
					release := gate.enterAdmission()
					defer release()
				}
				plan.scriptSelection, plan.droppedNSE = resolveNSESelection(options.TemplateID, []string{wildcardSelectionEntry}, true, moduleRepoPath())
				if scribeModules != nil {
					selected, dropped := scribeModules.resolveScribeSelection(nil, true)
					plan.scribeSelection = selected
					plan.droppedScribe = append(plan.droppedScribe, dropped...)
				}
			}()
			if err := ctx.Err(); err != nil {
				return admittedScanPlan{}, err
			}
		} else {
			if template.ID != options.TemplateID {
				slog.Warn("Resolved template ID differs from requested ID; continuing anyway",
					"requested_id", options.TemplateID, "resolved_id", template.ID)
			}
			options = applyTemplateDefaults(options, template.ScanOptions)
			agent := template.ScanOptions.AgentScan
			plan.agentOnly = len(options.ScanTypes) == 0 && agent != nil && agent.Enabled
			if !plan.agentOnly {
				if len(options.ScanTypes) == 0 {
					slog.Warn("Template has no scan types; defaulting to enumeration and vulnerability", "template_id", options.TemplateID)
					options.ScanTypes = []string{"enumeration", "vulnerability"}
				}
				if err := validateNamedNetworkPlan(options.ScanTypes, template.EnabledScripts); err != nil {
					slog.Warn("Template plan validation warning; continuing fail-open", "template_id", options.TemplateID, "warning", err)
				}
			}
			split := splitModuleSelection(template.EnabledScripts)
			plan.includeDefaultModules = template.Type == SystemTemplate || split.wildcard || split.defaults
			for _, id := range split.invalidScribe {
				slog.Warn("Dropping invalid Scribe module id from scan plan", "template_id", template.ID, "module_id", id)
			}
			plan.droppedScribe = append(plan.droppedScribe, split.invalidScribe...)
			func() {
				if gate != nil {
					release := gate.enterAdmission()
					defer release()
				}
				plan.scriptSelection, plan.droppedNSE = resolveNSESelection(template.ID, split.nse, plan.includeDefaultModules, moduleRepoPath())
				if scribeModules != nil {
					selected, dropped := scribeModules.resolveScribeSelection(split.scribe, plan.includeDefaultModules)
					plan.scribeSelection = selected
					plan.droppedScribe = append(plan.droppedScribe, dropped...)
				} else {
					plan.scribeSelection = split.scribe
				}
				if len(template.ScribePolicyArgs) > 0 {
					resolver, ok := scribeModules.(scribePolicyArgsResolver)
					if !ok {
						err = fmt.Errorf("Scribe policy arguments require a loaded catalog")
						return
					}
					plan.scribePolicyArgs, err = resolver.admitScribePolicyArgs(plan.scribeSelection, template.ScribePolicyArgs)
				}
			}()
			if ctxErr := ctx.Err(); ctxErr != nil {
				return admittedScanPlan{}, ctxErr
			}
			if err != nil {
				return admittedScanPlan{}, err
			}
		}
	}
	plan.currentScanOptions = cloneScanOptions(options)

	// Use a fixed representation of the effective options and preserve slice
	// order. Descriptive metadata and the host-local port override are excluded.
	// Both module lists are the resolved selections (defaults added, unknown
	// entries dropped), so the digest identifies what this scan actually runs.
	encoded, err := json.Marshal(struct {
		Options          ScanOptions              `json:"options"`
		Scripts          []string                 `json:"scripts"`
		AgentOnly        bool                     `json:"agent_only"`
		Scribe           []string                 `json:"scribe,omitempty"`
		IncludeDefaults  bool                     `json:"include_defaults,omitempty"`
		ScribePolicyArgs scribe.ProfilePolicyArgs `json:"scribe_policy_args,omitempty"`
	}{plan.currentScanOptions, plan.scriptSelection, plan.agentOnly, plan.scribeSelection, plan.includeDefaultModules, plan.scribePolicyArgs})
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
		for _, script := range selection {
			if strings.TrimSpace(script) != "" {
				return nil
			}
		}
		return fmt.Errorf("vulnerability phase requires an explicit script selection")
	}
	if contains(scanTypes, "fingerprint") || contains(scanTypes, "enumeration") || contains(scanTypes, "port_scan") {
		return nil
	}
	return fmt.Errorf("template has no supported network phase")
}

// moduleSelectionSplit is a template's enabled_scripts sorted by kind.
type moduleSelectionSplit struct {
	nse           []string // NSE entries, including "*", not yet validated
	scribe        []string // valid Scribe ids, scribe: prefix stripped, deduplicated
	invalidScribe []string // ids of scribe: entries that are not valid module ids
	wildcard      bool     // "*" was listed
	defaults      bool     // sirius:defaults was listed
}

// splitModuleSelection separates NSE entries from scribe:<id> entries and
// the reserved sirius:defaults entry, which reaches neither nmap nor the
// Scribe catalog. Blank entries are ignored; relative order is kept.
func splitModuleSelection(entries []string) moduleSelectionSplit {
	var split moduleSelectionSplit
	seen := map[string]bool{}
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		switch {
		case entry == "":
		case strings.EqualFold(entry, defaultsSelectionEntry):
			split.defaults = true
		case len(entry) >= len(scribeModulePrefix) && strings.EqualFold(entry[:len(scribeModulePrefix)], scribeModulePrefix):
			id := strings.TrimSpace(entry[len(scribeModulePrefix):])
			if id == "" {
				continue
			}
			if !scribeIDPattern.MatchString(id) {
				split.invalidScribe = append(split.invalidScribe, id)
				continue
			}
			if !seen[id] {
				seen[id] = true
				split.scribe = append(split.scribe, id)
			}
		default:
			if entry == wildcardSelectionEntry {
				split.wildcard = true
			}
			split.nse = append(split.nse, entry)
		}
	}
	return split
}

// resolveNSESelection turns a template's NSE entries into the script names
// nmap receives. "*" expands to the curated wildcard set. Every other entry
// must normalise to one bare name with a script file in the module repo;
// anything else (unknown names, categories, expressions, comma lists,
// options, paths) is dropped with a warning and never reaches --script.
// With includeDefaults the repo's default scripts are appended. The result
// may be empty, which means service detection only.
func resolveNSESelection(templateID string, entries []string, includeDefaults bool, basePath string) (selection, dropped []string) {
	var candidates []string
	for _, entry := range entries {
		if entry == wildcardSelectionEntry {
			candidates = append(candidates, nse.CuratedWildcardScripts()...)
			continue
		}
		if matched, isGlob := nse.ExpandScriptGlob(basePath, entry); isGlob {
			if len(matched) == 0 {
				slog.Warn("NSE glob matched no scripts in module repository", "template_id", templateID, "entry", entry)
				dropped = append(dropped, entry)
				continue
			}
			candidates = append(candidates, matched...)
			continue
		}
		candidates = append(candidates, entry)
	}
	seen := map[string]bool{}
	for _, entry := range candidates {
		name, err := nse.ResolveScriptEntry(basePath, entry)
		if err != nil {
			reason := "script not found in module repository"
			if errors.Is(err, nse.ErrInvalidScriptName) {
				reason = "not a single bare script name"
			}
			slog.Warn("dropping NSE entry from scan plan", "template_id", templateID, "entry", entry, "reason", reason)
			dropped = append(dropped, entry)
			continue
		}
		if blocked, reason := nse.IsBlacklisted(name); blocked {
			if !seen[name] {
				seen[name] = true
				slog.Warn("dropping blacklisted NSE script from scan plan", "template_id", templateID, "script", name, "reason", reason)
				dropped = append(dropped, name)
			}
			continue
		}
		if !seen[name] {
			seen[name] = true
			selection = append(selection, name)
		}
	}
	if includeDefaults {
		for _, name := range nse.LoadDefaultNSEScripts(basePath) {
			if blocked, reason := nse.IsBlacklisted(name); blocked {
				if !seen[name] {
					seen[name] = true
					slog.Warn("dropping blacklisted default NSE script from scan plan", "template_id", templateID, "script", name, "reason", reason)
					dropped = append(dropped, name)
				}
				continue
			}
			selection = nse.AppendUniqueScripts(selection, name)
		}
	}
	return selection, dropped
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
