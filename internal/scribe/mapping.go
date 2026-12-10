package scribe

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/SiriusScan/go-api/sirius"
	sdk "github.com/SiriusScan/scribe"
)

const (
	// maxEvidenceLen matches the nmap path's per-finding evidence bound.
	maxEvidenceLen = 512
	// maxDataBytes bounds the module's structured data kept per record.
	maxDataBytes = 8 << 10

	confidenceVulnerable = 0.9
	confidenceOther      = 0.5
	confidenceReview     = 0.3
)

var cvePattern = regexp.MustCompile(`(?i)^CVE-\d{4}-\d{4,}$`)

// riskScore converts a categorical module severity into the scanner's risk
// scale. Unknown severities carry no score rather than an invented one.
func riskScore(severity string) float64 {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 9.5
	case "high":
		return 7.5
	case "medium":
		return 5.0
	case "low":
		return 2.0
	default:
		return 0
	}
}

func severityLabel(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score > 0:
		return "low"
	default:
		return "informational"
	}
}

// MapResult converts one engine result into vulnerability records:
//
//	a) each finding of a completed result becomes one record;
//	b) verdict vulnerable without findings becomes one record from the manifest;
//	c) verdict unknown without findings but data.patch_review_candidate=true
//	   becomes one informational patch-review record;
//	d) anything else (not_vulnerable, unknown, skipped, errors) stores nothing.
func MapResult(module Module, result sdk.Result) []sirius.Vulnerability {
	if result.Status != sdk.Completed {
		return nil
	}
	data, _ := result.Output.Data.(map[string]any)
	if len(result.Output.Findings) > 0 {
		confidence := confidenceOther
		if result.Verdict == sdk.Vulnerable {
			confidence = confidenceVulnerable
		}
		records := make([]sirius.Vulnerability, 0, len(result.Output.Findings))
		for _, finding := range result.Output.Findings {
			records = append(records, mapFinding(module, result, finding, confidence))
		}
		return records
	}
	switch result.Verdict {
	case sdk.Vulnerable:
		return []sirius.Vulnerability{mapVulnerableVerdict(module, result, data)}
	case sdk.Unknown:
		if candidate, ok := data["patch_review_candidate"].(bool); ok && candidate {
			return []sirius.Vulnerability{mapReviewCandidate(module, result, data)}
		}
	}
	return nil
}

func mapFinding(module Module, result sdk.Result, finding sdk.Finding, confidence float64) sirius.Vulnerability {
	findingID := strings.TrimSpace(finding.ID)
	vid, cve := "", ""
	if cvePattern.MatchString(findingID) {
		vid = strings.ToUpper(findingID)
		cve = vid
	} else {
		vid = strings.ToUpper("SCRIBE-" + module.ID + "-" + findingID)
	}
	score := riskScore(finding.Severity)
	title := strings.TrimSpace(finding.Title)
	if title == "" {
		title = vid
	}
	refs := finding.References
	if len(refs) == 0 {
		refs = module.References
	}
	meta := baseMetadata(module, result, bounded(finding.Evidence), refs)
	if len(finding.Metadata) > 0 {
		meta["finding_metadata"] = boundedData(finding.Metadata)
	}
	return sirius.Vulnerability{
		VID:         vid,
		Title:       title,
		Description: describe(module, title),
		CVEID:       cve,
		RiskScore:   score,
		Severity:    severityLabel(score),
		Confidence:  confidence,
		Tags:        []string{"scribe"},
		Metadata:    meta,
	}
}

func mapVulnerableVerdict(module Module, result sdk.Result, data map[string]any) sirius.Vulnerability {
	vid, cve := "SCRIBE-"+strings.ToUpper(module.ID), ""
	if first := firstCVE(module); first != "" {
		vid, cve = first, first
	}
	title := strings.TrimSpace(module.Title)
	if title == "" {
		title = vid
	}
	score := riskScore(module.Severity)
	evidence, _ := data["evidence"].(string)
	return sirius.Vulnerability{
		VID:         vid,
		Title:       title,
		Description: describe(module, title),
		CVEID:       cve,
		RiskScore:   score,
		Severity:    severityLabel(score),
		Confidence:  confidenceVulnerable,
		Tags:        []string{"scribe"},
		Metadata:    baseMetadata(module, result, bounded(evidence), module.References),
	}
}

func mapReviewCandidate(module Module, result sdk.Result, data map[string]any) sirius.Vulnerability {
	related := ""
	if value, ok := data["cve"].(string); ok && strings.TrimSpace(value) != "" {
		related = strings.ToUpper(strings.TrimSpace(value))
	} else {
		related = firstCVE(module)
	}
	subject := related
	if subject == "" {
		subject = strings.ToUpper(module.ID)
	}
	title := strings.TrimSpace(module.Title)
	if title == "" {
		title = module.ID
	}
	evidence, _ := data["evidence"].(string)
	meta := baseMetadata(module, result, bounded(evidence), module.References)
	meta["review"] = true
	meta["related_cve"] = related
	return sirius.Vulnerability{
		VID:   "SIRIUS-REVIEW-" + subject,
		Title: title + ": patch review candidate",
		Description: fmt.Sprintf("Scribe module %s identified this service as potentially affected by %s, "+
			"but a network check cannot prove whether the fix is installed. "+
			"Review the host's servicing state (installed updates or package versions) to confirm.", module.ID, subject),
		RiskScore:  0,
		Severity:   severityLabel(0),
		Confidence: confidenceReview,
		Tags:       []string{"scribe", "patch-review"},
		Metadata:   meta,
	}
}

func describe(module Module, title string) string {
	text := strings.TrimSpace(module.Description)
	if text == "" {
		text = title
	}
	return fmt.Sprintf("%s (detected by Scribe module %s)", text, module.ID)
}

// baseMetadata uses the nmap finding keys (evidence, references, port,
// protocol, service, service_info) plus the Scribe provenance fields.
func baseMetadata(module Module, result sdk.Result, evidence string, refs []string) map[string]interface{} {
	target := result.Target
	meta := map[string]interface{}{
		"engine":        "scribe",
		"script":        module.ID,
		"module_id":     module.ID,
		"module_sha256": result.ScriptSHA256,
		"verdict":       string(result.Verdict),
		"review":        false,
	}
	if evidence != "" {
		meta["evidence"] = evidence
	}
	if len(refs) > 0 {
		meta["references"] = append([]string(nil), refs...)
	}
	if target.Port > 0 {
		meta["port"] = int(target.Port)
	}
	if target.Protocol != "" {
		meta["protocol"] = target.Protocol
	}
	if target.Service != "" {
		meta["service"] = target.Service
	}
	if info := serviceInfo(target); info != "" {
		meta["service_info"] = info
	}
	if result.Output.Data != nil {
		meta["data"] = boundedData(result.Output.Data)
	}
	return meta
}

// serviceInfo formats "name (product version)" like the nmap path.
func serviceInfo(target sdk.Target) string {
	detail := strings.TrimSpace(strings.Join([]string{target.Product, target.Version}, " "))
	switch {
	case target.Service != "" && detail != "":
		return fmt.Sprintf("%s (%s)", target.Service, detail)
	case detail != "":
		return detail
	default:
		return target.Service
	}
}

func firstCVE(module Module) string {
	for _, cve := range module.CVE {
		if cve = strings.TrimSpace(cve); cve != "" {
			return strings.ToUpper(cve)
		}
	}
	return ""
}

func bounded(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > maxEvidenceLen {
		return s[:maxEvidenceLen]
	}
	return s
}

// boundedData keeps structured module data when its JSON form is small and
// replaces it with a size marker otherwise.
func boundedData(value any) any {
	encoded, err := json.Marshal(value)
	if err != nil {
		return map[string]any{"omitted": true, "reason": "not JSON encodable"}
	}
	if len(encoded) > maxDataBytes {
		return map[string]any{"omitted": true, "reason": "size limit", "bytes": len(encoded)}
	}
	return value
}
