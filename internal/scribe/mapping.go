package scribe

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"regexp"
	"strings"
	"unicode/utf8"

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

// maxDescriptionLen caps record descriptions built from manifest text and
// the module's summary.
const maxDescriptionLen = 2000

// MapResult converts one engine result into vulnerability records:
//
//	a) each finding of a completed result becomes one record; any finding marked
//	   per-finding for review (metadata.review == true or
//	   metadata.evidence_class == "affected_release"), regardless of whether
//	   the run verdict is unknown or vulnerable, maps to a distinct
//	   informational SIRIUS-REVIEW record (risk 0, empty CVEID, review=true,
//	   tag patch-review, explicit metadata.evidence_class) rather than a
//	   canonical CVE row;
//	b) verdict vulnerable without findings becomes one record from the manifest;
//	c) verdict unknown without findings, when the module flags a patch-review
//	   candidate (data.patch_review_candidate == true, or the manifest review
//	   rule matches), becomes one informational SIRIUS-REVIEW record;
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
		omission := dataOmission(result.Output.Data)
		for _, finding := range result.Output.Findings {
			runData := result.Output.Data
			if omission != nil {
				runData = maps.Clone(omission)
			}
			records = append(records, mapFinding(module, result, finding, confidence, runData))
		}
		return records
	}
	switch result.Verdict {
	case sdk.Vulnerable:
		return []sirius.Vulnerability{mapVulnerableVerdict(module, result, data)}
	case sdk.Unknown:
		if IsReviewCandidate(module, data) {
			return []sirius.Vulnerability{mapReviewCandidate(module, result, data)}
		}
	}
	return nil
}

// IsReviewCandidate reports whether a module's output data flags a
// patch-review candidate: data.patch_review_candidate is boolean true, or the
// manifest review rule matches (the number at review.path is >= review.min;
// without min the value must be boolean true).
func IsReviewCandidate(module Module, data map[string]any) bool {
	if candidate, ok := data["patch_review_candidate"].(bool); ok && candidate {
		return true
	}
	rule := module.Review
	if rule == nil || data == nil {
		return false
	}
	var value any = data
	for _, segment := range strings.Split(rule.Path, ".") {
		object, ok := value.(map[string]any)
		if !ok {
			return false
		}
		if value, ok = object[segment]; !ok {
			return false
		}
	}
	if rule.Min == nil {
		flag, ok := value.(bool)
		return ok && flag
	}
	number, ok := numericValue(value)
	return ok && number >= *rule.Min
}

// numericValue accepts the number types the Lua bridge produces.
func numericValue(value any) (float64, bool) {
	switch v := value.(type) {
	case float64:
		return v, !math.IsNaN(v)
	case float32:
		return float64(v), !math.IsNaN(float64(v))
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case int32:
		return float64(v), true
	case uint64:
		return float64(v), true
	case json.Number:
		f, err := v.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func findingEvidenceClass(meta map[string]any) string {
	if meta == nil {
		return ""
	}
	raw, ok := meta["evidence_class"].(string)
	if !ok {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(raw))
}

// isReviewFinding decides per finding whether a completed Scribe finding maps
// to a zero-risk SIRIUS-REVIEW record rather than a canonical vulnerability.
// This is evaluated per finding (independent of result.Verdict) so a single
// module run with verdict=vulnerable can emit both affirmative observed
// findings and CVE prerequisite / affected-release review signals together.
func isReviewFinding(finding sdk.Finding) bool {
	if len(finding.Metadata) == 0 {
		return false
	}
	if findingEvidenceClass(finding.Metadata) == "affected_release" {
		return true
	}
	flag, ok := finding.Metadata["review"].(bool)
	return ok && flag
}

func relatedCVEForFinding(findingID string, meta map[string]any) string {
	if cvePattern.MatchString(findingID) {
		return strings.ToUpper(findingID)
	}
	for _, key := range []string{"related_cve", "advisory_id"} {
		if raw, ok := meta[key].(string); ok {
			trimmed := strings.TrimSpace(raw)
			if cvePattern.MatchString(trimmed) {
				return strings.ToUpper(trimmed)
			}
		}
	}
	if upper := strings.ToUpper(findingID); strings.HasPrefix(upper, "REVIEW-") {
		suffix := strings.TrimPrefix(upper, "REVIEW-")
		if cvePattern.MatchString(suffix) {
			return suffix
		}
	}
	return ""
}

func mapReviewFinding(module Module, result sdk.Result, finding sdk.Finding, runData any) sirius.Vulnerability {
	findingID := strings.TrimSpace(finding.ID)
	relatedCVE := relatedCVEForFinding(findingID, finding.Metadata)
	vid := "SIRIUS-REVIEW-" + strings.ToUpper(module.ID+"-"+findingID)
	if relatedCVE != "" {
		vid = "SIRIUS-REVIEW-" + relatedCVE
	}
	title := strings.TrimSpace(finding.Title)
	if title == "" {
		title = vid + ": needs review"
	}
	refs := finding.References
	if len(refs) == 0 {
		refs = module.References
	}
	meta := baseMetadata(module, result, bounded(finding.Evidence), refs, runData, relatedCVE)
	meta["review"] = true
	if ec := findingEvidenceClass(finding.Metadata); ec != "" {
		meta["evidence_class"] = ec
	}
	if len(finding.Metadata) > 0 {
		meta["finding_metadata"] = boundedData(finding.Metadata)
	}
	return sirius.Vulnerability{
		VID:         vid,
		Title:       title,
		Description: capDescription(describe(module, title)),
		RiskScore:   0,
		CVSSScore:   0,
		Severity:    severityLabel(0),
		Confidence:  confidenceReview,
		Tags:        []string{"scribe", "patch-review"},
		Metadata:    meta,
	}
}

func mapFinding(module Module, result sdk.Result, finding sdk.Finding, confidence float64, runData any) sirius.Vulnerability {
	if isReviewFinding(finding) {
		return mapReviewFinding(module, result, finding, runData)
	}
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
	meta := baseMetadata(module, result, bounded(finding.Evidence), refs, runData, cve)
	if ec := findingEvidenceClass(finding.Metadata); ec != "" {
		meta["evidence_class"] = ec
	}
	if len(finding.Metadata) > 0 {
		meta["finding_metadata"] = boundedData(finding.Metadata)
	}
	return sirius.Vulnerability{
		VID:         vid,
		Title:       title,
		Description: capDescription(describe(module, title)),
		CVEID:       cve,
		RiskScore:   score,
		CVSSScore:   score,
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
		Description: manifestDescription(module, title, data),
		CVEID:       cve,
		RiskScore:   score,
		CVSSScore:   score,
		Severity:    severityLabel(score),
		Confidence:  confidenceVulnerable,
		Tags:        []string{"scribe"},
		Metadata:    baseMetadata(module, result, bounded(evidence), module.References, boundedData(result.Output.Data), firstCVE(module)),
	}
}

// mapReviewCandidate builds the informational record of rule (c). Its CVE
// field stays empty: a review candidate is not a confirmed vulnerability.
func mapReviewCandidate(module Module, result sdk.Result, data map[string]any) sirius.Vulnerability {
	subject := firstCVE(module)
	if subject == "" {
		subject = strings.ToUpper(module.ID)
	}
	title := strings.TrimSpace(module.Title)
	if title == "" {
		title = module.ID
	}
	evidence, _ := data["evidence"].(string)
	meta := baseMetadata(module, result, bounded(evidence), module.References, boundedData(result.Output.Data), firstCVE(module))
	meta["review"] = true
	return sirius.Vulnerability{
		VID:         "SIRIUS-REVIEW-" + subject,
		Title:       title + ": patch review candidate",
		Description: manifestDescription(module, title, data),
		RiskScore:   0,
		Severity:    severityLabel(0),
		Confidence:  confidenceReview,
		Tags:        []string{"scribe", "patch-review"},
		Metadata:    meta,
	}
}

func describe(module Module, title string) string {
	text := strings.TrimSpace(module.Description)
	if text == "" {
		text = title
	}
	return fmt.Sprintf("%s (detected by Scribe module %s)", text, module.ID)
}

// manifestDescription is the manifest description followed by the module's
// output.data.summary when that is a string, capped at 2000 characters.
func manifestDescription(module Module, title string, data map[string]any) string {
	text := strings.TrimSpace(module.Description)
	if text == "" {
		text = title
	}
	if summary, ok := data["summary"].(string); ok {
		if summary = strings.TrimSpace(summary); summary != "" {
			text += "\n\n" + summary
		}
	}
	return capDescription(text)
}

func capDescription(text string) string {
	if utf8.RuneCountInString(text) <= maxDescriptionLen {
		return text
	}
	runes := []rune(text)
	return string(runes[:maxDescriptionLen])
}

// baseMetadata uses the nmap finding keys (evidence, references, port,
// protocol, service, service_info) plus the Scribe provenance fields.
func baseMetadata(module Module, result sdk.Result, evidence string, refs []string, runData any, relatedCVE string) map[string]interface{} {
	target := result.Target
	meta := map[string]interface{}{
		"engine":        "scribe",
		"script":        module.ID,
		"module_id":     module.ID,
		"module_sha256": result.ScriptSHA256,
		"verdict":       string(result.Verdict),
		"review":        false,
		"related_cve":   relatedCVE,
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
	if runData != nil {
		meta["data"] = runData
	}
	return meta
}

// serviceInfo formats "name (product version)" like the nmap path.
func serviceInfo(target sdk.Target) string {
	detail := strings.TrimSpace(target.Product + " " + target.Version)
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
		end := maxEvidenceLen
		for end > 0 && !utf8.RuneStart(s[end]) {
			end--
		}
		return s[:end]
	}
	return s
}

// boundedData keeps structured module data when its JSON form is small and
// replaces it with a size marker otherwise.
func boundedData(value any) any {
	if marker := dataOmission(value); marker != nil {
		return marker
	}
	return value
}

func dataOmission(value any) map[string]any {
	if value == nil {
		return nil
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return map[string]any{"omitted": true, "reason": "not JSON encodable"}
	}
	if len(encoded) > maxDataBytes {
		return map[string]any{"omitted": true, "reason": "size limit", "bytes": len(encoded)}
	}
	return nil
}
