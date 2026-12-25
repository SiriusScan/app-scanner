package scribe

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/SiriusScan/go-api/sirius"
	sdk "github.com/SiriusScan/scribe"
)

const (
	// maxEvidenceLen matches the nmap path's per-finding evidence bound.
	maxEvidenceLen = 512
	// maxDataBytes bounds the module's structured data kept per record.
	maxDataBytes = 16 << 10

	confidenceVulnerable = 0.9
	confidenceOther      = 0.5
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
//	a) each confirmed finding of a completed result becomes one record
//	   (retired review-only findings flagged with metadata.review == true or
//	   metadata.evidence_class == "affected_release" are dropped);
//	b) verdict vulnerable without findings becomes one record from the manifest;
//	c) anything else (not_vulnerable, unknown, skipped, errors) stores nothing.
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
		runData := boundedData(result.Output.Data)
		for _, finding := range result.Output.Findings {
			if isUnconfirmedReviewFinding(finding) {
				continue
			}
			records = append(records, mapFinding(module, result, finding, confidence, cloneData(runData)))
		}
		return records
	}
	if result.Verdict == sdk.Vulnerable {
		return []sirius.Vulnerability{mapVulnerableVerdict(module, result, data)}
	}
	return nil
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

// isUnconfirmedReviewFinding identifies retired review-only findings so they are
// dropped rather than synthesized into fake advisories or persisted as
// confirmed vulnerabilities.
func isUnconfirmedReviewFinding(finding sdk.Finding) bool {
	if len(finding.Metadata) == 0 {
		return false
	}
	if findingEvidenceClass(finding.Metadata) == "affected_release" {
		return true
	}
	flag, ok := finding.Metadata["review"].(bool)
	return ok && flag
}

func mapFinding(module Module, result sdk.Result, finding sdk.Finding, confidence float64, runData any) sirius.Vulnerability {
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
	relatedCVE := cve
	if relatedCVE == "" {
		relatedCVE = firstCVE(module)
	}
	meta := baseMetadata(module, result, bounded(finding.Evidence), refs, runData, relatedCVE)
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
	text = strings.ToValidUTF8(text, "�")
	if utf8.RuneCountInString(text) <= maxDescriptionLen {
		return text
	}
	end := 0
	for range maxDescriptionLen - 1 {
		_, n := utf8.DecodeRuneInString(text[end:])
		end += n
	}
	return ellipsize(text, end)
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
	return limitBytes(strings.ToValidUTF8(strings.TrimSpace(s), "�"), maxEvidenceLen)
}

func limitBytes(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	end := limit - len("…")
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return ellipsize(s, end)
}

func ellipsize(s string, end int) string {
	// Avoid losing most of the prefix to a single long token.
	next, _ := utf8.DecodeRuneInString(s[end:])
	if !unicode.IsSpace(next) {
		if i := strings.LastIndexFunc(s[:end], unicode.IsSpace); i > end*3/4 {
			end = i
		}
	}
	return strings.TrimRightFunc(s[:end], unicode.IsSpace) + "…"
}

func cloneData(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := maps.Clone(v)
		for k, item := range v {
			out[k] = cloneData(item)
		}
		return out
	case []any:
		out := slices.Clone(v)
		for i, item := range v {
			out[i] = cloneData(item)
		}
		return out
	}
	return value
}

func boundedData(value any) any {
	if value == nil {
		return nil
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return map[string]any{"omitted": true, "reason": "not JSON encodable"}
	}
	if len(encoded) <= maxDataBytes {
		return value
	}
	// Normalize typed containers only on overflow. Keep exact numeric literals.
	dec := json.NewDecoder(bytes.NewReader(encoded))
	dec.UseNumber()
	var data any
	if dec.Decode(&data) == nil {
		// Recheck actual JSON bytes, including escaping and truncation markers.
		for width := 128; width >= 4; width /= 2 {
			candidate := compactData(data, width, 0)
			if b, err := json.Marshal(candidate); err == nil && len(b) <= maxDataBytes {
				return candidate
			}
		}
	}
	return map[string]any{"omitted": true, "reason": "size limit", "bytes": len(encoded)}
}

func compactData(value any, width, depth int) any {
	if depth >= min(8, width-1) {
		return "…"
	}
	switch v := value.(type) {
	case string:
		return limitBytes(v, width*16)
	case []any:
		out := make([]any, 0, min(width, len(v))+1)
		for _, item := range v[:min(width, len(v))] {
			out = append(out, compactData(item, width, depth+1))
		}
		if len(v) > width {
			out = append(out, map[string]any{"_truncated": len(v) - width})
		}
		return out
	case map[string]any:
		out := make(map[string]any)
		keys := slices.Sorted(maps.Keys(v))
		if depth == 0 {
			keys = append([]string{"summary", "confidence", "cve", "checks"}, keys...)
		}
		for _, k := range keys {
			if len(out) == width {
				break
			}
			if _, done := out[k]; done || len(k) > width*16 {
				continue
			}
			if item, ok := v[k]; ok {
				out[k] = compactData(item, width, depth+1)
			}
		}
		if len(v) > len(out) {
			key := "_truncated"
			for {
				if _, exists := v[key]; !exists {
					break
				}
				key += "_"
			}
			out[key] = len(v) - len(out)
		}
		return out
	}
	return value
}
