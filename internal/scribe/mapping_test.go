package scribe

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	sdk "github.com/SiriusScan/scribe"
)

func fixtureModule() Module {
	return Module{ManifestEntry: ManifestEntry{
		ID: "fixture.mod", Title: "Fixture check", Description: "Neutral fixture.", Severity: "high",
		CVE: []string{"cve-2099-0001"}, References: []string{"https://example.test/advisory"},
	}}
}

func completed(verdict sdk.Verdict, data any, findings ...sdk.Finding) sdk.Result {
	return sdk.Result{
		ScriptID: "fixture.mod", ScriptSHA256: "abc123", Status: sdk.Completed, Verdict: verdict,
		Target: sdk.Target{Host: "10.0.0.5", IP: "10.0.0.5", Port: 443, Protocol: "tcp", State: "open", Service: "https", Product: "FixtureServer", Version: "1.2"},
		Output: sdk.Output{Data: data, Findings: findings},
	}
}

func TestMapResultCases(t *testing.T) {
	module := fixtureModule()
	noCVE := fixtureModule()
	noCVE.CVE = nil

	t.Run("a: findings map one record each", func(t *testing.T) {
		result := completed(sdk.Vulnerable, map[string]any{"k": "v"},
			sdk.Finding{ID: "CVE-2099-1234", Title: "CVE finding", Severity: "critical", Evidence: "seen", References: []string{"https://ref"}},
			sdk.Finding{ID: "weak-config", Title: "Weak config", Severity: "low", Metadata: map[string]any{"x": int64(1)}},
		)
		records := MapResult(module, result)
		if len(records) != 2 {
			t.Fatalf("records = %d", len(records))
		}
		first, second := records[0], records[1]
		if first.VID != "CVE-2099-1234" || first.CVEID != "CVE-2099-1234" || first.RiskScore != 9.5 || first.CVSSScore != 9.5 || first.Severity != "critical" || first.Confidence != 0.9 {
			t.Fatalf("first = %+v", first)
		}
		if second.VID != "SCRIBE-FIXTURE.MOD-WEAK-CONFIG" || second.CVEID != "" || second.RiskScore != 2.0 || second.Title != "Weak config" {
			t.Fatalf("second = %+v", second)
		}
		meta := first.Metadata
		if meta["engine"] != "scribe" || meta["module_id"] != "fixture.mod" || meta["module_sha256"] != "abc123" ||
			meta["verdict"] != "vulnerable" || meta["port"] != 443 || meta["protocol"] != "tcp" ||
			meta["service"] != "https" || meta["service_info"] != "https (FixtureServer 1.2)" || meta["evidence"] != "seen" {
			t.Fatalf("metadata = %v", meta)
		}
		if _, hasReview := meta["review"]; hasReview {
			t.Fatalf("unexpected review key in metadata = %v", meta)
		}
		if refs, ok := meta["references"].([]string); !ok || refs[0] != "https://ref" {
			t.Fatalf("references = %v", meta["references"])
		}
		if second.Metadata["finding_metadata"] == nil || second.Metadata["data"] == nil || second.Metadata["related_cve"] != "CVE-2099-0001" {
			t.Fatalf("second metadata = %v", second.Metadata)
		}
		if first.Metadata["related_cve"] != "CVE-2099-1234" {
			t.Fatalf("first related_cve = %v", first.Metadata["related_cve"])
		}
		noCVERecords := MapResult(noCVE, completed(sdk.Vulnerable, nil, sdk.Finding{ID: "weak-config", Title: "Weak config", Severity: "low"}))
		if len(noCVERecords) != 1 || noCVERecords[0].Metadata["related_cve"] != "" {
			t.Fatalf("noCVE related_cve = %v", noCVERecords)
		}
		if first.Tags[0] != "scribe" {
			t.Fatalf("tags = %v", first.Tags)
		}
		// Findings on a non-vulnerable verdict get lower confidence.
		low := MapResult(module, completed(sdk.Unknown, nil, sdk.Finding{ID: "x", Title: "X", Severity: "medium"}))
		if len(low) != 1 || low[0].Confidence != 0.5 || low[0].RiskScore != 5.0 {
			t.Fatalf("unknown-verdict finding = %+v", low)
		}
	})

	t.Run("b: vulnerable without findings uses the manifest", func(t *testing.T) {
		records := MapResult(module, completed(sdk.Vulnerable, map[string]any{"evidence": "banner matched"}))
		if len(records) != 1 || records[0].VID != "CVE-2099-0001" || records[0].CVEID != "CVE-2099-0001" ||
			records[0].Title != "Fixture check" || records[0].RiskScore != 7.5 || records[0].CVSSScore != 7.5 || records[0].Confidence != 0.9 ||
			records[0].Metadata["evidence"] != "banner matched" {
			t.Fatalf("records = %+v", records)
		}
		records = MapResult(noCVE, completed(sdk.Vulnerable, nil))
		if len(records) != 1 || records[0].VID != "SCRIBE-FIXTURE.MOD" || records[0].CVEID != "" {
			t.Fatalf("no-CVE records = %+v", records)
		}
	})

	t.Run("c: everything else stores nothing", func(t *testing.T) {
		for name, result := range map[string]sdk.Result{
			"unknown":             completed(sdk.Unknown, map[string]any{"status": int64(200)}),
			"unknown legacy flag": completed(sdk.Unknown, map[string]any{"patch_review_candidate": true, "summary": "Build marker seen."}),
			"not vulnerable":      completed(sdk.NotVulnerable, map[string]any{"status": int64(200)}),
			"skipped":             {ScriptID: "fixture.mod", Status: sdk.Skipped, Verdict: sdk.Unknown},
			"error":               {ScriptID: "fixture.mod", Status: sdk.Failed, Verdict: sdk.Unknown, Error: "boom"},
			"cancelled":           {ScriptID: "fixture.mod", Status: sdk.Cancelled, Verdict: sdk.Unknown},
			"failed w/findings":   {ScriptID: "fixture.mod", Status: sdk.Failed, Output: sdk.Output{Findings: []sdk.Finding{{ID: "x"}}}},
		} {
			if records := MapResult(module, result); len(records) != 0 {
				t.Errorf("%s produced %+v", name, records)
			}
		}
	})
}

func TestBoundedDataCompactsLargeValues(t *testing.T) {
	small := map[string]any{"a": "b"}
	if got, ok := boundedData(small).(map[string]any); !ok || got["a"] != "b" {
		t.Fatalf("small = %v", got)
	}
	large := map[string]any{"blob": strings.Repeat("x", maxDataBytes)}
	got, ok := boundedData(large).(map[string]any)
	if !ok || !strings.HasSuffix(got["blob"].(string), "…") {
		t.Fatalf("large = %v", got)
	}
}

func TestStructuredDataBudget(t *testing.T) {
	rows := make([]string, 400)
	for i := range rows {
		rows[i] = strings.Repeat("<é>", 20)
	}
	data := map[string]any{"summary": "complete", "confidence": "high", "cve": "example", "checks": rows}
	for i := range 200 {
		data["a"+strconv.Itoa(i)] = true
	}
	got := boundedData(data).(map[string]any)
	for _, k := range []string{"summary", "confidence", "cve"} {
		if got[k] != data[k] {
			t.Fatalf("lost %s", k)
		}
	}
	checks := got["checks"].([]any)
	n := len(checks) - 1
	if n < 1 || checks[0] != rows[0] || checks[n].(map[string]any)["_truncated"] != len(rows)-n {
		t.Fatal("incorrect array prefix or count")
	}
	b, err := json.Marshal(got)
	again, _ := json.Marshal(boundedData(data))
	if err != nil || len(b) > maxDataBytes || string(b) != string(again) {
		t.Fatalf("unstable or oversized: %d bytes, %v", len(b), err)
	}
	if boundedData(make(chan int)).(map[string]any)["omitted"] != true {
		t.Fatal("missing encoding error marker")
	}
}

func TestCapDescription(t *testing.T) {
	exact := strings.Repeat("界", maxDescriptionLen)
	if capDescription(exact) != exact {
		t.Fatal("changed exact fit")
	}
	prefix := strings.Repeat("界", maxDescriptionLen-5)
	for _, sep := range []string{" ", "\n", "\u2003"} {
		if capDescription(prefix+sep+"identifier") != prefix+"…" {
			t.Fatal("split word")
		}
	}
	got := capDescription(exact + "界")
	if !utf8.ValidString(got) || utf8.RuneCountInString(got) != maxDescriptionLen || !strings.HasSuffix(got, "…") {
		t.Fatal("invalid description cap")
	}
}

func TestBoundedKeepsWholeUTF8Runes(t *testing.T) {
	word := strings.Repeat("a", maxEvidenceLen-8)
	if bounded(word+" identifier") != word+"…" {
		t.Fatal("split evidence word")
	}
	for _, count := range []int{maxEvidenceLen - 5, maxEvidenceLen - 4} {
		prefix := strings.Repeat("a", count)
		s := prefix + "é" + "𐐀"
		want := prefix
		if count+len("é…") <= maxEvidenceLen {
			want += "é"
		}
		want += "…"
		if got := bounded(s); got != want || !utf8.ValidString(got) {
			t.Fatalf("bounded length=%d, want %d and valid UTF-8", len(got), len(want))
		}
	}
}

func TestMultiFindingDataBounds(t *testing.T) {
	large := strings.Repeat("x", maxDataBytes)
	data := map[string]any{"text": large, "nested": []any{map[string]any{"key": "original"}}}
	result := completed(sdk.Vulnerable, data,
		sdk.Finding{ID: "a", Metadata: map[string]any{"text": large}},
		sdk.Finding{ID: "b", Metadata: map[string]any{"days": int64(7)}})
	records := MapResult(fixtureModule(), result)
	if len(records) != 2 {
		t.Fatalf("record count = %d", len(records))
	}
	first := records[0].Metadata["data"].(map[string]any)
	second := records[1].Metadata["data"].(map[string]any)
	if !strings.HasSuffix(first["text"].(string), "…") || second["text"] != first["text"] ||
		records[0].Metadata["finding_metadata"].(map[string]any)["text"] != first["text"] ||
		records[1].Metadata["finding_metadata"].(map[string]any)["days"] != int64(7) {
		t.Fatalf("unexpected bounds: %#v, %#v", records[0].Metadata, records[1].Metadata)
	}
	delete(first, "text")
	nested := func(m map[string]any) map[string]any { return m["nested"].([]any)[0].(map[string]any) }
	nested(first)["key"] = "changed"
	if second["text"] == nil || nested(second)["key"] != "original" || nested(data)["key"] != "original" || data["text"] != large {
		t.Fatal("shared data changed")
	}
}

func TestRetiredReviewFindingsAreDropped(t *testing.T) {
	module := Module{ManifestEntry: ManifestEntry{
		ID:          "ssh-algorithms",
		Title:       "SSH Transport Algorithm and Host-Key Observation",
		Description: "Evaluates live SSHv2 transport handshake offers and host key size.",
		References:  []string{"https://terrapin-attack.com/"},
	}}
	// Mixed result: confirmed observed CBC finding is preserved, while retired
	// review=true and evidence_class=affected_release findings are dropped so
	// no synthetic SIRIUS-REVIEW or unconfirmed records are persisted.
	mixed := completed(sdk.Vulnerable, map[string]any{"strict_kex": false},
		sdk.Finding{
			ID:       "cbc",
			Title:    "SSH CBC cipher offered",
			Severity: "low",
			Metadata: map[string]any{"evidence_class": "observed", "direction": "both"},
		},
		sdk.Finding{
			ID:       "review-cve-2023-48795",
			Title:    "SSH Terrapin transport prerequisites present (CVE-2023-48795)",
			Severity: "info",
			Metadata: map[string]any{
				"review":         true,
				"evidence_class": "prerequisite",
				"related_cve":    "CVE-2023-48795",
			},
		},
		sdk.Finding{
			ID:       "affected-release-example",
			Title:    "Affected release banner match",
			Severity: "info",
			Metadata: map[string]any{
				"evidence_class": "affected_release",
				"related_cve":    "CVE-2099-0099",
			},
		},
	)
	records := MapResult(module, mixed)
	if len(records) != 1 {
		t.Fatalf("mixed records = %d, want 1: %+v", len(records), records)
	}
	cbc := records[0]
	if cbc.VID != "SCRIBE-SSH-ALGORITHMS-CBC" || cbc.CVEID != "" || cbc.RiskScore != 2.0 || cbc.Severity != "low" || cbc.Confidence != 0.9 {
		t.Fatalf("cbc = %+v", cbc)
	}
	if _, hasReview := cbc.Metadata["review"]; hasReview {
		t.Fatalf("unexpected review metadata on observed finding = %#v", cbc.Metadata)
	}
	if cbc.Metadata["related_cve"] != "" || cbc.Metadata["evidence_class"] != "observed" || cbc.Metadata["verdict"] != "vulnerable" {
		t.Fatalf("cbc metadata = %#v", cbc.Metadata)
	}

	// Solo review-only finding under verdict=unknown or verdict=vulnerable emits zero records.
	for _, verdict := range []sdk.Verdict{sdk.Unknown, sdk.Vulnerable} {
		solo := completed(verdict, map[string]any{"strict_kex": false},
			sdk.Finding{
				ID:       "review-cve-2023-48795",
				Title:    "SSH Terrapin transport prerequisites present",
				Severity: "info",
				Metadata: map[string]any{
					"review":         true,
					"evidence_class": "prerequisite",
					"related_cve":    "CVE-2023-48795",
				},
			},
		)
		if soloRecords := MapResult(module, solo); len(soloRecords) != 0 {
			t.Fatalf("verdict=%s solo review records = %+v, want 0", verdict, soloRecords)
		}
	}
}
