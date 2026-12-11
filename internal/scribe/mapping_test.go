package scribe

import (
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
			meta["verdict"] != "vulnerable" || meta["review"] != false || meta["port"] != 443 || meta["protocol"] != "tcp" ||
			meta["service"] != "https" || meta["service_info"] != "https (FixtureServer 1.2)" || meta["evidence"] != "seen" {
			t.Fatalf("metadata = %v", meta)
		}
		if refs, ok := meta["references"].([]string); !ok || refs[0] != "https://ref" {
			t.Fatalf("references = %v", meta["references"])
		}
		if second.Metadata["finding_metadata"] == nil || second.Metadata["data"] == nil {
			t.Fatalf("second metadata = %v", second.Metadata)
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

	t.Run("c: patch review candidate is one informational record", func(t *testing.T) {
		records := MapResult(module, completed(sdk.Unknown, map[string]any{"patch_review_candidate": true, "cve": "cve-2099-7777", "summary": "Build marker seen."}))
		if len(records) != 1 {
			t.Fatalf("records = %d", len(records))
		}
		r := records[0]
		// The VID always comes from the manifest, never from module output.
		if r.VID != "SIRIUS-REVIEW-CVE-2099-0001" || r.CVEID != "" || r.RiskScore != 0 || r.Severity != "informational" ||
			r.Confidence != 0.3 || r.Title != "Fixture check: patch review candidate" ||
			r.Description != "Neutral fixture.\n\nBuild marker seen." {
			t.Fatalf("record = %+v", r)
		}
		if r.Metadata["review"] != true || r.Metadata["related_cve"] != "CVE-2099-0001" || r.Metadata["verdict"] != "unknown" {
			t.Fatalf("metadata = %v", r.Metadata)
		}
		if len(r.Tags) != 2 || r.Tags[1] != "patch-review" {
			t.Fatalf("tags = %v", r.Tags)
		}
		if got := MapResult(noCVE, completed(sdk.Unknown, map[string]any{"patch_review_candidate": true})); got[0].VID != "SIRIUS-REVIEW-FIXTURE.MOD" || got[0].Metadata["related_cve"] != "" || got[0].Description != "Neutral fixture." {
			t.Fatalf("module fallback = %+v", got[0])
		}
	})

	t.Run("d: everything else stores nothing", func(t *testing.T) {
		for name, result := range map[string]sdk.Result{
			"unknown":           completed(sdk.Unknown, map[string]any{"status": int64(200)}),
			"candidate false":   completed(sdk.Unknown, map[string]any{"patch_review_candidate": false}),
			"candidate string":  completed(sdk.Unknown, map[string]any{"patch_review_candidate": "true"}),
			"not vulnerable":    completed(sdk.NotVulnerable, map[string]any{"patch_review_candidate": true}),
			"skipped":           {ScriptID: "fixture.mod", Status: sdk.Skipped, Verdict: sdk.Unknown},
			"error":             {ScriptID: "fixture.mod", Status: sdk.Failed, Verdict: sdk.Unknown, Error: "boom"},
			"cancelled":         {ScriptID: "fixture.mod", Status: sdk.Cancelled, Verdict: sdk.Unknown},
			"failed w/findings": {ScriptID: "fixture.mod", Status: sdk.Failed, Output: sdk.Output{Findings: []sdk.Finding{{ID: "x"}}}},
		} {
			if records := MapResult(module, result); len(records) != 0 {
				t.Errorf("%s produced %+v", name, records)
			}
		}
	})
}

func TestBoundedDataOmitsLargeValues(t *testing.T) {
	small := map[string]any{"a": "b"}
	if got, ok := boundedData(small).(map[string]any); !ok || got["a"] != "b" {
		t.Fatalf("small = %v", got)
	}
	large := map[string]any{"blob": strings.Repeat("x", maxDataBytes)}
	got, ok := boundedData(large).(map[string]any)
	if !ok || got["omitted"] != true {
		t.Fatalf("large = %v", got)
	}
}

func TestBoundedKeepsWholeUTF8Runes(t *testing.T) {
	for _, count := range []int{maxEvidenceLen - 2, maxEvidenceLen - 1} {
		prefix := strings.Repeat("a", count)
		s := prefix + "é" + "𐐀"
		want := prefix
		if count+len("é") <= maxEvidenceLen {
			want += "é"
		}
		if got := bounded(s); got != want || !utf8.ValidString(got) {
			t.Fatalf("bounded length=%d, want %d and valid UTF-8", len(got), len(want))
		}
	}
}

func TestMultiFindingDataBounds(t *testing.T) {
	large := strings.Repeat("x", maxDataBytes)
	result := completed(sdk.Vulnerable, map[string]any{"text": large},
		sdk.Finding{ID: "a", Metadata: map[string]any{"text": large}},
		sdk.Finding{ID: "b", Metadata: map[string]any{"days": int64(7)}})
	records := MapResult(fixtureModule(), result)
	if len(records) != 2 {
		t.Fatalf("record count = %d", len(records))
	}
	first := records[0].Metadata["data"].(map[string]any)
	second := records[1].Metadata["data"].(map[string]any)
	if first["omitted"] != true || second["omitted"] != true ||
		records[0].Metadata["finding_metadata"].(map[string]any)["omitted"] != true ||
		records[1].Metadata["finding_metadata"].(map[string]any)["days"] != int64(7) {
		t.Fatalf("unexpected bounds: %#v, %#v", records[0].Metadata, records[1].Metadata)
	}
	delete(first, "reason")
	if second["reason"] != "size limit" {
		t.Fatal("one omission marker changed another record")
	}
}

func TestMultiCVEProductFamilyFindingAttribution(t *testing.T) {
	module := Module{ManifestEntry: ManifestEntry{
		ID:          "http-server-release",
		Title:       "HTTP Server Release Advisory and Lifecycle Observer",
		Description: "Evaluates live HTTP server release identity against vendor rules.",
		CVE:         []string{"CVE-2021-41773", "CVE-2021-42013", "CVE-2022-22720"},
		References:  []string{"https://httpd.apache.org/security/vulnerabilities_24.html"},
	}}
	// Affected-release signals on an unknown verdict MUST map to distinct
	// zero-risk SIRIUS-REVIEW records (never canonical CVE rows), preserving
	// verified order, endpoint context, related_cve, and evidence_class.
	result := completed(sdk.Unknown, map[string]any{"product": "Apache HTTP Server", "release": "2.4.49"},
		sdk.Finding{ID: "review-cve-2021-41773", Title: "Affected release for CVE-2021-41773: needs review", Severity: "info", Metadata: map[string]any{"evidence_class": "affected_release", "review": true, "related_cve": "CVE-2021-41773", "advisory_id": "CVE-2021-41773", "exploitation_verified": false}},
		sdk.Finding{ID: "CVE-2022-22720", Title: "Affected release for CVE-2022-22720: needs review", Severity: "high", Metadata: map[string]any{"evidence_class": "affected_release", "advisory_id": "CVE-2022-22720", "exploitation_verified": false}},
		sdk.Finding{ID: "apache-http-server-eol", Title: "Apache HTTP Server release has reached upstream end of security support", Severity: "info", Metadata: map[string]any{"evidence_class": "lifecycle", "support_tier": "upstream_eol"}},
	)
	records := MapResult(module, result)
	if len(records) != 3 {
		t.Fatalf("records = %d, want 3", len(records))
	}
	for i, want := range []struct {
		vid        string
		relatedCVE string
	}{
		{"SIRIUS-REVIEW-CVE-2021-41773", "CVE-2021-41773"},
		{"SIRIUS-REVIEW-CVE-2022-22720", "CVE-2022-22720"},
	} {
		r := records[i]
		if r.VID != want.vid || r.CVEID != "" || r.RiskScore != 0 || r.CVSSScore != 0 || r.Severity != "informational" || r.Confidence != 0.3 {
			t.Fatalf("review record %d = %+v", i, r)
		}
		if len(r.Tags) != 2 || r.Tags[0] != "scribe" || r.Tags[1] != "patch-review" {
			t.Fatalf("review record %d tags = %v", i, r.Tags)
		}
		if r.Metadata["review"] != true || r.Metadata["related_cve"] != want.relatedCVE || r.Metadata["evidence_class"] != "affected_release" ||
			r.Metadata["port"] != 443 || r.Metadata["protocol"] != "tcp" || r.Metadata["service"] != "https" {
			t.Fatalf("review record %d metadata = %#v", i, r.Metadata)
		}
	}
	// Canonical CVE VIDs must be completely absent for affected-release signals.
	for _, r := range records {
		if r.VID == "CVE-2021-41773" || r.VID == "CVE-2022-22720" || r.CVEID != "" {
			t.Fatalf("unexpected canonical CVE emitted: %+v", r)
		}
	}
	// Upstream lifecycle record preserves its exact catalog non-CVE VID.
	eol := records[2]
	if eol.VID != "SCRIBE-HTTP-SERVER-RELEASE-APACHE-HTTP-SERVER-EOL" || eol.CVEID != "" || eol.RiskScore != 0 ||
		eol.Metadata["review"] != false || eol.Metadata["related_cve"] != "" || eol.Metadata["evidence_class"] != "lifecycle" {
		t.Fatalf("eol = %+v", eol)
	}
}

func TestMixedVerdictVulnerableWithPerFindingReviewAndObservedFindings(t *testing.T) {
	module := Module{ManifestEntry: ManifestEntry{
		ID:          "ssh-algorithms",
		Title:       "SSH Transport Algorithms Observer",
		Description: "Evaluates negotiated SSH algorithms and protocol prerequisites.",
		CVE:         []string{"CVE-2023-48795"},
		References:  []string{"https://terrapin-attack.com/"},
	}}
	// A single run with verdict=vulnerable emitting both an affirmative
	// observed weakness AND a per-finding CVE prerequisite review signal.
	result := completed(sdk.Vulnerable, map[string]any{"strict_kex": false},
		sdk.Finding{
			ID:       "cbc",
			Title:    "SSH CBC cipher offered",
			Severity: "medium",
			Evidence: "aes128-cbc offered in server-to-client encryption list.",
			Metadata: map[string]any{"evidence_class": "observed", "direction": "server_to_client"},
		},
		sdk.Finding{
			ID:       "review-cve-2023-48795",
			Title:    "SSH transport meets Terrapin prefix-truncation prerequisite: needs review",
			Severity: "info",
			Evidence: "CBC + EtM offered without strict kex; exploitability depends on peer negotiation.",
			Metadata: map[string]any{
				"evidence_class":  "prerequisite",
				"review":          true,
				"related_cve":     "CVE-2023-48795",
				"prerequisite_met": true,
				"impact_verified":  false,
			},
		},
	)
	records := MapResult(module, result)
	if len(records) != 2 {
		t.Fatalf("records = %d, want 2", len(records))
	}

	// 1) Affirmative observed finding keeps normal vulnerable confidence and risk.
	obs := records[0]
	if obs.VID != "SCRIBE-SSH-ALGORITHMS-CBC" || obs.CVEID != "" || obs.RiskScore != 5.0 || obs.Confidence != 0.9 ||
		obs.Metadata["review"] != false || obs.Metadata["evidence_class"] != "observed" || obs.Metadata["related_cve"] != "" {
		t.Fatalf("observed record = %+v", obs)
	}

	// 2) Per-finding review signal maps to zero-risk SIRIUS-REVIEW even when run verdict=vulnerable.
	rev := records[1]
	if rev.VID != "SIRIUS-REVIEW-CVE-2023-48795" || rev.CVEID != "" || rev.RiskScore != 0 || rev.CVSSScore != 0 ||
		rev.Severity != "informational" || rev.Confidence != 0.3 {
		t.Fatalf("prerequisite review record = %+v", rev)
	}
	if len(rev.Tags) != 2 || rev.Tags[0] != "scribe" || rev.Tags[1] != "patch-review" {
		t.Fatalf("prerequisite review tags = %v", rev.Tags)
	}
	if rev.Metadata["review"] != true || rev.Metadata["related_cve"] != "CVE-2023-48795" ||
		rev.Metadata["evidence_class"] != "prerequisite" || rev.Metadata["verdict"] != "vulnerable" ||
		rev.Metadata["port"] != 443 || rev.Metadata["protocol"] != "tcp" {
		t.Fatalf("prerequisite review metadata = %#v", rev.Metadata)
	}
}
