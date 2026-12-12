package nmap

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/SiriusScan/app-scanner/internal/nse"
)

// Fixture outputs follow the layout of nmap's vulns library; the CVE ids are
// reserved-style placeholders, not real module content.
const (
	vulnsStateVulnerable = `
  VULNERABLE:
  Fixture remote code execution
    State: VULNERABLE
    IDs:  CVE:CVE-2099-0001
    Risk factor: HIGH
      A vulnerable version of the fixture service was found.
`
	vulnsStateLikely = `
  VULNERABLE:
  Fixture information disclosure
    State: LIKELY VULNERABLE
    IDs:  CVE:CVE-2099-0002
`
	vulnsStateNotVulnerable = `
  NOT VULNERABLE:
  Fixture remote code execution
    State: NOT VULNERABLE
    IDs:  CVE:CVE-2099-0001
    Description:
      Hosts running a vulnerable version of the fixture service are affected.
`
	vulnsStateUnknown = `
  VULNERABLE:
  Fixture version check
    State: UNKNOWN (unable to test)
    IDs:  CVE:CVE-2099-0005
    Description: Reports may mention a vulnerable version.
`
	vulnsStateExploitable = `
  VULNERABLE:
  Fixture authentication bypass
    State: VULNERABLE (Exploitable)
    IDs:  CVE:CVE-2099-0003
`
)

func TestClassifyVerdict(t *testing.T) {
	for _, tc := range []struct {
		name   string
		output string
		want   scriptVerdict
	}{
		{"vulns State UNKNOWN", vulnsStateUnknown, verdictNone},
		{"vulns State VULNERABLE", vulnsStateVulnerable, verdictVulnerable},
		{"vulns State LIKELY VULNERABLE", vulnsStateLikely, verdictLikely},
		{"vulns State NOT VULNERABLE with prose", vulnsStateNotVulnerable, verdictNotVulnerable},
		{"vulns VULNERABLE (Exploitable)", vulnsStateExploitable, verdictVulnerable},
		{"free text vulnerable", "The fixture service is vulnerable to CVE-2099-0004", verdictVulnerable},
		{"free text not vulnerable", "Host is not vulnerable to CVE-2099-0004", verdictNotVulnerable},
		{"free text likely not vulnerable", "Host is likely not vulnerable (CVE-2099-0004)", verdictNotVulnerable},
		{"free text isn't vulnerable", "Server isn't vulnerable: CVE-2099-0004", verdictNotVulnerable},
		{"uppercase NOT VULNERABLE", "CVE-2099-0004: NOT VULNERABLE", verdictNotVulnerable},
		{"no verdict", "Found reference CVE-2099-0004", verdictNone},
		{"plural is not a verdict", "No vulnerabilities found", verdictNone},
		{"mixed tables: any assertion wins", vulnsStateNotVulnerable + vulnsStateVulnerable, verdictVulnerable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyVerdict(tc.output); got != tc.want {
				t.Fatalf("classifyVerdict = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestExtractVulnerabilitiesHonoursVerdict(t *testing.T) {
	for _, tc := range []struct {
		name          string
		id            string
		output        string
		wantCount     int
		wantConfirmed bool
	}{
		{"generic unknown records nothing", "fixture-check", vulnsStateUnknown, 0, false},
		{"smb unknown records nothing", "smb-vuln-fixture", vulnsStateUnknown, 0, false},
		{"generic confirmed", "fixture-check", vulnsStateVulnerable, 1, true},
		{"generic exploitable", "fixture-check", vulnsStateExploitable, 1, true},
		{"generic likely is potential", "fixture-check", vulnsStateLikely, 1, false},
		{"generic not vulnerable records nothing", "fixture-check", vulnsStateNotVulnerable, 0, false},
		{"generic free-text negation records nothing", "fixture-check", "Host is not vulnerable to CVE-2099-0004", 0, false},
		{"generic cve without verdict is potential", "fixture-check", "Reference: CVE-2099-0004", 1, false},
		{"smb confirmed", "smb-vuln-fixture", vulnsStateVulnerable, 1, true},
		{"smb likely is potential", "smb-vuln-fixture", vulnsStateLikely, 1, false},
		{"smb not vulnerable records nothing", "smb-vuln-fixture", vulnsStateNotVulnerable, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vulns := extractVulnerabilities(ScriptResult{ID: tc.id, Output: tc.output})
			if len(vulns) != tc.wantCount {
				t.Fatalf("got %d findings, want %d: %+v", len(vulns), tc.wantCount, vulns)
			}
			for _, v := range vulns {
				confirmed := strings.HasPrefix(v.Description, "Confirmed")
				if confirmed != tc.wantConfirmed {
					t.Fatalf("description %q confirmed=%v, want %v", v.Description, confirmed, tc.wantConfirmed)
				}
				if confirmed && (v.Confidence < 0.9 || v.CVSSScore != 7.5) {
					t.Fatalf("confirmed finding has wrong score/confidence: %+v", v)
				}
				if !confirmed && (v.Confidence > 0.65 || v.CVSSScore != 5.0) {
					t.Fatalf("potential finding scored as confirmed: %+v", v)
				}
			}
		})
	}
}

func TestScriptArgs(t *testing.T) {
	if got := scriptArgs("", "/fixture/args.txt"); got != nil {
		t.Fatalf("empty selection must add no --script flag, got %q", got)
	}
	if got := scriptArgs("fixture-a,vuln", ""); !slices.Equal(got, []string{"--script", "fixture-a,vuln"}) {
		t.Fatalf("scriptArgs = %q", got)
	}
	if got := scriptArgs("fixture-a", "/fixture/args.txt"); !slices.Equal(got,
		[]string{"--script", "fixture-a", "--script-args-file", "/fixture/args.txt"}) {
		t.Fatalf("scriptArgs with args file = %q", got)
	}
}

func TestNmapScriptRulesKeepOnlySingleScriptNames(t *testing.T) {
	base := nmapFixtureScripts(t, "fixture-a", "fixture-b", "fixture+c", "fixture..v2", "safe", "ssh-hostkey")
	scriptsDir := nse.ScriptsDir(base)
	got := nmapScriptRules([]string{
		"fixture-a", "scribe:module-one", " ", "SCRIBE:module-two", "fixture-b.nse", "sirius:defaults",
		"a,b", "default and safe", "(vuln or auth)", "--script-args=x", "-oN", "../x", "dir/x", "x y",
		strings.Repeat("a", 129), "fixture+c", "fixture..v2", "safe", "ssh-hostkey", "fixture-a.nse.nse", "fixture-absent",
	})
	want := []string{
		filepath.Join(scriptsDir, "fixture-a.nse"),
		filepath.Join(scriptsDir, "fixture-b.nse"),
		filepath.Join(scriptsDir, "fixture+c.nse"),
		filepath.Join(scriptsDir, "fixture..v2.nse"),
		filepath.Join(scriptsDir, "safe.nse"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("nmapScriptRules = %q, want %q", got, want)
	}
}

func TestVulnsReportKeepsVerdictsWithinEachEntry(t *testing.T) {
	negative := strings.ReplaceAll(vulnsStateNotVulnerable, "2099-0001", "2099-0006")
	// Multiple entries can share one section heading in a vulns.lua report.
	unknown := strings.Replace(vulnsStateUnknown, "  VULNERABLE:\n", "", 1)
	likely := strings.Replace(vulnsStateLikely, "  VULNERABLE:\n", "", 1)
	// Include a CVE in the next entry's title to check the split boundary.
	unknown = strings.Replace(unknown, "Fixture version check", "Fixture version check (CVE-2099-0007)", 1)
	for _, id := range []string{"fixture-check", "smb-vuln-fixture"} {
		t.Run(id, func(t *testing.T) {
			findings := extractVulnerabilities(ScriptResult{ID: id, Output: vulnsStateVulnerable + likely + unknown + negative})
			if len(findings) != 2 || findings[0].CVEID != "CVE-2099-0001" || findings[0].Confidence != 0.9 ||
				findings[1].CVEID != "CVE-2099-0002" || findings[1].Confidence != 0.65 {
				t.Fatalf("findings = %+v", findings)
			}
		})
	}
}
