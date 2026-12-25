package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

func virtualizationPublicBuildCatalog(t *testing.T) (*scribe.Catalog, scribe.Module) {
	t.Helper()
	root := os.Getenv("VIRTUALIZATION_PUBLIC_BUILD_SCRIPTS")
	if root == "" {
		t.Skip("set VIRTUALIZATION_PUBLIC_BUILD_SCRIPTS to the checkout registering virtualization-public-build")
	}
	catalog := scribe.NewCatalog(root, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	module, ok := catalog.Lookup("virtualization-public-build")
	if !ok || module.EnabledByDefault {
		t.Fatal("expected an explicitly selectable virtualization-public-build module")
	}
	if !slices.Equal(module.Capabilities, []string{scribe.CapVMwareAbout}) {
		t.Fatalf("unexpected module capabilities: %v", module.Capabilities)
	}
	return catalog, module
}

func formatESXiAboutXML(name, version, build, osType, productLineID, apiType, apiVersion, licProduct, licVersion, instanceUUID string) string {
	fullName := fmt.Sprintf("%s %s build-%s", name, version, build)
	uuidTag := ""
	if instanceUUID != "" {
		uuidTag = fmt.Sprintf("<instanceUuid>%s</instanceUuid>", instanceUUID)
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
<soapenv:Body>
<RetrieveServiceContentResponse xmlns="urn:vim25">
<returnval>
<rootFolder type="Folder">ha-folder-root</rootFolder>
<about>
<name>%s</name>
<fullName>%s</fullName>
<vendor>VMware, Inc.</vendor>
<version>%s</version>
<build>%s</build>
<localeVersion>INTL</localeVersion>
<localeBuild>000</localeBuild>
<osType>%s</osType>
<productLineId>%s</productLineId>
<apiType>%s</apiType>
<apiVersion>%s</apiVersion>
%s
<licenseProductName>%s</licenseProductName>
<licenseProductVersion>%s</licenseProductVersion>
</about>
</returnval>
</RetrieveServiceContentResponse>
</soapenv:Body>
</soapenv:Envelope>`, name, fullName, version, build, osType, productLineID, apiType, apiVersion, uuidTag, licProduct, licVersion)
}

func runVirtualizationTask(t *testing.T, module scribe.Module, target sdk.Target, args map[string]any, fn sdk.Function) sdk.Result {
	t.Helper()
	rt, err := lua54.NewNative(lua54.Options{
		Limits: lua54.Limits{CPU: 10_000_000, Memory: 32 << 20, Timeout: 5 * time.Second},
		Functions: map[string]sdk.Function{
			scribe.CapVMwareAbout: fn,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := sdk.New(sdk.Options{Concurrency: 1, HostConcurrency: 1, ScriptTimeout: 5 * time.Second}, rt)
	if err != nil {
		t.Fatal(err)
	}
	results, err := engine.Batch(context.Background(), []sdk.Task{{
		Script:       sdk.Script{ID: module.ID, Dialect: sdk.Sirius, Source: module.Source, Args: args},
		Target:       target,
		Capabilities: []string{scribe.CapVMwareAbout},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	return results[0]
}

func TestVirtualizationPublicBuildClockBoundariesAndGuards(t *testing.T) {
	_, module := virtualizationPublicBuildCatalog(t)

	target := sdk.Target{
		Host:     "127.0.0.1",
		IP:       "127.0.0.1",
		Port:     443,
		Protocol: "tcp",
		State:    "open",
		Service:  "https",
		Product:  "Forged VMware ESXi",
		Version:  "6.0.0",
		TLS:      true,
	}
	validArgs := map[string]any{"service_role": "esxi-host-management"}

	stubESXi := func(version, build, apiVersion, licVer, observedAt string) sdk.Function {
		return func(context.Context, sdk.Target, []any) (any, error) {
			return map[string]any{
				"observation_complete":      true,
				"http_status":               int64(200),
				"transport_encrypted":       true,
				"observed_at":               observedAt,
				"proxy_header_present":      false,
				"session_cookie_present":    false,
				"name":                      "VMware ESXi",
				"full_name":                 fmt.Sprintf("VMware ESXi %s build-%s", version, build),
				"vendor":                    "VMware, Inc.",
				"version":                   version,
				"build":                     build,
				"os_type":                   "vmnix-x86",
				"product_line_id":           "embeddedEsx",
				"api_type":                  "HostAgent",
				"api_version":               apiVersion,
				"license_product_name":      "VMware ESX Server",
				"license_product_version":   licVer,
				"instance_uuid_present":     false,
				"unknown_about_field_count": int64(0),
			}, nil
		}
	}

	cases := []struct {
		name          string
		fn            sdk.Function
		wantOutcome   string
		wantReason    string
		wantFindings  int
		wantPhase     string
		wantEndOfSupp string
		wantPublished string
	}{
		{
			name:         "ESXi 7.0 U3w before its 2025-07-15 publication date is inconclusive",
			fn:           stubESXi("7.0.3", "24784741", "7.0.3.0", "7.0", "2025-07-14T23:59:59Z"),
			wantOutcome:  "inconclusive",
			wantReason:   "observation_precedes_build_publication_date",
			wantFindings: 0,
		},
		{
			name:         "ESXi 6.7 Extended Support build 23084122 before its 2024-03-05 publication date is inconclusive despite post-EOGS clock",
			fn:           stubESXi("6.7.0", "23084122", "6.7.3", "6.0", "2024-03-04T23:59:59Z"),
			wantOutcome:  "inconclusive",
			wantReason:   "observation_precedes_build_publication_date",
			wantFindings: 0,
		},
		{
			name:         "ESXi 7.0 day before EOGS is supported",
			fn:           stubESXi("7.0.3", "24784741", "7.0.3.0", "7.0", "2025-10-01T23:59:59Z"),
			wantOutcome:  "not_matched",
			wantReason:   "general_support_active",
			wantFindings: 0,
		},
		{
			name:         "ESXi 7.0 exact EOGS boundary day is inconclusive",
			fn:           stubESXi("7.0.3", "24784741", "7.0.3.0", "7.0", "2025-10-02T12:00:00Z"),
			wantOutcome:  "inconclusive",
			wantReason:   "support_cutoff_boundary_day",
			wantFindings: 0,
		},
		{
			name:          "ESXi 7.0 day after EOGS matches in technical_guidance_no_security_patches",
			fn:            stubESXi("7.0.3", "24784741", "7.0.3.0", "7.0", "2025-10-03T00:00:00Z"),
			wantOutcome:   "matched",
			wantReason:    "upstream_end_of_security_support_reached",
			wantFindings:  1,
			wantPhase:     "technical_guidance_no_security_patches",
			wantEndOfSupp: "2025-10-02",
			wantPublished: "2025-07-15",
		},
		{
			name:         "Cross-branch 7.0.3 with 8.0 GA build 20513097 is inconclusive",
			fn:           stubESXi("7.0.3", "20513097", "7.0.3.0", "7.0", "2026-12-11T12:00:00Z"),
			wantOutcome:  "inconclusive",
			wantReason:   "version_build_mismatch",
			wantFindings: 0,
		},
		{
			name:         "Cross-update 7.0.3 with 7.0 U1 build 16850804 is inconclusive",
			fn:           stubESXi("7.0.3", "16850804", "7.0.3.0", "7.0", "2026-12-11T12:00:00Z"),
			wantOutcome:  "inconclusive",
			wantReason:   "version_build_mismatch",
			wantFindings: 0,
		},
		{
			name:         "Non-published integer 20000000 inside old 7.0 span is inconclusive",
			fn:           stubESXi("7.0.3", "20000000", "7.0.3.0", "7.0", "2026-12-11T12:00:00Z"),
			wantOutcome:  "inconclusive",
			wantReason:   "build_not_in_published_catalog",
			wantFindings: 0,
		},
		{
			name:         "Contradictory apiVersion update 7.0.1.0 on 7.0.3 build is inconclusive",
			fn:           stubESXi("7.0.3", "24784741", "7.0.1.0", "7.0", "2026-12-11T12:00:00Z"),
			wantOutcome:  "inconclusive",
			wantReason:   "api_version_mismatch",
			wantFindings: 0,
		},
		{
			name:         "Contradictory apiVersion update 6.7.1 on 6.7 U3 build is inconclusive",
			fn:           stubESXi("6.7.0", "20497097", "6.7.1", "6.0", "2026-12-11T12:00:00Z"),
			wantOutcome:  "inconclusive",
			wantReason:   "api_version_mismatch",
			wantFindings: 0,
		},
		{
			name:         "ESXi 9.1 observation before build publication date is inconclusive",
			fn:           stubESXi("9.1.0", "25370933", "9.1.0.0", "9.0", "2026-05-11T23:59:59Z"),
			wantOutcome:  "inconclusive",
			wantReason:   "observation_precedes_build_publication_date",
			wantFindings: 0,
		},
		{
			name:          "ESXi 7.0 stays matched on 2027-01-01",
			fn:            stubESXi("7.0.3", "24784741", "7.0.3.0", "7.0", "2027-01-01T00:00:00Z"),
			wantOutcome:   "matched",
			wantReason:    "upstream_end_of_security_support_reached",
			wantFindings:  1,
			wantPhase:     "technical_guidance_no_security_patches",
			wantEndOfSupp: "2025-10-02",
			wantPublished: "2025-07-15",
		},
		{
			name:          "ESXi 7.0 stays matched on 2027-06-01",
			fn:            stubESXi("7.0.3", "24784741", "7.0.3.0", "7.0", "2027-06-01T00:00:00Z"),
			wantOutcome:   "matched",
			wantReason:    "upstream_end_of_security_support_reached",
			wantFindings:  1,
			wantPhase:     "end_of_service_life",
			wantEndOfSupp: "2025-10-02",
			wantPublished: "2025-07-15",
		},
		{
			name:          "ESXi 7.0 stays matched years later",
			fn:            stubESXi("7.0.3", "24784741", "7.0.3.0", "7.0", "2037-12-31T23:59:59Z"),
			wantOutcome:   "matched",
			wantReason:    "upstream_end_of_security_support_reached",
			wantFindings:  1,
			wantPhase:     "end_of_service_life",
			wantEndOfSupp: "2025-10-02",
			wantPublished: "2025-07-15",
		},
		{
			name:         "Implausible clock (2038-01-01) is inconclusive",
			fn:           stubESXi("7.0.3", "24784741", "7.0.3.0", "7.0", "2038-01-01T00:00:00Z"),
			wantOutcome:  "inconclusive",
			wantReason:   "unsupported_clock",
			wantFindings: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := runVirtualizationTask(t, module, target, validArgs, tc.fn)
			if res.Status != sdk.Completed {
				t.Fatalf("status=%s err=%s", res.Status, res.Error)
			}
			data, _ := res.Output.Data.(map[string]any)
			if data["outcome"] != tc.wantOutcome || data["reason"] != tc.wantReason {
				t.Fatalf("got outcome=%v reason=%v, want %s/%s", data["outcome"], data["reason"], tc.wantOutcome, tc.wantReason)
			}
			mapped := scribe.MapResult(module, res)
			if len(mapped) != tc.wantFindings {
				t.Fatalf("mapped findings=%d, want %d", len(mapped), tc.wantFindings)
			}
			if tc.wantFindings == 1 {
				v := mapped[0]
				if v.VID != "SCRIBE-VIRTUALIZATION-PUBLIC-BUILD-VMWARE-ESXI-EOL" {
					t.Fatalf("unexpected VID: %s", v.VID)
				}
				fm, _ := v.Metadata["finding_metadata"].(map[string]any)
				if fm["lifecycle_phase"] != tc.wantPhase || fm["end_of_support_date"] != tc.wantEndOfSupp ||
					fm["build_published_date"] != tc.wantPublished {
					t.Fatalf("unexpected finding_metadata: %#v", fm)
				}
			}
		})
	}
}

func TestVirtualizationPublicBuildEndToEndAndCommunityPayload(t *testing.T) {
	catalog, module := virtualizationPublicBuildCatalog(t)
	vmwareAbout := withObservedAt(lifecycleTestClock, scribe.VMwareAbout)

	var esxi7Reqs atomic.Int64
	esxi7Srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		esxi7Reqs.Add(1)
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(formatESXiAboutXML(
			"VMware ESXi", "7.0.3", "24784741", "vmnix-x86", "embeddedEsx",
			"HostAgent", "7.0.3.0", "VMware ESX Server", "7.0", "",
		)))
	}))
	defer esxi7Srv.Close()

	var crossBranchReqs atomic.Int64
	crossBranchSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		crossBranchReqs.Add(1)
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(formatESXiAboutXML(
			"VMware ESXi", "7.0.3", "20513097", "vmnix-x86", "embeddedEsx",
			"HostAgent", "7.0.3.0", "VMware ESX Server", "7.0", "",
		)))
	}))
	defer crossBranchSrv.Close()

	var esxi8Reqs atomic.Int64
	esxi8Srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		esxi8Reqs.Add(1)
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(formatESXiAboutXML(
			"VMware ESXi", "8.0.3", "25926933", "vmnix-x86", "embeddedEsx",
			"HostAgent", "8.0.3.0", "VMware ESX Server", "8.0", "",
		)))
	}))
	defer esxi8Srv.Close()

	var vcReqs atomic.Int64
	vcSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vcReqs.Add(1)
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(formatESXiAboutXML(
			"VMware vCenter Server", "7.0.3", "24322831", "linux-x64", "vpx",
			"VirtualCenter", "7.0.3.0", "VMware VirtualCenter Server", "7.0",
			"0b1b10bb-c1ce-4cad-af0f-0e38d54b50a7",
		)))
	}))
	defer vcSrv.Close()

	parsePort := func(srv *httptest.Server) (string, uint16) {
		host, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			t.Fatal(err)
		}
		return host, uint16(port)
	}

	// 1. Positive loopback HTTPS ESXi 7.0 U3w -> mapped Community SourcedHostRequest.
	ip7, port7 := parsePort(esxi7Srv)
	res7 := runVirtualizationTask(t, module, sdk.Target{
		Host: ip7, IP: ip7, Port: port7, Protocol: "tcp", State: "open", Service: "https", TLS: true,
	}, map[string]any{"service_role": "esxi-host-management"}, vmwareAbout)
	if res7.Status != sdk.Completed {
		t.Fatalf("ESXi 7.0 run failed: status=%s err=%s", res7.Status, res7.Error)
	}
	if esxi7Reqs.Load() != 1 {
		t.Fatalf("expected 1 request to ESXi 7.0, got %d", esxi7Reqs.Load())
	}
	vulns := scribe.MapResult(module, res7)
	if len(vulns) != 1 {
		t.Fatalf("expected 1 mapped vulnerability, got %d", len(vulns))
	}
	v := vulns[0]
	if v.VID != "SCRIBE-VIRTUALIZATION-PUBLIC-BUILD-VMWARE-ESXI-EOL" || v.Severity != "informational" || v.RiskScore != 0 {
		t.Fatalf("unexpected mapped vulnerability: %+v", v)
	}
	fm, ok := v.Metadata["finding_metadata"].(map[string]any)
	if !ok {
		t.Fatalf("missing finding_metadata: %#v", v.Metadata)
	}
	if fm["product"] != "VMware ESXi" || fm["release"] != "7.0" || fm["version"] != "7.0.3" ||
		fm["build"] != "24784741" || fm["build_published_date"] != "2025-07-15" ||
		fm["product_line_id"] != "embeddedEsx" || fm["api_type"] != "HostAgent" ||
		fm["os_type"] != "vmnix-x86" || fm["edition"] != "unknown" ||
		fm["end_of_support_date"] != "2025-10-02" || fm["general_support_end_date"] != "2025-10-02" ||
		fm["technical_guidance_end_date"] != "2027-04-02" || fm["security_support_ended"] != true ||
		fm["technical_guidance_includes_security_patches"] != false ||
		fm["extended_support_entitlement_verified"] != false || fm["deployment_support_verified"] != false ||
		fm["service_role"] != "esxi-host-management" || fm["evaluated_at"] != lifecycleTestClock {
		t.Fatalf("unexpected finding_metadata: %#v", fm)
	}

	// Verify Community SourcedHostRequest serialization.
	sourcedReq := struct {
		Host   sirius.Host `json:"host"`
		Source struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"source"`
	}{
		Host: sirius.Host{
			IP:              ip7,
			Vulnerabilities: vulns,
		},
	}
	sourcedReq.Source.Name = scribe.SourceName
	sourcedReq.Source.Version = scribe.EngineVersion()
	encoded, err := json.Marshal(sourcedReq)
	if err != nil {
		t.Fatalf("marshal SourcedHostRequest: %v", err)
	}
	if outPath := os.Getenv("VIRTUALIZATION_SOURCED_REQUEST_OUT"); outPath != "" {
		if err := os.WriteFile(outPath, encoded, 0o600); err != nil {
			t.Fatalf("write sourced request: %v", err)
		}
	}

	// 2. Reproduced cross-branch mismatch: version 7.0.3 + 8.0 GA build 20513097 -> inconclusive, 0 findings.
	ipCB, portCB := parsePort(crossBranchSrv)
	resCB := runVirtualizationTask(t, module, sdk.Target{
		Host: ipCB, IP: ipCB, Port: portCB, Protocol: "tcp", State: "open", Service: "https", TLS: true,
	}, map[string]any{"service_role": "esxi-host-management"}, vmwareAbout)
	cbData, _ := resCB.Output.Data.(map[string]any)
	if crossBranchReqs.Load() != 1 || cbData["outcome"] != "inconclusive" ||
		cbData["reason"] != "version_build_mismatch" || len(scribe.MapResult(module, resCB)) != 0 {
		t.Fatalf("cross-branch 7.0.3/20513097 must be inconclusive with 0 findings: reqs=%d data=%#v", crossBranchReqs.Load(), cbData)
	}

	// 3. Explicit negative: ESXi 8.0 U3m with forged ESXi 6.5 target inventory -> 0 findings.
	ip8, port8 := parsePort(esxi8Srv)
	res8 := runVirtualizationTask(t, module, sdk.Target{
		Host: ip8, IP: ip8, Port: port8, Protocol: "tcp", State: "open", Service: "https",
		Product: "VMware ESXi", Version: "6.5.0", TLS: true,
	}, map[string]any{"service_role": "esxi-host-management"}, vmwareAbout)
	if esxi8Reqs.Load() != 1 || len(scribe.MapResult(module, res8)) != 0 {
		t.Fatalf("ESXi 8.0 should emit 0 findings after 1 request: reqs=%d res=%+v", esxi8Reqs.Load(), res8)
	}

	// 4. vCenter Server on port 443 -> distinguished & 0 findings.
	ipVC, portVC := parsePort(vcSrv)
	resVC := runVirtualizationTask(t, module, sdk.Target{
		Host: ipVC, IP: ipVC, Port: portVC, Protocol: "tcp", State: "open", Service: "https", TLS: true,
	}, map[string]any{"service_role": "esxi-host-management"}, vmwareAbout)
	if vcReqs.Load() != 1 || len(scribe.MapResult(module, resVC)) != 0 {
		t.Fatalf("vCenter must emit 0 findings after 1 request: reqs=%d res=%+v", vcReqs.Load(), resVC)
	}

	// 5. Missing explicit role & forged arg -> ZERO requests and 0 findings.
	beforeReqs := esxi7Reqs.Load()
	resNoRole := runVirtualizationTask(t, module, sdk.Target{
		Host: ip7, IP: ip7, Port: port7, Protocol: "tcp", State: "open", Service: "https", TLS: true,
	}, map[string]any{}, vmwareAbout)
	resForgedArg := runVirtualizationTask(t, module, sdk.Target{
		Host: ip7, IP: ip7, Port: port7, Protocol: "tcp", State: "open", Service: "https", TLS: true,
	}, map[string]any{"service_role": "esxi-host-management", "build": "4564106"}, vmwareAbout)
	if esxi7Reqs.Load() != beforeReqs {
		t.Fatalf("missing role or forged arg must send 0 wire requests, saw %d extra", esxi7Reqs.Load()-beforeReqs)
	}
	if len(scribe.MapResult(module, resNoRole)) != 0 || len(scribe.MapResult(module, resForgedArg)) != 0 {
		t.Fatal("missing role / forged arg must emit 0 findings")
	}

	// 6. Community Runner.RunForHost: verify opt-in behavior (not in defaults) and
	// explicit role gate with 0 wire requests and 0 findings when service_role is absent.
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	defaultMods, _ := runner.Resolve(scribe.Selection{IncludeDefaults: true})
	for _, m := range defaultMods {
		if m.ID == "virtualization-public-build" {
			t.Fatal("virtualization-public-build must not be enabled by default")
		}
	}

	beforePhase := esxi7Reqs.Load()
	phaseRecs, phaseSummary, err := runner.RunForHost(context.Background(), scribe.HostFacts{
		IP: ip7,
		Ports: []scribe.PortFact{{
			Port: int(port7), Protocol: "tcp", State: "open", Service: "https", TLS: true,
		}},
	}, scribe.Selection{IDs: []string{"virtualization-public-build"}})
	if err != nil {
		t.Fatalf("RunForHost error: %v", err)
	}
	if phaseSummary.Modules != 1 || phaseSummary.Completed != 1 || phaseSummary.Failed != 0 || len(phaseSummary.Unsupported) != 0 {
		t.Fatalf("unexpected RunForHost summary: %+v", phaseSummary)
	}
	if esxi7Reqs.Load() != beforePhase {
		t.Fatalf("RunForHost without explicit service_role must send 0 requests, saw %d", esxi7Reqs.Load()-beforePhase)
	}
	if len(phaseRecs) != 0 {
		t.Fatalf("RunForHost without explicit service_role must emit 0 findings, got %d", len(phaseRecs))
	}
}
