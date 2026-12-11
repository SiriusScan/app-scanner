package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/SiriusScan/app-scanner/internal/nse"
	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/app-scanner/modules/nmap"
	"github.com/SiriusScan/go-api/sirius"
	"github.com/SiriusScan/go-api/sirius/store"
)

// maxScribeFallbackPorts bounds the endpoints taken from enumeration when
// nmap supplied no port facts.
const maxScribeFallbackPorts = 1024

// scribeRuntime is shared by every run snapshot of one ScanManager.
type scribeRuntime struct {
	catalog            *scribe.Catalog
	runner             *scribe.Runner
	savedReport        *scribe.XMLAddressCounts
	savedReportSubject string
	crtshSnapshot      *scribe.CRTShSnapshot
	crtshSubject       string
	rdapDomainSnapshot *scribe.RDAPDomainSnapshot
	rdapDomainSubject  string
	soaTimerSnapshot   *scribe.SOATimerSnapshot
	soaTimerSubject    string
}

// newScribeRuntime creates the module catalog under the NSE checkout, loads
// it once and builds the engine. Failures disable Scribe, never the scanner.
func newScribeRuntime(kvStore store.KVStore) *scribeRuntime {
	catalog := scribe.NewCatalog(nse.NSEBasePath, kvStore)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := catalog.Refresh(ctx); err != nil {
		slog.Warn("Initial Scribe catalog refresh failed", "error", err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{
		CountryDBPath:    os.Getenv("SIRIUS_GEOIP_COUNTRY_DB"),
		ASNDBPath:        os.Getenv("SIRIUS_GEOIP_ASN_DB"),
		TorConsensusPath: os.Getenv("SIRIUS_TOR_CONSENSUS_FILE"),
		RIRDelegatedPath: os.Getenv("SIRIUS_RIR_DELEGATED_FILE"),
	})
	if err != nil {
		slog.Error("Scribe runtime unavailable; Scribe modules will not run", "error", err)
		return &scribeRuntime{catalog: catalog}
	}
	counts, err := scribe.LoadXMLAddressCounts(os.Getenv("SIRIUS_NMAP_XML_FILE"))
	if err != nil {
		slog.Warn("Scribe saved Nmap report unavailable", "error", err)
	}
	crtsh, err := scribe.LoadCRTShSnapshot(os.Getenv("SIRIUS_CRTSH_FILE"), os.Getenv("SIRIUS_CRTSH_DOMAIN"))
	if err != nil {
		slog.Warn("Scribe saved crt.sh response unavailable", "error", err)
	}
	rdapDomain, err := scribe.LoadRDAPDomainSnapshot(os.Getenv("SIRIUS_RDAP_DOMAIN_FILE"), os.Getenv("SIRIUS_RDAP_DOMAIN"))
	if err != nil {
		slog.Warn("Scribe saved RDAP domain response unavailable", "error", err)
	}
	soaTimers, err := scribe.LoadSOATimerSnapshot(os.Getenv("SIRIUS_DNS_SOA_PCAP"), os.Getenv("SIRIUS_DNS_SOA_ZONE"))
	if err != nil {
		slog.Warn("Scribe saved SOA capture unavailable", "error", err)
	}
	return &scribeRuntime{
		catalog: catalog, runner: runner, savedReport: counts,
		crtshSnapshot: crtsh, crtshSubject: os.Getenv("SIRIUS_CRTSH_SUBJECT"),
		rdapDomainSnapshot: rdapDomain, rdapDomainSubject: os.Getenv("SIRIUS_RDAP_DOMAIN_SUBJECT"),
		soaTimerSnapshot: soaTimers, soaTimerSubject: os.Getenv("SIRIUS_DNS_SOA_SUBJECT"),
		savedReportSubject: os.Getenv("SIRIUS_NMAP_XML_SUBJECT"),
	}
}

// wireScribeModuleSync makes every module repository update refresh the
// Scribe catalog and its ValKey publication. The catalog reports the
// channel's activated commit, so scribe:manifest.commit always equals
// ModuleRepoCommit(). NewScanManager calls it before ListenForScans.
func (sm *ScanManager) wireScribeModuleSync() {
	if sm.scribe != nil && sm.scribe.catalog != nil {
		sm.scribe.catalog.SetCommitSource(func() string {
			_, full := sm.ModuleRepoCommit()
			return full
		})
	}
	sm.RegisterModuleSyncHook(sm.RefreshScribeModules)
}

// RefreshScribeModules reloads the Scribe module catalog if the module repo
// changed and republishes it to ValKey. On manual sync triggers it always
// republishes scribe:manifest so synced_at advances even when at HEAD.
func (sm *ScanManager) RefreshScribeModules(ctx context.Context) {
	if sm.scribe == nil || sm.scribe.catalog == nil {
		return
	}
	var err error
	if ctx.Value(manualSyncContextKey{}) != nil {
		err = sm.scribe.catalog.ForceRefresh(ctx)
	} else {
		err = sm.scribe.catalog.Refresh(ctx)
	}
	if err != nil {
		slog.Warn("Scribe catalog refresh failed", "error", err)
	}
}

// scribeResolver returns the admission resolver, or nil without a usable runner.
func (sm *ScanManager) scribeResolver() scribeSelectionResolver {
	if sm.scribe == nil || sm.scribe.catalog == nil || sm.scribe.runner == nil {
		return nil
	}
	return sm.scribe
}

// resolveScribeSelection resolves a template's Scribe selection against the
// snapshot loaded by the module channel: explicit ids in template order, then (with
// includeDefaults) every enabled_by_default module, deduplicated. Explicit
// ids the catalog does not hold are dropped with one warning each.
func (rt *scribeRuntime) resolveScribeSelection(explicit []string, includeDefaults bool) (selected, dropped []string) {
	if len(explicit) == 0 && !includeDefaults {
		return nil, nil
	}
	selected, dropped = rt.catalog.ResolveSelection(explicit, includeDefaults)
	for _, id := range dropped {
		slog.Warn("Dropping Scribe module that is not in the catalog", "module_id", id)
	}
	return selected, dropped
}

// logModuleSelection writes the one structured line per scan that lists
// what admission selected and dropped.
type scribePolicyArgsResolver interface {
	admitScribePolicyArgs(selected []string, profile scribe.ProfilePolicyArgs) (scribe.ProfilePolicyArgs, error)
}

func (rt *scribeRuntime) admitScribePolicyArgs(selected []string, profile scribe.ProfilePolicyArgs) (scribe.ProfilePolicyArgs, error) {
	if len(profile) > 32 {
		return nil, fmt.Errorf("Scribe policy arguments support at most 32 modules")
	}
	admitted := make(scribe.ProfilePolicyArgs, len(profile))
	for id, args := range profile {
		module, found := rt.catalog.Lookup(id)
		if !found || !slices.Contains(selected, id) {
			return nil, fmt.Errorf("Scribe policy arguments require a selected catalog module")
		}
		validated, err := module.ValidatePolicyArgs(args)
		if err != nil {
			return nil, err
		}
		if len(validated) == 0 {
			return nil, fmt.Errorf("Scribe policy arguments for module %q must contain settings", id)
		}
		// Keep the digest and eventual SDK values independent of the template.
		canonical := make(map[string]json.RawMessage, len(validated))
		for key, value := range validated {
			canonical[key], err = json.Marshal(value)
			if err != nil {
				return nil, fmt.Errorf("encode Scribe policy argument %q for module %q: %w", key, id, err)
			}
		}
		admitted[id] = canonical
	}
	return admitted, nil
}

func logModuleSelection(scanID string, plan admittedScanPlan) {
	level := slog.LevelInfo
	if len(plan.droppedNSE) > 0 || len(plan.droppedScribe) > 0 {
		level = slog.LevelWarn
	}
	slog.Log(context.Background(), level, "Scan module selection resolved",
		"scan_id", scanID,
		"template_id", plan.currentScanOptions.TemplateID,
		"nse_scripts", len(plan.scriptSelection),
		"scribe_modules", plan.scribeSelection,
		"default_modules", plan.includeDefaultModules,
		"dropped_nse", plan.droppedNSE,
		"dropped_scribe", plan.droppedScribe)
}

func (sm *ScanManager) hostScribeSelection() []string {
	if sm.observations != nil {
		return sm.observations.hostIDs
	}
	return sm.scribeSelection
}

func (sm *ScanManager) selectedHostInputs(inputs []string) []string {
	if sm.scribe != nil && sm.scribe.catalog != nil {
		for _, id := range sm.hostScribeSelection() {
			if m, ok := sm.scribe.catalog.Lookup(id); ok && m.TargetScope == "host" {
				inputs = append(inputs, m.HostInput)
			}
		}
	}
	return inputs
}

// runScribePhase runs the selected Scribe modules for one host after nmap
// and records their findings under the "scribe" source. Nothing here can fail
// or cancel the scan: errors are logged and the phase is skipped.
func (sm *ScanManager) runScribePhase(ctx context.Context, ip string, nmapHost sirius.Host, details []nmap.PortDetail, enumerated []int, reports *inventoryReportTally) {
	if sm.scribe == nil || sm.scribe.runner == nil {
		return
	}
	// The selection was resolved once at admission (defaults included).
	ids := sm.hostScribeSelection()
	if len(ids) == 0 || ctx.Err() != nil {
		return
	}
	selection := scribe.Selection{IDs: ids, PolicyArgs: sm.scribePolicyArgs}
	var hostInputs map[string]any
	scheduled := scanObservationAddr(ip)
	if scheduled.IsValid() && scanObservationAddr(nmapHost.IP) == scheduled {
		hostInputs = nmap.MeasuredHostInputs(ctx)
	} else {
		// Resolver and enumeration facts belong to the scheduled address.
		// A missing or different XML host cannot supply its service facts.
		nmapHost = sirius.Host{}
		details = nil
	}
	facts := scribeHostFacts(ip, nmapHost, details, enumerated)
	facts.HostInputs = hostInputs
	if len(sm.targetDNSOtherAddresses) > 0 {
		if count, ok := sm.targetDNSOtherAddresses[scheduled.String()]; ok {
			// Nmap's host inputs may be shared with other consumers.
			inputs := make(map[string]any, len(facts.HostInputs)+1)
			maps.Copy(inputs, facts.HostInputs)
			inputs["dns_resolution"] = map[string]any{"other_address_count": count}
			facts.HostInputs = inputs
		}
	}
	// Prefer the operator's DNS target name over Nmap reverse PTR so SNI and Host stay accurate.
	if hostname := sm.targetHostnames[ip]; hostname != "" {
		facts.Hostname = hostname
		// Only the prepared scan hostname is eligible. The subject binding
		// is exact, so an empty binding applies only to global scans.
		if sm.scribe.crtshSnapshot != nil && sm.subjectID == sm.scribe.crtshSubject &&
			slices.Contains(sm.selectedHostInputs(nil), "crtsh_snapshot") {
			if count, ok := sm.scribe.crtshSnapshot.Lookup(hostname); ok {
				facts.CRTShSubdomainCount = &count
			}
		}
		if sm.scribe.rdapDomainSnapshot != nil && sm.subjectID == sm.scribe.rdapDomainSubject &&
			slices.Contains(sm.selectedHostInputs(nil), "rdap_domain") {
			facts.RDAPDomainDates = sm.scribe.rdapDomainSnapshot.Lookup(hostname)
		}
	}
	if scheduled.IsValid() && sm.scribe.soaTimerSnapshot != nil && sm.subjectID == sm.scribe.soaTimerSubject &&
		slices.Contains(sm.selectedHostInputs(nil), "soa_timers") {
		facts.SOATimers = sm.scribe.soaTimerSnapshot.Lookup(scheduled)
	}
	start := time.Now()
	records, summary, err := sm.scribe.runner.RunForHost(ctx, facts, selection)
	duration := time.Since(start)
	if err != nil {
		slog.Warn("Scribe phase did not run", "scan_id", sm.currentScanID, "ip", ip, "error", err)
		return
	}
	defer func() {
		slog.Info("Scribe phase complete", "scan_id", sm.currentScanID, "ip", ip,
			"modules", summary.Modules, "targets", summary.Targets, "tasks", summary.Tasks,
			"completed", summary.Completed, "skipped", summary.Skipped, "errors", summary.Failed,
			"cancelled", summary.Cancelled, "records", summary.Records,
			"missing_modules", summary.Missing, "unsupported_modules", summary.Unsupported,
			"duration", duration.Round(time.Millisecond).String())
	}()
	if summary.Tasks == 0 {
		return
	}
	metadata := map[string]interface{}{
		"modules": summary.Modules, "targets": summary.Targets, "tasks": summary.Tasks,
		"completed": summary.Completed, "skipped": summary.Skipped, "failed": summary.Failed,
		"cancelled": summary.Cancelled, "records": summary.Records, "missing_modules": summary.Missing,
		"unsupported_modules": summary.Unsupported, "failures": summary.Failures,
	}
	if len(summary.HostObservations) > 0 {
		metadata["host_observations"] = summary.HostObservations
	}
	if len(summary.EndpointObservations) > 0 {
		metadata["endpoint_observations"] = summary.EndpointObservations
	}
	if summary.EndpointObservationsTruncated {
		metadata["endpoint_observations_truncated"] = true
	}
	sm.logger.LogToolExecution(sm.currentScanID, ip, scribe.SourceName, duration, summary.Failed == 0, metadata)
	if len(records) == 0 || ctx.Err() != nil {
		return
	}
	logged := make([]map[string]interface{}, len(records))
	for i, vuln := range records {
		logged[i] = map[string]interface{}{"id": vuln.VID, "title": vuln.Title, "risk_score": vuln.RiskScore, "description": vuln.Description}
	}
	sm.logger.LogVulnerabilityScan(sm.currentScanID, ip, logged, scribe.SourceName)
	// Ports and services stay attributed to nmap/naabu; this source only
	// carries the module records.
	host := sirius.Host{IP: ip, Vulnerabilities: records}
	if nmapHost.IP != "" {
		host.IP = nmapHost.IP
	}
	if err := sm.recordVulnerabilityResults(ip, host, scribe.SourceName, reports); err != nil {
		slog.Warn("Failed to record Scribe results", "ip", ip, "error", err)
	}
}

// scribeHostFacts builds engine facts from nmap's -sV ports. Without any open
// TCP port from nmap it falls back to enumeration's open ports with no
// service identity, so module rules can use their port fallback.
func scribeHostFacts(ip string, nmapHost sirius.Host, details []nmap.PortDetail, enumerated []int) scribe.HostFacts {
	facts := scribe.HostFacts{IP: ip, Hostname: strings.TrimSpace(nmapHost.Hostname)}
	if nmapHost.IP != "" {
		facts.IP = nmapHost.IP
	}
	type portKey struct {
		protocol string
		number   int
	}
	byPort := make(map[portKey]nmap.PortDetail, len(details))
	for _, detail := range details {
		byPort[portKey{detail.Protocol, detail.Port}] = detail
	}
	for _, port := range nmapHost.Ports {
		protocol := strings.ToLower(strings.TrimSpace(port.Protocol))
		if (protocol != "tcp" && protocol != "udp") || !strings.EqualFold(strings.TrimSpace(port.State), "open") {
			continue
		}
		detail := byPort[portKey{protocol, port.Number}]
		facts.Ports = append(facts.Ports, scribe.PortFact{
			Port: port.Number, Protocol: protocol, State: "open",
			Service: port.ServiceName, Product: port.ServiceProduct, Version: port.ServiceVersion,
			TLS: detail.TLS(port.ServiceName), CPE: detail.CPEs,
		})
	}
	if len(facts.Ports) > 0 {
		return facts
	}
	for i, port := range enumerated {
		if i >= maxScribeFallbackPorts {
			break
		}
		facts.Ports = append(facts.Ports, scribe.PortFact{
			Port: port, Protocol: "tcp", State: "open", TLS: isLikelyTLSPort(port),
		})
	}
	return facts
}

func isLikelyTLSPort(port int) bool {
	switch port {
	case 443, 4443, 5986, 8443, 8531, 9443:
		return true
	default:
		return false
	}
}
