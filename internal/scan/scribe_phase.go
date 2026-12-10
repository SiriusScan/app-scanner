package scan

import (
	"context"
	"log/slog"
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
	catalog *scribe.Catalog
	runner  *scribe.Runner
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
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		slog.Error("Scribe runtime unavailable; Scribe modules will not run", "error", err)
		return &scribeRuntime{catalog: catalog}
	}
	return &scribeRuntime{catalog: catalog, runner: runner}
}

// RefreshScribeModules reloads the Scribe module catalog if the module repo
// changed and republishes it to ValKey. It matches the module sync hook
// signature func(context.Context).
func (sm *ScanManager) RefreshScribeModules(ctx context.Context) {
	if sm.scribe == nil || sm.scribe.catalog == nil {
		return
	}
	if err := sm.scribe.catalog.Refresh(ctx); err != nil {
		slog.Warn("Scribe catalog refresh failed", "error", err)
	}
}

func (sm *ScanManager) scribeModuleSelection() scribe.Selection {
	return scribe.Selection{IDs: append([]string(nil), sm.scribeSelection...), IncludeDefaults: sm.includeDefaultModules}
}

// runScribePhase runs the selected Scribe modules for one host after nmap
// and records their findings under the "scribe" source. Nothing here can fail
// or cancel the scan: errors are logged and the phase is skipped.
func (sm *ScanManager) runScribePhase(ctx context.Context, ip string, nmapHost sirius.Host, details []nmap.PortDetail, enumerated []int, reports *inventoryReportTally) {
	if sm.scribe == nil || sm.scribe.runner == nil {
		return
	}
	selection := sm.scribeModuleSelection()
	if len(selection.IDs) == 0 && !selection.IncludeDefaults {
		return
	}
	if ctx.Err() != nil {
		return
	}
	facts := scribeHostFacts(ip, nmapHost, details, enumerated)
	start := time.Now()
	records, summary, err := sm.scribe.runner.RunForHost(ctx, facts, selection)
	duration := time.Since(start)
	if err != nil {
		slog.Warn("Scribe phase did not run", "ip", ip, "error", err)
		return
	}
	if summary.Tasks == 0 {
		slog.Debug("Scribe phase had nothing to run", "ip", ip, "modules", summary.Modules, "targets", summary.Targets)
		return
	}
	sm.logger.LogToolExecution(sm.currentScanID, ip, scribe.SourceName, duration, summary.Failed == 0, map[string]interface{}{
		"modules": summary.Modules, "targets": summary.Targets, "tasks": summary.Tasks,
		"completed": summary.Completed, "skipped": summary.Skipped, "failed": summary.Failed,
		"cancelled": summary.Cancelled, "records": summary.Records, "missing_modules": summary.Missing,
		"failures": summary.Failures,
	})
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
	facts := scribe.HostFacts{IP: ip}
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
		if protocol != "tcp" || !strings.EqualFold(strings.TrimSpace(port.State), "open") {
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
		facts.Ports = append(facts.Ports, scribe.PortFact{Port: port, Protocol: "tcp", State: "open"})
	}
	return facts
}
