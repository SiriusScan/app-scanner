// nmap/nmap.go
package nmap

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/SiriusScan/app-scanner/internal/nse"
	"github.com/SiriusScan/go-api/sirius"
	"github.com/lair-framework/go-nmap"
)

// ScanConfig holds configuration for the Nmap scan
type ScanConfig struct {
	Target            string          // Target to scan
	Protocols         []string        // Protocols to select scripts for (deprecated, use ScriptList)
	ScriptList        []string        // Explicit list of scripts to run (overrides Protocols)
	PortRange         string          // Explicit port range (e.g., "1-1000", "80,443,3389")
	SkipHostDiscovery bool            // When true, use -Pn flag (skip host discovery, assume online)
	Ctx               context.Context // Context for cancellation support

	// ServiceDetectionOnly runs -sV without --script. ScriptList and
	// Protocols are ignored, so an empty selection never means "all scripts".
	ServiceDetectionOnly bool
}

// Scan is a function variable that can be overridden for testing.
var Scan = scanImpl

// scanImpl is the default implementation of the Nmap scan.
func scanImpl(target string) (sirius.Host, error) {
	return ScanWithConfig(ScanConfig{Target: target})
}

// ScanWithConfig performs an Nmap scan with the provided configuration
func ScanWithConfig(config ScanConfig) (sirius.Host, error) {
	// Initialize an empty sirius.Host object
	host := sirius.Host{}

	// Ensure context is set (use background if not provided for backward compatibility)
	if config.Ctx == nil {
		config.Ctx = context.Background()
	}

	// Check for cancellation before starting
	if config.Ctx.Err() != nil {
		return host, fmt.Errorf("scan cancelled before starting")
	}

	// Execute Nmap and capture stdout
	output, err := executeNmapWithConfig(config)
	if err != nil {
		return host, err
	}

	// Check for cancellation after scan completes
	if config.Ctx.Err() != nil {
		return host, fmt.Errorf("scan cancelled")
	}

	// Process the XML data
	return ParseScanOutput(config.Ctx, string(output))
}

// ParseScanOutput converts nmap XML output into a host and delivers the
// per-port details to the PortDetailSink carried by ctx, if any.
func ParseScanOutput(ctx context.Context, output string) (sirius.Host, error) {
	host, details, err := parseNmapOutput(output)
	if err != nil {
		return host, err
	}
	deliverPortDetails(ctx, details)
	return host, nil
}

func executeNmapWithConfig(config ScanConfig) (string, error) {
	var scriptFlag string
	var protocols []string

	// Use explicit script list if provided, otherwise use protocol-based selection
	switch {
	case config.ServiceDetectionOnly:
		slog.Debug("service detection only; no NSE scripts")
	case len(config.ScriptList) > 0:
		// Direct script list provided (from template)
		if len(config.ScriptList) == 1 && config.ScriptList[0] == "*" {
			// Special case: wildcard means all scripts
			// Get script selector to build full script list
			repoManager := nse.NewRepoManager(nse.NSEBasePath, nse.NSERepoURL)
			manifest, err := repoManager.GetManifest()
			if err != nil {
				return "", fmt.Errorf("failed to get NSE manifest: %w", err)
			}
			scriptSelector := nse.NewScriptSelector(manifest)
			var err2 error
			scriptFlag, err2 = scriptSelector.BuildNmapScriptFlag("*")
			if err2 != nil {
				return "", fmt.Errorf("failed to build script flag: %w", err2)
			}
			protocols = []string{"*"}
		} else {
			// Use provided script list directly. Scribe modules run in their
			// own runtime and must never reach nmap.
			scriptFlag = strings.Join(nmapScriptRules(config.ScriptList), ",")
			slog.Debug("using template script list", "script_count", len(config.ScriptList))
			// Infer protocols from script list for port selection
			protocols = inferProtocolsFromScripts(config.ScriptList)
		}
	default:
		// Legacy protocol-based selection
		repoManager := nse.NewRepoManager(nse.NSEBasePath, nse.NSERepoURL)
		manifest, err := repoManager.GetManifest()
		if err != nil {
			return "", fmt.Errorf("failed to get NSE manifest: %w", err)
		}

		scriptSelector := nse.NewScriptSelector(manifest)

		// Use protocols as-is - no protocol-specific logic
		protocols = append([]string{}, config.Protocols...)

		var err2 error
		scriptFlag, err2 = scriptSelector.BuildNmapScriptFlag(protocols...)
		if err2 != nil {
			return "", fmt.Errorf("failed to build script flag: %w", err2)
		}
	}

	// Potential script args file locations
	argsFilePaths := []string{
		filepath.Join(nse.NSEBasePath, "scripts", "args.txt"), // Docker NSE path
		"/app-scanner/modules/nmap/args/args.txt",             // Docker app-scanner path (production)
		"/app-scanner-src/modules/nmap/args/args.txt",         // Docker app-scanner-src path (development)
		"modules/nmap/args/args.txt",                          // Local path (relative to working directory)
	}

	// Find the first args file that exists
	var argsFilePath string
	for _, path := range argsFilePaths {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			// Nmap resolves relative script paths against its data directory,
			// not necessarily the scanner's working directory.
			argsFilePath, err = filepath.Abs(path)
			if err != nil {
				return "", fmt.Errorf("resolve script arguments path: %w", err)
			}
			break
		}
	}

	// Build Nmap command with dynamic script selection
	args := []string{
		"-T4", // Timing template (higher is faster)
		"-sV", // Version detection
	}

	// Port specification MUST be provided (from discovered ports or template)
	if config.PortRange == "" {
		return "", fmt.Errorf("no port range specified - vulnerability scanning requires explicit ports from enumeration phase or template")
	}

	// Only skip host discovery (-Pn) when explicitly requested OR when ports are from enumeration
	// This allows Nmap to be faster when we already know the host is up and which ports are open
	if config.SkipHostDiscovery || config.PortRange != "" {
		args = append(args, "-Pn") // Skip host discovery - we know host is up from enumeration
	}

	slog.Debug("using port range", "port_range", config.PortRange)
	args = append(args, "-p", config.PortRange)

	// Add script flag (Nmap will use sirius-nse scripts via symlink)
	args = append(args, scriptArgs(scriptFlag, argsFilePath)...)

	// Add target and output format
	args = append(args, config.Target, "-oX", "-", "-v")

	// Log the full Nmap command for debugging
	slog.Debug("executing nmap command", "args", strings.Join(args, " "))

	// Log context state before starting Nmap
	if config.Ctx == nil {
		slog.Warn("nmap starting with nil context - cancellation will not work")
	} else if config.Ctx == context.Background() {
		slog.Warn("nmap starting with context.Background() - cancellation will not work")
	} else {
		slog.Debug("nmap starting with cancellable context")
	}

	// Use CommandContext for cancellation support
	cmd := exec.CommandContext(config.Ctx, "nmap", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	slog.Info("running nmap scan (this may take several minutes)")
	if err := cmd.Run(); err != nil {
		// Check if context was cancelled
		if config.Ctx.Err() != nil {
			slog.Info("nmap scan cancelled")
			return "", fmt.Errorf("scan cancelled: %w", config.Ctx.Err())
		}

		stderrStr := stderr.String()

		// A different script set is not equivalent to the requested profile.
		// Surface execution errors rather than silently reporting a fallback as success.
		return "", fmt.Errorf("error executing Nmap: %w\nStderr: %s", err, stderrStr)
	}

	slog.Info("nmap scan completed successfully")
	return stdout.String(), nil
}

// scriptArgs returns the NSE arguments for nmap. An empty rule list adds no
// --script flag at all (service detection only); it never means every script.
func scriptArgs(scriptFlag, argsFilePath string) []string {
	if strings.TrimSpace(scriptFlag) == "" {
		return nil
	}
	args := []string{"--script", scriptFlag}
	if argsFilePath != "" {
		args = append(args, "--script-args-file", argsFilePath)
	}
	return args
}

// nmapScriptName is the only form an explicit --script entry may take: one
// bare script name. Admission already verified each name against the
// scripts directory; this is the last guard before nmap's argument list.
var nmapScriptName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)

// nmapScriptRules keeps the bare script names of an explicit list. Blank,
// scribe: and sirius: entries, categories expressed as lists or boolean
// expressions, options and paths are dropped, so no entry can become more
// than one nmap rule.
func nmapScriptRules(list []string) []string {
	rules := make([]string, 0, len(list))
	for _, entry := range list {
		entry = strings.TrimSuffix(strings.TrimSpace(entry), ".nse")
		if entry == "" {
			continue
		}
		if !nmapScriptName.MatchString(entry) || strings.Contains(entry, "..") {
			slog.Warn("dropping NSE entry that is not a single script name", "entry", entry)
			continue
		}
		rules = append(rules, entry)
	}
	return rules
}

// executeFallbackScan runs a basic Nmap scan with only safe, essential scripts
// This is used when the full script scan fails due to script errors
func executeFallbackScan(config ScanConfig) (string, error) {
	slog.Info("running fallback scan with minimal safe scripts")

	// Port range is required - use the same ports from the original scan config
	if config.PortRange == "" {
		return "", fmt.Errorf("fallback scan failed: no port range specified - cannot run without explicit ports")
	}

	// Build minimal safe command - just version detection and basic info
	args := []string{
		"-T4",                  // Timing template
		"-sV",                  // Version detection
		"-Pn",                  // Treat all hosts as online (fallback assumes we know host is up)
		"-p", config.PortRange, // Use the same ports from original config
	}

	// Only use the most reliable default scripts (use names, not paths)
	safeScripts := []string{
		"banner",
		"http-title",
		"ssl-cert",
	}

	// Add safe scripts (will use sirius-nse via symlink)
	args = append(args, "--script", strings.Join(safeScripts, ","))

	// Add target and output format
	args = append(args, config.Target, "-oX", "-", "-v")

	// Use CommandContext for cancellation support (use background if no context provided)
	ctx := config.Ctx
	if ctx == nil {
		ctx = context.Background()
	}

	cmd := exec.CommandContext(ctx, "nmap", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		// Check if context was cancelled
		if ctx.Err() != nil {
			return "", fmt.Errorf("fallback scan cancelled: %w", ctx.Err())
		}
		// If even the fallback scan fails, return a basic error
		return "", fmt.Errorf("fallback scan also failed: %w\nStderr: %s", err, stderr.String())
	}

	slog.Info("fallback scan completed successfully")
	return stdout.String(), nil
}

// ScriptResult represents the parsed output of an NSE script
type ScriptResult struct {
	ID       string            `json:"id"`       // Script ID
	Output   string            `json:"output"`   // Raw script output
	Elements map[string]string `json:"elements"` // Structured elements from script
}

func processNmapOutput(output string) (sirius.Host, error) {
	host, _, err := parseNmapOutput(output)
	return host, err
}

// parseNmapOutput converts nmap XML into a host plus the per-port details
// (TLS tunnel, CPEs) that sirius.Port cannot carry.
func parseNmapOutput(output string) (sirius.Host, []PortDetail, error) {
	host := sirius.Host{}

	var nmapRun nmap.NmapRun
	if err := xml.Unmarshal([]byte(output), &nmapRun); err != nil {
		return host, nil, fmt.Errorf("error unmarshalling XML: %w", err)
	}

	if len(nmapRun.Hosts) == 0 {
		return host, nil, fmt.Errorf("No hosts found in Nmap XML data")
	}

	nmapHost := nmapRun.Hosts[0]

	// Process basic host information
	if len(nmapHost.Addresses) > 0 {
		var ip string
		for _, address := range nmapHost.Addresses {
			if address.AddrType == "ipv4" || address.AddrType == "ipv6" {
				ip = address.Addr
				break
			}
		}
		host.IP = ip
	}

	if len(nmapHost.Os.OsMatches) > 0 && len(nmapHost.Os.OsMatches[0].OsClasses) > 0 {
		host.OS = nmapHost.Os.OsMatches[0].Name
		host.OSVersion = nmapHost.Os.OsMatches[0].OsClasses[0].OsGen
	}

	if len(nmapHost.Hostnames) > 0 {
		host.Hostname = nmapHost.Hostnames[0].Name
	}

	// Process ports and services
	var ports []sirius.Port
	var services []sirius.Service
	details := make([]PortDetail, 0, len(nmapHost.Ports))
	for _, port := range nmapHost.Ports {
		details = append(details, portDetailFor(port))
		serviceName := strings.TrimSpace(port.Service.Name)
		serviceProduct := strings.TrimSpace(port.Service.Product)
		serviceVersion := strings.TrimSpace(port.Service.Version)
		serviceExtraInfo := strings.TrimSpace(port.Service.ExtraInfo)

		p := sirius.Port{
			Number:           port.PortId,
			Protocol:         port.Protocol,
			State:            port.State.State,
			ServiceName:      serviceName,
			ServiceProduct:   serviceProduct,
			ServiceVersion:   serviceVersion,
			ServiceExtraInfo: serviceExtraInfo,
		}
		ports = append(ports, p)

		// Extract service information
		if serviceName != "" || serviceProduct != "" {
			prod := serviceProduct
			if prod == "" {
				prod = serviceName
			}
			service := sirius.Service{
				Port:    port.PortId,
				Product: prod,
				Version: serviceVersion,
			}
			services = append(services, service)
		}

		// Process script outputs for the port
		portServiceInfo := formatNmapServiceInfo(port.Service)
		for _, script := range port.Scripts {
			result := parseScriptOutput(script)

			// Handle vulnerability information from scripts
			if vulns := extractVulnerabilities(result); len(vulns) > 0 {
				attachPortServiceMetadata(vulns, port.PortId, port.Protocol, port.Service.Name, portServiceInfo)
				host.Vulnerabilities = append(host.Vulnerabilities, vulns...)
			}
		}
	}
	host.Ports = ports
	host.Services = services

	// Process host-level script outputs
	for _, script := range nmapHost.HostScripts {
		result := parseScriptOutput(script)

		// Handle vulnerability information from host scripts
		if vulns := extractVulnerabilities(result); len(vulns) > 0 {
			host.Vulnerabilities = append(host.Vulnerabilities, vulns...)
		}
	}

	// Deduplicate vulnerabilities
	host.Vulnerabilities = deduplicateVulnerabilities(host.Vulnerabilities)

	return host, details, nil
}

// parseScriptOutput processes the output of an NSE script and returns a structured result
func parseScriptOutput(script nmap.Script) ScriptResult {
	result := ScriptResult{
		ID:       script.Id,
		Output:   script.Output,
		Elements: make(map[string]string),
	}

	// Parse structured elements from the output
	// NSE scripts often output key-value pairs in the format "key: value"
	lines := strings.Split(script.Output, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if parts := strings.SplitN(line, ":", 2); len(parts) == 2 {
			key := strings.TrimSpace(parts[0])
			value := strings.TrimSpace(parts[1])
			result.Elements[key] = value
		}
	}

	return result
}

// extractVulnerabilities processes script output to find vulnerabilities
func extractVulnerabilities(result ScriptResult) []sirius.Vulnerability {
	var vulns []sirius.Vulnerability

	// Log the script result for debugging
	slog.Debug("processing script result", "script_id", result.ID)

	// Check if this is an SMB vulnerability script
	if strings.HasPrefix(result.ID, "smb-vuln") {
		// For SMB vulnerability scripts, specially handle the output
		verdict := classifyVerdict(result.Output)
		if verdict == verdictVulnerable || verdict == verdictLikely {
			// A hedged verdict ("LIKELY VULNERABLE") is reported as potential.
			prefix, score, confidence := "Confirmed", 7.5, 0.90
			if verdict == verdictLikely {
				prefix, score, confidence = "Potential", 5.0, 0.65
			}
			// Extract CVEs from the output
			cves := extractCVEsFromText(result.Output)
			if len(cves) > 0 {
				for _, cve := range cves {
					ev := evidenceFor(result.Output, cve)
					vuln := sirius.Vulnerability{
						VID:         cve,
						Title:       cve,
						Description: fmt.Sprintf("%s SMB vulnerability (%s) detected by nmap script %s", prefix, cve, result.ID),
						CVEID:       cve,
						CVSSScore:   score,
						RiskScore:   score,
						Severity:    severityForScore(score),
						Confidence:  confidence,
						Metadata:    buildFindingMetadata(ev, "", result.ID, extractURLsFromLine(ev)),
					}
					vulns = append(vulns, vuln)
				}
			} else {
				// If no CVEs found but still vulnerable, create a generic entry
				ev := boundedEvidence(result.Output)
				vuln := sirius.Vulnerability{
					VID:         fmt.Sprintf("%s-vulnerability", result.ID),
					Title:       fmt.Sprintf("SMB Vulnerability: %s", result.ID),
					Description: fmt.Sprintf("%s SMB vulnerability detected by nmap script %s", prefix, result.ID),
					CVSSScore:   score,
					RiskScore:   score,
					Severity:    severityForScore(score),
					Confidence:  confidence,
					Metadata:    buildFindingMetadata(ev, "", result.ID, extractURLsFromLine(ev)),
				}
				vulns = append(vulns, vuln)
			}
		}
	} else if result.ID == "vulners" {
		// Process vulners script output
		vulns = append(vulns, extractVulnersVulnerabilities(result)...)
	} else {
		// For all other scripts
		// Look for CVE patterns in script output
		cves := extractCVEsFromText(result.Output)
		verdict := classifyVerdict(result.Output)
		if verdict == verdictNotVulnerable {
			// The script tested the CVE and reported the host not vulnerable.
			cves = nil
		}
		if len(cves) > 0 {
			confirmed := verdict == verdictVulnerable
			score := 5.0
			confidence := 0.65
			prefix := "Potential vulnerability"
			if confirmed {
				score = 7.5
				confidence = 0.90
				prefix = "Confirmed vulnerability"
			}
			for _, cve := range cves {
				ev := evidenceFor(result.Output, cve)
				vuln := sirius.Vulnerability{
					VID:         cve,
					Title:       cve,
					Description: fmt.Sprintf("%s (%s) detected by nmap script %s", prefix, cve, result.ID),
					CVEID:       cve,
					CVSSScore:   score,
					RiskScore:   score,
					Severity:    severityForScore(score),
					Confidence:  confidence,
					Metadata:    buildFindingMetadata(ev, "", result.ID, extractURLsFromLine(ev)),
				}

				vulns = append(vulns, vuln)
			}
		}
	}

	slog.Debug("found vulnerabilities from script", "vuln_count", len(vulns), "script_id", result.ID)
	return vulns
}

// scriptVerdict is what an NSE script's output asserts about vulnerability.
type scriptVerdict int

const (
	verdictNone          scriptVerdict = iota // no vulnerability verdict
	verdictNotVulnerable                      // only negated verdicts ("State: NOT VULNERABLE")
	verdictLikely                             // a hedged verdict ("State: LIKELY VULNERABLE")
	verdictVulnerable                         // an asserted verdict ("State: VULNERABLE", "VULNERABLE (Exploitable)")
)

var vulnerableWord = regexp.MustCompile(`(?i)\bvulnerable\b`)

// negatedVerdict matches the words that turn a following "vulnerable" into a
// negative: "not", "isn't", "likely not", "not likely".
var negatedVerdict = regexp.MustCompile(`(?i)(\bnot|n't|\bnot\s+likely|\bnever)\s*$`)
var structuredVerdictLine = regexp.MustCompile(`^[\s|_]*(State:\s*)?(NOT |LIKELY )?VULNERABLE\b`)
var hedgedVerdict = regexp.MustCompile(`(?i)\b(likely|possibly|potentially|may\s+be|might\s+be)\s*$`)

// classifyVerdict reads every occurrence of "vulnerable" in NSE output. Any
// unnegated, unhedged assertion makes the output vulnerable; otherwise a
// hedged one makes it likely; otherwise only negations mean not vulnerable.
// This covers nmap's vulns library ("State: VULNERABLE", "LIKELY VULNERABLE",
// "NOT VULNERABLE", "VULNERABLE (Exploitable)") and free-text scripts.
func classifyVerdict(output string) scriptVerdict {
	lines := strings.Split(output, "\n")
	// The vulns library prints a structured state; prose such as a
	// description ("a vulnerable version of ...") must not override it.
	var structured []string
	for _, line := range lines {
		if structuredVerdictLine.MatchString(line) {
			structured = append(structured, line)
		}
	}
	if len(structured) > 0 {
		lines = structured
	}
	verdict := verdictNone
	for _, line := range lines {
		for _, loc := range vulnerableWord.FindAllStringIndex(line, -1) {
			before := line[:loc[0]]
			switch {
			case negatedVerdict.MatchString(before):
				if verdict == verdictNone {
					verdict = verdictNotVulnerable
				}
			case hedgedVerdict.MatchString(before):
				if verdict < verdictLikely {
					verdict = verdictLikely
				}
			default:
				return verdictVulnerable
			}
		}
	}
	return verdict
}

// maxEvidenceLen bounds the scanner evidence stored per finding. Findings
// carry the evidence for that one CVE, never the whole script output:
// copying full output into every finding made host reports grow with the
// square of the finding count.
const maxEvidenceLen = 512

func boundedEvidence(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > maxEvidenceLen {
		return s[:maxEvidenceLen]
	}
	return s
}

// evidenceFor returns the output line mentioning cve, or a bounded excerpt
// of the whole output when no single line carries it.
func evidenceFor(output, cve string) string {
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, cve) {
			return boundedEvidence(line)
		}
	}
	return boundedEvidence(output)
}

// vulnersScore parses the CVSS score vulners prints after the CVE ID, e.g.
// "CVE-2021-41773  7.5  https://vulners.com/cve/CVE-2021-41773".
func vulnersScore(line, cve string) float64 {
	fields := strings.Fields(line)
	for i, field := range fields {
		if field != cve || i+1 >= len(fields) {
			continue
		}
		if score, err := strconv.ParseFloat(fields[i+1], 64); err == nil && score >= 0 && score <= 10 {
			return score
		}
	}
	return 0
}

func severityForScore(score float64) string {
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

func formatNmapServiceInfo(svc nmap.Service) string {
	name := strings.TrimSpace(svc.Name)
	product := strings.TrimSpace(svc.Product)
	version := strings.TrimSpace(svc.Version)
	detail := strings.TrimSpace(strings.Join([]string{product, version}, " "))
	switch {
	case name != "" && detail != "":
		return fmt.Sprintf("%s (%s)", name, detail)
	case detail != "":
		return detail
	default:
		return name
	}
}

func attachPortServiceMetadata(vulns []sirius.Vulnerability, port int, protocol, serviceName, serviceInfo string) {
	protocol = strings.TrimSpace(strings.ToLower(protocol))
	serviceName = strings.TrimSpace(serviceName)
	serviceInfo = strings.TrimSpace(serviceInfo)
	for i := range vulns {
		if vulns[i].Metadata == nil {
			vulns[i].Metadata = map[string]interface{}{}
		}
		if port > 0 && port <= 65535 {
			vulns[i].Metadata["port"] = port
		}
		if protocol != "" {
			vulns[i].Metadata["protocol"] = protocol
		}
		if serviceName != "" {
			vulns[i].Metadata["service"] = serviceName
		}
		resolvedInfo := serviceInfo
		if cpe, ok := vulns[i].Metadata["cpe"].(string); ok {
			if cpeLabel := formatCPELabel(cpe); cpeLabel != "" {
				if resolvedInfo == "" {
					resolvedInfo = cpeLabel
				} else if resolvedInfo == serviceName {
					resolvedInfo = fmt.Sprintf("%s (%s)", serviceName, cpeLabel)
				}
			}
		}
		if resolvedInfo != "" {
			vulns[i].Metadata["service_info"] = resolvedInfo
		}
	}
}

func formatCPELabel(cpe string) string {
	trimmed := strings.TrimSpace(strings.TrimSuffix(cpe, ":"))
	if trimmed == "" {
		return ""
	}
	rest := strings.TrimPrefix(trimmed, "cpe:/")
	if rest != trimmed {
		parts := strings.Split(rest, ":")
		// cpe:/a:vendor:product:version -> vendor product version
		if len(parts) >= 3 {
			labelParts := make([]string, 0, 3)
			for _, p := range parts[1:] {
				p = strings.ReplaceAll(strings.TrimSpace(p), "_", " ")
				if p != "" && p != "*" && p != "-" {
					labelParts = append(labelParts, p)
				}
			}
			if len(labelParts) > 0 {
				return strings.Join(labelParts, " ")
			}
		}
	}
	return trimmed
}

func extractURLsFromLine(line string) []string {
	var refs []string
	seen := make(map[string]bool)
	for _, field := range strings.Fields(line) {
		trimmed := strings.TrimRight(field, ".,;)")
		if (strings.HasPrefix(trimmed, "https://") || strings.HasPrefix(trimmed, "http://")) && !seen[trimmed] {
			seen[trimmed] = true
			refs = append(refs, trimmed)
		}
	}
	return refs
}

func buildFindingMetadata(evidence, cpe, scriptID string, refs []string) map[string]interface{} {
	meta := map[string]interface{}{}
	if evidence != "" {
		meta["evidence"] = evidence
	}
	if cpe != "" {
		meta["cpe"] = cpe
	}
	if scriptID != "" {
		meta["script"] = scriptID
	}
	if len(refs) > 0 {
		meta["references"] = refs
	}
	if len(meta) == 0 {
		return nil
	}
	return meta
}

// extractVulnersVulnerabilities processes vulners script output specifically.
// Each finding keeps a concise human-readable description, its own bounded
// evidence line and reference URLs in metadata, accurate version-match
// confidence, and the CVSS score vulners reported (unknown scores stay 0
// rather than being fabricated).
func extractVulnersVulnerabilities(result ScriptResult) []sirius.Vulnerability {
	var vulns []sirius.Vulnerability
	seen := make(map[string]bool)
	cpe := ""
	for _, line := range strings.Split(result.Output, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "cpe:") {
			cpe = strings.TrimSuffix(trimmed, ":")
			continue
		}
		for _, cve := range extractCVEsFromText(line) {
			if seen[cve] {
				continue
			}
			seen[cve] = true
			evidence := boundedEvidence(trimmed)
			if cpe != "" && !strings.Contains(evidence, cpe) {
				evidence = boundedEvidence(cpe + " " + evidence)
			}
			score := vulnersScore(line, cve)
			refs := extractURLsFromLine(trimmed)
			desc := fmt.Sprintf("Potential vulnerability %s matched by nmap vulners", cve)
			if label := formatCPELabel(cpe); label != "" {
				desc = fmt.Sprintf("Vulnerable version detected for %s (%s) via nmap vulners", label, cve)
			}
			vulns = append(vulns, sirius.Vulnerability{
				VID:         cve,
				Title:       cve,
				Description: desc,
				CVEID:       cve,
				CVSSScore:   score,
				RiskScore:   score,
				Severity:    severityForScore(score),
				Confidence:  0.75,
				Metadata:    buildFindingMetadata(evidence, cpe, "vulners", refs),
			})
		}
	}
	// CVEs mentioned outside a scannable line (e.g. wrapped output) still
	// become findings with bounded evidence.
	for _, cve := range extractCVEsFromText(result.Output) {
		if seen[cve] {
			continue
		}
		seen[cve] = true
		ev := evidenceFor(result.Output, cve)
		vulns = append(vulns, sirius.Vulnerability{
			VID:         cve,
			Title:       cve,
			Description: fmt.Sprintf("Potential vulnerability %s matched by nmap vulners", cve),
			CVEID:       cve,
			Severity:    severityForScore(0),
			Confidence:  0.75,
			Metadata:    buildFindingMetadata(ev, "", "vulners", extractURLsFromLine(ev)),
		})
	}
	return vulns
}

// extractCVEsFromText finds CVE IDs in text using regex
func extractCVEsFromText(text string) []string {
	// Match standard CVE format: CVE-YYYY-NNNNN
	standardPattern := regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

	// Match CVE IDs that might be prefixed with "CVE:" or similar
	prefixedPattern := regexp.MustCompile(`(?i)CVE[:=]\s*(CVE-\d{4}-\d{4,})`)

	// Find all matches
	matches := standardPattern.FindAllString(text, -1)

	// Find prefixed matches and extract the actual CVE ID
	prefixedMatches := prefixedPattern.FindAllStringSubmatch(text, -1)
	for _, match := range prefixedMatches {
		if len(match) >= 2 {
			matches = append(matches, match[1])
		}
	}

	// Deduplicate CVEs
	seen := make(map[string]bool)
	var unique []string
	for _, cve := range matches {
		// Normalize to uppercase
		cve = strings.ToUpper(cve)
		if !seen[cve] {
			seen[cve] = true
			unique = append(unique, cve)
		}
	}

	return unique
}

// deduplicateVulnerabilities removes duplicate vulnerabilities based on VID
func deduplicateVulnerabilities(vulns []sirius.Vulnerability) []sirius.Vulnerability {
	seen := make(map[string]bool)
	var unique []sirius.Vulnerability

	for _, vuln := range vulns {
		if !seen[vuln.VID] {
			seen[vuln.VID] = true
			unique = append(unique, vuln)
		}
	}

	return unique
}

// containsAny checks if any of the strings in the list contains the target substring
func containsAny(list []string, target string) bool {
	for _, item := range list {
		if strings.Contains(strings.ToLower(item), strings.ToLower(target)) {
			return true
		}
	}
	return false
}

// inferProtocolsFromScripts infers protocols from a list of script names
// This helps with port selection based on the scripts being run
func inferProtocolsFromScripts(scripts []string) []string {
	protocolSet := make(map[string]bool)

	for _, script := range scripts {
		scriptLower := strings.ToLower(script)

		// Check for common protocol indicators in script names
		if strings.Contains(scriptLower, "smb") {
			protocolSet["smb"] = true
		}
		if strings.Contains(scriptLower, "http") {
			protocolSet["http"] = true
		}
		if strings.Contains(scriptLower, "ssh") {
			protocolSet["ssh"] = true
		}
		if strings.Contains(scriptLower, "ftp") {
			protocolSet["ftp"] = true
		}
		if strings.Contains(scriptLower, "rdp") || strings.Contains(scriptLower, "3389") {
			protocolSet["rdp"] = true
		}
	}

	// Convert set to slice
	protocols := make([]string, 0, len(protocolSet))
	for protocol := range protocolSet {
		protocols = append(protocols, protocol)
	}

	// If no specific protocols found, return empty (will use default port range)
	return protocols
}
