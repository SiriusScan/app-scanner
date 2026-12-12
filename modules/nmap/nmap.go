// nmap/nmap.go
package nmap

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/xml"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/SiriusScan/app-scanner/internal/nse"
	"github.com/SiriusScan/go-api/sirius"
	"github.com/lair-framework/go-nmap"
)

//go:embed args/args.txt
var embeddedArgsTxt []byte

var (
	embeddedArgsMu   sync.Mutex
	embeddedArgsPath string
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
	var candidates []string
	switch {
	case config.ServiceDetectionOnly:
		slog.Debug("service detection only; no NSE scripts")
	case len(config.ScriptList) == 1 && config.ScriptList[0] == "*":
		candidates = nse.WildcardScripts(nse.NSEBasePath)
	case len(config.ScriptList) > 0:
		candidates = config.ScriptList
	default:
		repoManager := nse.NewRepoManager(nse.NSEBasePath, nse.NSERepoURL)
		manifest, err := repoManager.GetManifest()
		if err != nil {
			slog.Warn("failed to load NSE manifest; continuing with service detection only", "error", err)
		} else {
			candidates = nse.NewScriptSelector(manifest).ScriptCandidates(config.Protocols...)
		}
	}
	scriptFlag := strings.Join(nmapScriptRules(candidates), ",")

	var argsFilePath string
	if strings.TrimSpace(scriptFlag) != "" {
		argsFilePath = resolveArgsFilePath()
	}

	// Build Nmap command with dynamic script selection
	baseArgs := []string{
		"-T4", // Timing template (higher is faster)
		"-sV", // Version detection
		"-Pn", // Skip host discovery - never miss firewalled targets
	}
	if ip := net.ParseIP(strings.TrimSpace(config.Target)); ip != nil && ip.To4() == nil {
		baseArgs = append(baseArgs, "-6")
	}

	if config.PortRange != "" {
		slog.Debug("using port range", "port_range", config.PortRange)
		baseArgs = append(baseArgs, "-p", config.PortRange)
	} else {
		slog.Warn("no port range specified for nmap; falling back to top 100 ports", "target", config.Target)
		baseArgs = append(baseArgs, "--top-ports", "100")
	}

	args := append(append([]string(nil), baseArgs...), scriptArgs(scriptFlag, argsFilePath)...)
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

	runNmap := func(cmdArgs []string) (string, string, error) {
		cmd := exec.CommandContext(config.Ctx, "nmap", cmdArgs...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		return stdout.String(), stderr.String(), err
	}

	slog.Info("running nmap scan (this may take several minutes)")
	stdoutStr, stderrStr, err := runNmap(args)
	if err != nil {
		// Check if context was cancelled
		if config.Ctx.Err() != nil {
			slog.Info("nmap scan cancelled")
			return "", fmt.Errorf("scan cancelled: %w", config.Ctx.Err())
		}

		// Fail open: if nmap exited non-zero while running NSE scripts, warn
		// and retry with service detection (-sV) only so port/service discovery
		// and downstream Scribe modules still run.
		if strings.TrimSpace(scriptFlag) != "" {
			slog.Warn("nmap script scan exited with error; retrying with service detection (-sV) only",
				"target", config.Target, "error", err, "stderr", strings.TrimSpace(stderrStr))
			fallbackArgs := append(append([]string(nil), baseArgs...), config.Target, "-oX", "-", "-v")
			fbOut, fbErrStr, fbErr := runNmap(fallbackArgs)
			if fbErr == nil {
				slog.Info("nmap service-detection fallback scan completed")
				return fbOut, nil
			}
			if config.Ctx.Err() != nil {
				return "", fmt.Errorf("scan cancelled: %w", config.Ctx.Err())
			}
			slog.Warn("nmap service-detection fallback also exited with error",
				"target", config.Target, "error", fbErr, "stderr", strings.TrimSpace(fbErrStr))
			if strings.Contains(fbOut, "<nmaprun") {
				return fbOut, nil
			}
		}

		// If nmap produced partial XML despite exiting non-zero, parse it rather
		// than discarding discovered ports and services.
		if strings.Contains(stdoutStr, "<nmaprun") {
			slog.Warn("nmap exited non-zero with partial XML output; continuing with partial results",
				"target", config.Target, "error", err, "stderr", strings.TrimSpace(stderrStr))
			return stdoutStr, nil
		}

		return "", fmt.Errorf("error executing Nmap: %w\nStderr: %s", err, stderrStr)
	}

	slog.Info("nmap scan completed successfully")
	return stdoutStr, nil
}

// defaultArgsFilePaths returns the ordered on-disk locations searched for
// Nmap's --script-args-file before falling back to the embedded args.txt.
func defaultArgsFilePaths() []string {
	return []string{
		filepath.Join(nse.ScriptsDir(nse.NSEBasePath), "args.txt"), // sirius-scripts (nse/) or legacy (scripts/) layout
		filepath.Join(nse.NSEBasePath, "nse", "args.txt"),          // explicit sirius-scripts layout
		filepath.Join(nse.NSEBasePath, "scripts", "args.txt"),      // legacy layout
		"/app-scanner/modules/nmap/args/args.txt",                  // Docker app-scanner path (production)
		"/app-scanner-src/modules/nmap/args/args.txt",              // Docker app-scanner-src path (development)
		"modules/nmap/args/args.txt",                               // Local path (relative to working directory)
	}
}

func resolveArgsFilePath() string {
	return resolveArgsFilePathFrom(defaultArgsFilePaths())
}

func resolveArgsFilePathFrom(candidates []string) string {
	for _, path := range candidates {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			// Nmap resolves relative script paths against its data directory,
			// not necessarily the scanner's working directory.
			absPath, absErr := filepath.Abs(path)
			if absErr != nil {
				slog.Warn("could not resolve script arguments path; continuing without args file", "path", path, "error", absErr)
				return ""
			}
			return absPath
		}
	}
	fallback, err := materializeEmbeddedArgsFile()
	if err != nil {
		slog.Warn("could not materialize embedded script arguments file; continuing without args file", "error", err)
		return ""
	}
	return fallback
}

func materializeEmbeddedArgsFile() (string, error) {
	if len(embeddedArgsTxt) == 0 {
		return "", nil
	}
	embeddedArgsMu.Lock()
	defer embeddedArgsMu.Unlock()
	if embeddedArgsPath != "" {
		if info, statErr := os.Stat(embeddedArgsPath); statErr == nil && !info.IsDir() {
			return embeddedArgsPath, nil
		}
		embeddedArgsPath = ""
	}
	f, err := os.CreateTemp("", "sirius-nmap-args-*.txt")
	if err != nil {
		return "", err
	}
	name := f.Name()
	if _, writeErr := f.Write(embeddedArgsTxt); writeErr != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", writeErr
	}
	if closeErr := f.Close(); closeErr != nil {
		_ = os.Remove(name)
		return "", closeErr
	}
	absPath, err := filepath.Abs(name)
	if err != nil {
		_ = os.Remove(name)
		return "", err
	}
	embeddedArgsPath = absPath
	return embeddedArgsPath, nil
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

// nmapScriptRules verifies each candidate against the current module tree and
// resolves it to the full script path under nse.ScriptsDir(nse.NSEBasePath)
// when present so overriding NSE_BASE_PATH works without relying solely on
// Nmap's default scripts directory symlink.
func nmapScriptRules(list []string) []string {
	scriptsDir := nse.ScriptsDir(nse.NSEBasePath)
	rules := make([]string, 0, len(list))
	for _, entry := range list {
		name, err := nse.ResolveScriptEntry(nse.NSEBasePath, entry)
		if err != nil {
			slog.Warn("dropping NSE entry at execution", "entry", entry, "error", err)
			continue
		}
		if blocked, reason := nse.IsBlacklisted(name); blocked {
			slog.Warn("dropping blacklisted NSE script at execution", "script", name, "reason", reason)
			continue
		}
		fullPath := filepath.Join(scriptsDir, name+".nse")
		if info, statErr := os.Stat(fullPath); statErr == nil && info.Mode().IsRegular() {
			if absPath, absErr := filepath.Abs(fullPath); absErr == nil {
				rules = append(rules, absPath)
				continue
			}
			rules = append(rules, fullPath)
			continue
		}
		rules = append(rules, name+".nse")
	}
	return rules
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
		slog.Warn("No hosts found in Nmap XML output; continuing with empty host")
		return host, nil, nil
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
	if result.ID == "vulners" {
		return extractVulnersVulnerabilities(result)
	}

	slog.Debug("processing script result", "script_id", result.ID)

	// These negotiation checks report positive configuration evidence without CVE IDs.
	if result.ID == "sshv1" || result.ID == "smb2-security-mode" {
		for _, line := range strings.Split(result.Output, "\n") {
			line = strings.TrimSpace(line)
			title := ""
			switch {
			case result.ID == "sshv1" && line == "Server supports SSHv1":
				title = "Server supports obsolete SSH version 1"
			case result.ID == "smb2-security-mode" &&
				(line == "Message signing enabled but not required" ||
					line == "Message signing is disabled and not required!" ||
					line == "Message signing is disabled!"):
				title = "SMB message signing is not enforced"
			}
			if title != "" {
				return []sirius.Vulnerability{{
					VID:         result.ID,
					Title:       title,
					Description: line,
					Confidence:  0.90,
					Metadata:    buildFindingMetadata(line, "", result.ID, nil),
				}}
			}
		}
		return nil
	}

	smb := strings.HasPrefix(result.ID, "smb-vuln")
	blocks, structured := verdictBlocks(result.Output)
	var vulns []sirius.Vulnerability
	for _, block := range blocks {
		verdict := classifyVerdict(block)
		if verdict == verdictNotVulnerable || (verdict == verdictNone && (structured || smb)) {
			continue
		}
		prefix, score, confidence := "Potential", 5.0, 0.65
		if verdict == verdictVulnerable {
			prefix, score, confidence = "Confirmed", 7.5, 0.90
		}
		kind := "vulnerability"
		if smb {
			kind = "SMB vulnerability"
		}

		cves := extractCVEsFromText(block)
		for _, cve := range cves {
			ev := evidenceFor(block, cve)
			vulns = append(vulns, sirius.Vulnerability{
				VID:         cve,
				Title:       cve,
				Description: fmt.Sprintf("%s %s (%s) detected by nmap script %s", prefix, kind, cve, result.ID),
				CVEID:       cve,
				CVSSScore:   score,
				RiskScore:   score,
				Severity:    severityForScore(score),
				Confidence:  confidence,
				Metadata:    buildFindingMetadata(ev, "", result.ID, extractURLsFromLine(ev)),
			})
		}
		if smb && len(cves) == 0 {
			ev := boundedEvidence(block)
			vulns = append(vulns, sirius.Vulnerability{
				VID:         result.ID + "-vulnerability",
				Title:       "SMB Vulnerability: " + result.ID,
				Description: fmt.Sprintf("%s %s detected by nmap script %s", prefix, kind, result.ID),
				CVSSScore:   score,
				RiskScore:   score,
				Severity:    severityForScore(score),
				Confidence:  confidence,
				Metadata:    buildFindingMetadata(ev, "", result.ID, extractURLsFromLine(ev)),
			})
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
var explicitStateLine = regexp.MustCompile(`(?i)^[\s|_]*State:[\t ]*(.*)$`)
var verdictHeading = regexp.MustCompile(`(?i)^[\s|_]*((?:NOT |LIKELY )?VULNERABLE)(?: Entries)?:\s*$`)
var bareVerdictLine = regexp.MustCompile(`^[\s|_]*(NOT |LIKELY )?VULNERABLE\b`)
var hedgedVerdict = regexp.MustCompile(`(?i)\b(likely|possibly|potentially|may\s+be|might\s+be)\s*$`)

// verdictBlocks splits vulns.lua reports at section headings and at each
// subsequent entry's title, which appears immediately before its State line.
func verdictBlocks(output string) (blocks []string, structured bool) {
	lines := strings.Split(output, "\n")
	start := 0
	hasState := false
	appendBlock := func(end int) {
		if block := strings.Join(lines[start:end], "\n"); strings.Trim(block, " \t\r\n|_") != "" {
			blocks = append(blocks, block)
		}
		start = end
	}
	for i, line := range lines {
		switch {
		case verdictHeading.MatchString(line):
			structured = true
			appendBlock(i)
			hasState = false
		case explicitStateLine.MatchString(line):
			structured = true
			if hasState {
				startOfEntry := i
				// A title is less indented than its State field. Leave
				// preceding fields with the entry they describe.
				prefixLen := func(s string) int { return len(s) - len(strings.TrimLeft(s, " \t|_")) }
				if title := lines[i-1]; strings.Trim(title, " \t\r|_") != "" && prefixLen(title) < prefixLen(line) {
					startOfEntry--
				}
				appendBlock(startOfEntry)
			}
			hasState = true
		}
	}
	appendBlock(len(lines))
	return blocks, structured
}

// classifyVerdict prefers explicit states, then structured headings and
// bare verdicts, then free text. An unknown state has no positive verdict.
func classifyVerdict(output string) scriptVerdict {
	lines := strings.Split(output, "\n")
	var states []string
	var headings []string
	for _, line := range lines {
		if state := explicitStateLine.FindStringSubmatch(line); state != nil {
			// An unrecognized explicit state still suppresses the heading.
			states = append(states, bareVerdictLine.FindString(strings.ToUpper(state[1])))
		} else if heading := verdictHeading.FindStringSubmatch(line); heading != nil {
			headings = append(headings, heading[1])
		} else if bareVerdictLine.MatchString(line) {
			headings = append(headings, bareVerdictLine.FindString(line))
		}
	}
	if len(states) > 0 {
		lines = states
	} else if len(headings) > 0 {
		lines = headings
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
