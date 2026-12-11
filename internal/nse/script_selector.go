package nse

import (
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
)

// ScriptSelector handles the selection of NSE scripts based on protocols
type ScriptSelector struct {
	manifest *Manifest
}

// NewScriptSelector creates a new ScriptSelector instance
func NewScriptSelector(manifest *Manifest) *ScriptSelector {
	return &ScriptSelector{
		manifest: manifest,
	}
}

// SelectScripts returns a list of script paths that match the given protocols
// If no protocols are provided, returns scripts marked with "*" protocol
func (s *ScriptSelector) SelectScripts(protocols ...string) []string {
	var selectedScripts []string

	for _, script := range s.manifest.Scripts {
		// Include scripts that match any of the protocols or have "*" protocol
		if script.Protocol == "*" || containsProtocol(protocols, script.Protocol) {
			scriptPath := filepath.Join(NSEBasePath, script.Path)
			selectedScripts = append(selectedScripts, scriptPath)
		}
	}

	return selectedScripts
}

// BuildNmapScriptFlag constructs the --script flag value for Nmap command
// from the manifest. A wildcard selection uses only the reviewed community
// checks present in the manifest (sorted); any other selection uses the
// scripts matching the given protocols (or marked "*"). A wildcard
// selection with no reviewed checks in the manifest is an error.
func (s *ScriptSelector) BuildNmapScriptFlag(protocols ...string) (string, error) {
	var scriptIDs []string
	wildcard := containsProtocol(protocols, "*")
	for id, script := range s.manifest.Scripts {
		scriptID := strings.TrimSuffix(id, ".nse")
		if blocked, _ := IsBlacklisted(scriptID); blocked {
			continue
		}
		// Wildcard templates use the reviewed defaults even with a custom catalog.
		if wildcard && slices.Contains(curatedWildcardScripts, scriptID) ||
			!wildcard && (script.Protocol == "*" || containsProtocol(protocols, script.Protocol)) {
			scriptIDs = append(scriptIDs, scriptID)
		}
	}
	if wildcard && len(scriptIDs) == 0 {
		return "", fmt.Errorf("NSE manifest contains no reviewed default checks")
	}
	slices.Sort(scriptIDs)
	return strings.Join(scriptIDs, ","), nil
}

// ScriptCandidates returns the selected script IDs for execution-time
// verification. An empty selection has no implicit fallback.
func (s *ScriptSelector) ScriptCandidates(protocols ...string) []string {
	var scriptIDs []string
	isWildcardScan := containsProtocol(protocols, "*")
	blacklistCount := 0
	blacklistReasons := make(map[string]int)
	if !isWildcardScan {
		for id, script := range s.manifest.Scripts {
			scriptID := strings.TrimSuffix(id, ".nse")
			if isBlacklisted, reason := IsBlacklisted(scriptID); isBlacklisted {
				blacklistCount++
				blacklistReasons[reason]++
				continue
			}
			if script.Protocol == "*" || containsProtocol(protocols, script.Protocol) {
				scriptIDs = append(scriptIDs, id)
			}
		}
	} else {
		for id := range s.manifest.Scripts {
			scriptID := strings.TrimSuffix(id, ".nse")
			if isBlacklisted, reason := IsBlacklisted(scriptID); isBlacklisted {
				blacklistCount++
				blacklistReasons[reason]++
			}
		}
	}
	if blacklistCount > 0 {
		slog.Debug("filtered blacklisted scripts", "count", blacklistCount)
	}
	if isWildcardScan {
		// Curated community scripts plus the module repo's default-flagged
		// scripts (defaults.json), so newly published defaults run too.
		scriptIDs = WildcardScripts(NSEBasePath)
		slog.Debug("wildcard scan - using curated community scripts plus repository defaults")
	}
	slog.Debug("vulnerability scan script selection complete", "script_count", len(scriptIDs))
	return scriptIDs
}

// curatedWildcardScripts is the reviewed community script set a "*"
// selection runs.
var curatedWildcardScripts = []string{"rsa-vuln-roca", "smb2-security-mode", "sshv1", "ssl-dh-params", "ssl-poodle"}

// CuratedWildcardScripts returns a copy of the curated "*" script set.
func CuratedWildcardScripts() []string {
	return append([]string(nil), curatedWildcardScripts...)
}

// WildcardScripts is the expansion of a "*" selection: the curated set
// followed by the default-flagged scripts of the module repo at basePath,
// deduplicated with order preserved.
func WildcardScripts(basePath string) []string {
	return AppendUniqueScripts(CuratedWildcardScripts(), LoadDefaultNSEScripts(basePath)...)
}

// AppendUniqueScripts appends each script not already in list, comparing
// names without a ".nse" suffix. Existing order is kept.
func AppendUniqueScripts(list []string, scripts ...string) []string {
	seen := make(map[string]bool, len(list)+len(scripts))
	for _, s := range list {
		seen[strings.TrimSuffix(s, ".nse")] = true
	}
	for _, s := range scripts {
		key := strings.TrimSuffix(s, ".nse")
		if seen[key] {
			continue
		}
		seen[key] = true
		list = append(list, s)
	}
	return list
}

// isPriorityProtocol determines if a protocol should be included in wildcard scans
func isPriorityProtocol(protocol string) bool {
	priorityProtocols := map[string]bool{
		"http":     true,
		"https":    true,
		"ssh":      true,
		"smb":      true,
		"ftp":      true,
		"smtp":     true,
		"dns":      true,
		"mysql":    true,
		"postgres": true,
	}
	return priorityProtocols[strings.ToLower(protocol)]
}

// prioritizeScripts selects the most important scripts from a larger set
func prioritizeScripts(scriptIDs []string, maxCount int) []string {
	// Define priority keywords for script importance
	priorityKeywords := []string{
		"vuln",    // Vulnerability detection
		"cve",     // CVE-specific
		"exploit", // Exploits
		"auth",    // Authentication issues
		"brute",   // Brute force detection
		"anon",    // Anonymous access
		"enum",    // Enumeration
	}

	var priorityScripts []string
	var otherScripts []string

	// Separate into priority and other
	for _, scriptID := range scriptIDs {
		isPriority := false
		lowerID := strings.ToLower(scriptID)
		for _, keyword := range priorityKeywords {
			if strings.Contains(lowerID, keyword) {
				isPriority = true
				break
			}
		}

		if isPriority {
			priorityScripts = append(priorityScripts, scriptID)
		} else {
			otherScripts = append(otherScripts, scriptID)
		}
	}

	// Take all priority scripts first, then fill remaining with others
	result := priorityScripts
	remaining := maxCount - len(result)
	if remaining > 0 && len(otherScripts) > 0 {
		if remaining > len(otherScripts) {
			remaining = len(otherScripts)
		}
		result = append(result, otherScripts[:remaining]...)
	} else if len(result) > maxCount {
		// Even priority scripts exceed limit, truncate
		result = result[:maxCount]
	}

	return result
}

// containsProtocol checks if the protocol list contains a specific protocol
func containsProtocol(protocols []string, target string) bool {
	for _, p := range protocols {
		if strings.EqualFold(p, target) {
			return true
		}
	}
	return false
}

// containsScriptID checks if the script ID list contains a specific script ID (partial match)
func containsScriptID(scriptIDs []string, target string) bool {
	for _, id := range scriptIDs {
		if strings.Contains(strings.ToLower(id), strings.ToLower(target)) {
			return true
		}
	}
	return false
}

// GetScriptsByProtocol returns a map of protocols to their associated scripts
func (s *ScriptSelector) GetScriptsByProtocol() map[string][]Script {
	protocolScripts := make(map[string][]Script)

	for _, script := range s.manifest.Scripts {
		protocol := script.Protocol
		if protocol == "" {
			protocol = "unknown"
		}
		protocolScripts[protocol] = append(protocolScripts[protocol], script)
	}

	return protocolScripts
}
