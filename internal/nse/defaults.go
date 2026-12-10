package nse

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// DefaultsFile is the optional module-repo file that flags NSE scripts every
// built-in scan profile runs in addition to its own list.
const DefaultsFile = "defaults.json"

// defaultsSchemaVersion is the only defaults.json schema this scanner reads.
const defaultsSchemaVersion = 1

type defaultsDocument struct {
	SchemaVersion int `json:"schema_version"`
	NSE           struct {
		DefaultScripts []string `json:"default_scripts"`
	} `json:"nse"`
}

// scriptNamePattern accepts bare NSE script names: no path separators, no
// leading dot, nothing nmap would treat as a category expression.
var scriptNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// ScriptsDir returns the directory nmap resolves module-repo scripts from.
func ScriptsDir(basePath string) string {
	return filepath.Join(basePath, "scripts")
}

// BareScriptName strips a trailing ".nse" and reports whether the remainder
// is a valid bare script name.
func BareScriptName(name string) (string, bool) {
	bare := strings.TrimSuffix(strings.TrimSpace(name), ".nse")
	if !scriptNamePattern.MatchString(bare) || strings.Contains(bare, "..") {
		return "", false
	}
	return bare, true
}

// ScriptFileExists reports whether <basePath>/scripts/<name>.nse is a regular
// file. name may carry the .nse suffix.
func ScriptFileExists(basePath, name string) bool {
	bare, ok := BareScriptName(name)
	if !ok {
		return false
	}
	info, err := os.Stat(filepath.Join(ScriptsDir(basePath), bare+".nse"))
	return err == nil && info.Mode().IsRegular()
}

// LoadDefaultNSEScripts reads <basePath>/defaults.json and returns the
// default-flagged NSE script names (bare, deduplicated, in file order) whose
// script file exists. It is cheap and is called at every scan admission so a
// module-repo update takes effect without a restart.
//
// A missing file, an unknown schema_version or malformed JSON yields no
// defaults and one warning; it is never an error.
func LoadDefaultNSEScripts(basePath string) []string {
	path := filepath.Join(basePath, DefaultsFile)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			slog.Warn("no module defaults file; built-in profiles run no default modules", "path", path)
		} else {
			slog.Warn("cannot read module defaults file; ignoring it", "path", path, "error", err)
		}
		return nil
	}
	var doc defaultsDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		slog.Warn("malformed module defaults file; ignoring it", "path", path, "error", err)
		return nil
	}
	if doc.SchemaVersion != defaultsSchemaVersion {
		slog.Warn("unsupported module defaults schema_version; ignoring file",
			"path", path, "schema_version", doc.SchemaVersion, "supported", defaultsSchemaVersion)
		return nil
	}

	seen := make(map[string]bool, len(doc.NSE.DefaultScripts))
	scripts := make([]string, 0, len(doc.NSE.DefaultScripts))
	for _, raw := range doc.NSE.DefaultScripts {
		bare, ok := BareScriptName(raw)
		if !ok {
			slog.Warn("ignoring invalid default NSE script name", "path", path, "script", raw)
			continue
		}
		if seen[bare] {
			continue
		}
		if !ScriptFileExists(basePath, bare) {
			slog.Warn("ignoring default NSE script with no script file", "path", path, "script", bare)
			continue
		}
		seen[bare] = true
		scripts = append(scripts, bare)
	}
	return scripts
}

// nmapCategories are the script categories nmap resolves itself, plus the
// "all" keyword.
var nmapCategories = map[string]bool{
	"all": true, "auth": true, "broadcast": true, "brute": true, "default": true,
	"discovery": true, "dos": true, "exploit": true, "external": true, "fuzzer": true,
	"intrusive": true, "malware": true, "safe": true, "version": true, "vuln": true,
}

// ErrUnknownScript reports a script name nmap could not resolve.
var ErrUnknownScript = errors.New("no such NSE script in the module repository")

// ErrInvalidScriptName reports an entry that is not a bare script name.
var ErrInvalidScriptName = errors.New("not a bare NSE script name")

// CheckNmapScriptEntry decides whether one --script rule can be handed to nmap
// without making it exit. Categories, wildcard patterns and boolean
// expressions are resolved by nmap itself and are kept as-is. Plain names
// must have a script file in <basePath>/scripts. When the scripts directory
// does not exist at all, existence cannot be checked and syntactically valid
// names are kept (verified reports false).
func CheckNmapScriptEntry(basePath, entry string) (verified bool, err error) {
	rule := strings.TrimPrefix(strings.TrimSpace(entry), "+")
	if rule == "" {
		return false, ErrInvalidScriptName
	}
	if nmapCategories[strings.ToLower(rule)] {
		return true, nil
	}
	if strings.ContainsAny(rule, "*?") || strings.ContainsAny(rule, " ()") {
		// Wildcard pattern or boolean expression ("default and not intrusive").
		return true, nil
	}
	if _, ok := BareScriptName(rule); !ok {
		return false, ErrInvalidScriptName
	}
	if ScriptFileExists(basePath, rule) {
		return true, nil
	}
	if info, statErr := os.Stat(ScriptsDir(basePath)); statErr != nil || !info.IsDir() {
		return false, nil
	}
	return false, fmt.Errorf("%w: %s", ErrUnknownScript, rule)
}
