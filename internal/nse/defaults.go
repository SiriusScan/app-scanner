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
	"sync"

	"github.com/SiriusScan/app-scanner/internal/gitref"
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

// scriptNamePattern is the only form an NSE selection entry may take after
// normalisation: one bare script name, never a category, wildcard, boolean
// expression, option or list.
var scriptNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)

// ScriptsDir returns the directory nmap resolves module-repo scripts from.
func ScriptsDir(basePath string) string {
	return filepath.Join(basePath, "scripts")
}

// NormalizeScriptEntry turns one NSE selection entry into a bare script
// name. It accepts "name", "name.nse" and a legacy repository path whose
// parent directory is "scripts" ("scripts/name.nse", "/sirius-nse/scripts/
// name.nse"). Anything else (commas, whitespace, parentheses, operators, a
// leading "-", traversal or other path separators) is rejected.
func NormalizeScriptEntry(entry string) (string, bool) {
	name := strings.TrimSpace(entry)
	if strings.Contains(name, "/") {
		parts := strings.Split(strings.TrimPrefix(name, "/"), "/")
		if len(parts) < 2 || parts[len(parts)-2] != "scripts" {
			return "", false
		}
		for _, part := range parts {
			if !scriptNamePattern.MatchString(part) || strings.Contains(part, "..") {
				return "", false
			}
		}
		name = parts[len(parts)-1]
	}
	name = strings.TrimSuffix(name, ".nse")
	if !scriptNamePattern.MatchString(name) || strings.Contains(name, "..") {
		return "", false
	}
	return name, true
}

// ScriptFileExists reports whether <basePath>/scripts/<name>.nse is a regular
// file. name may carry the .nse suffix.
func ScriptFileExists(basePath, name string) bool {
	bare, ok := NormalizeScriptEntry(name)
	if !ok {
		return false
	}
	info, err := os.Lstat(filepath.Join(ScriptsDir(basePath), bare+".nse"))
	return err == nil && info.Mode().IsRegular()
}

// maxDefaultsWarnings bounds the remembered warning keys.
const maxDefaultsWarnings = 256

var defaultsWarnings = struct {
	sync.Mutex
	seen map[string]bool
}{seen: map[string]bool{}}

// warnDefaultsOnce logs a defaults.json problem once per module repo commit
// instead of on every scan admission.
func warnDefaultsOnce(basePath, msg string, args ...any) {
	key := fmt.Sprintf("%s\x00%s\x00%s\x00%v", basePath, gitref.Head(basePath), msg, args)
	defaultsWarnings.Lock()
	if defaultsWarnings.seen[key] {
		defaultsWarnings.Unlock()
		return
	}
	if len(defaultsWarnings.seen) >= maxDefaultsWarnings {
		defaultsWarnings.seen = map[string]bool{}
	}
	defaultsWarnings.seen[key] = true
	defaultsWarnings.Unlock()
	slog.Warn(msg, args...)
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
			warnDefaultsOnce(basePath, "no module defaults file; built-in profiles run no default NSE scripts", "path", path)
		} else {
			warnDefaultsOnce(basePath, "cannot read module defaults file; ignoring it", "path", path, "error", err.Error())
		}
		return nil
	}
	var doc defaultsDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		warnDefaultsOnce(basePath, "malformed module defaults file; ignoring it", "path", path, "error", err.Error())
		return nil
	}
	if doc.SchemaVersion != defaultsSchemaVersion {
		warnDefaultsOnce(basePath, "unsupported module defaults schema_version; ignoring file",
			"path", path, "schema_version", doc.SchemaVersion, "supported", defaultsSchemaVersion)
		return nil
	}

	seen := make(map[string]bool, len(doc.NSE.DefaultScripts))
	scripts := make([]string, 0, len(doc.NSE.DefaultScripts))
	for _, raw := range doc.NSE.DefaultScripts {
		bare, ok := NormalizeScriptEntry(raw)
		if !ok {
			warnDefaultsOnce(basePath, "ignoring invalid default NSE script name", "path", path, "script", raw)
			continue
		}
		if seen[bare] {
			continue
		}
		if !ScriptFileExists(basePath, bare) {
			warnDefaultsOnce(basePath, "ignoring default NSE script with no script file", "path", path, "script", bare)
			continue
		}
		seen[bare] = true
		scripts = append(scripts, bare)
	}
	return scripts
}

// ErrUnknownScript reports a script name with no file in the scripts directory.
var ErrUnknownScript = errors.New("no such NSE script in the module repository")

// ErrInvalidScriptName reports an entry that is not one bare script name.
var ErrInvalidScriptName = errors.New("not a bare NSE script name")

// ResolveScriptEntry returns the bare name nmap may receive for one
// selection entry. An entry is either one script file that exists in
// <basePath>/scripts or it is rejected: nmap categories, wildcards, boolean
// expressions and comma lists never reach --script.
func ResolveScriptEntry(basePath, entry string) (string, error) {
	name, ok := NormalizeScriptEntry(entry)
	if !ok {
		return "", ErrInvalidScriptName
	}
	if !ScriptFileExists(basePath, name) {
		return "", fmt.Errorf("%w: %s", ErrUnknownScript, name)
	}
	return name, nil
}
