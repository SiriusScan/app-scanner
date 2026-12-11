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

// scriptNamePattern is the bare script name grammar accepted for --script.
var scriptNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)

// scriptGlobPattern matches safe NSE filename globs (e.g. "http-vuln-*", "ssl-*")
// without spaces, commas, parentheses, path traversal or leading flags.
var scriptGlobPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+*-]{0,127}$`)

// ScriptsDir returns the directory nmap resolves module-repo scripts from.
// The sirius-scripts layout keeps scripts in <basePath>/nse; legacy
// checkouts used <basePath>/scripts. Prefer nse when it exists, fall back
// to scripts for backward compatibility, and default to nse for a fresh
// checkout.
func ScriptsDir(basePath string) string {
	nseDir := filepath.Join(basePath, "nse")
	if info, err := os.Stat(nseDir); err == nil && info.IsDir() {
		return nseDir
	}
	scriptsDir := filepath.Join(basePath, "scripts")
	if info, err := os.Stat(scriptsDir); err == nil && info.IsDir() {
		return scriptsDir
	}
	return nseDir
}

// ExpandScriptGlob expands a safe NSE glob pattern (containing '*') against
// the scripts directory (ScriptsDir(basePath)) and returns matching bare script names.
func ExpandScriptGlob(basePath, entry string) ([]string, bool) {
	pattern := strings.TrimSpace(entry)
	pattern = strings.TrimSuffix(pattern, ".nse")
	if !strings.Contains(pattern, "*") || !scriptGlobPattern.MatchString(pattern) || strings.Contains(pattern, "..") {
		return nil, false
	}
	entries, err := os.ReadDir(ScriptsDir(basePath))
	if err != nil {
		return nil, true
	}
	var matched []string
	for _, item := range entries {
		name := item.Name()
		if !strings.HasSuffix(name, ".nse") {
			continue
		}
		bare := strings.TrimSuffix(name, ".nse")
		ok, matchErr := filepath.Match(pattern, bare)
		if matchErr == nil && ok && scriptNamePattern.MatchString(bare) && bareScriptFileExists(basePath, bare) {
			matched = append(matched, bare)
		}
	}
	return matched, true
}

// NormalizeScriptEntry turns one NSE selection entry into a bare script
// name. It accepts "name", "name.nse" and a repository path whose parent
// directory is "nse" (the sirius-scripts layout: "nse/name.nse",
// "/sirius-scripts/nse/name.nse") or legacy "scripts" ("scripts/name.nse",
// "/sirius-nse/scripts/name.nse"). Anything else (commas, whitespace,
// parentheses, operators, a leading "-", traversal or other path
// separators) is rejected.
func NormalizeScriptEntry(entry string) (string, bool) {
	name := strings.TrimSpace(entry)
	if strings.Contains(name, "/") {
		parts := strings.Split(strings.TrimPrefix(name, "/"), "/")
		if len(parts) < 2 || (parts[len(parts)-2] != "nse" && parts[len(parts)-2] != "scripts") {
			return "", false
		}
		for _, part := range parts[:len(parts)-1] {
			if !scriptNamePattern.MatchString(part) {
				return "", false
			}
		}
		name = parts[len(parts)-1]
	}
	name = strings.TrimSuffix(name, ".nse")
	if !scriptNamePattern.MatchString(name) || strings.HasSuffix(name, ".nse") {
		return "", false
	}
	return name, true
}

// ScriptFileExists reports whether ScriptsDir(basePath)/<name>.nse is a regular
// file. name may carry the .nse suffix.
func ScriptFileExists(basePath, name string) bool {
	bare, ok := NormalizeScriptEntry(name)
	if !ok {
		return false
	}
	return bareScriptFileExists(basePath, bare)
}

func bareScriptFileExists(basePath, bare string) bool {
	path := filepath.Join(ScriptsDir(basePath), bare+".nse")
	if linfo, lerr := os.Lstat(path); lerr == nil && linfo.Mode()&fs.ModeSymlink != 0 {
		slog.Warn("NSE script is a symlink; following it", "script", bare, "path", path)
	}
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// maxDefaultsWarnings bounds the remembered warning keys.
const maxDefaultsWarnings = 256

type defaultsWarningSet struct {
	commit string
	seen   map[string]struct{}
}

var defaultsWarnings = struct {
	sync.Mutex
	byPath map[string]defaultsWarningSet
}{byPath: map[string]defaultsWarningSet{}}

// warnDefaultsOnce logs a defaults.json problem once per module repo commit
// instead of on every scan admission.
func warnDefaultsOnce(basePath, msg string, args ...any) {
	basePath = filepath.Clean(basePath)
	commit := gitref.Head(basePath)
	key := fmt.Sprintf("%s\x00%v", msg, args)
	defaultsWarnings.Lock()
	warnings := defaultsWarnings.byPath[basePath]
	if warnings.seen == nil || warnings.commit != commit {
		warnings = defaultsWarningSet{commit: commit, seen: make(map[string]struct{})}
		defaultsWarnings.byPath[basePath] = warnings
	}
	if _, logged := warnings.seen[key]; logged || len(warnings.seen) >= maxDefaultsWarnings {
		defaultsWarnings.Unlock()
		return
	}
	warnings.seen[key] = struct{}{}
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
		warnDefaultsOnce(basePath, "unexpected module defaults schema_version; attempting to load anyway",
			"path", path, "schema_version", doc.SchemaVersion, "supported", defaultsSchemaVersion)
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
		if !bareScriptFileExists(basePath, bare) {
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
// the scripts directory or it is rejected: nmap categories, wildcards, boolean
// expressions and comma lists never reach --script.
func ResolveScriptEntry(basePath, entry string) (string, error) {
	name, ok := NormalizeScriptEntry(entry)
	if !ok {
		return "", ErrInvalidScriptName
	}
	if !bareScriptFileExists(basePath, name) {
		return "", fmt.Errorf("%w: %s", ErrUnknownScript, name)
	}
	return name, nil
}
