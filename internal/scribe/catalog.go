// Package scribe embeds the Scribe runtime (github.com/SiriusScan/scribe) in
// the scanner. Modules are Lua "sirius"-dialect checks delivered through the
// public module repository under <NSE_BASE_PATH>/scribe and run against the
// host/service facts the scan already collected. See README.md.
package scribe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SiriusScan/app-scanner/internal/gitref"
	"github.com/SiriusScan/go-api/sirius/store"
)

const (
	// ManifestSchemaVersion is the only manifest schema this scanner reads.
	ManifestSchemaVersion = 1
	// ModuleDir is the repo-relative directory holding modules and the manifest.
	ModuleDir = "scribe"
	// ManifestFile is the manifest name inside ModuleDir.
	ManifestFile = "manifest.json"
	// MaxModuleBytes bounds one module file (the engine's own source limit).
	MaxModuleBytes = 1 << 20
	// SupportedAPIVersion is the native script API version the runtime speaks.
	SupportedAPIVersion = 1

	// ValKeyManifestKey holds the published catalog for the UI.
	ValKeyManifestKey = "scribe:manifest"
	// ValKeyModulePrefix prefixes one key per published module.
	ValKeyModulePrefix = "scribe:module:"

	maxManifestBytes = 8 << 20
	dialectSirius    = "sirius"
)

var moduleIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)

// ManifestEntry is one module's manifest record.
type ManifestEntry struct {
	ID               string   `json:"id"`
	Path             string   `json:"path"`
	SHA256           string   `json:"sha256"`
	Dialect          string   `json:"dialect,omitempty"`
	MinAPIVersion    int      `json:"min_api_version,omitempty"`
	Title            string   `json:"title,omitempty"`
	Description      string   `json:"description,omitempty"`
	CVE              []string `json:"cve,omitempty"`
	Severity         string   `json:"severity,omitempty"`
	Capabilities     []string `json:"capabilities,omitempty"`
	EnabledByDefault bool     `json:"enabled_by_default"`
	References       []string `json:"references,omitempty"`
	TargetScope      string   `json:"target_scope,omitempty"`
	HostInput        string   `json:"host_input,omitempty"`
	ScanInput        string   `json:"scan_input,omitempty"`
	// EndpointObservation names one field from assessment.observations to
	// publish alongside a completed endpoint assessment's outcome, with value
	// type declared by EndpointObservationType (defaulting to "boolean").
	EndpointObservation     string                   `json:"endpoint_observation,omitempty"`
	EndpointObservationType string                   `json:"endpoint_observation_type,omitempty"`
	TargetHints             map[string]any           `json:"target_hints,omitempty"`
	PolicyArgs              map[string]PolicyArgRule `json:"policy_args,omitempty"`
	// Review is the optional manifest-driven patch-review rule. It is parsed
	// separately: an invalid rule is ignored with a warning and never rejects
	// the module.
	Review *ReviewRule `json:"-"`
}

// ReviewRule flags a patch-review candidate from a module's output data: the
// number at the dotted Path inside output.data must be >= Min, or, when Min
// is absent, the value must be boolean true.
type ReviewRule struct {
	Path string   `json:"path"`
	Min  *float64 `json:"min,omitempty"`
}

var manifestFieldPattern = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)

// parseReviewRule validates a manifest "review" object: path is 1 to 8
// dot-separated segments of [A-Za-z0-9_]{1,64}; min is an optional finite
// number.
func parseReviewRule(raw json.RawMessage) (*ReviewRule, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return nil, fmt.Errorf("review must be an object")
	}
	var rule ReviewRule
	if err := json.Unmarshal(fields["path"], &rule.Path); err != nil {
		return nil, fmt.Errorf("review.path must be a string")
	}
	segments := strings.Split(rule.Path, ".")
	if len(segments) < 1 || len(segments) > 8 {
		return nil, fmt.Errorf("review.path must have 1 to 8 segments")
	}
	for _, segment := range segments {
		if !manifestFieldPattern.MatchString(segment) {
			return nil, fmt.Errorf("review.path segment %q is invalid", segment)
		}
	}
	if minRaw, ok := fields["min"]; ok && string(minRaw) != "null" {
		var minimum float64
		if err := json.Unmarshal(minRaw, &minimum); err != nil || math.IsNaN(minimum) || math.IsInf(minimum, 0) {
			return nil, fmt.Errorf("review.min must be a finite number")
		}
		rule.Min = &minimum
	}
	return &rule, nil
}

// Module is a validated manifest entry with its verified source. Source is
// shared and must be treated as read-only.
type Module struct {
	ManifestEntry
	Source []byte
	// raw is the manifest entry exactly as delivered, republished to the UI.
	raw json.RawMessage
}

type manifestFile struct {
	SchemaVersion int                        `json:"schema_version"`
	Name          string                     `json:"name"`
	Version       string                     `json:"version"`
	Modules       map[string]json.RawMessage `json:"modules"`
}

// ValidateManifestBytes checks the manifest format supported by the catalog.
func ValidateManifestBytes(data []byte) error {
	_, err := parseManifest(data)
	return err
}

func parseManifest(data []byte) (manifestFile, error) {
	var manifest manifestFile
	if len(data) > maxManifestBytes {
		return manifest, fmt.Errorf("manifest exceeds %d bytes", maxManifestBytes)
	}
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		return manifest, errors.New("expected a JSON object")
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return manifest, err
	}
	if manifest.SchemaVersion != ManifestSchemaVersion {
		slog.Warn("Unexpected Scribe manifest schema_version; loading modules anyway",
			"schema_version", manifest.SchemaVersion, "expected", ManifestSchemaVersion)
	}
	return manifest, nil
}

type catalogSnapshot struct {
	name, version, commit string
	modules               map[string]*Module
	ids                   []string
}

// Catalog loads, validates and publishes the Scribe module set. It is safe
// for concurrent use; Refresh swaps the module set atomically.
type Catalog struct {
	base string
	kv   store.KVStore
	now  func() time.Time
	// commitSource, when set, supplies the module repo commit (the module
	// channel's activated revision) so the catalog and the channel agree.
	commitMu     sync.RWMutex
	commitSource func() string

	refreshMu     sync.Mutex // serializes Refresh
	fingerprint   string
	published     bool
	everPublished bool

	mu   sync.RWMutex
	snap catalogSnapshot
}

// NewCatalog creates an empty catalog for the module repo checked out at
// basePath. kv may be nil, in which case nothing is published.
func NewCatalog(basePath string, kv store.KVStore) *Catalog {
	return &Catalog{base: basePath, kv: kv, now: time.Now, snap: catalogSnapshot{modules: map[string]*Module{}}}
}

// SetCommitSource makes the catalog report the commit returned by source
// (falling back to reading .git when it returns ""). The module channel uses
// it so scribe:manifest.commit always equals ModuleRepoCommit().
func (c *Catalog) SetCommitSource(source func() string) {
	c.commitMu.Lock()
	c.commitSource = source
	c.commitMu.Unlock()
}

func (c *Catalog) repoCommit() string {
	c.commitMu.RLock()
	source := c.commitSource
	c.commitMu.RUnlock()
	if source != nil {
		if commit := source(); commit != "" {
			return commit
		}
	}
	return gitref.Head(c.base)
}

// Refresh reloads the catalog when the manifest, module files or module repo
// HEAD changed since the last call, then publishes it to ValKey. Invalid
// entries are skipped with a warning; a missing manifest means no modules.
// The returned error reports only publication or unexpected I/O failures; the
// previously loaded module set stays usable in that case.
func (c *Catalog) Refresh(ctx context.Context) error {
	return c.refresh(ctx, false)
}

// ForceRefresh behaves like Refresh except that it republishes the catalog to
// ValKey with a fresh synced_at timestamp even when nothing on disk changed.
func (c *Catalog) ForceRefresh(ctx context.Context) error {
	return c.refresh(ctx, true)
}

func (c *Catalog) refresh(ctx context.Context, forcePublish bool) error {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	fingerprint := c.computeFingerprint()
	if fingerprint == c.fingerprint && c.published {
		if !forcePublish || c.kv == nil {
			return nil
		}
		c.mu.RLock()
		snap := catalogSnapshot{name: c.snap.name, version: c.snap.version, commit: c.repoCommit(), modules: c.snap.modules, ids: c.snap.ids}
		c.mu.RUnlock()
		if err := c.publish(ctx, snap); err != nil {
			return fmt.Errorf("publish scribe catalog: %w", err)
		}
		return nil
	}
	snap, loadErr := c.load()
	if loadErr != nil {
		// Keep serving the previous set; retry on the next call. A catalog
		// that never published still announces itself with an empty module
		// set so the UI can tell a Scribe-capable engine from an old one.
		if !c.everPublished && c.kv != nil {
			c.mu.RLock()
			empty := catalogSnapshot{name: c.snap.name, version: c.snap.version, commit: snap.commit, modules: c.snap.modules, ids: c.snap.ids}
			c.mu.RUnlock()
			if err := c.publish(ctx, empty); err == nil {
				c.everPublished = true
			}
		}
		return loadErr
	}
	c.mu.Lock()
	c.snap = snap
	c.mu.Unlock()
	c.fingerprint = fingerprint
	slog.Info("Scribe module catalog loaded", "name", snap.name, "version", snap.version, "commit", snap.commit, "modules", len(snap.ids))

	c.published = false
	if c.kv == nil {
		c.published = true
		return nil
	}
	if err := c.publish(ctx, snap); err != nil {
		return fmt.Errorf("publish scribe catalog: %w", err)
	}
	c.published, c.everPublished = true, true
	return nil
}

// Modules returns every loaded module ordered by ID.
func (c *Catalog) Modules() []Module {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]Module, 0, len(c.snap.ids))
	for _, id := range c.snap.ids {
		out = append(out, *c.snap.modules[id])
	}
	return out
}

// Lookup returns the module with the given ID.
func (c *Catalog) Lookup(id string) (Module, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	m, ok := c.snap.modules[id]
	if !ok {
		return Module{}, false
	}
	return *m, true
}

// Defaults returns the IDs of modules enabled by default, ordered by ID.
func (c *Catalog) Defaults() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var ids []string
	for _, id := range c.snap.ids {
		if c.snap.modules[id].EnabledByDefault {
			ids = append(ids, id)
		}
	}
	return ids
}

// ResolveSelection returns the explicit IDs present in the catalog, in the
// given order and deduplicated, followed (with includeDefaults) by the
// enabled_by_default modules in ID order. Explicit IDs the catalog does not
// hold are returned as missing.
func (c *Catalog) ResolveSelection(explicit []string, includeDefaults bool) (selected, missing []string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	seen := map[string]bool{}
	for _, raw := range explicit {
		id := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "scribe:"))
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		if _, ok := c.snap.modules[id]; ok {
			selected = append(selected, id)
		} else {
			missing = append(missing, id)
		}
	}
	if includeDefaults {
		for _, id := range c.snap.ids {
			if c.snap.modules[id].EnabledByDefault && !seen[id] {
				seen[id] = true
				selected = append(selected, id)
			}
		}
	}
	return selected, missing
}

// Version returns the manifest version ("" when none is loaded).
func (c *Catalog) Version() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.snap.version
}

// Commit returns the module repo HEAD commit ("" when unknown).
func (c *Catalog) Commit() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.snap.commit
}

func (c *Catalog) moduleDir() string { return filepath.Join(c.base, ModuleDir) }

// computeFingerprint is a cheap change detector: module repo HEAD plus the
// size and mtime of every entry in the module directory.
func (c *Catalog) computeFingerprint() string {
	var b strings.Builder
	b.WriteString(c.repoCommit())
	entries, err := os.ReadDir(c.moduleDir())
	if err != nil {
		b.WriteString("|nodir")
		return b.String()
	}
	for _, entry := range entries {
		info, infoErr := entry.Info()
		if infoErr != nil {
			continue
		}
		fmt.Fprintf(&b, "|%s:%d:%d:%d", entry.Name(), info.Size(), info.ModTime().UnixNano(), info.Mode())
	}
	return b.String()
}

func (c *Catalog) load() (catalogSnapshot, error) {
	snap := catalogSnapshot{modules: map[string]*Module{}, commit: c.repoCommit()}
	dir := c.moduleDir()
	if linfo, lerr := os.Lstat(dir); lerr == nil && linfo.Mode()&fs.ModeSymlink != 0 {
		slog.Warn("Scribe module directory is a symlink; following it", "path", dir)
	}
	dirInfo, err := os.Stat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return snap, nil
	}
	if err != nil {
		return snap, fmt.Errorf("stat scribe module directory: %w", err)
	}
	if !dirInfo.IsDir() {
		slog.Warn("Scribe module path is not a directory; no modules loaded", "path", dir)
		return snap, nil
	}
	manifestPath := filepath.Join(dir, ManifestFile)
	if linfo, lerr := os.Lstat(manifestPath); lerr == nil && linfo.Mode()&fs.ModeSymlink != 0 {
		slog.Warn("Scribe manifest is a symlink; following it", "path", manifestPath)
	}
	manifestInfo, err := os.Stat(manifestPath)
	if errors.Is(err, fs.ErrNotExist) {
		c.loadDirectoryFallback(dir, &snap)
		return snap, nil
	}
	if err != nil || !manifestInfo.Mode().IsRegular() {
		slog.Warn("Scribe manifest is unreadable or not a regular file; falling back to directory scan", "path", manifestPath, "error", err)
		c.loadDirectoryFallback(dir, &snap)
		return snap, nil
	}
	data, err := readBounded(manifestPath, maxManifestBytes)
	if errors.Is(err, fs.ErrNotExist) {
		c.loadDirectoryFallback(dir, &snap)
		return snap, nil
	}
	if err != nil {
		slog.Warn("Scribe manifest unreadable; falling back to directory scan", "error", err)
		c.loadDirectoryFallback(dir, &snap)
		return snap, nil
	}
	manifest, err := parseManifest(data)
	if err != nil {
		slog.Warn("Invalid Scribe manifest; falling back to directory scan", "error", err)
		c.loadDirectoryFallback(dir, &snap)
		return snap, nil
	}
	snap.name, snap.version = manifest.Name, manifest.Version
	for key, raw := range manifest.Modules {
		module, reason := c.loadModule(dir, key, raw)
		if module == nil {
			slog.Warn("Skipping Scribe module", "id", key, "reason", reason)
			continue
		}
		snap.modules[key] = module
		snap.ids = append(snap.ids, key)
	}
	sort.Strings(snap.ids)
	return snap, nil
}

// loadDirectoryFallback loads any scribe/*.lua files directly when manifest.json
// is missing or corrupt so modules on disk are never silently lost.
func (c *Catalog) loadDirectoryFallback(dir string, snap *catalogSnapshot) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, item := range entries {
		name := item.Name()
		if !strings.HasSuffix(name, ".lua") || name == ".lua" {
			continue
		}
		id := strings.TrimSuffix(name, ".lua")
		if !moduleIDPattern.MatchString(id) {
			slog.Warn("Skipping unlisted Scribe file with non-standard name", "file", name)
			continue
		}
		fullPath := filepath.Join(dir, name)
		source, readErr := readModuleFile(fullPath)
		if readErr != nil {
			slog.Warn("Skipping unreadable Scribe module during fallback scan", "id", id, "error", readErr)
			continue
		}
		sum := sha256.Sum256(source)
		entry := ManifestEntry{
			ID:      id,
			Path:    ModuleDir + "/" + name,
			SHA256:  hex.EncodeToString(sum[:]),
			Dialect: dialectSirius,
			Title:   id,
		}
		raw, _ := json.Marshal(entry)
		snap.modules[id] = &Module{ManifestEntry: entry, Source: source, raw: raw}
		snap.ids = append(snap.ids, id)
	}
	if len(snap.ids) > 0 {
		slog.Warn("Loaded Scribe modules directly from directory without valid manifest", "count", len(snap.ids))
	}
	sort.Strings(snap.ids)
}

func (c *Catalog) loadModule(dir, key string, raw json.RawMessage) (module *Module, reason string) {
	if !moduleIDPattern.MatchString(key) {
		return nil, "invalid module id"
	}
	var entry ManifestEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return nil, "invalid manifest entry: " + err.Error()
	}
	if entry.ID == "" {
		slog.Warn("Scribe manifest entry omitted id; defaulting to key", "id", key)
		entry.ID = key
	} else if entry.ID != key {
		slog.Warn("Scribe manifest entry id does not match key; using key", "key", key, "entry_id", entry.ID)
		entry.ID = key
	}
	var optional struct {
		Review json.RawMessage `json:"review"`
	}
	if err := json.Unmarshal(raw, &optional); err == nil && len(optional.Review) > 0 && string(optional.Review) != "null" {
		rule, reviewErr := parseReviewRule(optional.Review)
		if reviewErr != nil {
			slog.Warn("Ignoring invalid Scribe review rule", "id", key, "reason", reviewErr.Error())
		} else {
			entry.Review = rule
		}
	}
	if entry.TargetScope != "" && entry.TargetScope != "endpoint" && entry.TargetScope != "host" && entry.TargetScope != "scan" {
		return nil, "unsupported target_scope"
	}
	if (entry.TargetScope == "host" || entry.TargetScope == "scan") && len(entry.Capabilities) != 0 {
		return nil, "offline observations require an empty capability list"
	}
	if entry.EndpointObservation != "" {
		if entry.TargetScope == "host" || entry.TargetScope == "scan" {
			return nil, "endpoint_observation requires endpoint scope"
		}
		if !manifestFieldPattern.MatchString(entry.EndpointObservation) {
			return nil, "invalid endpoint_observation field name"
		}
		switch entry.EndpointObservationType {
		case "":
			entry.EndpointObservationType = "boolean"
		case "boolean", "integer":
		default:
			return nil, "unsupported endpoint_observation_type"
		}
	} else if entry.EndpointObservationType != "" {
		return nil, "endpoint_observation_type requires endpoint_observation"
	}
	if entry.TargetScope == "host" {
		switch entry.HostInput {
		case "":
			// The first host manifest format supplied port membership implicitly.
			entry.HostInput = "port_states"
		case "port_states", "clock_samples", "smb_uptime", "ip_country", "ip_asn", "tor_consensus", "dns_resolution", "trace_hops", "snmp_engine_boots", "rir_allocation", "crtsh_snapshot",
			"xdmcp_willingness", "db2_discovery", "pcanywhere_discovery", "pc_duo_discovery", "sybase_discovery", "rdap_domain", "soa_timers":
		default:
			return nil, "unsupported host_input"
		}
	} else if entry.HostInput != "" {
		return nil, "host_input requires host scope"
	}
	if entry.TargetScope == "scan" {
		if entry.ScanInput != "port_index" && entry.ScanInput != "mac_groups" && entry.ScanInput != "xml_address_counts" {
			return nil, "unsupported scan_input"
		}
	} else if entry.ScanInput != "" {
		return nil, "scan_input requires scan scope"
	}
	if entry.Dialect == "" {
		entry.Dialect = dialectSirius
	} else if entry.Dialect != dialectSirius {
		slog.Warn("Unexpected Scribe module dialect; loading as sirius", "id", key, "dialect", entry.Dialect)
		entry.Dialect = dialectSirius
	}
	if entry.MinAPIVersion > SupportedAPIVersion {
		slog.Warn("Scribe module declares newer min_api_version; loading anyway",
			"id", key, "min_api_version", entry.MinAPIVersion, "supported", SupportedAPIVersion)
	}
	if strings.TrimSpace(entry.Path) == "" {
		entry.Path = ModuleDir + "/" + key + ".lua"
		slog.Warn("Scribe manifest entry omitted path; defaulting", "id", key, "path", entry.Path)
	}
	entry.Severity = strings.ToLower(strings.TrimSpace(entry.Severity))
	path, pathReason := c.resolveModulePath(dir, entry.Path)
	if path == "" {
		return nil, pathReason
	}
	source, err := readModuleFile(path)
	if err != nil {
		return nil, err.Error()
	}
	sum := sha256.Sum256(source)
	actualSHA := hex.EncodeToString(sum[:])
	entry.SHA256 = strings.ToLower(strings.TrimSpace(entry.SHA256))
	if entry.SHA256 == "" || len(entry.SHA256) != sha256.Size*2 {
		slog.Warn("Scribe module missing or malformed sha256; loading with computed digest", "id", key, "computed_sha256", actualSHA)
		entry.SHA256 = actualSHA
		entry.PolicyArgs = nil
	} else if entry.SHA256 != actualSHA {
		slog.Warn("Scribe module sha256 mismatch; loading anyway with computed digest",
			"id", key, "manifest_sha256", entry.SHA256, "actual_sha256", actualSHA)
		entry.SHA256 = actualSHA
		entry.PolicyArgs = nil
	}
	compact := new(bytes.Buffer)
	if err := json.Compact(compact, raw); err != nil {
		return nil, "invalid manifest entry"
	}
	return &Module{ManifestEntry: entry, Source: source, raw: compact.Bytes()}, ""
}

// resolveModulePath confines a manifest path to <base>/scribe/ while still
// following symlinks with a warning so symlinked checkouts/volumes work.
func (c *Catalog) resolveModulePath(dir, rel string) (resolvedPath, reason string) {
	if rel == "" || strings.ContainsRune(rel, 0) || strings.Contains(rel, `\`) {
		return "", "missing or malformed path"
	}
	if filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") {
		return "", "path must be repo-relative"
	}
	clean := filepath.Clean(filepath.FromSlash(rel))
	prefix := ModuleDir + string(filepath.Separator)
	if !strings.HasPrefix(clean, prefix) || clean != filepath.FromSlash(rel) {
		return "", "path escapes the scribe directory"
	}
	inner := strings.TrimPrefix(clean, prefix)
	if inner == "" || inner == "." || strings.HasPrefix(inner, "..") {
		return "", "path escapes the scribe directory"
	}
	if !strings.HasSuffix(inner, ".lua") || filepath.Base(inner) == ".lua" {
		return "", "module path must end in .lua"
	}
	current := dir
	if info, err := os.Stat(current); err != nil || !info.IsDir() {
		return "", "module directory is not a directory"
	}
	parts := strings.Split(inner, string(filepath.Separator))
	for i, part := range parts {
		if strings.EqualFold(part, ".git") {
			return "", "path enters .git"
		}
		current = filepath.Join(current, part)
		if linfo, lerr := os.Lstat(current); lerr == nil && linfo.Mode()&fs.ModeSymlink != 0 {
			slog.Warn("Scribe module path traverses symlink; following it", "path", rel, "component", current)
		}
		info, err := os.Stat(current)
		if err != nil {
			return "", "module file missing"
		}
		last := i == len(parts)-1
		if !last && !info.IsDir() {
			return "", "path component is not a directory"
		}
		if last {
			if !info.Mode().IsRegular() {
				return "", "module is not a regular file"
			}
			if info.Size() > MaxModuleBytes {
				return "", "module exceeds 1 MiB"
			}
		}
	}
	return current, ""
}

func readModuleFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("module file unreadable")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxModuleBytes+1))
	if err != nil {
		return nil, fmt.Errorf("module file unreadable")
	}
	if len(data) > MaxModuleBytes {
		return nil, fmt.Errorf("module exceeds 1 MiB")
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("module file is empty")
	}
	return data, nil
}

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", filepath.Base(path), limit)
	}
	return data, nil
}
