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
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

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
	ID               string         `json:"id"`
	Path             string         `json:"path"`
	SHA256           string         `json:"sha256"`
	Dialect          string         `json:"dialect,omitempty"`
	MinAPIVersion    int            `json:"min_api_version,omitempty"`
	Title            string         `json:"title,omitempty"`
	Description      string         `json:"description,omitempty"`
	CVE              []string       `json:"cve,omitempty"`
	Severity         string         `json:"severity,omitempty"`
	Capabilities     []string       `json:"capabilities,omitempty"`
	EnabledByDefault bool           `json:"enabled_by_default"`
	References       []string       `json:"references,omitempty"`
	TargetHints      map[string]any `json:"target_hints,omitempty"`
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

	refreshMu   sync.Mutex // serializes Refresh
	fingerprint string
	published   bool

	mu   sync.RWMutex
	snap catalogSnapshot
}

// NewCatalog creates an empty catalog for the module repo checked out at
// basePath. kv may be nil, in which case nothing is published.
func NewCatalog(basePath string, kv store.KVStore) *Catalog {
	return &Catalog{base: basePath, kv: kv, now: time.Now, snap: catalogSnapshot{modules: map[string]*Module{}}}
}

// Refresh reloads the catalog when the manifest, module files or module repo
// HEAD changed since the last call, then publishes it to ValKey. Invalid
// entries are skipped with a warning; a missing manifest means no modules.
// The returned error reports only publication or unexpected I/O failures; the
// previously loaded module set stays usable in that case.
func (c *Catalog) Refresh(ctx context.Context) error {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	fingerprint := c.computeFingerprint()
	if fingerprint == c.fingerprint && c.published {
		return nil
	}
	snap, loadErr := c.load()
	if loadErr != nil {
		// Keep serving the previous set; retry on the next call.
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
	c.published = true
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
	b.WriteString(readGitHead(c.base))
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
	snap := catalogSnapshot{modules: map[string]*Module{}, commit: readGitHead(c.base)}
	dir := c.moduleDir()
	dirInfo, err := os.Lstat(dir)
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
	data, err := readBounded(filepath.Join(dir, ManifestFile), maxManifestBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return snap, nil
	}
	if err != nil {
		slog.Warn("Scribe manifest unreadable; no modules loaded", "error", err)
		return snap, nil
	}
	var manifest manifestFile
	if err := json.Unmarshal(data, &manifest); err != nil {
		slog.Warn("Scribe manifest is not valid JSON; no modules loaded", "error", err)
		return snap, nil
	}
	if manifest.SchemaVersion != ManifestSchemaVersion {
		slog.Warn("Unsupported Scribe manifest schema; no modules loaded", "schema_version", manifest.SchemaVersion)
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

func (c *Catalog) loadModule(dir, key string, raw json.RawMessage) (*Module, string) {
	if !moduleIDPattern.MatchString(key) {
		return nil, "invalid module id"
	}
	var entry ManifestEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return nil, "invalid manifest entry: " + err.Error()
	}
	if entry.ID != key {
		return nil, "id does not match manifest key"
	}
	if entry.Dialect == "" {
		entry.Dialect = dialectSirius
	}
	if entry.Dialect != dialectSirius {
		return nil, "unsupported dialect " + entry.Dialect
	}
	if entry.MinAPIVersion > SupportedAPIVersion {
		return nil, fmt.Sprintf("requires script API version %d", entry.MinAPIVersion)
	}
	entry.SHA256 = strings.ToLower(strings.TrimSpace(entry.SHA256))
	if len(entry.SHA256) != sha256.Size*2 {
		return nil, "missing or malformed sha256"
	}
	entry.Severity = strings.ToLower(strings.TrimSpace(entry.Severity))
	path, reason := c.resolveModulePath(dir, entry.Path)
	if path == "" {
		return nil, reason
	}
	source, err := readModuleFile(path)
	if err != nil {
		return nil, err.Error()
	}
	sum := sha256.Sum256(source)
	if hex.EncodeToString(sum[:]) != entry.SHA256 {
		return nil, "sha256 mismatch"
	}
	compact := new(bytes.Buffer)
	if err := json.Compact(compact, raw); err != nil {
		return nil, "invalid manifest entry"
	}
	return &Module{ManifestEntry: entry, Source: source, raw: compact.Bytes()}, ""
}

// resolveModulePath confines a manifest path to <base>/scribe/ and rejects
// symlinks anywhere below the base.
func (c *Catalog) resolveModulePath(dir, rel string) (string, string) {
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
	// Lstat every component from the module directory down.
	current := dir
	if info, err := os.Lstat(current); err != nil || info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
		return "", "module directory is not a plain directory"
	}
	parts := strings.Split(inner, string(filepath.Separator))
	for i, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return "", "module file missing"
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return "", "symlinks are not allowed"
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
	before, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("module file unreadable")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("module file unreadable")
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		return nil, fmt.Errorf("module file changed while loading")
	}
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

var hexCommit = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// readGitHead resolves the module repo HEAD without running git. It returns
// "" when the checkout is not a git repository or HEAD cannot be resolved.
func readGitHead(base string) string {
	gitDir := filepath.Join(base, ".git")
	if info, err := os.Stat(gitDir); err == nil && !info.IsDir() {
		data, readErr := readBounded(gitDir, 4096)
		if readErr != nil {
			return ""
		}
		line := strings.TrimSpace(string(data))
		if !strings.HasPrefix(line, "gitdir:") {
			return ""
		}
		target := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
		if !filepath.IsAbs(target) {
			target = filepath.Join(base, target)
		}
		gitDir = target
	}
	head, err := readBounded(filepath.Join(gitDir, "HEAD"), 4096)
	if err != nil {
		return ""
	}
	ref := strings.TrimSpace(string(head))
	if hexCommit.MatchString(ref) {
		return ref
	}
	if !strings.HasPrefix(ref, "ref: ") {
		return ""
	}
	name := strings.TrimSpace(strings.TrimPrefix(ref, "ref: "))
	if !strings.HasPrefix(name, "refs/") || strings.Contains(name, "..") {
		return ""
	}
	// Worktrees keep shared refs in the common directory.
	dirs := []string{gitDir}
	if common, readErr := readBounded(filepath.Join(gitDir, "commondir"), 4096); readErr == nil {
		commonDir := strings.TrimSpace(string(common))
		if !filepath.IsAbs(commonDir) {
			commonDir = filepath.Join(gitDir, commonDir)
		}
		dirs = append(dirs, commonDir)
	}
	for _, d := range dirs {
		if loose, readErr := readBounded(filepath.Join(d, filepath.FromSlash(name)), 4096); readErr == nil {
			if sha := strings.TrimSpace(string(loose)); hexCommit.MatchString(sha) {
				return sha
			}
		}
		packed, readErr := readBounded(filepath.Join(d, "packed-refs"), 16<<20)
		if readErr != nil {
			continue
		}
		for _, line := range strings.Split(string(packed), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[1] == name && hexCommit.MatchString(fields[0]) {
				return fields[0]
			}
		}
	}
	return ""
}
