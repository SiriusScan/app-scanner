package nse

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/SiriusScan/go-api/sirius/store/templates"
)

const (
	// DefaultNSERepoURL is the default Git repository URL for Sirius NSE scripts.
	// Override with the NSE_REPO_URL environment variable.
	DefaultNSERepoURL  = "https://github.com/SiriusScan/sirius-scripts.git"
	defaultNSERepoName = "sirius-scripts"
	legacyNSERepoName  = "sirius-nse"
	legacyNSERepoURL   = "https://github.com/SiriusScan/sirius-nse.git"
	// DefaultNSEBasePath is the default base path where NSE scripts are stored.
	// Override with the NSE_BASE_PATH environment variable.
	DefaultNSEBasePath = "/" + defaultNSERepoName
	// ManifestFile is the name of the manifest file
	ManifestFile = "manifest.json"
)

// Valkey keys are sourced from the shared go-api/sirius/store/templates
// package so every producer/consumer agrees on namespacing without
// having to copy string literals around. Kept as package-level aliases
// for backwards compatibility with existing call sites in tests.
const (
	ValKeyManifestKey      = templates.KeyNseManifest
	ValKeyRepoManifestKey  = templates.KeyNseRepoManifest
	ValKeyScriptPrefix     = templates.KeyNseScriptPrefix
	ValKeyScriptMetaPrefix = templates.KeyNseScriptMetaPrefix
)

// NSERepoURL returns the NSE repository URL from env or the default.
var NSERepoURL = envOrDefault("NSE_REPO_URL", DefaultNSERepoURL)

// NSEBasePath is the base path where NSE scripts are stored.
var NSEBasePath = envOrDefault("NSE_BASE_PATH", DefaultNSEBasePath)

// envOrDefault returns the environment variable value or the provided default.
func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// Repository represents a single NSE script repository
type Repository struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// RepositoryList represents the manifest file structure
type RepositoryList struct {
	Repositories []Repository `json:"repositories"`
}

// LoadRepositoryList loads the built-in repository list from manifest.json
func LoadRepositoryList(path string) (*RepositoryList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read repository list: %w", err)
	}

	var repoList RepositoryList
	if err := json.Unmarshal(data, &repoList); err != nil {
		return nil, fmt.Errorf("failed to parse repository list: %w", err)
	}

	return &repoList, nil
}

// Script represents a single NSE script
type Script struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	Protocol string `json:"protocol"`
}

// Manifest represents the NSE scripts manifest
type Manifest struct {
	Name        string            `json:"name"`
	Version     string            `json:"version"`
	Description string            `json:"description"`
	Scripts     map[string]Script `json:"scripts"`
}

// ScriptContent represents a script's content and metadata in the KV store
type ScriptContent struct {
	Content   string   `json:"content"`   // The actual script content
	Metadata  Metadata `json:"metadata"`  // Script metadata
	UpdatedAt int64    `json:"updatedAt"` // Unix timestamp of last update
	// RepoSHA256 is the hex SHA-256 of the last body the module repository
	// provided for this script. When the stored body still hashes to it, the
	// script is unedited and a newer repository body replaces it. Envelopes
	// written before this field existed have no hash (see manifest_sync.go).
	RepoSHA256 string `json:"repoSha256,omitempty"`
	// RepoCommit is the module repository commit that provided RepoSHA256.
	RepoCommit string `json:"repoCommit,omitempty"`
}

// Metadata represents additional information about a script
type Metadata struct {
	Author      string   `json:"author"`
	Tags        []string `json:"tags"`
	Description string   `json:"description"`
}

// LoadManifest loads the manifest from the specified path
func LoadManifest(path string) (*Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read manifest file: %w", err)
	}

	var manifest Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("failed to parse manifest: %w", err)
	}

	return &manifest, nil
}

// SaveManifest saves the manifest to the specified path
func SaveManifest(manifest *Manifest, path string) error {
	data, err := json.MarshalIndent(manifest, "", "    ")
	if err != nil {
		return fmt.Errorf("failed to marshal manifest: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return fmt.Errorf("failed to create manifest directory: %w", err)
	}

	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("failed to write manifest file: %w", err)
	}

	return nil
}

// Runtime module-update configuration. These are read once at process start;
// tests and callers may override the fields on RepoManager directly.
const (
	// DefaultNSERepoRef is the branch, tag or commit fetched by runtime updates.
	DefaultNSERepoRef = "main"
	// DefaultNSESyncInterval is the period between automatic update checks.
	DefaultNSESyncInterval = time.Hour
	// DefaultNSEFetchTimeout bounds every git network operation.
	DefaultNSEFetchTimeout = 60 * time.Second
)

// NSERepoRef is the ref fetched by runtime updates (NSE_REPO_REF, default "main").
var NSERepoRef = envOrDefault("NSE_REPO_REF", DefaultNSERepoRef)

// NSEAutoUpdate reports whether runtime updates may touch the network
// (NSE_AUTO_UPDATE, default true). "false" makes every update a no-op so
// air-gapped installs only ever use the tree baked into the image.
var NSEAutoUpdate = parseBoolEnv("NSE_AUTO_UPDATE", true)

// NSESyncInterval returns the periodic update interval (NSE_SYNC_INTERVAL, a Go
// duration, default 1h). Zero disables the periodic check; startup and manual
// sync_modules triggers still run. Invalid values fall back to the default.
func NSESyncInterval() time.Duration {
	raw := strings.TrimSpace(os.Getenv("NSE_SYNC_INTERVAL"))
	if raw == "" {
		return DefaultNSESyncInterval
	}
	if raw == "0" {
		return 0
	}
	value, err := time.ParseDuration(raw)
	if err != nil || value < 0 {
		slog.Warn("invalid NSE_SYNC_INTERVAL, using default", "value", raw, "default", DefaultNSESyncInterval)
		return DefaultNSESyncInterval
	}
	return value
}

// NSEFetchTimeout returns the timeout bounding every git network fetch
// (NSE_FETCH_TIMEOUT, a Go duration, default 60s). Invalid or non-positive
// values fall back to the default.
func NSEFetchTimeout() time.Duration {
	raw := strings.TrimSpace(os.Getenv("NSE_FETCH_TIMEOUT"))
	if raw == "" {
		return DefaultNSEFetchTimeout
	}
	value, err := time.ParseDuration(raw)
	if err != nil || value <= 0 {
		slog.Warn("invalid NSE_FETCH_TIMEOUT, using default", "value", raw, "default", DefaultNSEFetchTimeout)
		return DefaultNSEFetchTimeout
	}
	return value
}

func parseBoolEnv(key string, fallback bool) bool {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	value, err := strconv.ParseBool(raw)
	if err != nil {
		slog.Warn("invalid boolean environment value, using default", "key", key, "value", raw, "default", fallback)
		return fallback
	}
	return value
}
