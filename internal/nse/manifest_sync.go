package nse

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/SiriusScan/go-api/sirius/store"
	"github.com/SiriusScan/go-api/sirius/store/templates"
)

const catalogAttempts = 8

var catalogIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

type catalogSource struct {
	Type       string `json:"type"`
	Repository string `json:"repository,omitempty"`
}

type catalogRevision struct {
	manager *RepoManager
	commit  string
}

type catalogScript struct {
	repository string
	basePath   string
	rawID      string
	script     Script
	body       string       // repository body at the checked-out commit
	commit     string       // repository HEAD, "" when unknown
	manager    *RepoManager // repository that provided the entry
}

// SyncOptions carries update context into a catalog sync.
type SyncOptions struct {
	// PreviousCommits maps a repository directory (filepath.Clean of the path
	// the catalog uses, BasePath/../<name>) to the commit that was checked out
	// before the latest update. It lets sync recognise unedited legacy bodies
	// stored before repoSha256 existed.
	PreviousCommits map[string]string
	// FreshRepos marks repository directories that were just fetched from
	// upstream. Their tree is the newest known content, so the downgrade guard
	// (which protects newer ValKey bodies from an older baked tree) is skipped.
	FreshRepos map[string]bool
}

// SyncReport summarises one catalog sync.
type SyncReport struct {
	Added     int      // scripts seeded into ValKey from the repository
	Updated   int      // unedited scripts replaced by a newer repository body
	Kept      int      // user-edited (or newer) ValKey bodies kept over the repository
	Unchanged int      // scripts already equal to the repository body
	Skipped   int      // invalid manifest entries skipped
	Failed    int      // scripts whose stored content could not be used
	SkipNotes []string // one human-readable reason per skipped entry
	// Removed counts repository scripts removed upstream whose unedited
	// entry and stored body were deleted from the catalog.
	Removed int
	// Retained counts repository scripts removed upstream that were kept
	// because the user modified their stored body.
	Retained int
	// KeptNotes names every script whose user-modified body was kept (over a
	// newer repository body or after removal upstream).
	KeptNotes []string
}

type skippedEntry struct{ repository, id, reason string }

type scriptFile struct{ path, content string }

func atomicUpdater(kv store.KVStore) (store.AtomicValueUpdater, error) {
	updater, ok := kv.(store.AtomicValueUpdater)
	if !ok {
		return nil, fmt.Errorf("NSE store does not support atomic catalog updates")
	}
	return updater, nil
}

func missingCatalogKey(err error) bool {
	// The exact legacy errors support older in-memory adapters without treating
	// an arbitrary transport error containing "not found" as confirmed absence.
	return errors.Is(err, store.ErrKeyNotFound) || err != nil && (err.Error() == "key not found" || err.Error() == "valkey nil message")
}

func readCatalogValue(ctx context.Context, kv store.KVStore, key string) (*string, error) {
	response, err := kv.GetValue(ctx, key)
	if missingCatalogKey(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &response.Message.Value, nil
}

func catalogObject(raw []byte, label string) (map[string]json.RawMessage, error) {
	var value map[string]json.RawMessage
	if err := json.Unmarshal(raw, &value); err != nil || value == nil {
		return nil, fmt.Errorf("invalid %s: expected JSON object", label)
	}
	return value, nil
}

func readCatalog(raw *string) (map[string]json.RawMessage, map[string]json.RawMessage, map[string]string, map[string]bool, error) {
	root := make(map[string]json.RawMessage)
	entries := make(map[string]json.RawMessage)
	ids := make(map[string]string)
	deleted := make(map[string]bool)
	if raw == nil {
		return root, entries, ids, deleted, nil
	}
	var err error
	root, err = catalogObject([]byte(*raw), "NSE manifest")
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if scripts, ok := root["scripts"]; ok {
		entries, err = catalogObject(scripts, "NSE manifest scripts")
		if err != nil {
			return nil, nil, nil, nil, err
		}
	}
	for id, entry := range entries {
		canonical := templates.CanonicalScriptID(id)
		if !catalogIDPattern.MatchString(canonical) || templates.CanonicalScriptID(canonical) != canonical {
			return nil, nil, nil, nil, fmt.Errorf("empty canonical script ID %q", id)
		}
		if other, found := ids[canonical]; found {
			return nil, nil, nil, nil, fmt.Errorf("ambiguous script IDs %q and %q", other, id)
		}
		if _, err := catalogObject(entry, "script "+id); err != nil {
			return nil, nil, nil, nil, err
		}
		ids[canonical] = id
	}
	if data, ok := root["deletedScripts"]; ok {
		if err := json.Unmarshal(data, &deleted); err != nil || deleted == nil {
			return nil, nil, nil, nil, fmt.Errorf("invalid NSE deletion markers")
		}
		for id, value := range deleted {
			if !value || !catalogIDPattern.MatchString(id) || templates.CanonicalScriptID(id) != id {
				return nil, nil, nil, nil, fmt.Errorf("invalid NSE deletion marker %q", id)
			}
			if _, exists := ids[id]; exists {
				return nil, nil, nil, nil, fmt.Errorf("NSE script %q is both present and deleted", id)
			}
		}
	}
	return root, entries, ids, deleted, nil
}

func entrySource(raw json.RawMessage) (catalogSource, error) {
	entry, err := catalogObject(raw, "script entry")
	if err != nil {
		return catalogSource{}, err
	}
	var source catalogSource
	if data, ok := entry["source"]; ok {
		if err := json.Unmarshal(data, &source); err != nil || source.Type == "" {
			return source, fmt.Errorf("invalid NSE script ownership")
		}
		if source.Type == "repository" && source.Repository == "" {
			return source, fmt.Errorf("repository ownership requires a repository name")
		}
	}
	return source, nil
}

// collectCatalog validates every repository before publishing any script data.
// Repository-level problems (bad name, unreadable manifest) fail the whole
// sync so a broken checkout never prunes its published entries. Individual
// manifest entries that are invalid (bad ID, unsafe path, symlink, missing
// file, duplicate ID) are skipped and reported; the rest of the catalog still
// syncs. Colliding IDs are all skipped: picking one would be arbitrary.
func (sm *SyncManager) collectCatalog(ctx context.Context, repositories *RepositoryList, revisions map[string]catalogRevision) (scripts map[string]catalogScript, first *Manifest, skipped map[string]bool, notes []skippedEntry, err error) {
	scripts = make(map[string]catalogScript)
	skipped = make(map[string]bool)
	conflicted := make(map[string]bool)
	seen := make(map[string]bool)
	for _, repo := range repositories.Repositories {
		if repo.Name == "" || repo.Name == "." || repo.Name == ".." || filepath.Base(repo.Name) != repo.Name || strings.Contains(repo.Name, `\`) {
			return nil, nil, nil, nil, fmt.Errorf("invalid repository name %q", repo.Name)
		}
		if seen[repo.Name] {
			return nil, nil, nil, nil, fmt.Errorf("duplicate repository name %q", repo.Name)
		}
		seen[repo.Name] = true
		repoPath := filepath.Clean(filepath.Join(sm.repoManager.BasePath, "..", repo.Name))
		manager := NewRepoManager(repoPath, repo.URL)
		manager.runGit = sm.repoManager.runGit
		if !manager.isGitRepo() {
			return nil, nil, nil, nil, fmt.Errorf("repository %q is not a git repository at %q", repo.Name, repoPath)
		}
		manifest, manifestErr := manager.GetManifest()
		if manifestErr != nil {
			return nil, nil, nil, nil, fmt.Errorf("failed to get manifest from repository %q: %w", repo.Name, manifestErr)
		}
		if manifest.Scripts == nil {
			return nil, nil, nil, nil, fmt.Errorf("repository %q has no scripts object", repo.Name)
		}
		if first == nil {
			first = manifest
		}
		commit, _ := manager.HeadCommit(ctx)
		revisions[repo.Name] = catalogRevision{manager: manager, commit: commit}
		ids := make([]string, 0, len(manifest.Scripts))
		for id := range manifest.Scripts {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			script := manifest.Scripts[id]
			canonical := templates.CanonicalScriptID(id)
			validID := catalogIDPattern.MatchString(canonical) && templates.CanonicalScriptID(canonical) == canonical
			skip := func(reason string) {
				if validID {
					skipped[canonical] = true
				}
				notes = append(notes, skippedEntry{repository: repo.Name, id: id, reason: reason})
			}
			if !validID {
				skip("invalid script ID")
				continue
			}
			if conflicted[canonical] {
				skip("duplicate canonical script ID")
				continue
			}
			if other, exists := scripts[canonical]; exists {
				delete(scripts, canonical)
				conflicted[canonical] = true
				notes = append(notes, skippedEntry{repository: other.repository, id: other.rawID, reason: fmt.Sprintf("duplicate canonical script ID %q (also %q in %q)", canonical, id, repo.Name)})
				skip(fmt.Sprintf("duplicate canonical script ID %q (also %q in %q)", canonical, other.rawID, other.repository))
				continue
			}
			if pathErr := catalogScriptPath(script.Path); pathErr != nil {
				skip(pathErr.Error())
				continue
			}
			path, pathErr := safeScriptPath(repoPath, script.Path)
			if pathErr != nil {
				skip(pathErr.Error())
				continue
			}
			info, statErr := os.Lstat(path)
			if statErr != nil || !info.Mode().IsRegular() {
				skip(fmt.Sprintf("script file %q is missing or not a regular file", script.Path))
				continue
			}
			var data []byte
			var readErr error
			if commit != "" {
				data, readErr = manager.FileAtCommit(ctx, commit, script.Path)
			} else {
				data, readErr = os.ReadFile(path)
			}
			if readErr != nil || strings.TrimSpace(string(data)) == "" {
				skip(fmt.Sprintf("script file %q is unreadable or empty", script.Path))
				continue
			}
			scripts[canonical] = catalogScript{repository: repo.Name, basePath: repoPath, rawID: id, script: script, body: string(data), commit: commit, manager: manager}
		}
	}
	return scripts, first, skipped, notes, nil
}

// catalogScriptPath limits catalog sync to NSE files under nse/ (the
// sirius-scripts layout) or the legacy scripts/ layout: the cleaned path
// must be nse/<...>.nse or scripts/<...>.nse with no .git component, so the
// sync can never read or write repository metadata or arbitrary files.
func catalogScriptPath(path string) error {
	clean := filepath.ToSlash(filepath.Clean(path))
	for _, prefix := range []string{"nse/", "scripts/"} {
		if !strings.HasPrefix(clean, prefix) || !strings.HasSuffix(clean, ".nse") || len(clean) <= len(prefix+".nse") {
			continue
		}
		for _, component := range strings.Split(clean, "/") {
			if strings.EqualFold(component, ".git") {
				return fmt.Errorf("script path %q enters .git", path)
			}
		}
		return nil
	}
	return fmt.Errorf("script path %q must be nse/<name>.nse or scripts/<name>.nse", path)
}

func safeScriptPath(base, path string) (string, error) {
	clean := filepath.Clean(path)
	if path == "" || filepath.IsAbs(path) || clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("script path %q escapes its repository", path)
	}
	// Existing symlink components are not safe execution destinations, even
	// when the lexical path is beneath the repository. Reject them rather
	// than follow a link into another repository or outside the checkout.
	current := base
	if info, err := os.Lstat(current); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("repository path is a symlink")
	}
	for _, component := range strings.Split(clean, string(os.PathSeparator)) {
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("script path %q contains a symlink", path)
		}
	}
	return filepath.Join(base, clean), nil
}

func (sm *SyncManager) syncCatalog(ctx context.Context, opts SyncOptions) (SyncReport, error) {
	updater, err := atomicUpdater(sm.kvStore)
	if err != nil {
		return SyncReport{}, err
	}
	for attempt := 0; attempt < catalogAttempts; attempt++ {
		var report SyncReport
		if err := ctx.Err(); err != nil {
			return report, err
		}
		if _, err := sm.loadRepositories(ctx); err != nil {
			return report, err
		}
		repoRaw, err := readCatalogValue(ctx, sm.kvStore, ValKeyRepoManifestKey)
		if err != nil {
			return report, err
		}
		if repoRaw == nil {
			continue
		}
		var repositories RepositoryList
		if err := json.Unmarshal([]byte(*repoRaw), &repositories); err != nil || repositories.Repositories == nil {
			return report, fmt.Errorf("invalid NSE repository list")
		}
		migratingDefault := false
		for i, repo := range repositories.Repositories {
			if repo.Name == legacyNSERepoName && strings.TrimSuffix(repo.URL, ".git") == strings.TrimSuffix(legacyNSERepoURL, ".git") {
				// Only migrate when the replacement checkout is installed;
				// otherwise keep serving the legacy checkout instead of
				// pointing the catalog at a missing repository.
				replacementPath := filepath.Clean(filepath.Join(sm.repoManager.BasePath, "..", defaultNSERepoName))
				if !NewRepoManager(replacementPath, DefaultNSERepoURL).isGitRepo() {
					continue
				}
				repositories.Repositories[i] = Repository{Name: defaultNSERepoName, URL: DefaultNSERepoURL}
				migratingDefault = true
			}
		}
		revisions := make(map[string]catalogRevision, len(repositories.Repositories))
		candidates, first, skipped, notes, err := sm.collectCatalog(ctx, &repositories, revisions)
		if err != nil {
			return report, err
		}
		manifestRaw, err := readCatalogValue(ctx, sm.kvStore, ValKeyManifestKey)
		if err != nil {
			return report, fmt.Errorf("read NSE manifest: %w", err)
		}
		root, entries, ids, deleted, err := readCatalog(manifestRaw)
		if err != nil {
			return report, err
		}
		expected := map[string]*string{ValKeyRepoManifestKey: repoRaw, ValKeyManifestKey: manifestRaw}
		updates := make(map[string]*string)
		var files []scriptFile
		var failures []error

		// Prune only entries explicitly owned by the scanner. Legacy/custom entries
		// and all content envelopes survive removal from a repository; retained
		// content may be a user override, so repository sync never deletes it.
		// Entries skipped as invalid this cycle are left exactly as published.
		for id, rawID := range ids {
			if skipped[id] {
				continue
			}
			source, err := entrySource(entries[rawID])
			if err != nil {
				return report, fmt.Errorf("script %q: %w", id, err)
			}
			candidate, found := candidates[id]
			if source.Type == "repository" && (!found || candidate.repository != source.Repository) {
				if found {
					// Ownership transfer is allowed when a repository is replaced
					// in nse:repo-manifest: the add/update loop below re-homes the
					// entry under the new repository while readCandidateContent
					// still sees the previous owner's body. Simultaneous duplicate
					// IDs across configured repositories are skipped by
					// collectCatalog, and readCatalog rejects any ID present in
					// both scripts and deletedScripts, so continuing here cannot
					// resurrect a deleted entry.
					continue
				}
				if _, configured := revisions[source.Repository]; !configured && len(repositories.Repositories) > 0 {
					// The owning repository was replaced or removed while other
					// repositories remain configured: prune the entry but preserve
					// its stored body, which may be a user override.
					delete(entries, rawID)
					delete(ids, id)
					report.Removed++
					continue
				}
				// Removed upstream within a still-configured repository (or no
				// repository remains configured): drop the entry and its
				// unedited body; keep (and report) a body the user modified.
				removal, err := sm.removedUpstream(ctx, id, rawID, entries[rawID], source, revisions[source.Repository], opts, expected)
				if err != nil {
					return report, fmt.Errorf("script %q: %w", id, err)
				}
				if removal.skip {
					continue
				}
				if removal.keep {
					report.Retained++
					report.KeptNotes = append(report.KeptNotes, id)
					if removal.path != "" && removal.body != "" {
						files = append(files, scriptFile{path: removal.path, content: removal.body})
					}
					continue
				}
				delete(entries, rawID)
				delete(ids, id)
				if removal.contentKey != "" {
					updates[removal.contentKey] = nil
				}
				report.Removed++
			}
		}
		sorted := make([]string, 0, len(candidates))
		for id := range candidates {
			sorted = append(sorted, id)
		}
		sort.Strings(sorted)
		for _, id := range sorted {
			if deleted[id] {
				continue
			}
			candidate := candidates[id]
			key := templates.NseScriptKey(id)
			content, contentKey, err := sm.readCandidateContent(ctx, id, []string{candidate.rawID, ids[id]}, expected)
			if err != nil {
				return report, fmt.Errorf("read script %q: %w", id, err)
			}
			var body string
			if content != nil {
				body, err = extractScriptContent(*content)
				if err != nil {
					report.Failed++
					failures = append(failures, fmt.Errorf("repository %q script %q: %w", candidate.repository, id, err))
					continue
				}
				// Migrate a legacy body only after validation and in the same CAS
				// as its canonical destination and the catalog publication.
				if contentKey != key {
					updates[key] = content
					updates[contentKey] = nil
				}
				decision := precedenceKeepStored
				if body == candidate.body {
					decision = precedenceUnchanged
				}
				// Explicitly custom-owned entries never take repository content.
				// Unmarked legacy entries do, under the same edit detection.
				if rawID, exists := ids[id]; !exists || entryOwnedByRepository(entries[rawID]) {
					decision = sm.repositoryPrecedence(ctx, candidate, *content, body, opts)
				}
				switch decision {
				case precedenceTakeRepository, precedenceStamp:
					refreshed, envelopeErr := repositoryEnvelope(*content, candidate, decision == precedenceTakeRepository)
					if envelopeErr != nil {
						return report, envelopeErr
					}
					updates[key] = &refreshed
					if decision == precedenceTakeRepository {
						body = candidate.body
						report.Updated++
					} else {
						report.Unchanged++
					}
				case precedenceKeepStored:
					report.Kept++
					report.KeptNotes = append(report.KeptNotes, id)
				default:
					report.Unchanged++
				}
			} else {
				// A missing custom/legacy body is not permission to replace it
				// with an unrelated repository script sharing the same ID.
				if rawID, exists := ids[id]; exists {
					source, sourceErr := entrySource(entries[rawID])
					if sourceErr != nil {
						return report, sourceErr
					}
					if source.Type != "repository" {
						report.Failed++
						failures = append(failures, fmt.Errorf("repository %q script %q: custom or unclassified content is missing", candidate.repository, id))
						continue
					}
				}
				body = candidate.body
				record, marshalErr := json.Marshal(ScriptContent{Content: body, Metadata: Metadata{Author: "System", Tags: []string{candidate.script.Protocol}, Description: fmt.Sprintf("NSE script for %s protocol", candidate.script.Protocol)}, UpdatedAt: time.Now().Unix(), RepoSHA256: bodyDigest(body), RepoCommit: candidate.commit})
				if marshalErr != nil {
					return report, marshalErr
				}
				value := string(record)
				updates[key] = &value
				report.Added++
			}
			rawID, exists := ids[id]
			entry := make(map[string]json.RawMessage)
			source := catalogSource{}
			if exists {
				entry, _ = catalogObject(entries[rawID], "script")
				source, err = entrySource(entries[rawID])
				if err != nil {
					return report, err
				}
			}
			// Never reinterpret protocol or content flags as ownership. An unmarked
			// existing entry could be a user-created script with the same ID.
			if !exists || source.Type == "repository" {
				fields := map[string]any{"name": candidate.script.Name, "path": candidate.script.Path, "protocol": candidate.script.Protocol, "source": catalogSource{Type: "repository", Repository: candidate.repository}}
				for key, value := range fields {
					entry[key], _ = json.Marshal(value)
				}
				raw, err := json.Marshal(entry)
				if err != nil {
					return report, err
				}
				if exists {
					delete(entries, rawID)
				}
				entries[id] = raw
			}
			path, err := safeScriptPath(candidate.basePath, candidate.script.Path)
			if err != nil {
				return report, err
			}
			files = append(files, scriptFile{path: path, content: body})
		}
		if migratingDefault {
			if err := errors.Join(failures...); err != nil {
				return report, fmt.Errorf("validate replacement NSE catalog: %w", err)
			}
			repositoryJSON, err := json.Marshal(repositories)
			if err != nil {
				return report, err
			}
			value := string(repositoryJSON)
			updates[ValKeyRepoManifestKey] = &value
		}
		if first != nil && (manifestRaw == nil || migratingDefault && string(root["name"]) == `"sirius-nse"` && first.Name == defaultNSERepoName) {
			root["name"], _ = json.Marshal(first.Name)
			root["version"], _ = json.Marshal(first.Version)
			root["description"], _ = json.Marshal(first.Description)
		}
		root["scripts"], err = json.Marshal(entries)
		if err != nil {
			return report, err
		}
		data, err := json.Marshal(root)
		if err != nil {
			return report, err
		}
		value := string(data)
		updates[ValKeyManifestKey] = &value
		committed, err := updater.CompareAndSwapValues(ctx, expected, updates)
		if err != nil {
			return report, fmt.Errorf("publish NSE catalog: %w", err)
		}
		if !committed {
			continue
		} // A UI edit/delete or repository change won. Reread.
		for _, note := range notes {
			slog.Warn("Skipping invalid NSE manifest entry", "repository", note.repository, "script_id", note.id, "reason", note.reason)
			report.SkipNotes = append(report.SkipNotes, fmt.Sprintf("%s/%s: %s", note.repository, note.id, note.reason))
		}
		report.Skipped = len(notes)
		sort.Strings(report.KeptNotes)
		for _, file := range files {
			if err := writeScriptFile(file.path, file.content); err != nil {
				failures = append(failures, err)
			}
		}
		return report, errors.Join(failures...)
	}
	return SyncReport{}, fmt.Errorf("NSE catalog changed during synchronization; retry later")
}

// upstreamRemoval is the disposition of a repository-owned catalog entry
// whose script no longer exists upstream.
type upstreamRemoval struct {
	skip       bool   // the installed revision may predate this entry
	keep       bool   // the stored body was modified by the user
	contentKey string // key holding the stored body ("" when none)
	body       string // stored body, for keeping a kept script runnable
	path       string // safe on-disk path for a kept body ("" when unsafe)
}

// removedUpstream decides whether a repository-owned entry removed upstream
// is unedited (removed with its body) or user-modified (kept). A body is
// unedited when it still hashes to the envelope's repoSha256, or, for legacy
// envelopes without a hash, when it equals the file at the commit checked out
// before this update. A body that cannot be classified is kept.
func (sm *SyncManager) removedUpstream(ctx context.Context, id, rawID string, entry json.RawMessage, source catalogSource, revision catalogRevision, opts SyncOptions, expected map[string]*string) (upstreamRemoval, error) {
	var removal upstreamRemoval
	content, contentKey, err := sm.readCandidateContent(ctx, id, []string{rawID}, expected)
	if err != nil {
		return removal, err
	}
	if content == nil {
		return removal, nil
	}
	removal.contentKey = contentKey
	var meta struct {
		RepoSHA256 string `json:"repoSha256"`
		RepoCommit string `json:"repoCommit"`
	}
	if strings.HasPrefix(strings.TrimSpace(*content), "{") {
		_ = json.Unmarshal([]byte(*content), &meta)
	}
	repoPath := filepath.Clean(filepath.Join(sm.repoManager.BasePath, "..", source.Repository))
	if revision.manager != nil && repositoryMayBeOlder(ctx, revision.manager, meta.RepoCommit, revision.commit, opts.FreshRepos[repoPath]) {
		removal.skip = true
		return removal, nil
	}
	body, err := extractScriptContent(*content)
	if err != nil {
		removal.keep = true
		return removal, nil
	}
	var fields struct {
		Path string `json:"path"`
	}
	_ = json.Unmarshal(entry, &fields)
	unedited := false
	switch {
	case meta.RepoSHA256 != "":
		unedited = bodyDigest(body) == meta.RepoSHA256
	case opts.PreviousCommits[repoPath] != "" && catalogScriptPath(fields.Path) == nil:
		manager := NewRepoManager(repoPath, "")
		manager.runGit = sm.repoManager.runGit
		old, readErr := manager.FileAtCommit(ctx, opts.PreviousCommits[repoPath], fields.Path)
		unedited = readErr == nil && string(old) == body
	}
	if unedited {
		return removal, nil
	}
	removal.keep, removal.body = true, body
	if catalogScriptPath(fields.Path) == nil && filepath.Base(repoPath) == source.Repository {
		if path, pathErr := safeScriptPath(repoPath, fields.Path); pathErr == nil {
			removal.path = path
		}
	}
	return removal, nil
}

type precedence int

const (
	precedenceUnchanged      precedence = iota // stored body equals the repository body
	precedenceStamp                            // equal body; record the repository hash
	precedenceTakeRepository                   // unedited stored body; take the new repository body
	precedenceKeepStored                       // user edit (or newer stored body); keep it
)

func entryOwnedByRepository(raw json.RawMessage) bool {
	source, err := entrySource(raw)
	return err == nil && (source.Type == "" || source.Type == "repository")
}

func bodyDigest(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

// repositoryPrecedence decides whether a stored script body or the checked-out
// repository body wins. The rule (documented in README.md):
//
//  1. Equal bodies: nothing to do (the envelope is stamped with the repository
//     hash so later updates can recognise it as unedited).
//  2. The envelope carries repoSha256 and the stored body still hashes to it:
//     the user never edited it, so the repository body wins.
//  3. Legacy envelope without repoSha256: the stored body is unedited only if
//     it equals the file at the commit checked out before this update
//     (git show <old>:<path>); then the repository body wins.
//  4. Anything else is a user edit and is kept, exactly as before.
//
// Downgrade guard: when the stored body came from a repository commit that is
// not an ancestor of the checked-out tree (for example a recreated container
// that could not fetch and still has the older baked tree), the stored body is
// kept unless the tree was just fetched from upstream.
func (sm *SyncManager) repositoryPrecedence(ctx context.Context, candidate catalogScript, raw, stored string, opts SyncOptions) precedence {
	var meta struct {
		RepoSHA256 string `json:"repoSha256"`
		RepoCommit string `json:"repoCommit"`
	}
	isEnvelope := strings.HasPrefix(strings.TrimSpace(raw), "{")
	if isEnvelope {
		_ = json.Unmarshal([]byte(raw), &meta)
	}
	repoDigest := bodyDigest(candidate.body)
	if stored == candidate.body {
		if isEnvelope && meta.RepoSHA256 != repoDigest {
			return precedenceStamp
		}
		return precedenceUnchanged
	}
	unedited := false
	if meta.RepoSHA256 != "" {
		unedited = bodyDigest(stored) == meta.RepoSHA256
	} else if previous := opts.PreviousCommits[filepath.Clean(candidate.basePath)]; previous != "" && candidate.manager != nil {
		old, err := candidate.manager.FileAtCommit(ctx, previous, candidate.script.Path)
		unedited = err == nil && string(old) == stored
	}
	if !unedited {
		return precedenceKeepStored
	}
	if repositoryMayBeOlder(ctx, candidate.manager, meta.RepoCommit, candidate.commit, opts.FreshRepos[candidate.basePath]) {
		return precedenceKeepStored
	}
	return precedenceTakeRepository
}

func repositoryMayBeOlder(ctx context.Context, manager *RepoManager, stored, installed string, fresh bool) bool {
	if stored == "" || installed == "" || stored == installed || fresh {
		return false
	}
	ok, err := manager.IsAncestor(ctx, stored, installed)
	return err != nil || !ok
}

// repositoryEnvelope records the repository body hash (and, when replace is
// set, the new body) while preserving every other stored field.
func repositoryEnvelope(raw string, candidate catalogScript, replace bool) (string, error) {
	now := time.Now().Unix()
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "{") {
		record, err := catalogObject([]byte(trimmed), "script content")
		if err != nil {
			return "", err
		}
		record["repoSha256"], _ = json.Marshal(bodyDigest(candidate.body))
		if candidate.commit != "" {
			record["repoCommit"], _ = json.Marshal(candidate.commit)
		} else {
			delete(record, "repoCommit")
		}
		if replace {
			record["content"], _ = json.Marshal(candidate.body)
			record["updatedAt"], _ = json.Marshal(now)
			if _, ok := record["updated_at"]; ok {
				record["updated_at"] = record["updatedAt"]
			}
		}
		data, err := json.Marshal(record)
		return string(data), err
	}
	data, err := json.Marshal(ScriptContent{Content: candidate.body, Metadata: Metadata{Author: "System", Tags: []string{candidate.script.Protocol}, Description: fmt.Sprintf("NSE script for %s protocol", candidate.script.Protocol)}, UpdatedAt: now, RepoSHA256: bodyDigest(candidate.body), RepoCommit: candidate.commit})
	return string(data), err
}

// Readers see either the old or complete new file, never a truncated script.
func writeScriptFile(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".nse-sync-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if _, err = temp.WriteString(content); err != nil {
		temp.Close()
		return err
	}
	if err = temp.Chmod(0644); err != nil {
		temp.Close()
		return err
	}
	if err = temp.Close(); err != nil {
		return err
	}
	return os.Rename(temp.Name(), path)
}

// Older direct content helpers use the same manifest guard as UI/REST writers.
// They cannot restore a deleted body or replace a concurrent edit with a stale
// read. A failed CAS is returned to the caller rather than blindly retried.
func (sm *SyncManager) writeGuardedContent(ctx context.Context, id string, content *ScriptContent, create bool) error {
	updater, err := atomicUpdater(sm.kvStore)
	if err != nil {
		return err
	}
	if content == nil || strings.TrimSpace(content.Content) == "" {
		return fmt.Errorf("script content is empty")
	}
	id = templates.CanonicalScriptID(id)
	if !catalogIDPattern.MatchString(id) || templates.CanonicalScriptID(id) != id {
		return fmt.Errorf("empty script ID")
	}
	manifest, err := readCatalogValue(ctx, sm.kvStore, ValKeyManifestKey)
	if err != nil {
		return err
	}
	_, _, ids, deleted, err := readCatalog(manifest)
	if err != nil {
		return err
	}
	if deleted[id] {
		return fmt.Errorf("script %q was deleted", id)
	}
	if !create {
		if _, exists := ids[id]; !exists {
			return fmt.Errorf("script %q is not in the catalog", id)
		}
	}
	key := templates.NseScriptKey(id)
	expected := map[string]*string{ValKeyManifestKey: manifest}
	current, sourceKey, err := sm.readCandidateContent(ctx, id, []string{ids[id]}, expected)
	if err != nil {
		return err
	}
	if create && current != nil {
		return fmt.Errorf("script %q changed during synchronization", id)
	}
	value, err := json.Marshal(content)
	if err != nil {
		return err
	}
	if !create && current != nil {
		if _, err := extractScriptContent(*current); err != nil {
			return err
		}
		if strings.HasPrefix(strings.TrimSpace(*current), "{") {
			original, err := catalogObject([]byte(*current), "script content")
			if err != nil {
				return err
			}
			incoming, _ := catalogObject(value, "script update")
			metadata := make(map[string]json.RawMessage)
			if data, ok := original["metadata"]; ok {
				metadata, err = catalogObject(data, "script metadata")
				if err != nil {
					return err
				}
			}
			fields, _ := catalogObject(incoming["metadata"], "script metadata update")
			for key, data := range fields {
				metadata[key] = data
			}
			incoming["metadata"], _ = json.Marshal(metadata)
			for key, data := range incoming {
				original[key] = data
			}
			if _, hasRESTTimestamp := original["updated_at"]; hasRESTTimestamp {
				original["updated_at"] = incoming["updatedAt"]
			}
			value, err = json.Marshal(original)
			if err != nil {
				return err
			}
		}
	}
	encoded := string(value)
	updates := map[string]*string{key: &encoded}
	if sourceKey != "" && sourceKey != key {
		updates[sourceKey] = nil
	}
	ok, err := updater.CompareAndSwapValues(ctx, expected, updates)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("script %q changed during synchronization", id)
	}
	return nil
}

// This compatibility helper is additive only. It must not be used as a reset:
// removing all catalog provenance would erase custom entries and tombstones.
func (sm *SyncManager) mergeRepositoryManifest(ctx context.Context, manifest *Manifest) error {
	if manifest == nil || manifest.Name == "" || len(manifest.Scripts) == 0 {
		return fmt.Errorf("empty NSE manifest replacement is unsafe; use Sync to reconcile repositories")
	}
	updater, err := atomicUpdater(sm.kvStore)
	if err != nil {
		return err
	}
	owner := filepath.Base(filepath.Clean(sm.repoManager.BasePath))
	repoRaw, err := readCatalogValue(ctx, sm.kvStore, ValKeyRepoManifestKey)
	if err != nil {
		return err
	}
	if repoRaw == nil {
		return fmt.Errorf("repository configuration is required for manifest merge")
	}
	var repositories RepositoryList
	if err := json.Unmarshal([]byte(*repoRaw), &repositories); err != nil {
		return err
	}
	owned := false
	for _, repository := range repositories.Repositories {
		if repository.Name == owner {
			owned = true
		}
	}
	if !owned {
		return fmt.Errorf("repository path %q has no configured owner", sm.repoManager.BasePath)
	}

	incoming := make(map[string]Script)
	for id, script := range manifest.Scripts {
		canonical := templates.CanonicalScriptID(id)
		if !catalogIDPattern.MatchString(canonical) || templates.CanonicalScriptID(canonical) != canonical {
			return fmt.Errorf("empty canonical script ID")
		}
		if _, exists := incoming[canonical]; exists {
			return fmt.Errorf("duplicate canonical script ID %q", canonical)
		}
		incoming[canonical] = script
	}
	for attempt := 0; attempt < catalogAttempts; attempt++ {
		raw, err := readCatalogValue(ctx, sm.kvStore, ValKeyManifestKey)
		if err != nil {
			return err
		}
		root, entries, ids, deleted, err := readCatalog(raw)
		if err != nil {
			return err
		}
		for id, script := range incoming {
			if deleted[id] {
				continue
			}
			rawID, exists := ids[id]
			entry := make(map[string]json.RawMessage)
			if exists {
				source, err := entrySource(entries[rawID])
				if err != nil {
					return err
				}
				if source.Type != "repository" {
					continue
				}
				if source.Repository != owner {
					return fmt.Errorf("script %q belongs to repository %q", id, source.Repository)
				}
				entry, _ = catalogObject(entries[rawID], "script")
				delete(entries, rawID)
			}
			for key, value := range map[string]any{"name": script.Name, "path": script.Path, "protocol": script.Protocol, "source": catalogSource{Type: "repository", Repository: owner}} {
				entry[key], _ = json.Marshal(value)
			}
			entries[id], _ = json.Marshal(entry)
		}
		if raw == nil {
			root["name"], _ = json.Marshal(manifest.Name)
			root["version"], _ = json.Marshal(manifest.Version)
			root["description"], _ = json.Marshal(manifest.Description)
		}
		root["scripts"], _ = json.Marshal(entries)
		encoded, err := json.Marshal(root)
		if err != nil {
			return err
		}
		value := string(encoded)
		ok, err := updater.CompareAndSwapValues(ctx, map[string]*string{ValKeyManifestKey: raw, ValKeyRepoManifestKey: repoRaw}, map[string]*string{ValKeyManifestKey: &value})
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
	}
	return fmt.Errorf("NSE catalog changed during manifest update; retry later")
}

func (sm *SyncManager) readCandidateContent(ctx context.Context, id string, aliases []string, expected map[string]*string) (*string, string, error) {
	keys := []string{templates.NseScriptKey(id)}
	seen := map[string]bool{keys[0]: true}
	for _, alias := range aliases {
		if alias == "" {
			continue
		}
		key := ValKeyScriptPrefix + alias
		if !seen[key] {
			keys = append(keys, key)
			seen[key] = true
		}
	}
	var content *string
	var source string
	for _, key := range keys {
		value, err := readCatalogValue(ctx, sm.kvStore, key)
		if err != nil {
			return nil, "", err
		}
		expected[key] = value
		if value != nil {
			if content != nil {
				return nil, "", fmt.Errorf("ambiguous canonical and legacy content for %q", id)
			}
			content, source = value, key
		}
	}
	return content, source, nil
}

func (sm *SyncManager) syncOneScriptContent(ctx context.Context, repoBasePath, rawID string, script Script) error {
	updater, err := atomicUpdater(sm.kvStore)
	if err != nil {
		return err
	}
	id := templates.CanonicalScriptID(rawID)
	if !catalogIDPattern.MatchString(id) || templates.CanonicalScriptID(id) != id {
		return fmt.Errorf("empty script ID")
	}
	path, err := safeScriptPath(repoBasePath, script.Path)
	if err != nil {
		return err
	}
	for attempt := 0; attempt < catalogAttempts; attempt++ {
		manifest, err := readCatalogValue(ctx, sm.kvStore, ValKeyManifestKey)
		if err != nil {
			return err
		}
		_, entries, ids, deleted, err := readCatalog(manifest)
		if err != nil {
			return err
		}
		if deleted[id] {
			return fmt.Errorf("script %q was deleted", id)
		}
		expected := map[string]*string{ValKeyManifestKey: manifest}
		content, sourceKey, err := sm.readCandidateContent(ctx, id, []string{rawID, ids[id]}, expected)
		if err != nil {
			return err
		}
		key := templates.NseScriptKey(id)
		updates := make(map[string]*string)
		var body string
		if content != nil {
			body, err = extractScriptContent(*content)
			if err != nil {
				return err
			}
			if sourceKey != key {
				updates[key] = content
				updates[sourceKey] = nil
			}
		} else {
			if entryID, exists := ids[id]; exists {
				source, err := entrySource(entries[entryID])
				if err != nil {
					return err
				}
				if source.Type != "repository" {
					return fmt.Errorf("custom or unclassified script %q is missing content", id)
				}
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			body = string(data)
			if strings.TrimSpace(body) == "" {
				return fmt.Errorf("local script %q is empty", id)
			}
			encoded, err := json.Marshal(ScriptContent{Content: body, Metadata: Metadata{Author: "System", Tags: []string{script.Protocol}, Description: fmt.Sprintf("NSE script for %s protocol", script.Protocol)}, UpdatedAt: time.Now().Unix()})
			if err != nil {
				return err
			}
			value := string(encoded)
			updates[key] = &value
		}
		ok, err := updater.CompareAndSwapValues(ctx, expected, updates)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		return writeScriptFile(path, body)
	}
	return fmt.Errorf("script %q changed during synchronization; retry later", id)
}
