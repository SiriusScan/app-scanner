package nse

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/SiriusScan/app-scanner/internal/scribe"
)

// GitOperations defines the interface for Git operations
type GitOperations interface {
	Clone(repoURL, targetPath string) error
	Fetch(repoPath string) error
	Reset(repoPath string) error
}

// DefaultGitOps implements GitOperations with the hardened git runner
// (execGit): non-interactive, protocol allow-listed, hook-free and bounded.
type DefaultGitOps struct{}

func (g *DefaultGitOps) Clone(repoURL, targetPath string) error {
	if err := ValidateRepoURL(repoURL); err != nil {
		return err
	}
	if strings.HasPrefix(targetPath, "-") || hasSpaceOrControl(targetPath) {
		return fmt.Errorf("invalid clone target %q", targetPath)
	}
	ctx, cancel := context.WithTimeout(context.Background(), DefaultNSEFetchTimeout)
	defer cancel()
	parent := filepath.Dir(targetPath)
	if output, err := execGit(ctx, parent, "clone", "--quiet", "--no-tags", "--no-recurse-submodules", "--", repoURL, targetPath); err != nil {
		return fmt.Errorf("failed to clone repository: %s: %w", output, err)
	}
	return nil
}

func (g *DefaultGitOps) Fetch(repoPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultNSEFetchTimeout)
	defer cancel()
	if output, err := execGit(ctx, repoPath, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--", "origin"); err != nil {
		return fmt.Errorf("failed to fetch repository: %s: %w", output, err)
	}
	return nil
}

func (g *DefaultGitOps) Reset(repoPath string) error {
	if output, err := execGit(context.Background(), repoPath, "reset", "--quiet", "--hard", "origin/main", "--"); err != nil {
		return fmt.Errorf("failed to reset repository: %s: %w", output, err)
	}
	return nil
}

// RepoManager handles NSE script repository operations
type RepoManager struct {
	BasePath string
	RepoURL  string
	// Ref is the branch, tag or commit fetched by Update (NSE_REPO_REF).
	Ref string
	// AutoUpdate gates every network operation in Update (NSE_AUTO_UPDATE).
	AutoUpdate bool
	// FetchTimeout bounds each git network operation in Update.
	FetchTimeout time.Duration
	gitOps       GitOperations
	// runGit executes one git command; tests wrap it to observe operations.
	runGit   func(ctx context.Context, dir string, args ...string) ([]byte, error)
	updateMu sync.Mutex
	fetchMu  sync.Mutex
}

// NewRepoManager creates a new RepoManager instance
func NewRepoManager(basePath string, repoURL string) *RepoManager {
	return &RepoManager{
		BasePath:     basePath,
		RepoURL:      repoURL,
		Ref:          NSERepoRef,
		AutoUpdate:   NSEAutoUpdate,
		FetchTimeout: DefaultNSEFetchTimeout,
		gitOps:       &DefaultGitOps{},
		runGit:       execGit,
	}
}

// SetGitOps sets the GitOperations implementation (useful for testing)
func (rm *RepoManager) SetGitOps(gitOps GitOperations) {
	rm.gitOps = gitOps
}

// EnsureRepo ensures the repository exists and is up to date
func (r *RepoManager) EnsureRepo() error {
	// Check if repository exists
	if !r.isGitRepo() {
		// Clone repository if it doesn't exist
		slog.Info("cloning repository", "path", r.BasePath)
		if err := r.gitOps.Clone(r.RepoURL, r.BasePath); err != nil {
			return fmt.Errorf("failed to clone repository: %w", err)
		}
	} else {
		// Update existing repository
		slog.Info("updating repository", "path", r.BasePath)
		if err := r.updateRepo(); err != nil {
			return fmt.Errorf("failed to update repository: %w", err)
		}
	}

	return nil
}

// isGitRepo checks if the directory is a Git repository
func (rm *RepoManager) isGitRepo() bool {
	gitDir := filepath.Join(rm.BasePath, ".git")
	if _, err := os.Stat(gitDir); err != nil {
		return false
	}
	return true
}

// updateRepo updates the NSE script repository
func (rm *RepoManager) updateRepo() error {
	slog.Info("updating NSE script repository", "path", rm.BasePath)

	// Fetch latest changes
	slog.Debug("fetching latest changes from remote repository")
	if err := rm.gitOps.Fetch(rm.BasePath); err != nil {
		return fmt.Errorf("failed to fetch repository: %w", err)
	}

	// Check if there are updates
	commitsPulled := "unknown"
	output, err := execGit(context.Background(), rm.BasePath, "rev-list", "--count", "HEAD..origin/main", "--")
	if err != nil {
		slog.Warn("failed to check for updates", "error", err)
	} else {
		commitsPulled = strings.TrimSpace(string(output))
	}

	// Reset to origin/main
	slog.Debug("resetting to latest remote version")
	if err := rm.gitOps.Reset(rm.BasePath); err != nil {
		return fmt.Errorf("failed to reset repository: %w", err)
	}

	slog.Info("repository update complete", "path", rm.BasePath, "commits_pulled", commitsPulled)
	return nil
}

// GetManifest returns the current manifest from the repository
func (rm *RepoManager) GetManifest() (*Manifest, error) {
	manifestPath := filepath.Join(rm.BasePath, ManifestFile)
	return LoadManifest(manifestPath)
}

// ErrAutoUpdateDisabled is returned by Update when NSE_AUTO_UPDATE=false.
var ErrAutoUpdateDisabled = errors.New("NSE module auto-update is disabled")

// UpdateResult describes one runtime update of the module repository.
type UpdateResult struct {
	OldCommit string // HEAD before the update ("" when unknown)
	NewCommit string // HEAD after the update (equals OldCommit when nothing moved)
	Changed   bool   // true when the working tree was reset to a new commit
}

// allowedGitProtocols is exported to every git process as GIT_ALLOW_PROTOCOL,
// allowing standard network and local transports while blocking dangerous
// helpers like ext:: and fd::.
const allowedGitProtocols = "https:http:ssh:file"

// gitCommandTimeout bounds every git command whose context has no earlier
// deadline. Network operations use RepoManager.FetchTimeout instead.
const gitCommandTimeout = 30 * time.Second

var (
	fullCommitPattern = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	refNamePattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,254}$`)
	scpHostPattern    = regexp.MustCompile(`^(?:[A-Za-z0-9._-]+@)?[A-Za-z0-9.-]+$`)
)

func hasSpaceOrControl(value string) bool {
	for _, r := range value {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// IsFullCommitSHA reports whether ref is a full 40-hex commit id. Such an
// NSE_REPO_REF pins the install: the scanner never moves away from it.
func IsFullCommitSHA(ref string) bool {
	return fullCommitPattern.MatchString(ref)
}

// ValidateRepoURL accepts https://, http://, ssh://, file://, scp-style ssh
// (user@host:path) and absolute local paths. It rejects remote-helper syntax
// (<transport>::<address>), option-like values and whitespace or control
// characters.
func ValidateRepoURL(raw string) error {
	if raw == "" {
		return fmt.Errorf("module repository URL is empty")
	}
	if strings.HasPrefix(raw, "-") || hasSpaceOrControl(raw) || strings.Contains(raw, "::") {
		return fmt.Errorf("invalid module repository URL %q", raw)
	}
	lower := strings.ToLower(raw)
	for _, scheme := range []string{"https://", "http://", "ssh://", "file://"} {
		if strings.HasPrefix(lower, scheme) {
			if len(raw) == len(scheme) {
				return fmt.Errorf("invalid module repository URL %q", raw)
			}
			if scheme == "http://" {
				slog.Warn("Using plaintext http:// module repository URL", "url", raw)
			}
			return nil
		}
	}
	if strings.Contains(raw, "://") {
		return fmt.Errorf("module repository URL scheme not allowed (https, http, ssh, file only): %q", raw)
	}
	if filepath.IsAbs(raw) {
		return nil
	}
	// scp-like ssh syntax: [user@]host:path, host without a slash.
	if host, path, ok := strings.Cut(raw, ":"); ok && path != "" && scpHostPattern.MatchString(host) {
		return nil
	}
	return fmt.Errorf("module repository URL must be https://, http://, ssh://, file://, user@host:path or an absolute path: %q", raw)
}

// ValidateRepoRef accepts a branch or tag name or a full commit SHA.
func ValidateRepoRef(ref string) error {
	if ref == "" || strings.HasPrefix(ref, "-") || hasSpaceOrControl(ref) {
		return fmt.Errorf("invalid module repository ref %q", ref)
	}
	if IsFullCommitSHA(ref) {
		return nil
	}
	if !refNamePattern.MatchString(ref) || strings.Contains(ref, "..") || strings.Contains(ref, "//") ||
		strings.Contains(ref, "@{") || strings.HasSuffix(ref, "/") || strings.HasSuffix(ref, ".") || strings.HasSuffix(ref, ".lock") {
		return fmt.Errorf("invalid module repository ref %q", ref)
	}
	return nil
}

func validCommitArg(commit string) error {
	if !IsFullCommitSHA(commit) {
		return fmt.Errorf("invalid commit %q", commit)
	}
	return nil
}

// gitEnv is the environment of every git process: no prompts, no askpass
// helpers, only allow-listed protocols and batch-mode ssh.
func gitEnv() []string {
	env := append(os.Environ(),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ALLOW_PROTOCOL="+allowedGitProtocols,
		"GCM_INTERACTIVE=never",
		"GIT_ASKPASS=",
		"SSH_ASKPASS=",
	)
	if os.Getenv("GIT_SSH_COMMAND") == "" && os.Getenv("GIT_SSH") == "" {
		env = append(env, "GIT_SSH_COMMAND=ssh -o BatchMode=yes")
	}
	return env
}

// gitConfigArgs disables hooks and fsmonitor (both run programs from the
// repository configuration), the ext:: transport, and tolerates a checkout
// owned by another uid (a mounted volume) for this one repository only.
func gitConfigArgs(dir string) []string {
	return []string{
		"-c", "safe.directory=" + dir,
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "protocol.ext.allow=never",
	}
}

// execGit runs one hardened git command in dir. Without a deadline on ctx
// it is bounded by gitCommandTimeout.
func execGit(ctx context.Context, dir string, args ...string) ([]byte, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, gitCommandTimeout)
		defer cancel()
	}
	full := append(gitConfigArgs(dir), args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Dir = dir
	cmd.Env = gitEnv()
	// Remote helpers inherit the output pipes; do not wait on them forever
	// after the context kills git itself.
	cmd.WaitDelay = 5 * time.Second
	output, err := cmd.CombinedOutput()
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return output, fmt.Errorf("git %s: %w", args[0], ctxErr)
		}
		return output, fmt.Errorf("git %s: %s: %w", args[0], strings.TrimSpace(string(output)), err)
	}
	return output, nil
}

func (rm *RepoManager) git(ctx context.Context, args ...string) (string, error) {
	run := rm.runGit
	if run == nil {
		run = execGit
	}
	dir, err := filepath.Abs(rm.BasePath)
	if err != nil {
		return "", err
	}
	output, err := run(ctx, dir, args...)
	return strings.TrimSpace(string(output)), err
}

// HeadCommit returns the full SHA checked out in the module repository.
func (rm *RepoManager) HeadCommit(ctx context.Context) (string, error) {
	if !rm.isGitRepo() {
		return "", fmt.Errorf("%s is not a git repository", rm.BasePath)
	}
	commit, err := rm.git(ctx, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	if err != nil {
		return "", err
	}
	return commit, nil
}

// FileAtCommit returns a tracked file's content at commit (git show).
func (rm *RepoManager) FileAtCommit(ctx context.Context, commit, path string) ([]byte, error) {
	if err := validCommitArg(commit); err != nil {
		return nil, err
	}
	clean := filepath.ToSlash(filepath.Clean(path))
	if path == "" || strings.HasPrefix(clean, "../") || clean == ".." || filepath.IsAbs(path) || hasSpaceOrControl(path) {
		return nil, fmt.Errorf("invalid repository path %q", path)
	}
	run := rm.runGit
	if run == nil {
		run = execGit
	}
	dir, err := filepath.Abs(rm.BasePath)
	if err != nil {
		return nil, err
	}
	return run(ctx, dir, "show", commit+":"+clean)
}

// PathAtCommit reports whether a tracked path exists at commit.
func (rm *RepoManager) PathAtCommit(ctx context.Context, commit, path string) (bool, error) {
	if err := validCommitArg(commit); err != nil {
		return false, err
	}
	out, err := rm.git(ctx, "ls-tree", "--name-only", commit, "--", filepath.ToSlash(filepath.Clean(path)))
	if err != nil {
		return false, err
	}
	return out != "", nil
}

// IsAncestor reports whether ancestor is reachable from descendant. Unknown
// objects return an error.
func (rm *RepoManager) IsAncestor(ctx context.Context, ancestor, descendant string) (bool, error) {
	if validCommitArg(ancestor) != nil || validCommitArg(descendant) != nil {
		return false, fmt.Errorf("invalid commit")
	}
	if ancestor == descendant {
		return true, nil
	}
	if !rm.hasCommit(ctx, ancestor) {
		return false, fmt.Errorf("unknown commit %s", ShortCommit(ancestor))
	}
	_, err := rm.git(ctx, "merge-base", "--is-ancestor", ancestor, descendant)
	if err == nil {
		return true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return false, nil
	}
	return false, err
}

func (rm *RepoManager) hasCommit(ctx context.Context, commit string) bool {
	if validCommitArg(commit) != nil {
		return false
	}
	_, err := rm.git(ctx, "cat-file", "-e", commit+"^{commit}")
	return err == nil
}

// fetchSource returns the validated remote and ref Fetch uses.
func (rm *RepoManager) fetchSource() (source, ref string, err error) {
	ref = strings.TrimSpace(rm.Ref)
	if ref == "" {
		ref = DefaultNSERepoRef
	}
	if refErr := ValidateRepoRef(ref); refErr != nil {
		return "", "", refErr
	}
	if IsFullCommitSHA(ref) {
		ref = strings.ToLower(ref)
	}
	// NSE_REPO_URL is authoritative; fall back to the clone's origin remote
	// (its URL is still subject to GIT_ALLOW_PROTOCOL).
	source = strings.TrimSpace(rm.RepoURL)
	if source == "" {
		return "origin", ref, nil
	}
	if urlErr := ValidateRepoURL(source); urlErr != nil {
		return "", "", urlErr
	}
	return source, ref, nil
}

// Fetch downloads the configured ref from the configured URL without touching
// the working tree and returns the fetched commit. It is bounded by
// FetchTimeout and never prompts for credentials. A full commit SHA ref is a
// pin: the normalized SHA is returned when the object is already present and fetched by
// id otherwise, so a pinned install never moves.
func (rm *RepoManager) Fetch(ctx context.Context) (string, error) {
	if !rm.AutoUpdate {
		return "", ErrAutoUpdateDisabled
	}
	if !rm.isGitRepo() {
		return "", fmt.Errorf("%s is not a git repository", rm.BasePath)
	}
	source, ref, err := rm.fetchSource()
	if err != nil {
		return "", err
	}
	// One fetch at a time: concurrent fetches race on FETCH_HEAD.
	rm.fetchMu.Lock()
	defer rm.fetchMu.Unlock()
	pinned := IsFullCommitSHA(ref)
	if pinned && rm.hasCommit(ctx, ref) {
		return ref, nil
	}
	timeout := rm.FetchTimeout
	if timeout <= 0 {
		timeout = DefaultNSEFetchTimeout
	}
	fetchCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if _, err := rm.git(fetchCtx, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--", source, ref); err != nil {
		return "", err
	}
	if pinned {
		if !rm.hasCommit(ctx, ref) {
			return "", fmt.Errorf("pinned commit %s is not available from the module repository", ShortCommit(ref))
		}
		return ref, nil
	}
	return rm.git(ctx, "rev-parse", "--verify", "--quiet", "FETCH_HEAD^{commit}")
}

// ResetTo checks out commit as a detached HEAD and hard-resets the tracked
// tree to it. It never runs git clean: untracked files (user-created scripts
// materialized by the catalog sync) survive.
func (rm *RepoManager) ResetTo(ctx context.Context, commit string) error {
	if err := validCommitArg(commit); err != nil {
		return err
	}
	if _, err := rm.git(ctx, "symbolic-ref", "-q", "HEAD"); err == nil {
		if _, err := rm.git(ctx, "checkout", "--quiet", "--detach"); err != nil {
			return err
		}
	}
	_, err := rm.git(ctx, "reset", "--quiet", "--hard", commit, "--")
	return err
}

// maxValidatedManifestBytes bounds the NSE manifest read during validation.
const maxValidatedManifestBytes = 16 << 20

// ValidateRevision checks a fetched commit before it is activated: the root
// manifest.json must parse with a scripts object, and scribe/manifest.json,
// when present, must use the supported catalog format. It reads the commit
// from the object store (git show), never the working tree.
func (rm *RepoManager) ValidateRevision(ctx context.Context, commit string) error {
	data, err := rm.FileAtCommit(ctx, commit, ManifestFile)
	if err != nil {
		return fmt.Errorf("read %s at %s: %w", ManifestFile, ShortCommit(commit), err)
	}
	if len(data) > maxValidatedManifestBytes {
		return fmt.Errorf("%s at %s is too large", ManifestFile, ShortCommit(commit))
	}
	var manifest Manifest
	if unmarshalErr := json.Unmarshal(data, &manifest); unmarshalErr != nil {
		return fmt.Errorf("parse %s at %s: %w", ManifestFile, ShortCommit(commit), unmarshalErr)
	}
	if manifest.Scripts == nil {
		return fmt.Errorf("%s at %s has no scripts object", ManifestFile, ShortCommit(commit))
	}
	const scribeManifest = scribe.ModuleDir + "/" + scribe.ManifestFile
	exists, err := rm.PathAtCommit(ctx, commit, scribeManifest)
	if err != nil {
		slog.Warn("Could not inspect Scribe manifest at fetched revision; continuing fail-open",
			"path", scribeManifest, "commit", ShortCommit(commit), "error", err)
		return nil
	}
	if !exists {
		return nil
	}
	data, err = rm.FileAtCommit(ctx, commit, scribeManifest)
	if err != nil {
		slog.Warn("Could not read Scribe manifest at fetched revision; continuing fail-open",
			"path", scribeManifest, "commit", ShortCommit(commit), "error", err)
		return nil
	}
	if err := scribe.ValidateManifestBytes(data); err != nil {
		slog.Warn("Scribe manifest validation warning at fetched revision; activating revision anyway",
			"path", scribeManifest, "commit", ShortCommit(commit), "error", err)
	}
	return nil
}

// Update fetches the configured ref, validates it and resets the tree to it.
// Failures leave the existing tree untouched and usable; callers should log
// them as warnings.
func (rm *RepoManager) Update(ctx context.Context) (UpdateResult, error) {
	rm.updateMu.Lock()
	defer rm.updateMu.Unlock()
	var result UpdateResult
	result.OldCommit, _ = rm.HeadCommit(ctx)
	result.NewCommit = result.OldCommit
	target, err := rm.Fetch(ctx)
	if err != nil {
		return result, err
	}
	if target == result.OldCommit {
		return result, nil
	}
	if validateErr := rm.ValidateRevision(ctx, target); validateErr != nil {
		return result, validateErr
	}
	reset := func(commit string) error {
		resetCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		return rm.ResetTo(resetCtx, commit)
	}
	if resetErr := reset(target); resetErr != nil {
		if result.OldCommit != "" {
			resetErr = errors.Join(resetErr, reset(result.OldCommit))
		}
		return result, resetErr
	}
	result.NewCommit, err = rm.HeadCommit(ctx)
	if err != nil {
		result.NewCommit = target
	}
	result.Changed = result.NewCommit != result.OldCommit
	return result, nil
}

// ShortCommit abbreviates a full SHA for logs and UI.
func ShortCommit(commit string) string {
	if len(commit) > 12 {
		return commit[:12]
	}
	return commit
}
