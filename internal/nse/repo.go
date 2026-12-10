package nse

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// GitOperations defines the interface for Git operations
type GitOperations interface {
	Clone(repoURL, targetPath string) error
	Fetch(repoPath string) error
	Reset(repoPath string) error
}

// DefaultGitOps implements GitOperations using real Git commands
type DefaultGitOps struct{}

func (g *DefaultGitOps) Clone(repoURL, targetPath string) error {
	cmd := exec.Command("git", "clone", repoURL, targetPath)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to clone repository: %s: %w", output, err)
	}
	return nil
}

func (g *DefaultGitOps) Fetch(repoPath string) error {
	cmd := exec.Command("git", "fetch", "origin")
	cmd.Dir = repoPath
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to fetch repository: %s: %w", output, err)
	}
	return nil
}

func (g *DefaultGitOps) Reset(repoPath string) error {
	cmd := exec.Command("git", "reset", "--hard", "origin/main")
	cmd.Dir = repoPath
	if output, err := cmd.CombinedOutput(); err != nil {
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
	cmd := exec.Command("git", "rev-list", "--count", "HEAD..origin/main")
	cmd.Dir = rm.BasePath
	output, err := cmd.Output()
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

// execGit runs git non-interactively. safe.directory tolerates a checkout
// owned by another uid (the image tree is owned by the runtime user, but tests
// and operators may run as someone else).
func execGit(ctx context.Context, dir string, args ...string) ([]byte, error) {
	full := append([]string{"-c", "safe.directory=" + dir}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GCM_INTERACTIVE=never", "GIT_ASKPASS=", "SSH_ASKPASS=")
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
	return rm.git(ctx, "rev-parse", "--verify", "HEAD^{commit}")
}

// FileAtCommit returns a tracked file's content at commit (git show).
func (rm *RepoManager) FileAtCommit(ctx context.Context, commit, path string) ([]byte, error) {
	if commit == "" || strings.HasPrefix(commit, "-") {
		return nil, fmt.Errorf("invalid commit %q", commit)
	}
	run := rm.runGit
	if run == nil {
		run = execGit
	}
	dir, err := filepath.Abs(rm.BasePath)
	if err != nil {
		return nil, err
	}
	return run(ctx, dir, "show", commit+":"+filepath.ToSlash(filepath.Clean(path)))
}

// IsAncestor reports whether ancestor is reachable from descendant. Unknown
// objects return an error.
func (rm *RepoManager) IsAncestor(ctx context.Context, ancestor, descendant string) (bool, error) {
	if ancestor == "" || descendant == "" || strings.HasPrefix(ancestor, "-") || strings.HasPrefix(descendant, "-") {
		return false, fmt.Errorf("invalid commit")
	}
	if ancestor == descendant {
		return true, nil
	}
	if _, err := rm.git(ctx, "cat-file", "-e", ancestor+"^{commit}"); err != nil {
		return false, err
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

// Fetch downloads the configured ref from the configured URL without touching
// the working tree and returns the fetched commit. It is bounded by
// FetchTimeout and never prompts for credentials.
func (rm *RepoManager) Fetch(ctx context.Context) (string, error) {
	if !rm.AutoUpdate {
		return "", ErrAutoUpdateDisabled
	}
	if !rm.isGitRepo() {
		return "", fmt.Errorf("%s is not a git repository", rm.BasePath)
	}
	ref := strings.TrimSpace(rm.Ref)
	if ref == "" {
		ref = DefaultNSERepoRef
	}
	// NSE_REPO_URL is authoritative; fall back to the clone's origin.
	source := strings.TrimSpace(rm.RepoURL)
	if source == "" {
		source = "origin"
	}
	if strings.HasPrefix(ref, "-") || strings.HasPrefix(source, "-") {
		return "", fmt.Errorf("invalid module repository source %q ref %q", source, ref)
	}
	timeout := rm.FetchTimeout
	if timeout <= 0 {
		timeout = DefaultNSEFetchTimeout
	}
	fetchCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if _, err := rm.git(fetchCtx, "fetch", "--quiet", "--no-tags", source, ref); err != nil {
		return "", err
	}
	return rm.git(ctx, "rev-parse", "--verify", "FETCH_HEAD^{commit}")
}

// ResetTo checks out commit as a detached HEAD and hard-resets the tracked
// tree to it. It never runs git clean: untracked files (user-created scripts
// materialized by the catalog sync) survive.
func (rm *RepoManager) ResetTo(ctx context.Context, commit string) error {
	if commit == "" || strings.HasPrefix(commit, "-") {
		return fmt.Errorf("invalid commit %q", commit)
	}
	if _, err := rm.git(ctx, "symbolic-ref", "-q", "HEAD"); err == nil {
		if _, err := rm.git(ctx, "checkout", "--quiet", "--detach"); err != nil {
			return err
		}
	}
	_, err := rm.git(ctx, "reset", "--quiet", "--hard", commit)
	return err
}

// Update fetches the configured ref and resets the tree to it. Failures leave
// the existing tree untouched and usable; callers should log them as warnings.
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
	if err := rm.ResetTo(ctx, target); err != nil {
		return result, err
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
