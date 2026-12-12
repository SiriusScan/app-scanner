package nse

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateRepoURL(t *testing.T) {
	for _, tc := range []struct {
		url   string
		valid bool
	}{
		{"https://github.com/SiriusScan/sirius-nse.git", true},
		{"ssh://git@example.test/modules.git", true},
		{"file:///srv/modules.git", true},
		{"git@example.test:org/modules.git", true},
		{"/srv/modules", true},
		{"http://example.test/modules.git", true},
		{"git://example.test/modules.git", false},
		{"ext::sh -c touch% /tmp/pwned", false},
		{"fd::17", false},
		{"-uhttps://example.test", false},
		{"--upload-pack=touch /tmp/x", false},
		{"https://example.test/a b", false},
		{"https://example.test/a\nb", false},
		{"relative/path", false},
		{"https://", false},
		{"", false},
	} {
		if err := ValidateRepoURL(tc.url); (err == nil) != tc.valid {
			t.Errorf("ValidateRepoURL(%q) = %v, want valid=%v", tc.url, err, tc.valid)
		}
	}
}

func TestValidateRepoRef(t *testing.T) {
	for _, tc := range []struct {
		ref   string
		valid bool
	}{
		{"main", true},
		{"release/2026.12", true},
		{"v1.2.3", true},
		{strings.Repeat("a", 40), true},
		{"-main", false},
		{"--upload-pack=x", false},
		{"main branch", false},
		{"main\x00", false},
		{"a..b", false},
		{"refs//heads", false},
		{"main.lock", false},
		{"main/", false},
		{"HEAD@{1}", false},
		{"", false},
	} {
		if err := ValidateRepoRef(tc.ref); (err == nil) != tc.valid {
			t.Errorf("ValidateRepoRef(%q) = %v, want valid=%v", tc.ref, err, tc.valid)
		}
	}
	if !IsFullCommitSHA(strings.Repeat("0", 40)) || IsFullCommitSHA(strings.Repeat("0", 39)) || IsFullCommitSHA(strings.Repeat("G", 40)) {
		t.Fatal("IsFullCommitSHA")
	}
}

// fakeGitOnPath installs a git that records its argv and environment.
func fakeGitOnPath(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	record := filepath.Join(dir, "record")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + record + ".args\nenv > " + record + ".env\n"
	if err := os.WriteFile(filepath.Join(dir, "git"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("GIT_ALLOW_PROTOCOL", "ext:http")
	return record
}

func TestExecGitHardensEveryInvocation(t *testing.T) {
	record := fakeGitOnPath(t)
	repo := t.TempDir()
	if _, err := execGit(context.Background(), repo, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--", "origin", "main"); err != nil {
		t.Fatal(err)
	}
	args, _ := os.ReadFile(record + ".args")
	env, _ := os.ReadFile(record + ".env")
	for _, want := range []string{
		"safe.directory=" + repo, "core.hooksPath=/dev/null", "core.fsmonitor=false", "protocol.ext.allow=never",
		"--no-tags", "--no-recurse-submodules", "--\norigin\nmain",
	} {
		if !strings.Contains(string(args), want) {
			t.Errorf("git args missing %q:\n%s", want, args)
		}
	}
	for _, want := range []string{"GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=https:http:ssh:file", "GIT_SSH_COMMAND=ssh -o BatchMode=yes"} {
		if !strings.Contains(string(env), want+"\n") {
			t.Errorf("git env missing %q", want)
		}
	}
	if strings.Contains(string(env), "GIT_ALLOW_PROTOCOL=ext:http\n") {
		t.Error("inherited GIT_ALLOW_PROTOCOL was not overridden")
	}
}

func TestFetchRejectsUnsafeSourcesBeforeRunningGit(t *testing.T) {
	record := fakeGitOnPath(t)
	base := t.TempDir()
	os.MkdirAll(filepath.Join(base, ".git"), 0o755)
	for _, tc := range []struct{ url, ref string }{
		{"ext::sh -c touch% /tmp/x", "main"},
		{"git://example.test/x.git", "main"},
		{"https://example.test/x.git", "--upload-pack=touch /tmp/x"},
		{"https://example.test/x.git", "main branch"},
	} {
		rm := NewRepoManager(base, tc.url)
		rm.Ref, rm.AutoUpdate = tc.ref, true
		if _, err := rm.Fetch(context.Background()); err == nil {
			t.Errorf("Fetch(%q, %q) accepted", tc.url, tc.ref)
		}
	}
	if _, err := os.Stat(record + ".args"); err == nil {
		t.Fatal("git ran for an unsafe source")
	}
}

// Even when the clone's own origin points at the ext:: transport (the URL is
// not validated because NSE_REPO_URL is empty), git refuses it.
func TestGitAllowProtocolBlocksExtTransportFromOrigin(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	root := t.TempDir()
	clone := filepath.Join(root, "clone")
	marker := filepath.Join(root, "pwned")
	runGitT(t, root, "init", "-q", clone)
	runGitT(t, clone, "remote", "add", "origin", "ext::sh -c touch% "+marker)
	rm := NewRepoManager(clone, "")
	rm.Ref, rm.AutoUpdate = "main", true
	if _, err := rm.Fetch(context.Background()); err == nil {
		t.Fatal("fetch over ext:: succeeded")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("ext:: transport executed a command")
	}
}

func TestPinnedCommitNeverMoves(t *testing.T) {
	f := newGitFixture(t)
	rm := f.manager(t)
	rm.Ref = f.oldCommit // pin to the commit already checked out
	result, err := rm.Update(context.Background())
	if err != nil || result.Changed || result.NewCommit != f.oldCommit {
		t.Fatalf("pinned install moved: %+v %v", result, err)
	}
	// Pinning to a commit the clone already has activates it without
	// following the branch past it.
	rm.Ref = f.newCommit
	if result, err = rm.Update(context.Background()); err != nil || result.NewCommit != f.newCommit {
		t.Fatalf("pin to newer commit: %+v %v", result, err)
	}
	runGitT(t, f.upstream, "commit", "-q", "--allow-empty", "-m", "v3")
	if result, err = rm.Update(context.Background()); err != nil || result.Changed || result.NewCommit != f.newCommit {
		t.Fatalf("pinned install followed the branch: %+v %v", result, err)
	}
}

func TestUpdateRejectsInvalidRevision(t *testing.T) {
	f := newGitFixture(t)
	os.WriteFile(filepath.Join(f.upstream, ManifestFile), []byte(`{"scripts":`), 0o644)
	runGitT(t, f.upstream, "commit", "-q", "-am", "broken")
	rm := f.manager(t)
	result, err := rm.Update(context.Background())
	if err == nil || result.Changed {
		t.Fatalf("invalid revision activated: %+v %v", result, err)
	}
	head, _ := rm.HeadCommit(context.Background())
	if head != f.oldCommit {
		t.Fatalf("tree moved to %s", head)
	}
}

func TestUppercaseCommitPinUsesLocalObject(t *testing.T) {
	f := newGitFixture(t)
	rm := f.manager(t)
	rm.Ref = strings.ToUpper(f.newCommit)
	rm.RepoURL = filepath.Join(t.TempDir(), "absent-remote")
	got, err := rm.Fetch(context.Background())
	if err != nil || got != f.newCommit {
		t.Fatalf("fetch pin = %q, %v", got, err)
	}
}

func TestUpdateRejectsUnsupportedScribeManifest(t *testing.T) {
	for _, tc := range []struct{ name, content string }{
		{"corrupt_json", `{not json`},
		{"schema", `{"schema_version":2,"modules":{}}`},
		{"name", `{"schema_version":1,"name":17,"modules":{}}`},
		{"version", `{"schema_version":1,"version":17,"modules":{}}`},
		{"modules", `{"schema_version":1,"modules":[]}`},
		{"object", `null`},
		{"size", `{"schema_version":1,"modules":{}}` + strings.Repeat(" ", 8<<20)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGitFixture(t)
			if err := os.WriteFile(filepath.Join(f.upstream, "scribe", "manifest.json"), []byte(tc.content), 0o644); err != nil {
				t.Fatal(err)
			}
			runGitT(t, f.upstream, "add", "-A")
			runGitT(t, f.upstream, "commit", "-qm", "invalid catalog")
			rm := f.manager(t)
			result, err := rm.Update(context.Background())
			if err == nil || !strings.Contains(err.Error(), "scribe/manifest.json") || result.Changed ||
				runGitT(t, f.clone, "rev-parse", "HEAD") != f.oldCommit {
				t.Fatalf("invalid Scribe manifest activated: %+v, %v", result, err)
			}
		})
	}
}

func TestRepoUpdateRollsBackAfterCancellation(t *testing.T) {
	f := newGitFixture(t)
	rm := f.manager(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resetFailure := errors.New("fixture reset failed after writing HEAD")
	rm.runGit = func(gitCtx context.Context, dir string, args ...string) ([]byte, error) {
		out, err := execGit(gitCtx, dir, args...)
		if err == nil && args[0] == "reset" && args[3] == f.newCommit {
			cancel()
			return out, resetFailure
		}
		return out, err
	}
	result, err := rm.Update(ctx)
	if !errors.Is(err, resetFailure) || result.Changed || runGitT(t, f.clone, "rev-parse", "HEAD") != f.oldCommit {
		t.Fatalf("cancelled update did not restore checkout: %+v, %v", result, err)
	}
}
