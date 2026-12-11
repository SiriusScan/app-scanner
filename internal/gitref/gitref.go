// Package gitref reads git metadata from a checkout without executing git.
package gitref

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var hexCommit = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// Head resolves the HEAD commit of the checkout at base without running git
// (it is cheap enough for every scan admission). It returns "" when base is
// not a git checkout or HEAD cannot be resolved.
func Head(base string) string {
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
