// Package gitcheck answers git-tracking questions about files in a repository.
// It shells out to the git binary; agentscan never makes network calls.
package gitcheck

import (
	"bytes"
	"io"
	"os/exec"
	"strings"
)

// RepoRoot returns the absolute top-level directory of the git work tree that
// contains dir, or an error if dir is not inside a repository.
func RepoRoot(dir string) (string, error) {
	cmd := exec.Command("git", "-C", dir, "rev-parse", "--show-toplevel")
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// IsTracked reports whether rel is present in the git index (i.e. tracked, even
// if never committed).
func IsTracked(root, rel string) (bool, error) {
	if root == "" {
		return false, nil
	}
	cmd := exec.Command("git", "-C", root, "ls-files", "--error-unmatch", "--", rel)
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		if _, ok := err.(*exec.ExitError); ok {
			return false, nil // exit 1 = simply not tracked
		}
		return false, err
	}
	return true, nil
}

// InHistory reports whether rel appears anywhere in the commit history across
// all branches (including files later deleted or nowadays gitignored).
func InHistory(root, rel string) (bool, error) {
	if root == "" {
		return false, nil
	}
	cmd := exec.Command("git", "-C", root, "log", "--all", "--full-history", "--oneline", "--", rel)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if _, ok := err.(*exec.ExitError); ok {
			return false, nil
		}
		return false, err
	}
	return len(bytes.TrimSpace(out)) > 0, nil
}

// RmCached runs `git rm --cached` for rel, leaving the working-tree file intact.
func RmCached(root, rel string) error {
	cmd := exec.Command("git", "-C", root, "rm", "--cached", "--quiet", "--", rel)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return &GitError{err: err, stderr: strings.TrimSpace(stderr.String())}
	}
	return nil
}

// GitError carries git's stderr alongside the process error.
type GitError struct {
	err    error
	stderr string
}

func (e *GitError) Error() string {
	if e.stderr != "" {
		return e.err.Error() + ": " + e.stderr
	}
	return e.err.Error()
}

func (e *GitError) Unwrap() error { return e.err }
