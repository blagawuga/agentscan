// Package gitcheck answers git-tracking questions about files in a repository.
// It shells out to the git binary; agentscan never makes network calls.
package gitcheck

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// git builds a git command that runs in dir. Paths given to it are relative to
// dir, so callers never have to translate them to the repository root (which
// breaks on symlinked paths). core.fsmonitor is forced off because the scanned
// repository may be untrusted and that setting names a program to execute.
func git(dir string, args ...string) *exec.Cmd {
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "core.fsmonitor=false"}, args...)...)
	// A partial clone must not fetch (and so run a remote helper) during a scan.
	cmd.Env = append(os.Environ(), "GIT_NO_LAZY_FETCH=1")
	return cmd
}

// exitedOne reports whether err is git's "no such thing" exit status, as opposed
// to a failure to answer at all.
func exitedOne(err error) bool {
	var ee *exec.ExitError
	return errors.As(err, &ee) && ee.ExitCode() == 1
}

func output(cmd *exec.Cmd) ([]byte, error) {
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, &GitError{err: err, stderr: strings.TrimSpace(stderr.String())}
	}
	return out, nil
}

// CommittedBlobs returns the content of rel as staged and as in HEAD, leaving
// out whichever does not exist. It reads raw objects, so no filters run.
func CommittedBlobs(dir, rel string) ([][]byte, error) {
	var ids []string
	// "<mode> <object> <stage>\t<path>"
	staged, err := output(git(dir, "ls-files", "-s", "--", rel))
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(staged), "\n") {
		if f := strings.Fields(line); len(f) > 1 {
			ids = append(ids, f[1])
		}
	}
	if _, err := output(git(dir, "rev-parse", "-q", "--verify", "HEAD")); err == nil {
		// "<mode> blob <object>\t<path>"
		head, err := output(git(dir, "ls-tree", "HEAD", "--", rel))
		if err != nil {
			return nil, err
		}
		if f := strings.Fields(string(head)); len(f) > 2 && f[1] == "blob" {
			ids = append(ids, f[2])
		}
	} else if !exitedOne(err) {
		return nil, err
	}

	var out [][]byte
	for _, id := range ids {
		blob, err := output(git(dir, "cat-file", "blob", id))
		if err != nil {
			return nil, err
		}
		out = append(out, blob)
	}
	return out, nil
}

// InsideRepo reports whether dir or one of its parents holds a .git entry. It
// does not run git, so it tells "not a repository" apart from "git is missing or
// refused to answer".
func InsideRepo(dir string) bool {
	for {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}

// RepoRoot returns the absolute top-level directory of the git work tree that
// contains dir, or an error if dir is not inside a repository.
func RepoRoot(dir string) (string, error) {
	cmd := git(dir, "rev-parse", "--show-toplevel")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", &GitError{err: err, stderr: strings.TrimSpace(stderr.String())}
	}
	return strings.TrimSpace(string(out)), nil
}

// IsTracked reports whether rel is present in the git index (i.e. tracked, even
// if never committed).
func IsTracked(root, rel string) (bool, error) {
	if root == "" {
		return false, nil
	}
	cmd := git(root, "ls-files", "--error-unmatch", "--", rel)
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		if exitedOne(err) {
			return false, nil // simply not tracked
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
	cmd := git(root, "rev-list", "--all", "--full-history", "--max-count=1", "--", rel)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return false, &GitError{err: err, stderr: strings.TrimSpace(stderr.String())}
	}
	return len(bytes.TrimSpace(out)) > 0, nil
}

// RmCached runs `git rm --cached` for rel, leaving the working-tree file intact.
func RmCached(root, rel string) error {
	cmd := git(root, "rm", "--cached", "--quiet", "--", rel)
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
