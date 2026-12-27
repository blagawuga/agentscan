package scan

import (
	"fmt"
	"path"
	"path/filepath"
	"sort"

	"github.com/blagawuga/agentscan/internal/gitcheck"
)

// checkGit reports what git holds for the directory prefix below the root.
// Outside a repository there is nothing to check, but inside one a git failure
// must stop the scan: reporting "clean" without having looked is worse than
// reporting nothing.
func checkGit(res *Result, opts Options, prefix string, onDisk map[string]map[string]bool, seenRepos map[string]bool) error {
	// Git does not see through a symlinked working directory on every platform.
	dir, err := filepath.EvalSymlinks(filepath.Join(res.Root, filepath.FromSlash(prefix)))
	if err != nil {
		return err
	}
	if !gitcheck.InsideRepo(dir) {
		return nil
	}
	gitRoot, err := gitcheck.RepoRoot(dir)
	if err != nil {
		return fmt.Errorf("cannot check git tracking: %w", err)
	}
	if prefix == "" {
		res.GitRoot = gitRoot
	}
	common, shallow, err := gitcheck.Describe(dir)
	if err != nil {
		return fmt.Errorf("cannot check git tracking: %w", err)
	}
	// A linked worktree shares its history with a repository already searched.
	searched := seenRepos[common]
	seenRepos[common] = true
	if shallow && !opts.NoHistory && !searched {
		res.Skipped = append(res.Skipped, path.Join(prefix, "git history")+
			" (shallow clone: fetch the full history, or pass --no-history)")
	}

	staged, err := gitcheck.Staged(dir, pathspecs())
	if err != nil {
		return fmt.Errorf("cannot check git tracking: %w", err)
	}
	var past gitcheck.Blobs
	if opts.NoHistory || searched {
		past, err = gitcheck.Head(dir)
	} else {
		past, err = gitcheck.History(dir, pathspecs())
	}
	if err != nil {
		return fmt.Errorf("cannot check git history: %w", err)
	}

	// Every version of every target git holds, in the index or in commits.
	versions := map[string][]string{}
	var ids []string
	for _, blobs := range []gitcheck.Blobs{staged, past} {
		for inRepo, list := range blobs {
			rel := path.Join(prefix, inRepo)
			if IsTarget(rel) && !skipped(rel) && !excluded(rel, opts.Exclude) {
				versions[rel] = append(versions[rel], list...)
				ids = append(ids, list...)
			}
		}
	}
	if len(versions) == 0 {
		return nil
	}
	contents, err := gitcheck.Contents(dir, ids)
	if err != nil {
		return fmt.Errorf("cannot read committed files: %w", err)
	}

	rels := make([]string, 0, len(versions))
	for rel := range versions {
		rels = append(rels, rel)
	}
	sort.Strings(rels)
	for _, rel := range rels {
		hasSecret := checkVersions(res, rel, versions[rel], contents, onDisk[rel])
		if msg := trackedMessage(rel, hasSecret); msg != "" {
			res.Findings = append(res.Findings, Finding{File: rel, Kind: KindTracked, Message: msg})
		}
	}
	return nil
}

// checkVersions reports the secrets that git still holds for one file but the
// file on disk does not. It returns whether any version holds a secret.
func checkVersions(res *Result, rel string, ids []string, contents map[string][]byte, onDisk map[string]bool) bool {
	hasSecret, missing := false, false
	seen := map[string]bool{}
	for _, id := range ids {
		data, ok := contents[id]
		if !ok {
			missing = true
			continue
		}
		for _, f := range scanFile(rel, data) {
			hasSecret = true
			if onDisk[f.secret] || seen[f.secret] {
				continue
			}
			seen[f.secret] = true
			f.InHistory = true
			res.Findings = append(res.Findings, f)
		}
	}
	if missing {
		res.Skipped = append(res.Skipped, rel+" (some versions are not in this clone)")
	}
	return hasSecret
}

// trackedMessage says what is wrong with committing rel, or "" if nothing is.
//
// Most agent-config files are meant to be committed, so committing one is only a
// problem if it holds a secret. Local override files must never be committed at all.
func trackedMessage(rel string, hasSecret bool) string {
	switch {
	case IsLocalOnly(rel) && hasSecret:
		return "tracked in git and contains a secret — rotate the key, then gitignore"
	case IsLocalOnly(rel):
		return "tracked in git — should be gitignored"
	case hasSecret:
		return "committed with a secret — rotate the key and replace it with an environment variable"
	}
	return ""
}
