package scan

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// TargetFiles are the agent-config files agentscan knows by name. They are
// looked for at the scan root and in every directory below it.
var TargetFiles = []string{
	".claude/settings.local.json",
	".claude/settings.json",
	".mcp.json",
	".cursor/mcp.json",
	".codex/config.toml",
	"CLAUDE.md",
	"AGENTS.md",
	".windsurf/mcp.json",
	"CLAUDE.local.md",
	"GEMINI.md",
	".gemini/settings.json",
	".vscode/mcp.json",
	".kiro/settings/mcp.json",
	".roo/mcp.json",
	".amazonq/mcp.json",
	"opencode.json",
	".cursorrules",
	".github/copilot-instructions.md",
}

// targetDirs hold any number of agent instruction files.
var targetDirs = []struct{ dir, ext string }{
	{".claude/commands", ".md"},
	{".claude/skills", ".md"},
	{".claude/agents", ".md"},
	{".cursor/rules", ".mdc"},
	{".cursor/rules", ".md"},
}

// skipDirs hold other people's code.
var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true,
	".venv": true, "venv": true, "__pycache__": true,
}

// skipped reports whether rel lies in a skipped directory. Nothing inside an
// agent's own folder is skipped: a skill may well be called "venv".
func skipped(rel string) bool {
	parts := strings.Split(rel, "/")
	for _, p := range parts[:len(parts)-1] {
		if p == ".claude" || p == ".cursor" {
			return false
		}
		if skipDirs[p] {
			return true
		}
	}
	return false
}

// IsTarget reports whether the slash-separated relative path is an agent config.
func IsTarget(rel string) bool {
	p := "/" + rel
	for _, t := range TargetFiles {
		if strings.HasSuffix(p, "/"+t) {
			return true
		}
	}
	for _, d := range targetDirs {
		if strings.Contains(p, "/"+d.dir+"/") && path.Ext(p) == d.ext {
			return true
		}
	}
	return false
}

// IsLocalOnly reports whether rel is a personal override file, which must never
// be committed whatever it holds. Other targets are meant to be shared.
func IsLocalOnly(rel string) bool {
	return path.Base(rel) == "CLAUDE.local.md" ||
		strings.HasSuffix("/"+rel, "/.claude/settings.local.json")
}

// pathspecs selects the targets from git, at any depth below the current one.
func pathspecs() []string {
	var out []string
	for _, t := range TargetFiles {
		out = append(out, ":(glob)**/"+t)
	}
	for _, d := range targetDirs {
		out = append(out, ":(glob)**/"+d.dir+"/**/*"+d.ext)
	}
	return out
}

func excluded(rel string, excludes []string) bool {
	for _, e := range excludes {
		e = strings.Trim(path.Clean(filepath.ToSlash(e)), "/")
		if rel == e || strings.HasPrefix(rel, e+"/") {
			return true
		}
	}
	return false
}

// discover lists the target files on disk, and the directories it could not read.
// It also lists the directories below the root that are repositories themselves.
func discover(root string, excludes []string) (files, unreadable, nested []string) {
	seen := map[string]bool{}
	add := func(rel string) {
		if !seen[rel] && !excluded(rel, excludes) {
			seen[rel] = true
			files = append(files, rel)
		}
	}
	// Stat the root paths directly so that a symlinked .claude directory, which
	// the walk does not enter, is still read.
	for _, rel := range TargetFiles {
		if _, err := os.Lstat(filepath.Join(root, rel)); err == nil {
			add(rel)
		}
	}
	// The trailing separator makes the walk enter a symlinked scan root.
	top := root + string(filepath.Separator)
	_ = filepath.WalkDir(top, func(p string, d fs.DirEntry, err error) error {
		r, relErr := filepath.Rel(root, p)
		if relErr != nil {
			return nil
		}
		rel := filepath.ToSlash(r)
		if err != nil {
			if !excluded(rel, excludes) {
				unreadable = append(unreadable, rel)
			}
			return nil
		}
		if d.IsDir() {
			if rel == "." {
				return nil
			}
			if skipped(rel+"/") || excluded(rel, excludes) {
				return filepath.SkipDir
			}
			if _, err := os.Lstat(filepath.Join(p, ".git")); err == nil {
				nested = append(nested, rel)
			}
			return nil
		}
		if IsTarget(rel) {
			add(rel)
		}
		return nil
	})
	sort.Strings(files)
	return files, unreadable, nested
}
