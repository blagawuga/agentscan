// Package scan walks AI-agent configuration files and reports leaked secrets,
// unsafe git tracking, and plaintext credentials in connection strings.
package scan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/blagawuga/agentscan/internal/gitcheck"
	"github.com/blagawuga/agentscan/internal/patterns"
	"github.com/blagawuga/agentscan/internal/redact"
)

// TargetFiles are the agent-config surfaces agentscan knows about, relative to
// the scan root.
var TargetFiles = []string{
	".claude/settings.local.json",
	".claude/settings.json",
	".mcp.json",
	".cursor/mcp.json",
	".codex/config.toml",
	"CLAUDE.md",
	"AGENTS.md",
	".windsurf/mcp.json",
}

// AlwaysGitignored lists files that are local overrides and must never be
// committed, regardless of their contents.
var AlwaysGitignored = map[string]bool{
	".claude/settings.local.json": true,
}

// Finding kinds beyond the pattern kinds.
const KindTracked = "tracked"

// Finding is a single reported issue.
type Finding struct {
	File     string `json:"file"`
	Line     int    `json:"line,omitempty"`
	Kind     string `json:"kind"`
	Pattern  string `json:"pattern,omitempty"`
	Path     string `json:"path,omitempty"`
	Redacted string `json:"redacted,omitempty"`
	LineText string `json:"line_text,omitempty"`
	Message  string `json:"message,omitempty"`

	secret string // never serialised
}

// Result is the outcome of a scan.
type Result struct {
	Root     string    `json:"root"`
	Scanned  int       `json:"scanned"`
	Targets  []string  `json:"targets"`
	Findings []Finding `json:"findings"`
	GitRoot  string    `json:"git_root,omitempty"`
}

// HasFindings reports whether anything of note was found.
func (r *Result) HasFindings() bool { return len(r.Findings) > 0 }

// Match is one secret hit inside a string.
type Match struct {
	Name   string
	Kind   string
	Secret string
	Start  int
	End    int
}

// MatchSecrets returns non-overlapping secret matches in s. More specific
// patterns win ties; earlier patterns win exact spans.
func MatchSecrets(s string) []Match {
	var all []Match
	for _, p := range patterns.Patterns {
		for _, loc := range p.Re.FindAllStringSubmatchIndex(s, -1) {
			start, end := loc[0], loc[1]
			if p.ValueGrp > 0 {
				gi := 2 * p.ValueGrp
				if gi+1 < len(loc) && loc[gi] >= 0 {
					start, end = loc[gi], loc[gi+1]
				}
			}
			secret := s[start:end]
			// Documentation is full of credential-shaped strings. Reporting
			// `your-api-key` in a README is how a scanner gets uninstalled.
			if patterns.IsPlaceholder(secret) {
				continue
			}
			all = append(all, Match{
				Name:   p.Name,
				Kind:   p.Kind,
				Secret: secret,
				Start:  start,
				End:    end,
			})
		}
	}
	// Longest match at a given start wins; stable order breaks ties by pattern
	// priority (specific patterns are listed first).
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].Start != all[j].Start {
			return all[i].Start < all[j].Start
		}
		li := all[i].End - all[i].Start
		lj := all[j].End - all[j].Start
		return li > lj
	})
	var kept []Match
	lastEnd := -1
	for _, m := range all {
		if m.Start >= lastEnd {
			kept = append(kept, m)
			lastEnd = m.End
		}
	}
	return kept
}

// Run scans root and returns all findings.
func Run(root string) (*Result, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}

	res := &Result{Root: absRoot, Targets: TargetFiles, Findings: []Finding{}}

	for _, rel := range TargetFiles {
		abs := filepath.Join(absRoot, rel)
		info, statErr := os.Stat(abs)
		if errors.Is(statErr, fs.ErrNotExist) || errors.Is(statErr, syscall.ENOTDIR) {
			continue
		}
		// A file we cannot read is not a clean file.
		if statErr != nil {
			return nil, statErr
		}
		if info.IsDir() {
			continue
		}
		data, readErr := os.ReadFile(abs)
		if readErr != nil {
			return nil, readErr
		}
		res.Scanned++
		res.Findings = append(res.Findings, scanFile(rel, data)...)
	}

	// Tracked-in-git check. Outside a repository there is nothing to check, but
	// inside one a git failure must stop the scan: reporting "clean" without
	// having looked is worse than reporting nothing.
	dir, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, err
	}
	if !gitcheck.InsideRepo(dir) {
		sortFindings(res.Findings)
		return res, nil
	}
	gitRoot, err := gitcheck.RepoRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("cannot check git tracking: %w", err)
	}
	res.GitRoot = gitRoot
	// Every target is checked, including ones no longer on disk: a deleted file
	// can still be in the index or in history.
	for _, rel := range TargetFiles {
		tracked, err := gitcheck.IsTracked(dir, rel)
		if err != nil {
			return nil, fmt.Errorf("cannot check git tracking of %s: %w", rel, err)
		}
		if !tracked {
			if tracked, err = gitcheck.InHistory(dir, rel); err != nil {
				return nil, fmt.Errorf("cannot check git history of %s: %w", rel, err)
			}
		}
		if !tracked {
			continue
		}
		// Most agent-config files (CLAUDE.md, .mcp.json, ...) are meant to be
		// committed, so committing one is only a problem if it holds a secret.
		// Local override files must never be committed at all.
		// What matters is what git holds, which the working copy may not match.
		hasSecret, err := committedSecret(dir, rel)
		if err != nil {
			return nil, fmt.Errorf("cannot read committed %s: %w", rel, err)
		}
		var msg string
		switch {
		case AlwaysGitignored[rel] && hasSecret:
			msg = "tracked in git and contains a secret — rotate the key, then gitignore"
		case AlwaysGitignored[rel]:
			msg = "tracked in git — should be gitignored"
		case hasSecret:
			msg = "committed with a secret — rotate the key and replace it with an environment variable"
		default:
			continue
		}
		res.Findings = append(res.Findings, Finding{
			File:    rel,
			Kind:    KindTracked,
			Message: msg,
		})
	}

	sortFindings(res.Findings)
	return res, nil
}

// committedSecret reports whether the staged or HEAD version of rel holds one.
func committedSecret(dir, rel string) (bool, error) {
	blobs, err := gitcheck.CommittedBlobs(dir, rel)
	if err != nil {
		return false, err
	}
	for _, b := range blobs {
		if len(scanFile(rel, b)) > 0 {
			return true, nil
		}
	}
	return false, nil
}

// scanFile returns the secrets in one file, with every one of them removed from
// every line that is quoted back.
func scanFile(rel string, data []byte) []Finding {
	out := rawScan(rel, data)
	secrets := make([]string, len(out))
	for i, f := range out {
		secrets[i] = f.secret
	}
	// Longest first, so a secret inside another cannot leave a tail behind.
	sort.SliceStable(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	for i := range out {
		out[i].LineText = redactLine(out[i].LineText, out[i].secret, secrets)
	}
	return out
}

func rawScan(rel string, data []byte) []Finding {
	if strings.HasSuffix(rel, ".json") {
		if fs, err := scanJSON(rel, data); err == nil {
			return fs
		}
	}
	return scanLines(rel, data)
}

func scanJSON(rel string, data []byte) ([]Finding, error) {
	var out []Finding
	lines := splitLines(data)
	err := walkJSON(data, func(path, val string, end int) {
		ms := MatchSecrets(val)
		if len(ms) == 0 {
			return
		}
		line := 1 + bytes.Count(data[:clamp(end, len(data))], nl)
		raw := ""
		if line-1 < len(lines) {
			raw = lines[line-1]
		}
		for _, m := range ms {
			out = append(out, Finding{
				File:     rel,
				Line:     line,
				Kind:     m.Kind,
				Pattern:  m.Name,
				Path:     path,
				Redacted: redact.Secret(m.Secret),
				LineText: raw,
				secret:   m.Secret,
			})
		}
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func scanLines(rel string, data []byte) []Finding {
	lines := splitLines(data)
	var out []Finding
	table := ""
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			table = strings.Trim(trimmed, "[]")
		}
		for _, m := range MatchSecrets(raw) {
			out = append(out, Finding{
				File:     rel,
				Line:     i + 1,
				Kind:     m.Kind,
				Pattern:  m.Name,
				Path:     table,
				Redacted: redact.Secret(m.Secret),
				LineText: raw,
				secret:   m.Secret,
			})
		}
	}
	return out
}

var nl = []byte{'\n'}

func splitLines(data []byte) []string {
	return strings.Split(string(data), "\n")
}

// minReplace is the shortest secret that is substituted inside a line. Anything
// shorter would rewrite ordinary text around it, so the line is withheld.
const minReplace = 6

func redactLine(line, own string, secrets []string) string {
	const withheld = "(line withheld: could not redact safely)"
	found := false
	for _, secret := range secrets {
		for _, form := range []string{secret, jsonEscape(secret)} {
			if form == "" || !strings.Contains(line, form) {
				continue
			}
			if len(form) < minReplace {
				return withheld
			}
			line = strings.ReplaceAll(line, form, redact.Secret(secret))
			found = found || secret == own
		}
	}
	if !found {
		return withheld
	}
	return line
}

func jsonEscape(s string) string {
	b, err := json.Marshal(s)
	if err != nil || len(b) < 2 {
		return s
	}
	return string(b[1 : len(b)-1])
}

func kindRank(k string) int {
	if k == KindTracked {
		return 1
	}
	return 0
}

func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].File != fs[j].File {
			return fs[i].File < fs[j].File
		}
		if kindRank(fs[i].Kind) != kindRank(fs[j].Kind) {
			return kindRank(fs[i].Kind) < kindRank(fs[j].Kind)
		}
		if fs[i].Line != fs[j].Line {
			return fs[i].Line < fs[j].Line
		}
		return fs[i].Path < fs[j].Path
	})
}

func clamp(v, max int) int {
	if v < 0 {
		return 0
	}
	if v > max {
		return max
	}
	return v
}
