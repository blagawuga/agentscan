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
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"github.com/blagawuga/agentscan/internal/gitcheck"
	"github.com/blagawuga/agentscan/internal/patterns"
	"github.com/blagawuga/agentscan/internal/redact"
)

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
	// InHistory marks a secret that git still holds but the file on disk does not.
	InHistory bool `json:"in_history,omitempty"`

	secret string // never serialised; used to tell versions apart
}

// Options controls a scan.
type Options struct {
	// Exclude lists paths, relative to the root, that are not scanned.
	Exclude []string
	// NoHistory limits the git checks to the index and HEAD.
	NoHistory bool
}

// Result is the outcome of a scan.
type Result struct {
	Root     string    `json:"root"`
	Scanned  int       `json:"scanned"`
	Targets  []string  `json:"targets"`
	Findings []Finding `json:"findings"`
	GitRoot  string    `json:"git_root,omitempty"`
	// Skipped lists what could not be read, so "clean" is never read as complete.
	Skipped []string `json:"skipped,omitempty"`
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

var plainWord = regexp.MustCompile(`^[A-Za-z]+$`)

// MatchSecrets returns non-overlapping secret matches in s. More specific
// patterns win ties; earlier patterns win exact spans.
func MatchSecrets(s string) []Match { return matchSecrets(s, false) }

// matchSecrets is MatchSecrets with a stricter generic rule for prose, where
// "token: string" and the like are common.
func matchSecrets(s string, prose bool) []Match {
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
			word := prose && p.Name == "Inline credential" && plainWord.MatchString(secret)
			if patterns.IsPlaceholder(secret) || word || (p.Strict && (patterns.IsName(secret) || !patterns.LooksRandom(secret))) {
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
func Run(root string) (*Result, error) { return RunWith(root, Options{}) }

// RunWith scans root with options.
func RunWith(root string, opts Options) (*Result, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if info, err := os.Stat(absRoot); err != nil {
		return nil, err
	} else if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", root)
	}

	res := &Result{Root: absRoot, Targets: []string{}, Findings: []Finding{}}

	files, unreadable, nested := discover(absRoot, opts.Exclude)
	for _, u := range unreadable {
		res.Skipped = append(res.Skipped, u+" (could not be read)")
	}
	// onDisk holds the secrets the working copy has, per file.
	onDisk := map[string]map[string]bool{}
	for _, rel := range files {
		abs := filepath.Join(absRoot, filepath.FromSlash(rel))
		info, statErr := os.Stat(abs)
		if errors.Is(statErr, fs.ErrNotExist) || errors.Is(statErr, syscall.ENOTDIR) {
			continue
		}
		// A file we cannot read is not a clean file.
		if statErr != nil {
			return nil, statErr
		}
		if !info.Mode().IsRegular() {
			continue
		}
		data, readErr := os.ReadFile(abs)
		if readErr != nil {
			return nil, readErr
		}
		res.Targets = append(res.Targets, rel)
		res.Scanned++
		onDisk[rel] = map[string]bool{}
		for _, f := range scanFile(rel, data) {
			onDisk[rel][f.secret] = true
			res.Findings = append(res.Findings, f)
		}
	}

	// The root, then every repository or submodule below it.
	seenRepos := map[string]bool{}
	for _, prefix := range append([]string{""}, nested...) {
		if err := checkGit(res, opts, prefix, onDisk, seenRepos); err != nil {
			return nil, err
		}
	}
	sortFindings(res.Findings)
	return res, nil
}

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
		hasSecret, missing := false, false
		seen := map[string]bool{}
		for _, id := range versions[rel] {
			data, ok := contents[id]
			if !ok {
				missing = true
				continue
			}
			for _, f := range scanFile(rel, data) {
				hasSecret = true
				if onDisk[rel][f.secret] || seen[f.secret] {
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

		// Most agent-config files are meant to be committed, so committing one
		// is only a problem if it holds a secret. Local override files must
		// never be committed at all.
		var msg string
		switch {
		case IsLocalOnly(rel) && hasSecret:
			msg = "tracked in git and contains a secret — rotate the key, then gitignore"
		case IsLocalOnly(rel):
			msg = "tracked in git — should be gitignored"
		case hasSecret:
			msg = "committed with a secret — rotate the key and replace it with an environment variable"
		default:
			continue
		}
		res.Findings = append(res.Findings, Finding{File: rel, Kind: KindTracked, Message: msg})
	}
	return nil
}

// scanFile returns the secrets in one file, with every one of them removed from
// every line that is quoted back.
func scanFile(rel string, data []byte) []Finding {
	out := rawScan(rel, data)
	var secrets []string
	for _, f := range out {
		secrets = append(secrets, f.secret)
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

func isProse(rel string) bool {
	return strings.HasSuffix(rel, ".md") || strings.HasSuffix(rel, ".mdc") || strings.HasSuffix(rel, ".cursorrules")
}

// lastKey returns the object key a JSON path ends in, ignoring array indexes.
func lastKey(path string) string {
	for strings.HasSuffix(path, "]") {
		path = path[:strings.LastIndex(path, "[")]
	}
	return path[strings.LastIndex(path, ".")+1:]
}

func isWorkingDir(key, val string) bool {
	k := strings.ToUpper(key)
	return (k == "PWD" || k == "OLDPWD") && strings.HasPrefix(val, "/")
}

func scanJSON(rel string, data []byte) ([]Finding, error) {
	var out []Finding
	lines := splitLines(data)
	prev := ""
	err := walkJSON(data, func(path, val string, end int) {
		ms := MatchSecrets(val)
		// The name may be the JSON key, or the flag before this argument.
		flag := strings.HasPrefix(prev, "--") && patterns.IsSecretKey(strings.TrimPrefix(prev, "--")) &&
			strings.HasSuffix(path, "]")
		prev = val
		if len(ms) == 0 && (flag || (patterns.IsSecretKey(lastKey(path)) && !isWorkingDir(lastKey(path), val))) && patterns.IsKeyedSecret(val) {
			ms = []Match{{Name: "Credential setting", Kind: patterns.KindSecret, Secret: val, End: len(val)}}
		}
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
		for _, m := range matchSecrets(raw, isProse(rel)) {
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
