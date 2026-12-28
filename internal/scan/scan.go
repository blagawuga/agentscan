// Package scan walks AI-agent configuration files and reports leaked secrets,
// unsafe git tracking, and plaintext credentials in connection strings.
package scan

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"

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

// Summary counts the findings of a scan by kind.
type Summary struct {
	Secrets     int `json:"secrets"`
	ConnStrings int `json:"connection_strings"`
	PrivateKeys int `json:"private_keys"`
	Tracked     int `json:"tracked_in_git"`
	Files       int `json:"files_with_findings"`
}

// Summary tallies the findings. A file that is only tracked does not count
// towards Files.
func (r *Result) Summary() Summary {
	var s Summary
	files := map[string]bool{}
	for _, f := range r.Findings {
		switch f.Kind {
		case patterns.KindSecret:
			s.Secrets++
		case patterns.KindConnString:
			s.ConnStrings++
		case patterns.KindPrivateKey:
			s.PrivateKeys++
		case KindTracked:
			s.Tracked++
		}
		if f.Kind != KindTracked {
			files[f.File] = true
		}
	}
	s.Files = len(files)
	return s
}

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

func newFinding(rel string, line int, path, lineText string, m Match) Finding {
	return Finding{
		File:     rel,
		Line:     line,
		Kind:     m.Kind,
		Pattern:  m.Name,
		Path:     path,
		Redacted: redact.Secret(m.Secret),
		LineText: lineText,
		secret:   m.Secret,
	}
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
		line := 1 + bytes.Count(data[:end], []byte{'\n'})
		for _, m := range ms {
			out = append(out, newFinding(rel, line, path, lines[line-1], m))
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
			out = append(out, newFinding(rel, i+1, table, raw, m))
		}
	}
	return out
}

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

// sortFindings orders by file. Within a file, secrets come before the note that
// the file is tracked.
func sortFindings(fs []Finding) {
	slices.SortStableFunc(fs, func(a, b Finding) int {
		if byFile := strings.Compare(a.File, b.File); byFile != 0 {
			return byFile
		}
		if aTracked := a.Kind == KindTracked; aTracked != (b.Kind == KindTracked) {
			if aTracked {
				return 1
			}
			return -1
		}
		return cmp.Or(cmp.Compare(a.Line, b.Line), strings.Compare(a.Path, b.Path))
	})
}
