// Package fix remediates what scan finds: it adds gitignore entries, untracks
// sensitive files with `git rm --cached`, and rewrites permissions that were
// recorded with a raw secret into deny rules with a redaction note.
//
// Nothing is ever changed silently: every action is printed, and raw secret
// values are only ever shown through the redact package.
package fix

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/blagawuga/agentscan/internal/gitcheck"
	"github.com/blagawuga/agentscan/internal/redact"
	"github.com/blagawuga/agentscan/internal/scan"
)

// Placeholder replaces a raw secret inside a rewritten permission rule.
const Placeholder = "${AGENTSCAN_REDACTED}"

// Options controls a fix run.
type Options struct {
	Root   string
	DryRun bool
	Out    io.Writer
	Color  bool
	Scan   scan.Options
}

type painter struct{ on bool }

func (p painter) c(code, s string) string {
	if !p.on {
		return s
	}
	return code + s + "\x1b[0m"
}

func (p painter) red(s string) string    { return p.c("\x1b[31m", s) }
func (p painter) yellow(s string) string { return p.c("\x1b[33m", s) }
func (p painter) green(s string) string  { return p.c("\x1b[32m", s) }
func (p painter) cyan(s string) string   { return p.c("\x1b[36m", s) }
func (p painter) bold(s string) string   { return p.c("\x1b[1m", s) }
func (p painter) dim(s string) string    { return p.c("\x1b[2m", s) }

// Run performs remediation and returns the process exit code.
func Run(opts Options) (int, error) {
	res, err := scan.RunWith(opts.Root, opts.Scan)
	if err != nil {
		return 2, err
	}
	root, err := filepath.Abs(opts.Root)
	if err != nil {
		return 2, err
	}
	p := painter{opts.Color}
	out := opts.Out

	tag := ""
	if opts.DryRun {
		tag = " [dry-run]"
	}
	fmt.Fprintf(out, "\n %s%s %s\n\n", p.bold(p.cyan("agentscan fix")), p.dim(tag), p.dim(root))

	failed := false

	for _, s := range res.Skipped {
		fmt.Fprintf(out, "  %s not checked: %s\n", p.yellow("!"), s)
	}

	// Only local override files are untracked. Shared files such as CLAUDE.md
	// or .mcp.json stay committed; a secret in one has to be replaced by hand.
	var toUntrack, shared []string
	for _, f := range dedupe(findingsWithKind(res.Findings, scan.KindTracked)) {
		if scan.IsLocalOnly(f) {
			toUntrack = append(toUntrack, f)
		} else {
			shared = append(shared, f)
		}
	}
	for _, f := range shared {
		fmt.Fprintf(out, "  %s %s %s\n", p.yellow("!"), f,
			p.dim("(left tracked: rotate the secret and replace it with an environment variable)"))
	}

	if len(toUntrack) == 0 {
		fmt.Fprintf(out, "  %s %s\n", p.green("✔"), p.dim("no local agent-config files to untrack."))
	} else {
		// 1. .gitignore entries
		added, gerr := updateGitignore(root, toUntrack, opts.DryRun)
		if gerr != nil {
			fmt.Fprintf(out, "  %s .gitignore: %v\n", p.yellow("!"), gerr)
		}
		if len(added) == 0 {
			fmt.Fprintf(out, "  %s %s\n", p.dim("•"), p.dim(".gitignore already lists every affected file"))
		}
		for _, e := range added {
			fmt.Fprintf(out, "  %s %s\n", p.green("+ gitignore"), e)
		}

		// 2. git rm --cached
		for _, f := range toUntrack {
			if res.GitRoot == "" {
				fmt.Fprintf(out, "  %s %s %s\n", p.yellow("!"), f, p.dim("(not a git repository — skipped)"))
				continue
			}
			tracked, err := gitcheck.IsTracked(root, f)
			if err != nil {
				return 2, err
			}
			if !tracked {
				fmt.Fprintf(out, "  %s %s %s\n", p.dim("•"), f, p.dim("(already untracked)"))
				continue
			}
			if opts.DryRun {
				fmt.Fprintf(out, "  %s %s\n", p.yellow("+ git rm --cached"), f)
				continue
			}
			if err := gitcheck.RmCached(root, f); err != nil {
				fmt.Fprintf(out, "  %s git rm --cached %s: %v\n", p.red("!"), f, err)
				failed = true
				continue
			}
			fmt.Fprintf(out, "  %s %s\n", p.green("✓ untracked"), f)
		}
	}

	// 3. Rewrite recorded permissions that carry a secret into deny rules.
	for _, f := range sortedFiles(res.Findings) {
		notes, rerr := rewriteDeny(root, f, opts.DryRun)
		if rerr != nil {
			fmt.Fprintf(out, "  %s %s: %v\n", p.yellow("!"), f, rerr)
			continue
		}
		for _, n := range notes {
			fmt.Fprintf(out, "  %s %s  %s\n", p.green("~ redact"), f, p.dim(n))
		}
	}

	fmt.Fprintln(out)
	fmt.Fprintf(out, "  %s\n\n", p.bold("Done. Review the diff, rotate any exposed credentials upstream, then commit."))
	if failed {
		return 2, nil
	}
	return 0, nil
}

func findingsWithKind(fs []scan.Finding, kind string) []string {
	var out []string
	for _, f := range fs {
		if f.Kind == kind {
			out = append(out, f.File)
		}
	}
	return out
}

func sortedFiles(fs []scan.Finding) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range fs {
		if f.Kind == scan.KindTracked || f.InHistory || seen[f.File] {
			continue
		}
		seen[f.File] = true
		out = append(out, f.File)
	}
	// simple insertion sort for determinism
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// updateGitignore appends entries for files not already present and returns the
// entries it added.
func updateGitignore(root string, files []string, dry bool) ([]string, error) {
	path := filepath.Join(root, ".gitignore")
	var lines []string
	existing := map[string]bool{}
	if data, err := os.ReadFile(path); err == nil {
		for _, l := range strings.Split(string(data), "\n") {
			lines = append(lines, l)
			existing[strings.TrimSpace(l)] = true
		}
	}

	var added []string
	for _, f := range files {
		if existing[f] {
			continue
		}
		existing[f] = true
		added = append(added, f)
	}
	if len(added) == 0 || dry {
		return added, nil
	}

	content := strings.TrimRight(strings.Join(lines, "\n"), "\n")
	if content != "" {
		content += "\n"
	}
	content += "# Added by agentscan — agent config files that must never be committed\n"
	for _, f := range added {
		content += f + "\n"
	}
	return added, os.WriteFile(path, []byte(content), 0o644)
}

// rewriteDeny moves permissions.allow entries that contain a secret into
// permissions.deny, replacing the raw secret with a placeholder, and records a
// redaction comment. It returns human-readable notes describing each change.
func rewriteDeny(root, rel string, dry bool) ([]string, error) {
	abs := filepath.Join(root, rel)
	data, err := os.ReadFile(abs)
	if err != nil {
		return nil, err
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil // not a JSON settings file — nothing to rewrite
	}
	perms, _ := doc["permissions"].(map[string]interface{})
	if perms == nil {
		return nil, nil
	}
	allow, _ := perms["allow"].([]interface{})
	if len(allow) == 0 {
		return nil, nil
	}

	var notes []string
	var kept, moved []interface{}
	for _, e := range allow {
		s, ok := e.(string)
		if !ok {
			kept = append(kept, e)
			continue
		}
		ms := scan.MatchSecrets(s)
		if len(ms) == 0 {
			kept = append(kept, e)
			continue
		}
		// Cut by position, last first: replacing by value would rewrite every
		// "s" in the rule if the password were "s".
		red := s
		for i := len(ms) - 1; i >= 0; i-- {
			red = red[:ms[i].Start] + Placeholder + red[ms[i].End:]
		}
		for _, m := range ms {
			if len(m.Secret) >= 8 {
				red = strings.ReplaceAll(red, m.Secret, Placeholder) // later copies
			}
			notes = append(notes, fmt.Sprintf("allow → deny  (%s, redacted %s)", m.Name, redact.Secret(m.Secret)))
		}
		moved = append(moved, red)
	}
	if len(moved) == 0 {
		return nil, nil
	}
	if dry {
		return notes, nil
	}

	deny, _ := perms["deny"].([]interface{})
	deny = append(deny, moved...)
	perms["allow"] = kept
	perms["deny"] = deny
	doc["permissions"] = perms

	comments, _ := doc["//agentscan"].([]interface{})
	comments = append(comments, fmt.Sprintf(
		"redacted %d permission(s) containing secrets from permissions.allow and moved them to permissions.deny on %s",
		len(moved), time.Now().UTC().Format(time.RFC3339)))
	doc["//agentscan"] = comments

	buf, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	buf = append(buf, '\n')
	return notes, os.WriteFile(abs, buf, 0o644)
}
