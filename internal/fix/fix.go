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
	"slices"
	"strings"
	"time"

	"github.com/blagawuga/agentscan/internal/ansi"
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

// Run performs remediation and returns the process exit code.
func Run(opts Options) (int, error) {
	res, err := scan.RunWith(opts.Root, opts.Scan)
	if err != nil {
		return 2, err
	}
	p := ansi.Painter{On: opts.Color}
	out := opts.Out

	tag := ""
	if opts.DryRun {
		tag = " [dry-run]"
	}
	fmt.Fprintf(out, "\n %s%s %s\n\n", p.Bold(p.Cyan("agentscan fix")), p.Dim(tag), p.Dim(res.Root))

	for _, s := range res.Skipped {
		fmt.Fprintf(out, "  %s not checked: %s\n", p.Yellow("!"), s)
	}

	// Findings are sorted by file, so Compact is enough to list each file once.
	var toUntrack, shared, withSecrets []string
	for _, f := range res.Findings {
		switch {
		case f.Kind != scan.KindTracked:
			if !f.InHistory {
				withSecrets = append(withSecrets, f.File)
			}
		case scan.IsLocalOnly(f.File):
			toUntrack = append(toUntrack, f.File)
		default:
			shared = append(shared, f.File)
		}
	}

	// Only local override files are untracked. Shared files such as CLAUDE.md
	// or .mcp.json stay committed; a secret in one has to be replaced by hand.
	for _, f := range slices.Compact(shared) {
		fmt.Fprintf(out, "  %s %s %s\n", p.Yellow("!"), f,
			p.Dim("(left tracked: rotate the secret and replace it with an environment variable)"))
	}

	failed := false
	if len(toUntrack) == 0 {
		fmt.Fprintf(out, "  %s %s\n", p.Green("✔"), p.Dim("no local agent-config files to untrack."))
	} else {
		toUntrack = slices.Compact(toUntrack)
		ignoreFiles(opts, p, res.Root, toUntrack)
		if failed, err = untrackFiles(opts, p, res, toUntrack); err != nil {
			return 2, err
		}
	}
	redactPermissions(opts, p, res.Root, slices.Compact(withSecrets))

	fmt.Fprintln(out)
	fmt.Fprintf(out, "  %s\n\n", p.Bold("Done. Review the diff, rotate any exposed credentials upstream, then commit."))
	if failed {
		return 2, nil
	}
	return 0, nil
}

// ignoreFiles adds files to .gitignore and prints what it added.
func ignoreFiles(opts Options, p ansi.Painter, root string, files []string) {
	added, err := updateGitignore(root, files, opts.DryRun)
	if err != nil {
		fmt.Fprintf(opts.Out, "  %s .gitignore: %v\n", p.Yellow("!"), err)
	}
	if len(added) == 0 {
		fmt.Fprintf(opts.Out, "  %s %s\n", p.Dim("•"), p.Dim(".gitignore already lists every affected file"))
	}
	for _, e := range added {
		fmt.Fprintf(opts.Out, "  %s %s\n", p.Green("+ gitignore"), e)
	}
}

// untrackFiles runs `git rm --cached` on every file that is still tracked. It
// reports whether git refused any of them.
func untrackFiles(opts Options, p ansi.Painter, res *scan.Result, files []string) (failed bool, err error) {
	for _, f := range files {
		if res.GitRoot == "" {
			fmt.Fprintf(opts.Out, "  %s %s %s\n", p.Yellow("!"), f, p.Dim("(not a git repository — skipped)"))
			continue
		}
		tracked, err := gitcheck.IsTracked(res.Root, f)
		if err != nil {
			return failed, err
		}
		if !tracked {
			fmt.Fprintf(opts.Out, "  %s %s %s\n", p.Dim("•"), f, p.Dim("(already untracked)"))
			continue
		}
		if opts.DryRun {
			fmt.Fprintf(opts.Out, "  %s %s\n", p.Yellow("+ git rm --cached"), f)
			continue
		}
		if err := gitcheck.RmCached(res.Root, f); err != nil {
			fmt.Fprintf(opts.Out, "  %s git rm --cached %s: %v\n", p.Red("!"), f, err)
			failed = true
			continue
		}
		fmt.Fprintf(opts.Out, "  %s %s\n", p.Green("✓ untracked"), f)
	}
	return failed, nil
}

// redactPermissions rewrites recorded permissions that carry a secret into deny rules.
func redactPermissions(opts Options, p ansi.Painter, root string, files []string) {
	for _, f := range files {
		notes, err := rewriteDeny(root, f, opts.DryRun)
		if err != nil {
			fmt.Fprintf(opts.Out, "  %s %s: %v\n", p.Yellow("!"), f, err)
			continue
		}
		for _, n := range notes {
			fmt.Fprintf(opts.Out, "  %s %s  %s\n", p.Green("~ redact"), f, p.Dim(n))
		}
	}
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
