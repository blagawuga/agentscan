// Package report renders scan results as human-readable text or JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/blagawuga/agentscan/internal/scan"
)

// Options controls rendering.
type Options struct {
	Color bool
	JSON  bool
}

// Summary is the machine-readable tally.
type Summary struct {
	Secrets     int `json:"secrets"`
	ConnStrings int `json:"connection_strings"`
	PrivateKeys int `json:"private_keys"`
	Tracked     int `json:"tracked_in_git"`
	Files       int `json:"files_with_findings"`
}

// Document is the top-level JSON payload.
type Document struct {
	Tool     string         `json:"tool"`
	Version  string         `json:"version"`
	Root     string         `json:"root"`
	Scanned  int            `json:"targets_scanned"`
	Findings []scan.Finding `json:"findings"`
	Summary  Summary        `json:"summary"`
	Skipped  []string       `json:"skipped,omitempty"`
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

// Render writes the result to w.
func Render(w io.Writer, version string, res *scan.Result, opts Options) {
	if opts.JSON {
		renderJSON(w, version, res)
		return
	}
	renderHuman(w, version, res, opts)
}

func summarize(res *scan.Result) Summary {
	var s Summary
	files := map[string]bool{}
	for _, f := range res.Findings {
		switch f.Kind {
		case "secret":
			s.Secrets++
		case "connstring":
			s.ConnStrings++
		case "private_key":
			s.PrivateKeys++
		case scan.KindTracked:
			s.Tracked++
		}
		if f.Kind != scan.KindTracked {
			files[f.File] = true
		}
	}
	s.Files = len(files)
	return s
}

func renderJSON(w io.Writer, version string, res *scan.Result) {
	doc := Document{
		Tool:     "agentscan",
		Version:  version,
		Root:     res.Root,
		Scanned:  res.Scanned,
		Findings: res.Findings,
		Summary:  summarize(res),
		Skipped:  res.Skipped,
	}
	if doc.Findings == nil {
		doc.Findings = []scan.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(doc)
}

func renderHuman(w io.Writer, version string, res *scan.Result, opts Options) {
	p := painter{opts.Color}
	sum := summarize(res)

	fmt.Fprintf(w, "\n %s %s\n", p.bold(p.cyan("agentscan v"+version)), p.dim("— AI agent config scanner"))
	fmt.Fprintf(w, " %s %s   %s %d\n\n",
		p.dim("repo:"), res.Root,
		p.dim("scanned:"), res.Scanned)
	for _, s := range res.Skipped {
		fmt.Fprintf(w, "  %s %s\n", p.yellow("! not read:"), s)
	}

	if len(res.Findings) == 0 && len(res.Skipped) > 0 {
		fmt.Fprintf(w, "  %s\n\n", p.red("✖ Not clean: nothing found in what was read, but not everything was checked."))
		return
	}

	if len(res.Findings) == 0 {
		fmt.Fprintf(w, "  %s %s\n\n", p.green("✔"), p.green("No leaked secrets or unsafe git tracking found."))
		return
	}

	for gi, g := range groupByFile(res.Findings) {
		if gi > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "  %s\n", p.bold(g.file))
		for _, f := range g.findings {
			if f.Kind == scan.KindTracked {
				fmt.Fprintf(w, "    %s  %s\n", p.yellow("⚑ tracked"), p.dim(f.Message))
				continue
			}
			loc := ""
			if f.Line > 0 {
				loc = fmt.Sprintf("L%d", f.Line)
			}
			path := f.Path
			if f.InHistory {
				path = strings.TrimSpace(path + " (only in git)")
			}
			fmt.Fprintf(w, "    %s  %s %s\n",
				p.dim(fmt.Sprintf("%-5s", loc)),
				p.red(fmt.Sprintf("%-32s", f.Pattern)),
				p.dim(path))
			fmt.Fprintf(w, "           %s %s\n", p.red("↳"), p.red(f.Redacted))
			if f.LineText != "" {
				fmt.Fprintf(w, "           %s\n", p.dim("› "+strings.TrimSpace(f.LineText)))
			}
		}
	}

	fmt.Fprintln(w)
	fmt.Fprintf(w, "  %s\n", p.dim(strings.Repeat("─", 62)))
	fmt.Fprintf(w, "  %s  %s\n", p.bold("Summary"),
		fmt.Sprintf("%d secret(s) · %d connection string(s) · %d private key(s) · %d tracked file(s)",
			sum.Secrets, sum.ConnStrings, sum.PrivateKeys, sum.Tracked))
	fmt.Fprintf(w, "  %s\n\n", p.red(fmt.Sprintf("✖ %d finding(s) — run `agentscan fix` to remediate (exit 1)", len(res.Findings))))
}

type fileGroup struct {
	file     string
	findings []scan.Finding
}

func groupByFile(fs []scan.Finding) []fileGroup {
	var groups []fileGroup
	idx := map[string]int{}
	for _, f := range fs {
		if i, ok := idx[f.File]; ok {
			groups[i].findings = append(groups[i].findings, f)
			continue
		}
		idx[f.File] = len(groups)
		groups = append(groups, fileGroup{file: f.File, findings: []scan.Finding{f}})
	}
	return groups
}
