// Package mcpserver exposes agentscan as a read-only Model Context Protocol
// server. It backs both the agentscan-mcp binary and `agentscan mcp`.
package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/blagawuga/agentscan/internal/gitcheck"
	"github.com/blagawuga/agentscan/internal/scan"
)

type scanArgs struct {
	Path string `json:"path,omitempty" jsonschema:"repository directory to scan; defaults to the current working directory"`
}

type trackedArgs struct {
	Path string `json:"path" jsonschema:"repository directory (the git working tree)"`
	File string `json:"file" jsonschema:"file path relative to the repository root, e.g. .claude/settings.local.json"`
}

type summary struct {
	Secrets           int `json:"secrets"`
	ConnectionStrings int `json:"connection_strings"`
	PrivateKeys       int `json:"private_keys"`
	TrackedInGit      int `json:"tracked_in_git"`
	FilesWithFindings int `json:"files_with_findings"`
}

type scanOutput struct {
	Root     string         `json:"root"`
	Scanned  int            `json:"files_scanned"`
	Findings []scan.Finding `json:"findings"`
	Summary  summary        `json:"summary"`
	Verdict  string         `json:"verdict"`
	Skipped  []string       `json:"skipped,omitempty"`
}

func tally(res *scan.Result) summary {
	var s summary
	files := map[string]bool{}
	for _, f := range res.Findings {
		switch f.Kind {
		case "secret":
			s.Secrets++
		case "connstring":
			s.ConnectionStrings++
		case "private_key":
			s.PrivateKeys++
		case scan.KindTracked:
			s.TrackedInGit++
		}
		if f.Kind != scan.KindTracked {
			files[f.File] = true
		}
	}
	s.FilesWithFindings = len(files)
	return s
}

func scanHandler(ctx context.Context, req *mcp.CallToolRequest, args scanArgs) (*mcp.CallToolResult, any, error) {
	root := args.Path
	if root == "" {
		wd, err := os.Getwd()
		if err != nil {
			return nil, nil, err
		}
		root = wd
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, nil, err
	}

	res, err := scan.Run(abs)
	if err != nil {
		return nil, nil, fmt.Errorf("scan %s: %w", abs, err)
	}

	out := scanOutput{
		Root:     res.Root,
		Scanned:  res.Scanned,
		Findings: res.Findings,
		Summary:  tally(res),
		Skipped:  res.Skipped,
	}
	if out.Findings == nil {
		out.Findings = []scan.Finding{}
	}

	var b strings.Builder
	if !res.HasFindings() && len(res.Skipped) > 0 {
		out.Verdict = "incomplete"
		fmt.Fprintf(&b, "incomplete: nothing found in what was read, but not checked: %s\n",
			strings.Join(res.Skipped, "; "))
	} else if !res.HasFindings() {
		out.Verdict = "clean"
		fmt.Fprintf(&b, "clean: scanned %d agent-config file(s) in %s, nothing leaked.\n",
			res.Scanned, res.Root)
	} else {
		out.Verdict = "findings"
		fmt.Fprintf(&b, "%d finding(s) across %d agent-config file(s) in %s\n\n",
			len(res.Findings), out.Summary.FilesWithFindings, res.Root)
		b.WriteString("Secrets are shown redacted. These files are read by AI coding agents, " +
			"and the agent records approved commands verbatim — so a token in one is a real token.\n\n")
		for _, f := range res.Findings {
			if f.Kind == scan.KindTracked {
				fmt.Fprintf(&b, "  %s: %s\n", f.File, f.Message)
				continue
			}
			loc := f.Path
			if loc == "" {
				loc = fmt.Sprintf("line %d", f.Line)
			}
			if f.InHistory {
				loc += ", only in git"
			}
			fmt.Fprintf(&b, "  %s:%d  %s (%s)\n", f.File, f.Line, f.Pattern, loc)
			if f.Redacted != "" {
				fmt.Fprintf(&b, "      %s\n", f.Redacted)
			}
		}
		b.WriteString("\nAnything already committed must be rotated, not just deleted: " +
			"removing a file does not remove it from git history.\n")
		if len(res.Skipped) > 0 {
			fmt.Fprintf(&b, "Not checked: %s\n", strings.Join(res.Skipped, "; "))
		}
		b.WriteString("A human must run `agentscan fix` to remediate — this tool does not modify files.\n")
	}

	js, _ := json.MarshalIndent(out, "", "  ")
	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: b.String()},
			&mcp.TextContent{Text: string(js)},
		},
	}, out, nil
}

func trackedHandler(ctx context.Context, req *mcp.CallToolRequest, args trackedArgs) (*mcp.CallToolResult, any, error) {
	root, err := gitcheck.RepoRoot(args.Path)
	if err != nil {
		return nil, nil, fmt.Errorf("%s is not a git repository: %w", args.Path, err)
	}
	rel := filepath.ToSlash(strings.TrimPrefix(args.File, "./"))

	tracked, err := gitcheck.IsTracked(root, rel)
	if err != nil {
		return nil, nil, err
	}
	inHist, err := gitcheck.InHistory(root, rel)
	if err != nil {
		return nil, nil, err
	}

	out := map[string]any{
		"repo":       root,
		"file":       rel,
		"tracked":    tracked,
		"in_history": inHist,
	}
	var b strings.Builder
	switch {
	case (tracked || inHist) && !scan.IsLocalOnly(rel):
		fmt.Fprintf(&b, "%s is committed or was. Shared config files are meant to be committed; "+
			"run scan_agent_configs to see whether it holds a secret.\n", rel)
	case tracked && inHist:
		fmt.Fprintf(&b, "%s is tracked in git AND present in history. Rotate any credential it holds — "+
			"`git rm --cached` stops the bleeding but does not remove it from past commits.\n", rel)
	case tracked:
		fmt.Fprintf(&b, "%s is tracked in git. If it holds a credential, add it to .gitignore and "+
			"run `git rm --cached %s`.\n", rel, rel)
	case inHist:
		fmt.Fprintf(&b, "%s is not tracked now but IS in git history. The credential it held is "+
			"still recoverable — rotate it.\n", rel)
	default:
		fmt.Fprintf(&b, "%s is neither tracked nor in history.\n", rel)
	}
	js, _ := json.MarshalIndent(out, "", "  ")
	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: b.String()},
			&mcp.TextContent{Text: string(js)},
		},
	}, out, nil
}

// Run serves the MCP tools over stdio until the client disconnects.
func Run(ctx context.Context, version string) error {
	server := mcp.NewServer(&mcp.Implementation{
		Name:    "agentscan",
		Version: version,
	}, &mcp.ServerOptions{
		Instructions: "Scan AI coding-agent config files for leaked secrets before committing. " +
			"Read-only: call scan_agent_configs to see what an agent has written into " +
			".claude/settings.local.json, .mcp.json, .cursor/mcp.json and friends.",
	})

	mcp.AddTool(server, &mcp.Tool{
		Name: "scan_agent_configs",
		Description: "Scan a repository for secrets that AI coding agents wrote into their own config " +
			"files — .claude/settings.local.json, .claude/settings.json, .mcp.json, .cursor/mcp.json, " +
			".codex/config.toml, .windsurf/mcp.json, CLAUDE.md, AGENTS.md. Reports leaked provider keys, " +
			"credentials inside connection strings, private keys, and config files that are tracked in " +
			"git when they should be gitignored. Secrets are always redacted in output. Read-only — it " +
			"never modifies files.",
	}, scanHandler)

	mcp.AddTool(server, &mcp.Tool{
		Name: "check_git_tracking",
		Description: "Check whether a specific agent-config file is tracked in git, and whether it " +
			"appears anywhere in git history. Use this after deleting a leaked file to confirm the " +
			"credential is really gone — removing a file does not remove it from past commits.",
	}, trackedHandler)

	return server.Run(ctx, &mcp.StdioTransport{})
}
