// Command agentscan scans AI-agent configuration files for leaked secrets and
// unsafe git tracking, and can remediate the results safely.
//
// Usage:
//
//	agentscan [path]            scan a repo (default "."), exit 1 on findings
//	agentscan --json [path]     machine-readable output
//	agentscan fix [--dry-run]   remediate: gitignore, git rm --cached, deny rules
//	agentscan --version
package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/wugatools/agentscan/internal/fix"
	"github.com/wugatools/agentscan/internal/report"
	"github.com/wugatools/agentscan/internal/scan"
)

const version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	cmd := "scan"
	rest := args
	if len(rest) > 0 {
		switch rest[0] {
		case "scan", "fix", "help", "version":
			cmd = rest[0]
			rest = rest[1:]
		}
	}

	var (
		jsonOut    bool
		dryRun     bool
		colorMode  = "auto"
		positional []string
	)
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		switch {
		case a == "--json":
			jsonOut = true
		case a == "--dry-run":
			dryRun = true
		case a == "--no-color":
			colorMode = "never"
		case a == "--color":
			if i+1 < len(rest) {
				i++
				colorMode = rest[i]
			}
		case strings.HasPrefix(a, "--color="):
			colorMode = strings.TrimPrefix(a, "--color=")
		case a == "-h" || a == "--help":
			usage(stdout)
			return 0
		case a == "-v" || a == "--version":
			fmt.Fprintf(stdout, "agentscan %s\n", version)
			return 0
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(stderr, "agentscan: unknown flag %q\n\n", a)
			usage(stderr)
			return 2
		default:
			positional = append(positional, a)
		}
	}

	path := "."
	if len(positional) > 0 {
		path = positional[0]
	}
	color := colorEnabled(colorMode)

	switch cmd {
	case "version":
		fmt.Fprintf(stdout, "agentscan %s\n", version)
		return 0
	case "help":
		usage(stdout)
		return 0
	case "fix":
		code, err := fix.Run(fix.Options{Root: path, DryRun: dryRun, Out: stdout, Color: color})
		if err != nil {
			fmt.Fprintf(stderr, "agentscan: %v\n", err)
			return 2
		}
		return code
	default:
		res, err := scan.Run(path)
		if err != nil {
			fmt.Fprintf(stderr, "agentscan: %v\n", err)
			return 2
		}
		report.Render(stdout, version, res, report.Options{Color: color, JSON: jsonOut})
		if res.HasFindings() {
			return 1
		}
		return 0
	}
}

func colorEnabled(mode string) bool {
	switch mode {
	case "always":
		return true
	case "never":
		return false
	}
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func usage(w io.Writer) {
	fmt.Fprintf(w, `agentscan %s — scan AI agent config files for leaked secrets

USAGE
  agentscan [path]            scan a repo (default "."), exit 1 on findings
  agentscan --json [path]     machine-readable output
  agentscan fix [--dry-run]   remediate: gitignore, git rm --cached, deny rules
  agentscan --version         print version

FLAGS
  --json              emit JSON instead of human output
  --color MODE        auto | always | never
  --no-color          same as --color never

TARGET FILES
  .claude/settings.local.json  .claude/settings.json  .mcp.json
  .cursor/mcp.json  .codex/config.toml  CLAUDE.md  AGENTS.md  .windsurf/mcp.json

EXIT CODES
  0 clean   1 findings   2 usage or runtime error
`, version)
}
