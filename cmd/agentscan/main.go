// Command agentscan scans AI-agent configuration files for leaked secrets and
// unsafe git tracking, and can remediate the results safely.
//
// Usage:
//
//	agentscan [path]            scan a repo (default "."), exit 1 on findings
//	agentscan --json [path]     machine-readable output
//	agentscan fix [--dry-run]   remediate: gitignore, git rm --cached, deny rules
//	agentscan mcp               serve the MCP tools over stdio
//	agentscan --version
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime/debug"

	"github.com/blagawuga/agentscan/internal/fix"
	"github.com/blagawuga/agentscan/internal/mcpserver"
	"github.com/blagawuga/agentscan/internal/report"
	"github.com/blagawuga/agentscan/internal/scan"
)

// version is set at build time by goreleaser via -ldflags "-X main.version=...".
// `go install pkg@version` applies no ldflags, so it always saw the hardcoded
// default. resolveVersion prefers the module version the go tool records in the
// build info, which is correct for both paths.
var version = "0.1.0"

// cleanSemver matches a bare version like "v0.1.3" or "0.1.3". Builds stamped by
// the local VCS produce values such as "0.1.3+dirty" or "0.1.3-4-gabc123", which
// are not release versions and must not be displayed.
var cleanSemver = regexp.MustCompile(`^v?(\d+\.\d+\.\d+)$`)

// pickVersion chooses what `--version` should print.
//
// ldflags is authoritative when goreleaser stamped it. `go install pkg@vX.Y.Z`
// stamps nothing, but the go tool records the module version in the build info,
// so a clean semver there is more truthful than the hardcoded default. Anything
// else (empty, "(devel)", "+dirty") falls back to the ldflags value.
func pickVersion(ldflags, moduleVersion string) string {
	if m := cleanSemver.FindStringSubmatch(moduleVersion); m != nil {
		return m[1]
	}
	return ldflags
}

func resolveVersion(ldflags string) string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return ldflags
	}
	return pickVersion(ldflags, bi.Main.Version)
}

func main() {
	version = resolveVersion(version)
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && args[0] == "mcp" {
		if err := mcpserver.Run(context.Background(), version); err != nil {
			fmt.Fprintf(stderr, "agentscan: %v\n", err)
			return 2
		}
		return 0
	}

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
		jsonOut, dryRun, showVersion bool
		colorMode                    = "auto"
		positional                   []string
		scanOpts                     scan.Options
	)
	fs := flag.NewFlagSet("agentscan", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // errors are printed below, with our own usage
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.BoolVar(&dryRun, "dry-run", false, "")
	fs.BoolVar(&scanOpts.NoHistory, "no-history", false, "")
	fs.Func("exclude", "", func(path string) error {
		scanOpts.Exclude = append(scanOpts.Exclude, path)
		return nil
	})
	fs.StringVar(&colorMode, "color", colorMode, "")
	fs.BoolFunc("no-color", "", func(string) error { colorMode = "never"; return nil })
	fs.BoolVar(&showVersion, "version", false, "")
	fs.BoolVar(&showVersion, "v", false, "")

	// The flag package stops at the first path, so parse again after it.
	for ; ; rest = fs.Args()[1:] {
		err := fs.Parse(rest)
		if errors.Is(err, flag.ErrHelp) {
			usage(stdout)
			return 0
		}
		if err != nil {
			fmt.Fprintf(stderr, "agentscan: %v\n\n", err)
			usage(stderr)
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
	}
	if showVersion {
		cmd = "version"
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
		code, err := fix.Run(fix.Options{Root: path, DryRun: dryRun, Out: stdout, Color: color, Scan: scanOpts})
		if err != nil {
			fmt.Fprintf(stderr, "agentscan: %v\n", err)
			return 2
		}
		return code
	default:
		res, err := scan.RunWith(path, scanOpts)
		if err != nil {
			fmt.Fprintf(stderr, "agentscan: %v\n", err)
			return 2
		}
		report.Render(stdout, version, res, report.Options{Color: color, JSON: jsonOut})
		if res.HasFindings() {
			return 1
		}
		if len(res.Skipped) > 0 {
			return 2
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
  agentscan mcp               serve the MCP tools over stdio
  agentscan --version         print version

FLAGS
  --json              emit JSON instead of human output
  --color MODE        auto | always | never
  --no-color          same as --color never
  --exclude PATH      skip a path under the root (repeatable)
  --no-history        check only the index and HEAD, not past commits

TARGET FILES (at any depth)
  .claude/{settings.json,settings.local.json,commands,skills,agents}
  .mcp.json  .cursor/{mcp.json,rules}  .cursorrules  .vscode/mcp.json
  CLAUDE.md  CLAUDE.local.md  AGENTS.md  GEMINI.md  .gemini/settings.json
  .codex/config.toml  .windsurf/mcp.json  .kiro/settings/mcp.json  .roo/mcp.json
  .amazonq/mcp.json  opencode.json  .github/copilot-instructions.md

EXIT CODES
  0 clean   1 findings   2 usage or runtime error
`, version)
}
