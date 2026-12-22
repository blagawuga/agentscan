# agentscan

Find the secret your AI coding agent just wrote into your repo.

You hit **"Yes, and don't ask again"** in Claude Code. The assistant records the
approved command — flags, headers, tokens and all — into
`.claude/settings.local.json`. You commit it. Your Stripe key is now on GitHub.

`agentscan` scans the **agent-config surface** — the permission rules, `env`
blocks, MCP `args` and prose files that agents read and write — for leaked
secrets and unsafe git tracking, and then remediates what it can safely.

> Context: Apiiro reported finding 104,185 exposed copies of agent configuration
> files across 103,617 public repositories, 1,122 of which contained live
> secrets.

## Why this exists

`gitleaks` and `TruffleHog` are general secret scanners and will read these files
too; run them as well, since they know many more key formats than `agentscan`
does today. What `agentscan` adds is the structure AI agents invent and the
question of whether a file should be in git at all:

* `permissions.allow[]` entries that hold whole shell commands, e.g.
  `Bash(curl -H "Authorization: Bearer sk_live_…")`
* `env` blocks inside `.mcp.json` / `.cursor/mcp.json` / `.claude/settings*.json`
* MCP server `args` arrays containing DSNs and `--api-key=` flags
* `CLAUDE.md` / `AGENTS.md` prose and `.codex/config.toml`

`agentscan` walks those files, understands the JSON/TOML structure, and reports
each hit with its structural path (`permissions.allow[1]`), not just a line
number.

## What it checks

1. **Leaked secrets** in the target files:
   * provider keys: Stripe, AWS, GitHub, GitLab, npm, OpenAI, Anthropic, Google,
     Hugging Face, SendGrid, Slack tokens and webhooks, JSON Web Tokens, private
     key blocks
   * passwords inside commands: `curl -u`, `sshpass -p`, `mysql -p`,
     `redis-cli -a`, `docker login -p`, `echo … | sudo -S`, `--token`/`--password`
     flags, `Bearer` headers, connection strings
   * values filed under a credential name, such as `env.BRAVE_API_KEY`, and
     generic `password=` / `token=` assignments
2. **Git tracking**: `.claude/settings.local.json` and `CLAUDE.local.md` are
   flagged if they are in the index or anywhere in history. The other files are
   meant to be shared, so they are flagged only when a committed one holds a
   secret.
3. **Never prints the full secret.** Every value is redacted to
   `prefix*** (N chars)` — e.g. `sk_live_*** (24 chars)`.

### Target files

Looked for at the root and in every directory below it (skipping `node_modules`,
`vendor`, virtual environments and `.git`; nested repositories and submodules are
checked too):

```
.claude/settings.local.json   .claude/settings.json   .claude/{commands,skills,agents}/**.md
CLAUDE.md   CLAUDE.local.md   AGENTS.md   GEMINI.md   opencode.json
.mcp.json   .cursor/mcp.json  .cursor/rules/**        .cursorrules
.vscode/mcp.json   .windsurf/mcp.json   .kiro/settings/mcp.json
.roo/mcp.json      .amazonq/mcp.json    .gemini/settings.json
.codex/config.toml            .github/copilot-instructions.md
```

Past commits on every branch are searched too, so a key that was committed and
later deleted is still reported, marked *only in git*. Rewriting history is up to
you; once the key is rotated, `--no-history` or `--exclude` silences it. In CI,
check out with `fetch-depth: 0`. A shallow clone has no history to search, so it
exits `2` rather than reporting clean.

## Install

```bash
# Go (any platform)
go install github.com/blagawuga/agentscan/cmd/agentscan@latest

# Homebrew
brew install blagawuga/tap/agentscan

# Scoop (Windows)
scoop bucket add blagawuga https://github.com/blagawuga/scoop-bucket
scoop install agentscan

# Docker
# add --user "$(id -u)" if your config files are readable only by you
docker run --rm -v "$PWD:/scan" ghcr.io/blagawuga/agentscan /scan
```

Prebuilt binaries for Linux, macOS and Windows (amd64/arm64), plus `.deb`, `.rpm`
and `.apk`, are on the releases page.

Requires Go 1.27+ to build. Needs `git` on the `PATH` to check tracking. No network calls, no telemetry.

## Use it as an MCP server

So your agent can check itself (`agentscan-mcp`, or `agentscan mcp`). Add to `claude_desktop_config.json`, `.mcp.json`,
or the equivalent for Cursor / Codex:

```json
{
  "mcpServers": {
    "agentscan": { "command": "agentscan-mcp" }
  }
}
```

Two tools:

- **`scan_agent_configs`** — scan a repo for secrets in agent config files
- **`check_git_tracking`** — is a specific config file tracked, or in git history?

Read-only by design. An MCP tool that rewrites files can destroy work, and the
agent calling it is the thing being audited. Remediation stays a human command.

## One-command demo

```bash
make build && ./scripts/demo.sh
```

This builds a throwaway git repo from `testdata/fixture/` (planted **fake**
secrets), scans it, and prints both the human and JSON output. Nothing touches
your real config.

## Usage

```bash
agentscan [path]            # scan (default: ".")   exit 1 if findings
agentscan --json [path]     # machine-readable output
agentscan fix [--dry-run]   # remediate safely
agentscan --exclude testdata  # skip a path (repeatable)
agentscan --no-history      # check only the index and HEAD
agentscan --version
```

Exit codes: `0` clean, `1` findings, `2` usage/runtime error. Inside a git
repository, `2` also means something could not be checked (git would not run, a
folder was unreadable, or the clone is shallow), so it is never reported as clean.

### Sample output

```
 agentscan v0.1.0 — AI agent config scanner
 repo: /path/to/repo   scanned: 8

  .claude/settings.local.json
    L5     Stripe live secret key           permissions.allow[1]
           ↳ sk_live_*** (34 chars)
           › "Bash(curl -H \"Authorization: Bearer sk_live_*** (34 chars)\" …)"
    L11    AWS access key ID                env.AWS_ACCESS_KEY_ID
           ↳ AKIAIOSF*** (20 chars)
    ⚑ tracked  tracked in git — should be gitignored

  ──────────────────────────────────────────────────────────────
  Summary  9 secret(s) · 2 connection string(s) · 1 private key(s) · 7 tracked file(s)
  ✖ 19 finding(s) — run `agentscan fix` to remediate (exit 1)
```

### `agentscan fix`

If `.claude/settings.local.json` is tracked, `fix` adds it to `.gitignore` and runs
`git rm --cached` (the working-tree file is left in place). Shared files such as
`CLAUDE.md` or `.mcp.json` are never untracked; replace any secret in them by hand. For a permission
rule that recorded a raw secret inside `permissions.allow`, it moves the rule to
`permissions.deny`, replaces the secret with `${AGENTSCAN_REDACTED}`, and records
a note under a top-level `//agentscan` key. **Every action is printed**, and raw
secrets are only ever shown redacted.

`--dry-run` prints exactly what it would do without writing anything.

## Scope and limits (read this)

`agentscan` covers agent config, not your whole tree. Known gaps:

* **Pattern-based only.** No entropy analysis. It will miss secret formats it
  does not have a rule for, and secrets split across multiple strings. General
  scanners such as gitleaks know many more formats.
* **Only the target files above** are scanned. It does not touch `.env`, shell
  history, chat transcripts, CI config, or files in your home directory.
* **The generic `password=` / `token=` rule is intentionally broad** and can be
  noisy on documentation. Specific rules win ties, but review generic hits.
* **`fix` does not rewrite git history.** A secret already pushed is still in
  the history. After running `fix`, treat every reported credential as
  compromised and rotate it upstream — `fix` only stops the bleed.
* **`fix` reformats the settings JSON.** The rewritten file is re-marshalled, so
  key order and formatting change. JSON has no comments, so the "comment" is the
  `//agentscan` key.
* **Markdown secrets are reported, not scrubbed.** Only recorded JSON permission
  rules are rewritten automatically; prose in `CLAUDE.md`/`AGENTS.md` needs a
  human edit.
* **Rename detection is path-based.** `git log --full-history -- <path>` does not
  follow files across renames.
* Tested on Linux. macOS should work; Windows is untested.

## Development

```bash
make test      # go test ./...
make vet       # go vet ./...
make build     # ./bin/agentscan
```

The e2e test (`internal/e2e`) builds the real binary, materializes the fixture
into a temp git repo, and asserts the exact finding set plus fix behaviour.

## License

MIT — see [LICENSE](LICENSE).
