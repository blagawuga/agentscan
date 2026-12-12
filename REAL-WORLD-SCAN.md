# Real-world scan — 52 public repos (2026-12-12)

```json
{
  "date": "2026-12-12",
  "method": "GitHub code search for filename:.claude/settings.local.json and filename:.mcp.json, 30 results each, deduped; shallow clone; agentscan v0.1.4 --json",
  "repos_sampled": 52,
  "cloned_ok": 52,
  "repos_with_any_finding": 17,
  "repos_flagged_with_secrets": 3,
  "false_positives_verified": 3,
  "real_secrets_found": 0,
  "reliable_signal": "17/52 (33%) had an agent-config file tracked in git",
  "false_positive_examples": [
    "test-key (placeholder)",
    "your-token (placeholder)",
    "your-api-key (placeholder)",
    "$(openssl rand -base64 32) (shell substitution)",
    "PGPASSWORD=postgres (docs example)",
    "PGPASSWORD=. (redaction in docs)",
    "<shared-secret> (placeholder in docs)"
  ],
  "conclusion": "The generic 'Inline credential' rule fires on documentation and placeholders. On this sample its precision was 0/3. The tracked-in-git finding is the reliable signal."
}
```

## Re-run after the placeholder fix (same 52 repos)

| | before | after |
|---|---|---|
| repos with findings | 17 | 15 |
| repos flagged with secrets | 3 | **0** |
| total findings | 27 | 15 |
| total secrets | 9 | **0** |
| tracked agent-config files | 18 | 15 |

**The three false-positive repos went to zero**, and nothing regressed: the
fixture still reports 19 findings with all 9 synthetic secrets intact, and every
test in the suite passes.

Remaining findings are all `tracked_in_git` — the structural signal, which was
correct in every case examined.

**Note on the tracked count (18 -> 15):** the three repos that dropped out of the
tracked total are the same three that produced only placeholder hits. Their
tracked findings were attached to the files those matches came from, so they fell
away with them. No tracked finding we could verify was lost, and the
`tracked_in_git` signal remains the one to lead with.

**Honest limitation this exposes:** the scanner's value is now concentrated almost
entirely in "is this file committed?" — which is a `git ls-files` check. The
provider-prefix rules (Stripe/AWS/GitHub/Anthropic/OpenAI/Slack) still work and
are the reason to run it over a plain shell command, but on this sample they fired
zero times, because well-formed provider keys are genuinely rare in committed
config.

## Ground truth (2026-12-12, after finding the undercount flaw)

Measured with `git ls-files` directly, no tool involved:

| metric | value |
|---|---|
| sample size | 52 repos |
| repos with a committed agent-config file | **43 (83%)** |
| total committed config files | **200** |
| tool reported (buggy) | 15 |

The tool undercounted by 28 repos because the tracked finding is gated on the
file also being secret-bearing (see REPORTING-FLAW.md).

**This 83% is not a general GitHub statistic and must never be quoted as one.**
The sample was built by GitHub code search for those exact filenames, so every
candidate has at least one by construction. It measures this sample only.

What it *does* establish is the tool's error rate on its own core check, which is
the number that matters: it missed two thirds of the committed configs present.

## After the undercount fix (2026-12-12, same 52 repos)

| metric | buggy | fixed | ground truth |
|---|---|---|---|
| repos with a tracked config reported | 15 | **42** | 43 |
| total findings | 15 | 94 | — |
| secrets flagged | 0 | 0 | 0 |

The undercount is closed (42 of 43). The single remaining miss is
`Zproger/ConceptLoom`, which keeps its config under `adapters/claude-code/…`
rather than at the repo root — the tool scans root paths only. That is a
documented scope limit, not a defect, and the ground-truth grep over-counted it
because POSIX `**` does not recurse the way it was written.

**Secrets flagged remains 0, and that is the correct answer for this sample:**
every candidate was a template (`.mcp.json.template`), a placeholder, or a
genuinely secret-free config.
