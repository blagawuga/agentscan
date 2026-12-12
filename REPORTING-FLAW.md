# Reporting flaw: the tracked-in-git finding undercounts

Found 2026-12-12 while preparing the dev.to article. **This makes the headline
statistic I was about to publish wrong, so it is recorded before the fix.**

## What happens

`internal/scan/scan.go:171`

```go
if AlwaysGitignored[rel] || fileHasSecret(res.Findings, rel) {
    res.Findings = append(res.Findings, Finding{Kind: KindTracked, ...})
}
```

The tracked-in-git finding is emitted **only** when the file is in
`AlwaysGitignored` or already contains a detected secret.

## Why that is wrong

A committed `.mcp.json` with no detected secret is a real finding — the file
holds credentials by design and should not be in git — but it produces **no
output at all**. The user sees a clean scan on a repo that has committed its
agent config.

Worse, it makes the tool's own headline number meaningless. On the 52-repo
sample the tool reported 15 repos with a tracked config; the count is driven by
which files happened to contain a detected secret, not by how many are actually
committed.

## Consequence

The "33% of repos have committed their agent config" claim (17/52) was measured
with this bug present and **was not trustworthy**. It has been re-measured with
`git ls-files` directly, which is the ground truth.

## Fix

Emit the tracked finding for every target file that is tracked, regardless of
whether it also contains a secret. The message already distinguishes the cases;
the conditional should not exist.
