package e2e

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/blagawuga/agentscan/internal/fixture"
	"github.com/blagawuga/agentscan/internal/scan"
)

// ---- fixture materialization -------------------------------------------------

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// materialize copies testdata/fixture into a temp dir, writes the markdown
// surfaces under their real target names (they are staged under _md/ in the
// source tree), and stages everything in a fresh git index.
func materialize(t *testing.T) string {
	t.Helper()
	src := filepath.Join(repoRoot(t), "testdata", "fixture")
	dst := t.TempDir()

	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if rel == "_md" {
			return filepath.SkipDir
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		// The committed fixture holds __NAME__ placeholders only; the synthetic
		// credential values are injected here so no provider-shaped string is
		// ever stored in the repository.
		return os.WriteFile(target, []byte(fixture.Substitute(string(b))), 0o644)
	})
	if err != nil {
		t.Fatalf("walk fixture: %v", err)
	}

	for _, m := range []struct{ from, to string }{
		{"_md/CLAUDE", "CLAUDE.md"},
		{"_md/AGENTS", "AGENTS.md"},
	} {
		b, err := os.ReadFile(filepath.Join(src, m.from))
		if err != nil {
			t.Fatalf("read %s: %v", m.from, err)
		}
		if err := os.WriteFile(filepath.Join(dst, m.to), []byte(fixture.Substitute(string(b))), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	git(t, dst, "init", "-q")
	git(t, dst, "add", "-A")
	return dst
}

func cleanRepo(t *testing.T) string {
	t.Helper()
	dst := t.TempDir()
	dir := filepath.Join(dst, ".windsurf")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := `{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]
    }
  }
}
`
	if err := os.WriteFile(filepath.Join(dir, "mcp.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	// A repo is only "clean" if the agent config is untracked as well as
	// secret-free. Since 2026-12-12 a committed config is itself a finding,
	// which is the point — before that fix the tool was silent on exactly this
	// case. Gitignoring the directory makes this a genuinely clean repo.
	gi := "# agent config holds plaintext credentials by design\n.windsurf/\n"
	if err := os.WriteFile(filepath.Join(dst, ".gitignore"), []byte(gi), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, dst, "init", "-q")
	git(t, dst, "add", "-A")
	return dst
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// ---- binary build + run ------------------------------------------------------

func buildBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "agentscan")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/agentscan")
	cmd.Dir = repoRoot(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

type cliResult struct {
	stdout, stderr string
	code           int
}

func runCLI(t *testing.T, bin string, args ...string) cliResult {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var out, errb strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			t.Fatalf("run: %v", err)
		}
	}
	return cliResult{stdout: out.String(), stderr: errb.String(), code: code}
}

// ---- exact findings ----------------------------------------------------------

func norm(f scan.Finding) string {
	if f.Kind == scan.KindTracked {
		return f.File + "|tracked"
	}
	return fmt.Sprintf("%s|%s|%s|%s|%s", f.File, f.Kind, f.Pattern, f.Path, f.Redacted)
}

var wantFindings = []string{
	".claude/settings.json|secret|GitHub personal access token|env.GITHUB_TOKEN|ghp_0123*** (40 chars)",
	".claude/settings.json|tracked",
	".claude/settings.local.json|secret|Stripe live secret key|permissions.allow[1]|sk_live_*** (34 chars)",
	".claude/settings.local.json|secret|AWS access key ID|env.AWS_ACCESS_KEY_ID|AKIAIOSF*** (20 chars)",
	".claude/settings.local.json|tracked",
	".codex/config.toml|secret|OpenAI API key|api|sk-proj-*** (44 chars)",
	".codex/config.toml|secret|Slack token|api|xoxb-000*** (43 chars)",
	".codex/config.toml|tracked",
	".cursor/mcp.json|secret|OpenAI API key|mcpServers.ai.env.OPENAI_API_KEY|sk-proj-*** (44 chars)",
	".cursor/mcp.json|tracked",
	".mcp.json|connstring|Connection string with credentials|mcpServers.postgres.args[2]|sup3r-s3*** (15 chars)",
	".mcp.json|secret|Anthropic API key|mcpServers.search.args[1]|sk-ant-a*** (47 chars)",
	".mcp.json|tracked",
	".windsurf/mcp.json|tracked",
	"AGENTS.md|secret|GitHub OAuth token||gho_0123*** (40 chars)",
	"AGENTS.md|tracked",
	"CLAUDE.md|connstring|Connection string with credentials||hunter2h*** (14 chars)",
	"CLAUDE.md|secret|Inline credential||fake_tok*** (27 chars)",
	"CLAUDE.md|private_key|Private key block||-----BEG*** (31 chars)",
	"CLAUDE.md|tracked",
}

func TestFixtureExactFindings(t *testing.T) {
	repo := materialize(t)
	res, err := scan.Run(repo)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range res.Findings {
		got = append(got, norm(f))
	}
	if len(got) != len(wantFindings) {
		t.Errorf("finding count = %d, want %d", len(got), len(wantFindings))
	}
	for i := 0; i < len(got) && i < len(wantFindings); i++ {
		if got[i] != wantFindings[i] {
			t.Errorf("finding[%d]:\n got %q\nwant %q", i, got[i], wantFindings[i])
		}
	}
	if len(got) > len(wantFindings) {
		for _, extra := range got[len(wantFindings):] {
			t.Errorf("unexpected extra finding: %q", extra)
		}
	}
	if res.Scanned != 8 {
		t.Errorf("scanned = %d, want 8", res.Scanned)
	}
}

// ---- redaction safety --------------------------------------------------------

func rawSecrets(t *testing.T, repo string) []string {
	t.Helper()
	var out []string
	for _, rel := range scan.TargetFiles {
		b, err := os.ReadFile(filepath.Join(repo, rel))
		if err != nil {
			continue
		}
		for _, m := range scan.MatchSecrets(string(b)) {
			out = append(out, m.Secret)
		}
	}
	return out
}

func TestNoRawSecretInCLIOutput(t *testing.T) {
	bin := buildBinary(t)
	repo := materialize(t)
	secrets := rawSecrets(t, repo)
	if len(secrets) < 10 {
		t.Fatalf("expected the fixture to hold many raw secrets, found %d", len(secrets))
	}

	human := runCLI(t, bin, "--no-color", repo)
	js := runCLI(t, bin, "--json", repo)
	for _, blob := range []string{human.stdout, js.stdout} {
		for _, s := range secrets {
			if strings.Contains(blob, s) {
				t.Errorf("raw secret leaked into CLI output: %q", s)
			}
		}
	}
}

// ---- CLI surface -------------------------------------------------------------

// semverLine matches `agentscan <major>.<minor>.<patch>` and nothing else. The
// e2e suite must not pin a literal version: a tagged CI build reports the tag,
// a local build reports the compiled-in default, and both are correct.
var semverLine = regexp.MustCompile(`(?m)^agentscan \d+\.\d+\.\d+$`)

// semverVersion matches a bare version string as it appears in JSON output.
var semverVersion = regexp.MustCompile(`^\d+\.\d+\.\d+$`)

func TestCLIVersion(t *testing.T) {
	bin := buildBinary(t)
	r := runCLI(t, bin, "--version")
	if r.code != 0 {
		t.Fatalf("exit = %d", r.code)
	}
	if !strings.Contains(r.stdout, "agentscan ") {
		t.Fatalf("version output = %q", r.stdout)
	}
	// Assert the shape, not a literal: the binary is built from a checkout, so a
	// tagged CI build reports the tag and a local build reports the default.
	// Hardcoding either one breaks every release.
	if !semverLine.MatchString(r.stdout) {
		t.Errorf("version output = %q, want `agentscan <major>.<minor>.<patch>`", r.stdout)
	}
	// subcommand form
	if r2 := runCLI(t, bin, "version"); r2.code != 0 || r2.stdout != r.stdout {
		t.Errorf("`version` subcommand mismatch: %q vs %q", r2.stdout, r.stdout)
	}
}

func TestCLIJSONAndExitCode(t *testing.T) {
	bin := buildBinary(t)
	repo := materialize(t)
	r := runCLI(t, bin, "--json", repo)
	if r.code != 1 {
		t.Fatalf("exit = %d, want 1 (findings)", r.code)
	}
	var doc struct {
		Tool     string         `json:"tool"`
		Version  string         `json:"version"`
		Findings []scan.Finding `json:"findings"`
		Summary  struct {
			Secrets     int `json:"secrets"`
			ConnStrings int `json:"connection_strings"`
			PrivateKeys int `json:"private_keys"`
			Tracked     int `json:"tracked_in_git"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &doc); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, r.stdout)
	}
	if doc.Tool != "agentscan" || !semverVersion.MatchString(doc.Version) {
		t.Errorf("bad header: %+v", doc)
	}
	if len(doc.Findings) != 20 {
		t.Errorf("findings = %d, want 20", len(doc.Findings))
	}
	s := doc.Summary
	if s.Secrets != 9 || s.ConnStrings != 2 || s.PrivateKeys != 1 || s.Tracked != 8 {
		t.Errorf("summary = %+v", s)
	}
}

func TestCLICleanRepoExitsZero(t *testing.T) {
	bin := buildBinary(t)
	repo := cleanRepo(t)
	r := runCLI(t, bin, repo)
	if r.code != 0 {
		t.Fatalf("clean repo exit = %d, want 0\n%s", r.code, r.stdout)
	}
	if !strings.Contains(r.stdout, "No leaked secrets") {
		t.Errorf("expected clean message, got:\n%s", r.stdout)
	}
}

func TestCLIUsageErrorExitsTwo(t *testing.T) {
	bin := buildBinary(t)
	if r := runCLI(t, bin, "--bogus"); r.code != 2 {
		t.Errorf("unknown flag exit = %d, want 2", r.code)
	}
}

// ---- fix ---------------------------------------------------------------------

func settings(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return doc
}

func TestFixDryRunChangesNothing(t *testing.T) {
	bin := buildBinary(t)
	repo := materialize(t)
	before, err := os.ReadFile(filepath.Join(repo, ".claude", "settings.local.json"))
	if err != nil {
		t.Fatal(err)
	}
	r := runCLI(t, bin, "fix", "--dry-run", repo)
	if r.code != 0 {
		t.Fatalf("exit = %d\n%s", r.code, r.stdout)
	}
	if _, err := os.Stat(filepath.Join(repo, ".gitignore")); !os.IsNotExist(err) {
		t.Errorf("dry-run created .gitignore")
	}
	after, _ := os.ReadFile(filepath.Join(repo, ".claude", "settings.local.json"))
	if string(before) != string(after) {
		t.Errorf("dry-run modified settings.local.json")
	}
	if !strings.Contains(r.stdout, "dry-run") {
		t.Errorf("dry-run output not labelled:\n%s", r.stdout)
	}
}

func TestFixRemediates(t *testing.T) {
	bin := buildBinary(t)
	repo := materialize(t)

	// Capture a raw secret to prove it disappears from the rewritten file.
	raw := ""
	for _, m := range scan.MatchSecrets(string(mustRead(t, filepath.Join(repo, ".claude", "settings.local.json")))) {
		if m.Name == "Stripe live secret key" {
			raw = m.Secret
		}
	}
	if raw == "" {
		t.Fatal("fixture missing stripe secret")
	}

	r := runCLI(t, bin, "fix", repo)
	if r.code != 0 {
		t.Fatalf("fix exit = %d\n%s%s", r.code, r.stdout, r.stderr)
	}

	// 1. .gitignore got the entries.
	gi := string(mustRead(t, filepath.Join(repo, ".gitignore")))
	for _, want := range []string{".claude/settings.local.json", ".mcp.json", "CLAUDE.md"} {
		if !strings.Contains(gi, want) {
			t.Errorf(".gitignore missing %q\n%s", want, gi)
		}
	}

	// 2. Files were untracked.
	for _, f := range []string{".claude/settings.local.json", ".mcp.json", "CLAUDE.md"} {
		if out := strings.TrimSpace(git(t, repo, "ls-files", "--", f)); out != "" {
			t.Errorf("%s still tracked: %q", f, out)
		}
	}

	// 3. The recorded permission was rewritten to a deny rule with a note,
	//    and the raw secret is gone from the file.
	doc := settings(t, filepath.Join(repo, ".claude", "settings.local.json"))
	perms := doc["permissions"].(map[string]any)
	allowJSON, _ := json.Marshal(perms["allow"])
	denyJSON, _ := json.Marshal(perms["deny"])
	if strings.Contains(string(allowJSON), raw) {
		t.Errorf("raw secret still in permissions.allow")
	}
	if !strings.Contains(string(denyJSON), "${AGENTSCAN_REDACTED}") {
		t.Errorf("permissions.deny missing placeholder: %s", denyJSON)
	}
	if _, ok := doc["//agentscan"]; !ok {
		t.Errorf("missing //agentscan redaction note")
	}
	whole := string(mustRead(t, filepath.Join(repo, ".claude", "settings.local.json")))
	if strings.Contains(whole, raw) {
		t.Errorf("raw secret still present in settings.local.json")
	}

	// 4. Re-scan: identity-in-git findings are gone.
	res, err := scan.Run(repo)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Kind == scan.KindTracked {
			t.Errorf("still flagged as tracked after fix: %s", f.File)
		}
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
