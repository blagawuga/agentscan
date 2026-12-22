package e2e

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// repoWith writes files into a fresh git repository and stages them.
func repoWith(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git(t, dir, "init", "-q")
	git(t, dir, "add", "-A", "-f")
	return dir
}

func TestCommittedTeamFilesAreClean(t *testing.T) {
	bin := buildBinary(t)
	repo := repoWith(t, map[string]string{
		"CLAUDE.md":             "Run the tests.\n",
		"AGENTS.md":             "Use tabs.\n",
		".claude/settings.json": `{"permissions":{"allow":["Bash(npm test)"]}}`,
		".mcp.json":             `{"mcpServers":{"gh":{"env":{"T":"${GITHUB_TOKEN}"}}}}`,
	})
	if r := runCLI(t, bin, repo); r.code != 0 {
		t.Fatalf("exit = %d, want 0\n%s", r.code, r.stdout)
	}
}

func TestSubdirectoryAndSymlink(t *testing.T) {
	bin := buildBinary(t)
	repo := repoWith(t, map[string]string{"sub/.claude/settings.local.json": `{}`})
	sub := filepath.Join(repo, "sub")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(sub, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if r := runCLI(t, bin, link); r.code != 1 {
		t.Errorf("symlinked path exit = %d, want 1\n%s", r.code, r.stdout)
	}
	if r := runCLI(t, bin, "fix", sub); r.code != 0 {
		t.Fatalf("fix exit = %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if out := git(t, repo, "ls-files"); strings.Contains(out, "settings.local.json") {
		t.Errorf("fix from a subdirectory left the file tracked: %q", out)
	}
}

func TestMissingGitIsAnErrorNotClean(t *testing.T) {
	bin := buildBinary(t)
	repo := repoWith(t, map[string]string{".claude/settings.local.json": `{}`})
	cmd := exec.Command(bin, repo)
	cmd.Env = []string{"PATH=" + t.TempDir()}
	out, _ := cmd.CombinedOutput()
	if code := cmd.ProcessState.ExitCode(); code != 2 {
		t.Errorf("exit = %d, want 2\n%s", code, out)
	}
}

func TestCLIServesMCP(t *testing.T) {
	bin := buildBinary(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "agentscan-test", Version: "v0.0.1"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: exec.Command(bin, "mcp")}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer session.Close()
	res, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Tools) != 2 {
		t.Errorf("tools = %d, want 2", len(res.Tools))
	}
}

func TestSecretOnlyInGitIsStillFound(t *testing.T) {
	bin := buildBinary(t)
	key := "sk_" + "live_" + "abcdefghijklmnop1234"
	repo := repoWith(t, map[string]string{"CLAUDE.md": "key " + key + "\n"})
	if err := os.WriteFile(filepath.Join(repo, "CLAUDE.md"), []byte("clean\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := runCLI(t, bin, repo)
	if r.code != 1 || strings.Contains(r.stdout, key) {
		t.Errorf("exit = %d, want 1 without the raw key\n%s", r.code, r.stdout)
	}
	if err := os.Remove(filepath.Join(repo, "CLAUDE.md")); err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, bin, repo); r.code != 1 {
		t.Errorf("deleted file: exit = %d, want 1\n%s", r.code, r.stdout)
	}
}

func TestBrokenIndexIsAnErrorNotClean(t *testing.T) {
	bin := buildBinary(t)
	repo := repoWith(t, map[string]string{".claude/settings.local.json": `{}`})
	if err := os.WriteFile(filepath.Join(repo, ".git", "index"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, bin, repo); r.code != 2 {
		t.Errorf("exit = %d, want 2\n%s", r.code, r.stdout)
	}
}

func TestNoSecretSurvivesInQuotedLines(t *testing.T) {
	bin := buildBinary(t)
	a, b := "ghp_"+strings.Repeat("a1", 20), "gho_"+strings.Repeat("b2", 20)
	repo := repoWith(t, map[string]string{
		".mcp.json": `{"env":{"A":"` + a + `","B":"` + b + `"}}`,
		"CLAUDE.md": "token=" + a + " token=" + a + "\n",
	})
	for _, args := range [][]string{{"--no-color", repo}, {"--json", repo}} {
		out := runCLI(t, bin, args...).stdout
		if strings.Contains(out, a) || strings.Contains(out, b) {
			t.Errorf("raw secret printed:\n%s", out)
		}
	}
}
