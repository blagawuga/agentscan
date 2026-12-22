package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blagawuga/agentscan/internal/scan"
)

// Values are assembled at run time so no provider-shaped string is stored here.
func fake(prefix string, n int) string {
	return prefix + strings.Repeat("a1B2c3D4e5", 10)[:n]
}

func TestSecretShapes(t *testing.T) {
	pw := fake("", 18)
	cases := map[string]string{
		"env key":         `{"env":{"BRAVE_API_KEY":"` + pw + `"}}`,
		"env password":    `{"env":{"DB_PASSWORD":"` + pw + `"}}`,
		"flag in args":    `{"args":["--api-key","` + pw + `"]}`,
		"bearer header":   `{"headers":{"Authorization":"Bearer ` + pw + `"}}`,
		"curl user":       `{"a":["curl -u admin:` + pw + ` https://x.io"]}`,
		"sshpass":         `{"a":["sshpass -p ` + pw + ` ssh root@h"]}`,
		"mysql":           `{"a":["mysql -u root -p` + pw + ` db"]}`,
		"redis":           `{"a":["redis-cli -a ` + pw + ` ping"]}`,
		"docker login":    `{"a":["docker login -u me -p ` + pw + `"]}`,
		"sudo":            `{"a":["echo ` + pw + ` | sudo -S ls"]}`,
		"openai project":  `{"k":"` + fake("sk-"+"proj-", 20) + "_" + fake("", 20) + "-" + fake("", 20) + `"}`,
		"google":          `{"k":"` + fake("AI"+"za", 35) + `"}`,
		"gitlab":          `{"k":"` + fake("glpat"+"-", 20) + `"}`,
		"npm":             `{"k":"` + fake("npm"+"_", 36) + `"}`,
		"hugging face":    `{"k":"` + fake("hf"+"_", 34) + `"}`,
		"slack webhook":   `{"k":"https://hooks.slack.com/services/T00000000/B00000000/` + fake("", 24) + `"}`,
		"jwt":             `{"k":"` + fake("ey"+"J", 30) + "." + fake("ey"+"J", 40) + "." + fake("", 43) + `"}`,
		"sendgrid":        `{"k":"` + fake("SG"+".", 22) + "." + fake("", 43) + `"}`,
		"stripe restrict": `{"k":"` + fake("rk_"+"live_", 30) + `"}`,
	}
	for name, body := range cases {
		repo := repoWith(t, map[string]string{".mcp.json": body})
		res, err := scan.Run(repo)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Findings) == 0 {
			t.Errorf("%s: not detected", name)
		}
	}
}

func TestOrdinaryTextIsNotASecret(t *testing.T) {
	repo := repoWith(t, map[string]string{
		"CLAUDE.md": strings.Join([]string{
			"token: string", "password: required", "Use Basic authentication here.",
			"api_key = os.getenv", "export TOKEN=$GITHUB_TOKEN", "curl -u $USER:$PASS https://x.io",
			"mysql -u root -p mydb", "pass --token <your-token>", "use the --password option",
			"docker run -u 1000:1000 img", "secret: ${{ secrets.NPM }}",
		}, "\n"),
		".claude/settings.json": `{"env":{"MAX_THINKING_TOKENS":"10000","TOKEN_FILE":"/run/token","API_KEY":"${API_KEY}","PWD":"/home/me/x"},"permissions":{"allow":["Bash(curl:*)","Bash(docker login:*)"]}}`,
		".mcp.json":             `{"mcpServers":{"a":{"args":["--token","--verbose","--api-key","${KEY}"],"env":{"AUTH_TOKEN":"env:AUTH_TOKEN","SECRET":"my-secret-name","CLIENT_SECRET":"https://vault.example.com/x1","MAX_TOKENS":"200000","SSH_PRIVATE_KEY":"~/.ssh/id_ed25519"}}},"inputs":[{"type":"promptString","id":"api-key","password":true}]}`,
	})
	res, err := scan.Run(repo)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		t.Errorf("false positive: %s line %d %s %s", f.File, f.Line, f.Pattern, f.LineText)
	}
}

func TestNestedAndDeletedFiles(t *testing.T) {
	bin := buildBinary(t)
	key := fake("sk-"+"ant-", 40)
	repo := repoWith(t, map[string]string{
		"apps/web/.vscode/mcp.json":   `{"k":"` + key + `"}`,
		".claude/settings.local.json": `{"k":"` + fake("glpat"+"-", 20) + `"}`,
	})
	commit := func(msg string) {
		git(t, repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", msg)
	}
	commit("add")
	git(t, repo, "rm", "-q", "-r", ".")
	commit("remove")

	r := runCLI(t, bin, "--no-color", repo)
	if r.code != 1 || strings.Contains(r.stdout, key) {
		t.Fatalf("exit = %d, want 1 without the raw key\n%s", r.code, r.stdout)
	}
	for _, want := range []string{"apps/web/.vscode/mcp.json", ".claude/settings.local.json", "only in git"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("output missing %q\n%s", want, r.stdout)
		}
	}
	if r := runCLI(t, bin, "--no-history", repo); r.code != 0 {
		t.Errorf("--no-history exit = %d, want 0\n%s", r.code, r.stdout)
	}
	// From a subdirectory, paths are relative to it.
	if err := os.MkdirAll(filepath.Join(repo, "apps"), 0o755); err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, bin, "--no-color", filepath.Join(repo, "apps")); r.code != 1 || !strings.Contains(r.stdout, "web/.vscode/mcp.json") {
		t.Errorf("subdirectory exit = %d\n%s", r.code, r.stdout)
	}
	if r := runCLI(t, bin, "--exclude", "apps", "--exclude=.claude", repo); r.code != 0 {
		t.Errorf("--exclude exit = %d, want 0\n%s", r.code, r.stdout)
	}
}
