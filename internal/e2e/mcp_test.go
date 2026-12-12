// Package e2e exercises the MCP server end to end: it builds the real binary,
// spawns it over stdio as an MCP client, lists tools, and calls both of them
// against a materialised fixture repo.
package e2e

import (
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func buildMCP(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "agentscan-mcp")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/agentscan-mcp")
	cmd.Dir = repoRoot(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build mcp: %v\n%s", err, out)
	}
	return bin
}

func connect(t *testing.T, bin string) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)

	client := mcp.NewClient(&mcp.Implementation{Name: "agentscan-test", Version: "v0.0.1"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: exec.Command(bin)}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

func TestMCPServerListsTools(t *testing.T) {
	bin := buildMCP(t)
	session := connect(t, bin)
	ctx := context.Background()

	res, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	names := map[string]bool{}
	for _, tool := range res.Tools {
		names[tool.Name] = true
		if tool.Description == "" {
			t.Errorf("tool %s has no description", tool.Name)
		}
	}
	for _, want := range []string{"scan_agent_configs", "check_git_tracking"} {
		if !names[want] {
			t.Errorf("missing tool %q (got %v)", want, names)
		}
	}
}

func TestMCPScanFindsFixtureSecrets(t *testing.T) {
	bin := buildMCP(t)
	session := connect(t, bin)
	repo := materialize(t)

	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "scan_agent_configs",
		Arguments: map[string]any{"path": repo},
	})
	if err != nil {
		t.Fatalf("call scan_agent_configs: %v", err)
	}
	if res.IsError {
		t.Fatalf("tool returned an error result")
	}

	var text strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			text.WriteString(tc.Text)
		}
	}
	body := text.String()
	if body == "" {
		t.Fatal("empty tool output")
	}
	if !strings.Contains(body, "finding(s)") {
		t.Errorf("expected a findings summary, got:\n%s", body[:min(400, len(body))])
	}
	// the tool must report redaction, not raw keys
	if !strings.Contains(body, "***") {
		t.Error("expected redacted values in output")
	}
	for _, raw := range rawSecrets(t, repo) {
		if strings.Contains(body, raw) {
			t.Errorf("RAW SECRET LEAKED through MCP output: %q", raw)
		}
	}

	// structured content should carry the machine-readable findings
	var out struct {
		Verdict  string `json:"verdict"`
		Findings []struct {
			File string `json:"file"`
			Kind string `json:"kind"`
		} `json:"findings"`
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err == nil {
		_ = json.Unmarshal(raw, &out)
	}
	if out.Verdict != "findings" {
		t.Errorf("verdict = %q, want findings", out.Verdict)
	}
	if len(out.Findings) != 20 {
		t.Errorf("structured findings = %d, want 20 (19 secret/connstring/key + 8 tracked minus overlap)", len(out.Findings))
	}
}

func TestMCPCleanRepoReportsClean(t *testing.T) {
	bin := buildMCP(t)
	session := connect(t, bin)
	repo := cleanRepo(t)

	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "scan_agent_configs",
		Arguments: map[string]any{"path": repo},
	})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	var text strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			text.WriteString(tc.Text)
		}
	}
	if !strings.Contains(text.String(), "clean") {
		t.Errorf("expected clean verdict, got:\n%s", text.String())
	}
}

func TestMCPGitTrackingCheck(t *testing.T) {
	bin := buildMCP(t)
	session := connect(t, bin)
	repo := materialize(t)

	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "check_git_tracking",
		Arguments: map[string]any{
			"path": repo,
			"file": ".claude/settings.local.json",
		},
	})
	if err != nil {
		t.Fatalf("call check_git_tracking: %v", err)
	}
	var text strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			text.WriteString(tc.Text)
		}
	}
	if !strings.Contains(text.String(), "tracked") {
		t.Errorf("expected a tracked verdict, got:\n%s", text.String())
	}
}
