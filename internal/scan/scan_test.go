package scan

import (
	"strings"
	"testing"
)

func TestMatchSecretsDedupesOverlap(t *testing.T) {
	key := "sk_live_" + strings.Repeat("a", 20)
	ms := MatchSecrets("API_TOKEN=" + key)
	if len(ms) != 1 {
		t.Fatalf("expected 1 match, got %d: %+v", len(ms), ms)
	}
	if ms[0].Name != "Stripe live secret key" {
		t.Errorf("expected most-specific pattern to win, got %q", ms[0].Name)
	}
	if ms[0].Secret != key {
		t.Errorf("secret span wrong: got %q", ms[0].Secret)
	}
}

func TestMatchSecretsConnStringPassword(t *testing.T) {
	ms := MatchSecrets("postgres://admin:hunter2xyz@db:5432/x")
	if len(ms) != 1 {
		t.Fatalf("expected 1 match, got %d: %+v", len(ms), ms)
	}
	if ms[0].Secret != "hunter2xyz" {
		t.Errorf("expected only the password to be the secret, got %q", ms[0].Secret)
	}
}

func TestWalkJSONPathsAndOffsets(t *testing.T) {
	data := []byte(`{"a":[{"b":"x"}],"c":"y"}`)
	var got []string
	err := walkJSON(data, func(path, val string, end int) {
		got = append(got, path+"="+val)
		if end <= 0 || end > len(data) {
			t.Errorf("bad offset %d for %q", end, path)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a[0].b=x", "c=y"}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("got %v want %v", got, want)
			break
		}
	}
}

func TestWalkJSONRejectsMalformed(t *testing.T) {
	if err := walkJSON([]byte(`{"a":`), func(string, string, int) {}); err == nil {
		t.Fatal("expected error for truncated JSON")
	}
}

func TestScanJSONRedacts(t *testing.T) {
	raw := `{"permissions":{"allow":["Bash(curl -H \"Authorization: Bearer ` +
		"sk_live_" + strings.Repeat("a", 20) + `\")"]}}`
	fs, err := scanJSON("x.json", []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(fs))
	}
	if strings.Contains(fs[0].Redacted, "sk_live_"+strings.Repeat("a", 20)) {
		t.Fatalf("redacted value leaked the secret: %q", fs[0].Redacted)
	}
	if fs[0].Path != "permissions.allow[0]" {
		t.Errorf("path = %q", fs[0].Path)
	}
	if strings.Contains(fs[0].LineText, "sk_live_"+strings.Repeat("a", 20)) {
		t.Errorf("line text leaked the secret: %q", fs[0].LineText)
	}
}

func TestTargetFilesList(t *testing.T) {
	want := []string{
		".claude/settings.local.json", ".claude/settings.json", ".mcp.json",
		".cursor/mcp.json", ".codex/config.toml", "CLAUDE.md", "AGENTS.md", ".windsurf/mcp.json",
	}
	if len(TargetFiles) != len(want) {
		t.Fatalf("target list length %d != %d", len(TargetFiles), len(want))
	}
	for i := range want {
		if TargetFiles[i] != want[i] {
			t.Errorf("target[%d] = %q, want %q", i, TargetFiles[i], want[i])
		}
	}
}
