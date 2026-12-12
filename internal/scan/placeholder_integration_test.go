package scan

import (
	"strings"
	"testing"
)

// TestMatchSecretsSkipsPlaceholders is the integration assertion: the placeholder
// filter is actually wired into the match loop, not merely defined next to it.
// Every "suppressed" input below was a real false positive in the 52-repo scan.
func TestMatchSecretsSkipsPlaceholders(t *testing.T) {
	suppressed := []string{
		`token = "your-token"`,
		`password=postgres`,
		`api_key=$(openssl rand -base64 32)`,
		`secret = "<shared-secret>"`,
		`PASSWORD=.`,
		`apiKey: "your-api-key"`,
	}
	for _, s := range suppressed {
		if m := MatchSecrets(s); len(m) != 0 {
			t.Errorf("MatchSecrets(%q) = %d match(es), want 0 (documentation)", s, len(m))
		}
	}

	// Values are assembled at run time so no provider-shaped string is stored here.
	reported := []string{
		`token = "ghp_` + strings.Repeat("a1", 20) + `"`,
		`password=hunter2habcdef`,
		`api_key = "sk-ant-` + strings.Repeat("k9", 12) + `"`,
	}
	for _, s := range reported {
		if m := MatchSecrets(s); len(m) == 0 {
			t.Errorf("MatchSecrets(%q) = 0 matches, want at least 1", s)
		}
	}
}
