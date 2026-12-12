package patterns

import (
	"strings"
	"testing"
)

// Values are assembled by concatenation so no provider-shaped string is stored
// in this repository — the same reason internal/fixture does it. A repo whose
// purpose is finding leaked secrets should not trip GitHub's push protection.
var (
	skLive  = "sk_" + "live_" + strings.Repeat("a1B2c3D4e5", 3)
	skTest  = "sk_" + "test_" + strings.Repeat("f6G7h8I9j0", 3)
	ghPat   = "ghp_" + strings.Repeat("a1", 20)
	antKey  = "sk-" + "ant-" + strings.Repeat("k9", 12)
	oaiKey  = "sk-" + "proj-" + strings.Repeat("m3", 12)
	slack   = "xoxb-" + strings.Repeat("123456789", 4)
	ghOauth = "gho_" + strings.Repeat("b2", 20)
)

// TestIsPlaceholder pins the behaviour that came out of the 52-repo real-world
// scan, where the generic rule's precision was 0/3. Every value in this table
// was an actual false positive found in a public repository.
func TestIsPlaceholder(t *testing.T) {
	placeholders := []string{
		// Observed in real public repos, 2026-12-12.
		"test-key",
		"your-token",
		"your-api-key",
		"$(openssl",
		"postgres",
		"<shared-secret>",
		".",
		// Same families.
		"your_api_key",
		"YOUR_TOKEN",
		"example-key",
		"sample",
		"placeholder",
		"changeme",
		"dummy-value",
		"redacted",
		"xxx",
		"xxxx",
		"${API_KEY}",
		"{{ token }}",
		"<your-key>",
		"...",
		"***",
		"",
		"   ",
		"null",
		"none",
		"true",
		"admin",
		"root",
		"password",
	}

	for _, v := range placeholders {
		if !IsPlaceholder(v) {
			t.Errorf("IsPlaceholder(%q) = false, want true (documentation, not a credential)", v)
		}
	}
}

// TestIsNotPlaceholder guards the recall side: these must still be reported, or
// the filter has quietly turned the scanner off.
func TestIsNotPlaceholder(t *testing.T) {
	real := []string{
		skLive, skTest, ghPat, ghOauth, antKey, oaiKey, slack,
		// Synthetic values of the shape the test fixture generates.
		"sup3r-s3abcdefg",
		"hunter2habcdef",
		"fake_tokabcdefghijklmnopqrstu",
		// Plausible real credentials that merely resemble placeholders.
		"postgresql-prod-9f3a2b",
		"testing-4f8a1c9d2e",
		"administrator2x",
		"root9f3a",
	}

	for _, v := range real {
		if IsPlaceholder(v) {
			t.Errorf("IsPlaceholder(%q) = true, want false — this would suppress a real finding", v)
		}
	}
}
