package patterns

import (
	"strings"
	"testing"
)

func matchName(s string) []string {
	var names []string
	for _, p := range Patterns {
		if p.Re.MatchString(s) {
			names = append(names, p.Name)
		}
	}
	return names
}

func TestPositive(t *testing.T) {
	cases := []struct{ name, in string }{
		{"Stripe live secret key", "sk_live_" + strings.Repeat("A", 20)},
		{"Stripe test secret key", "sk_test_" + strings.Repeat("A", 20)},
		{"AWS access key ID", "AKIAIOSFODNN7EXAMPLE"},
		{"GitHub personal access token", "ghp_" + strings.Repeat("a", 36)},
		{"GitHub OAuth token", "gho_" + strings.Repeat("a", 36)},
		{"GitHub fine-grained PAT", "github_pat_" + strings.Repeat("a", 30)},
		{"Anthropic API key", "sk-ant-" + strings.Repeat("a", 30)},
		{"OpenAI API key", "sk-proj-" + strings.Repeat("a", 40)},
		{"Slack token", "xoxb-" + strings.Repeat("1", 12)},
		{"Private key block", "-----BEGIN RSA PRIVATE KEY-----"},
		{"Connection string with credentials", "postgres://user:p4ssw0rd@db:5432/x"},
		{"Inline credential", "password=hunter2xx"},
	}
	for _, c := range cases {
		found := false
		for _, n := range matchName(c.in) {
			if n == c.name {
				found = true
			}
		}
		if !found {
			t.Errorf("input %q did not match %q (matched: %v)", c.in, c.name, matchName(c.in))
		}
	}
}

func TestNegative(t *testing.T) {
	// These must not match the generic inline-credential rule or anything else.
	for _, s := range []string{"just some prose", "npm test", "sk-", "twelve chars"} {
		if names := matchName(s); len(names) != 0 {
			t.Errorf("input %q unexpectedly matched %v", s, names)
		}
	}
}

func TestAnthropicIsNotOpenAI(t *testing.T) {
	// sk-ant-... must only be classified as Anthropic, never OpenAI.
	names := matchName("sk-ant-" + strings.Repeat("a", 30))
	for _, n := range names {
		if n == "OpenAI API key" {
			t.Fatalf("anthropic key also matched OpenAI: %v", names)
		}
	}
}
