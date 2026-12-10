package redact

import (
	"strings"
	"testing"
)

func TestSecret(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", "(empty)"},
		{"sk_live_" + strings.Repeat("a", 16), "sk_live_*** (24 chars)"},
		{"AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"[:8] + "*** (20 chars)"},
		{"abc", "a*** (3 chars)"},
		{"ab", "a*** (2 chars)"},
	}
	for _, c := range cases {
		got := Secret(c.in)
		if got != c.want {
			t.Errorf("Secret(%q) = %q, want %q", c.in, got, c.want)
		}
		if len(c.in) > 2 && strings.Contains(got, c.in) {
			t.Errorf("Secret(%q) leaked the full value: %q", c.in, got)
		}
	}
}
