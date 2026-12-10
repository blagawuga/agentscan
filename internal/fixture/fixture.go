// Package fixture holds the synthetic credentials used by the testdata fixture.
//
// The repository stores only `__NAME__` placeholders. Real values are produced
// here at materialise time, so no provider-shaped string ever lands in git — a
// repo whose purpose is finding leaked secrets should not itself trip GitHub's
// push protection. Values are assembled by concatenation for the same reason,
// and padded to fixed widths so redaction in tests is deterministic.
package fixture

import "strings"

// spec holds, per placeholder name, the mandatory prefix and the total length.
var spec = map[string]struct {
	prefix string
	total  int
}{
	"STRIPE_LIVE":    {"sk_" + "live_", 34},
	"AWS_KEY":        {"AKIA" + "IOSFODNN7EXAMPLE", 20},
	"GH_PAT":         {"ghp_" + "0123", 40},
	"GH_OAUTH":       {"gho_" + "0123", 40},
	"OPENAI_KEY":     {"sk-" + "proj-", 44},
	"ANTHROPIC_KEY":  {"sk-ant-" + "a", 47},
	"SLACK_TOKEN":    {"xoxb-" + "000", 43},
	"PG_PASS":        {"sup3r-" + "s3", 15},
	"CLAUDE_PG_PASS": {"hunter2" + "h", 14},
	"API_TOKEN":      {"fake_" + "tok", 27},
	"PRIVATE_KEY":    {"-----BEGIN " + "RSA PRIVATE KEY-----", 31},
}

const filler = "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz"

// Values returns placeholder name -> synthetic value.
func Values() map[string]string {
	out := make(map[string]string, len(spec))
	for name, s := range spec {
		pad := ""
		if n := s.total - len(s.prefix); n > 0 {
			pad = filler[:n]
		}
		out[name] = s.prefix + pad
	}
	return out
}

// Substitute replaces every __NAME__ placeholder in s with its value.
func Substitute(s string) string {
	for name, v := range Values() {
		s = strings.ReplaceAll(s, "__"+name+"__", v)
	}
	return s
}
