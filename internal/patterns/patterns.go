// Package patterns holds the secret-detection rules.
package patterns

import (
	"regexp"
	"strings"
)

// Placeholder filtering.
//
// A real-world scan of 52 public repos (2026-12-12) found that the generic
// "Inline credential" rule fired on documentation and placeholders in every case
// it fired at all: `test-key`, `your-token`, `your-api-key`,
// `$(openssl rand -base64 32)`, `PGPASSWORD=postgres`, `<shared-secret>`,
// `PGPASSWORD=.`. Precision across the sample was 0 for 3.
//
// A scanner that cries wolf gets uninstalled after one run, so obvious
// placeholders are skipped. The tradeoff is deliberate and worth stating: a
// genuinely weak default password such as `postgres` is no longer reported.
// Weak-default detection is a different feature from leaked-credential
// detection, and mixing the two made both worse.
//
// Known remaining gap: `fake_*` is not filtered, because the test fixture uses
// `fake_tok…` as a synthetic secret and filtering it would silently empty a
// finding from the e2e expectations.

// placeholderValues are exact values that are documentation, not credentials.
var placeholderValues = map[string]bool{
	"postgres": true, "mysql": true, "mariadb": true, "redis": true,
	"root": true, "admin": true, "administrator": true, "sa": true,
	"password": true, "passwd": true, "pwd": true, "secret": true,
	"token": true, "apikey": true, "api_key": true, "api-key": true,
	"changeme": true, "change_me": true, "default": true, "example": true,
	"sample": true, "placeholder": true, "dummy": true, "redacted": true,
	"none": true, "null": true, "nil": true, "true": true, "false": true,
	"xxx": true, "xxxx": true, "xxxxx": true, "todo": true, "fixme": true,
}

// placeholderPrefixes are value prefixes that mark documentation.
var placeholderPrefixes = []string{
	"your-", "your_", "yourapi", "yourtoken", "yourkey", "your-secret",
	"test-", "test_", "example", "sample", "placeholder", "changeme",
	"dummy", "redacted", "hidden", "todo", "fixme", "xxx",
}

// IsPlaceholder reports whether v is documentation rather than a credential.
// It is deliberately conservative: it only rejects values that cannot plausibly
// be a real secret, so it trades a little recall for a large gain in precision.
func IsPlaceholder(v string) bool {
	s := strings.TrimSpace(v)
	if s == "" {
		return true
	}
	// Template or substitution syntax: nothing has been filled in yet.
	if strings.HasPrefix(s, "$(") || strings.HasPrefix(s, "${") ||
		strings.HasPrefix(s, "{{") || strings.HasPrefix(s, "<") {
		return true
	}
	if reference.MatchString(s) {
		return true
	}
	// A redaction or an ellipsis, not a value.
	if strings.Trim(s, ".*-_") == "" {
		return true
	}
	l := strings.ToLower(s)
	if placeholderValues[l] {
		return true
	}
	for _, p := range placeholderPrefixes {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	return false
}

// Finding kinds.
const (
	KindSecret     = "secret"
	KindConnString = "connstring"
	KindPrivateKey = "private_key"
)

// Pattern is one detection rule. ValueGrp selects the submatch that holds the
// raw secret (0 = the whole match). Match start/end are taken from that
// submatch so redaction and overlap resolution act on the secret itself.
type Pattern struct {
	Name     string
	Kind     string
	Re       *regexp.Regexp
	ValueGrp int
	// Strict rules also require the value to look generated (see LooksRandom).
	Strict bool
}

// Patterns is ordered most-specific first; ties in overlap resolution are
// broken by this order (earlier wins).
var Patterns = []Pattern{
	{
		Name: "Private key block",
		Kind: KindPrivateKey,
		Re:   regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----`),
	},
	{
		Name: "Stripe live secret key",
		Kind: KindSecret,
		Re:   regexp.MustCompile(`sk_live_[0-9A-Za-z]{12,}`),
	},
	{
		Name: "Stripe test secret key",
		Kind: KindSecret,
		Re:   regexp.MustCompile(`sk_test_[0-9A-Za-z]{12,}`),
	},
	{
		Name: "AWS access key ID",
		Kind: KindSecret,
		Re:   regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
	},
	{
		Name: "GitHub personal access token",
		Kind: KindSecret,
		Re:   regexp.MustCompile(`\bghp_[0-9A-Za-z]{36,}\b`),
	},
	{
		Name: "GitHub OAuth token",
		Kind: KindSecret,
		Re:   regexp.MustCompile(`\bgho_[0-9A-Za-z]{36,}\b`),
	},
	{
		Name: "GitHub app token",
		Kind: KindSecret,
		Re:   regexp.MustCompile(`\b(?:ghs|ghu|ghr)_[0-9A-Za-z]{36,}\b`),
	},
	{
		Name: "GitHub fine-grained PAT",
		Kind: KindSecret,
		Re:   regexp.MustCompile(`\bgithub_pat_[0-9A-Za-z_]{22,}`),
	},
	{
		Name: "Anthropic API key",
		Kind: KindSecret,
		Re:   regexp.MustCompile(`sk-ant-[0-9A-Za-z_\-]{20,}`),
	},
	{
		Name: "OpenAI API key",
		Kind: KindSecret,
		Re:   regexp.MustCompile(`\bsk-(?:proj-|admin-|svcacct-)?[0-9A-Za-z]{20,}\b`),
	},
	{
		Name: "Slack token",
		Kind: KindSecret,
		Re:   regexp.MustCompile(`\bxox[abps]-[0-9A-Za-z-]{10,}`),
	},
	{
		Name:     "Connection string with credentials",
		Kind:     KindConnString,
		Re:       regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.\-]*://[^\s:@/]+:([^\s@/"]+)@`),
		ValueGrp: 1,
	},
	{
		Name: "Inline credential",
		Kind: KindSecret,
		Re: regexp.MustCompile(
			`(?i)(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)["']?\s*[:=]\s*["']?([^\s"'&,;){}\[\]]+)`),
		ValueGrp: 1,
	},
}
