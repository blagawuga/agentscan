// Package patterns holds the secret-detection rules.
package patterns

import "regexp"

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
