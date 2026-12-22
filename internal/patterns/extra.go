package patterns

import (
	"regexp"
	"strings"
	"unicode"
)

// provider builds a rule for a key format recognisable on its own.
func provider(name, expr string) Pattern {
	return Pattern{Name: name, Kind: KindSecret, Re: regexp.MustCompile(expr)}
}

// command builds a rule whose first group is the secret.
func command(name, expr string, strict bool) Pattern {
	return Pattern{Name: name, Kind: KindSecret, Re: regexp.MustCompile(expr), ValueGrp: 1, Strict: strict}
}

// extra holds the rules added after v0.1.6. They follow the originals, so an
// original rule still wins when both match the same span.
var extra = []Pattern{
	provider("OpenAI API key", `\bsk-(?:proj|admin|svcacct)-[0-9A-Za-z_\-]{20,}`),
	provider("Google API key", `\bAIza[0-9A-Za-z_\-]{35}`),
	provider("GitLab token", `\bglpat-[0-9A-Za-z_\-]{20,}`),
	provider("npm token", `\bnpm_[0-9A-Za-z]{36}\b`),
	provider("Hugging Face token", `\bhf_[0-9A-Za-z]{30,}\b`),
	provider("Slack webhook", `https://hooks\.slack\.com/services/T[0-9A-Za-z]+/B[0-9A-Za-z]+/[0-9A-Za-z]{20,}`),
	provider("SendGrid API key", `\bSG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}`),
	provider("Stripe restricted key", `\brk_(?:live|test)_[0-9A-Za-z]{12,}`),
	provider("JSON Web Token", `\beyJ[0-9A-Za-z_\-]{10,}\.eyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}`),
	command("Authorization header", `(?:(?i:authorization)["']?\s*[:=]\s*["']?(?i:bearer|basic|token)|\b(?i:bearer))\s+([0-9A-Za-z._~+/\-]{16,}=*)`, true),
	command("Authorization header", `^(?:Basic|Token)\s+([0-9A-Za-z._~+/\-]{16,}=*)$`, true),
	command("Password in curl command", `\bcurl\b[^|;&\n]*?\s(?:-u|--user)[ =]*["']?[^\s:"'$]+:([^\s"'$<{]+)`, false),
	command("Password in sshpass command", `\bsshpass\s+-p\s*["']?([^\s"'$<]+)`, false),
	command("Password in MySQL command", `\b(?:mysql|mysqldump|mysqladmin|mariadb)\b[^|;&,\n]*?\s-p["']?([^\s"'$<\-/][^\s"']*)`, false),
	command("Password in redis-cli command", `\bredis-cli\b[^|;&\n]*?\s-a\s+["']?([^\s"'$<\-][^\s"']*)`, false),
	command("Password in registry login", `\b(?:docker|podman|oras|helm registry)\s+login\b[^|;&\n]*?\s(?:-p|--password)[ =]+["']?([^\s"'$<\-][^\s"']*)`, false),
	command("Password piped to sudo", `\becho\s+["']?([^\s"'|$<]+)["']?\s*\|\s*sudo\s+-S\b`, false),
	command("Credential in command flag", `(?i)\s--(?:password|token|api-key|secret|client-secret|auth-token)\s+["']?([^\s"'$<{\-][^\s"']*)`, true),
}

func init() { Patterns = append(Patterns, extra...) }

// LooksRandom reports whether v is shaped like a generated credential rather
// than a word. Rules that would otherwise match ordinary prose require it.
func LooksRandom(v string) bool {
	if len(v) < 8 {
		return false
	}
	var upper, lower, digit, other bool
	for _, r := range v {
		switch {
		case unicode.IsSpace(r):
			return false
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsLower(r):
			lower = true
		case unicode.IsDigit(r):
			digit = true
		case strings.ContainsRune("!@#%^&*+=", r):
			other = true
		}
	}
	if !upper && !lower && !other {
		return false // a plain number is a limit or an id
	}
	return digit || other || (upper && lower)
}

var (
	// reference is a value that points at a secret kept somewhere else.
	reference = regexp.MustCompile(`^(?:\$$|\$[A-Za-z_{(]|%[A-Za-z_]+%$|__[A-Z0-9_]+__$|process\.env\b|os\.(?:environ|getenv)\b|env[.:]|op://|vault:)`)
	secretKey = regexp.MustCompile(`(?:password|passwd|pwd|secret|token|api_?key|access_?key|private_?key|secret_?key|auth_?key|credentials?)$`)
)

// IsSecretKey reports whether a setting name or command flag announces a credential.
func IsSecretKey(name string) bool {
	return secretKey.MatchString(strings.ReplaceAll(strings.ToLower(name), "-", "_"))
}

// name matches what is evidently the name of a secret rather than its value: an
// environment variable, words joined by punctuation, or a secret-store address.
var name = regexp.MustCompile(`^(?:[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|[A-Za-z]+(?:[-._][A-Za-z]+)+|(?i:arn|bitwarden|keychain|ssm|doppler|pass|secretsmanager):.*)$`)

// path matches an ordinary lower-case file path. A key may also begin with "/".
var path = regexp.MustCompile(`^(?:\.{1,2}|~)/|^(?:/[a-z0-9._\-]*)+$`)

// IsName reports whether v only refers to a secret.
func IsName(v string) bool { return name.MatchString(v) }

// IsKeyedSecret reports whether v, stored under a credential name, is a real one.
func IsKeyedSecret(v string) bool {
	if IsPlaceholder(v) || IsName(v) || path.MatchString(v) || !LooksRandom(v) {
		return false
	}
	for _, p := range []string{"{", "http://", "https://"} {
		if strings.HasPrefix(v, p) {
			return false
		}
	}
	return true
}
