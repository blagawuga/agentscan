// Package redact turns secrets into a safe, human-readable form.
//
// The absolute rule: a raw secret must never reach the terminal, a log, or a
// JSON payload. Everything that touches a secret routes through this package.
package redact

import "fmt"

// prefixLen is how many leading characters of a secret we are willing to show.
const prefixLen = 8

// Secret renders s as "prefix*** (N chars)", showing at most prefixLen leading
// characters. Short secrets reveal at most half their length so a brief value
// is never printed in full.
func Secret(s string) string {
	n := len(s)
	if n == 0 {
		return "(empty)"
	}
	show := prefixLen
	if show >= n {
		show = n / 2
	}
	return fmt.Sprintf("%s*** (%d chars)", s[:show], n)
}
