// Command fixturegen replaces __NAME__ placeholders with synthetic credential
// values, in place, for every file under the given directory.
//
// Used by scripts/materialize-fixture.sh so the committed fixture stays free of
// provider-shaped strings.
package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/wugatools/agentscan/internal/fixture"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: fixturegen <dir>")
		os.Exit(2)
	}
	root := os.Args[1]
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out := fixture.Substitute(string(b))
		if out == string(b) {
			return nil
		}
		return os.WriteFile(p, []byte(out), 0o644)
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "fixturegen:", err)
		os.Exit(1)
	}
}
