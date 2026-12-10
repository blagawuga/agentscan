#!/usr/bin/env bash
# Materialize the testdata fixture into a disposable git repo.
#
# The committed fixture contains only __NAME__ placeholders — the synthetic
# credential values are produced at materialize time (internal/fixture), so no
# provider-shaped string is ever stored in this repository.
#
# The two markdown surfaces are kept under _md/ in the source tree (so they are
# never mistaken for the tool's own agent instructions) and written here under
# their real target names.
#
# Usage: materialize-fixture.sh <dest-dir>
set -euo pipefail

dest="${1:?usage: materialize-fixture.sh <dest-dir>}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
src="$here/testdata/fixture"

rm -rf "$dest"
mkdir -p "$dest"
cp -r "$src/." "$dest/"
cp "$src/_md/CLAUDE" "$dest/CLAUDE.md"
cp "$src/_md/AGENTS" "$dest/AGENTS.md"
rm -rf "$dest/_md"

# inject the synthetic credential values
(cd "$here" && go run ./cmd/fixturegen "$dest")

git -C "$dest" init -q
git -C "$dest" add -A

echo "fixture repo ready: $dest"
