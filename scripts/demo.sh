#!/usr/bin/env bash
# One-command demo: build agentscan, scan a throwaway repo full of planted
# FAKE secrets, and show both human and JSON output.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$here"

make -s build

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
./scripts/materialize-fixture.sh "$tmp/repo" >/dev/null

set +e
echo "=== agentscan (human) ==="
./bin/agentscan --color=always "$tmp/repo"
echo "exit: $?"
echo
echo "=== agentscan --json ==="
./bin/agentscan --json "$tmp/repo"
echo "exit: $?"
