#!/bin/sh
# Prints the CHANGELOG.md section of one version, without its heading. Fails if the section
# is missing or empty, so a release never goes out without notes.
#   sh scripts/release-notes.sh 0.1.0
set -eu
version=${1:?usage: release-notes.sh VERSION}
cd "$(dirname "$0")/.."
notes=$(awk -v head="## [$version]" '
  index($0, "## [") == 1 { on = index($0, head) == 1; next }
  on
' CHANGELOG.md)
if [ -z "$(printf '%s' "$notes" | tr -d '[:space:]')" ]; then
  echo "::error::CHANGELOG.md has no section '## [$version]'" >&2
  exit 1
fi
printf '%s\n' "$notes"
