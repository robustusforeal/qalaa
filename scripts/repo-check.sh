#!/bin/sh
# Rules about the repository itself that no compiler checks. CI runs it; so can you.
set -eu
cd "$(dirname "$0")/.."
fail=0

# Rust source belongs to a crate or a fuzz target.
stray=$(git ls-files '*.rs' | grep -Ev '^(crates|fuzz)/' || true)
if [ -n "$stray" ]; then
  printf 'Rust files outside crates/ and fuzz/:\n%s\n' "$stray"
  fail=1
fi

# A tag can be moved, a commit cannot: every action from elsewhere is pinned by full SHA.
unpinned=$(git ls-files '.github/*.yml' '.github/*.yaml' |
  xargs grep -nE '^[[:space:]]*(-[[:space:]]+)?uses:' |
  grep -vE 'uses:[[:space:]]*(\./|[^[:space:]]+@[0-9a-f]{40}([[:space:]]|$))' || true)
if [ -n "$unpinned" ]; then
  printf 'Actions without a 40 character commit SHA:\n%s\n' "$unpinned"
  fail=1
fi

exit "$fail"
