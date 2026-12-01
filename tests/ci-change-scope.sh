#!/usr/bin/env bash
# Only README.md is outside the signed inventory and eligible for light CI.
# Unknown commits, errors, renames involving runtime files or any other
# changed path must fall back to the complete test suite.
set -euo pipefail
base="$1"
head="$2"
full() { printf 'readme_only=false\n'; exit 0; }
[[ "$base" =~ ^[a-f0-9]{40}$ && "$head" =~ ^[a-f0-9]{40}$ ]] || full
git cat-file -e "$base^{commit}" 2>/dev/null || full
git cat-file -e "$head^{commit}" 2>/dev/null || full
git diff --quiet --no-renames "$base" "$head" -- . ':(top,exclude)README.md' || full
# git diff exit 1 means changed; errors must never enable the shortcut.
if git diff --quiet --no-renames "$base" "$head" -- README.md; then
  full
else
  [[ "$?" == 1 ]] || full
fi
[[ "$(git cat-file -t "$head:README.md" 2>/dev/null || true)" == blob ]] || full
printf 'readme_only=true\n'
