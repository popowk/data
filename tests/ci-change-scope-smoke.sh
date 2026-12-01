#!/usr/bin/env bash
set -euo pipefail
classifier="$(cd "$(dirname "$0")" && pwd)/ci-change-scope.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
git init -q
git config user.name "PhoneHub CI"
git config user.email "ci@example.invalid"
mkdir -p app docs
printf 'readme\n' > README.md
printf 'code\n' > app/core.php
printf 'signed guide\n' > docs/guide.md
git add .; git commit -qm base
base="$(git rev-parse HEAD)"
check() {
  actual="$(bash "$classifier" "$1" "$2")"
  [[ "$actual" == "readme_only=$3" ]] || { echo "Unexpected classifier result: $actual" >&2; exit 1; }
}
printf 'updated\n' >> README.md
git commit -qam readme
readme="$(git rev-parse HEAD)"
check "$base" "$readme" true
check "$readme" "$readme" false
check invalid "$readme" false
printf 'updated code\n' >> app/core.php
git commit -qam runtime
check "$base" "$(git rev-parse HEAD)" false
git reset -q --hard "$readme"
printf 'updated guide\n' >> docs/guide.md
git commit -qam signed-doc
check "$readme" "$(git rev-parse HEAD)" false
git reset -q --hard "$readme"
git rm -q README.md; git commit -qm deleted-readme
check "$readme" "$(git rev-parse HEAD)" false
git reset -q --hard "$readme"
git mv app/core.php renamed.php; git commit -qm rename
check "$readme" "$(git rev-parse HEAD)" false
echo 'PASS: README-only CI scope, signed docs, runtime changes, unknown SHA, deletion and rename'
