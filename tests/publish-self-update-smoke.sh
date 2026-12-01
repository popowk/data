#!/usr/bin/env bash
# Exercise ref publication against a local bare origin; no network or keys.
set -euo pipefail
publisher="$(cd "$(dirname "$0")/.." && pwd)/tools/publish-self-update.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
git init --quiet --bare "$tmp/origin.git"
git init --quiet -b main "$tmp/work"
cd "$tmp/work"
git config user.name "PhoneHub CI"
git config user.email "ci@example.invalid"
git remote add origin "$tmp/origin.git"
mkdir -p deploy
version() { printf '{"version":"%s"}\n' "$1" > version.json; }
catalog() {
  printf '{"format":2,"version":"%s","files":{"fixture":"%s"},"remove":[]}\n' "$1" "$2" > deploy/self-update-manifest-v3.json
  printf 'fixture-signature-%s-%s\n' "$1" "$2" > deploy/self-update-manifest-v3.sig
}
commit() { git add .; git commit --quiet -m "$1"; }
ref() { git --git-dir="$tmp/origin.git" rev-parse "refs/heads/$1"; }
version 0.5.59; catalog 0.5.59 old; commit baseline
git push --quiet origin HEAD:main HEAD:stable
version 0.5.60; commit bridge-source
git push --quiet origin HEAD:main
bridge_source="$(git rev-parse HEAD)"
catalog 0.5.60 bridge; commit bridge-signature
bash "$publisher" "$bridge_source"
bridge="$(git rev-parse HEAD)"
[[ "$(ref main)" == "$bridge" && "$(ref stable)" == "$bridge" ]]
# A later trusted merge has a new version but not a signed manifest on main.
version 0.5.61; commit next-source
git push --quiet origin HEAD:main
source="$(git rev-parse HEAD)"
catalog 0.5.61 next; commit next-signature
signed_tree="$(git rev-parse 'HEAD^{tree}')"
bash "$publisher" "$source"
stable="$(ref stable)"
[[ "$(ref main)" == "$source" && "$(git rev-parse "$stable^{tree}")" == "$signed_tree" ]]
git merge-base --is-ancestor "$bridge" "$stable"
bash "$publisher" "$source"
[[ "$(ref stable)" == "$stable" ]]
# Re-signing changed contents without a version bump must fail.
catalog 0.5.61 altered; commit changed-catalog
if bash "$publisher" "$source"; then
  echo "Changed same-version catalog was published" >&2; exit 1
fi
[[ "$(ref stable)" == "$stable" && "$(ref main)" == "$source" ]]
# Stale or downgraded candidates may not replace the stable release.
git reset --quiet --hard "$source"
version 0.5.62; commit advanced-main
git push --quiet origin HEAD:main
advanced="$(git rev-parse HEAD)"
git reset --quiet --hard "$source"
catalog 0.5.61 next; commit stale
if bash "$publisher" "$source"; then
  echo "Stale source published" >&2; exit 1
fi
[[ "$(ref stable)" == "$stable" && "$(ref main)" == "$advanced" ]]
git reset --quiet --hard "$advanced"
version 0.5.60; commit lower-source
git push --quiet origin HEAD:main
lower="$(git rev-parse HEAD)"
catalog 0.5.60 lower; commit lower-signature
if bash "$publisher" "$lower"; then
  echo "Downgrade was published" >&2; exit 1
fi
[[ "$(ref stable)" == "$stable" && "$(ref main)" == "$lower" ]]
echo 'PASS: bridge atomic push, stable-only fast-forward, idempotence, stale source and version guards'
