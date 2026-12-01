#!/usr/bin/env bash
# Run only after the trusted main-branch signer has verified the entire catalog.
set -euo pipefail
source_sha="$(git rev-parse "$1^{commit}")"
git fetch --no-tags origin \
  +refs/heads/main:refs/remotes/origin/main \
  +refs/heads/stable:refs/remotes/origin/stable
main_sha="$(git rev-parse refs/remotes/origin/main)"
stable_sha="$(git rev-parse refs/remotes/origin/stable)"
if [[ "$source_sha" != "$main_sha" ]]; then
  echo "Refusing stale source: main advanced during signing" >&2
  exit 1
fi
git merge-base --is-ancestor "$source_sha" HEAD
git diff --quiet HEAD --
if git diff --name-only "$source_sha" HEAD | grep -Ev '^(deploy/self-update-manifest-v3\.json|deploy/self-update-manifest-v3\.sig)$'; then
  echo "Signer changed files outside signed catalog metadata" >&2
  exit 1
fi
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
git show "$stable_sha:deploy/self-update-manifest-v3.json" > "$tmp"
mode="$(php -r '
  $before=file_get_contents($argv[1]);
  $after=file_get_contents("deploy/self-update-manifest-v3.json");
  $a=json_decode($before,true,512,JSON_THROW_ON_ERROR);
  $b=json_decode($after,true,512,JSON_THROW_ON_ERROR);
  $v=json_decode(file_get_contents("version.json"),true,512,JSON_THROW_ON_ERROR);
  foreach ([$a["version"]??null,$b["version"]??null,$v["version"]??null] as $n) {
    if (!is_string($n) || !preg_match("/^[0-9]+\\.[0-9]+\\.[0-9]+$/D",$n))
      throw new RuntimeException("Invalid release version");
  }
  if ($b["version"]!==$v["version"])
    throw new RuntimeException("Version and signed catalog differ");
  $cmp=version_compare($b["version"],$a["version"]);
  if ($cmp<0 || ($cmp===0 && $before!==$after))
    throw new RuntimeException("Stable release must advance version when catalog changes");
  if (version_compare($b["version"],"0.5.60","<"))
    throw new RuntimeException("Protected-main publisher requires bridge v0.5.60 or newer");
  echo $b["version"]==="0.5.60"?"bridge":($cmp===0?"unchanged":"stable");
' "$tmp")"
case "$mode" in
  bridge)
    # One-time compatibility release for installed main.zip updaters.
    # Both refs must advance together; enable main protection only afterward.
    git merge-base --is-ancestor "$stable_sha" HEAD
    git push --atomic origin HEAD:refs/heads/main HEAD:refs/heads/stable
    ;;
  unchanged)
    echo "Stable signed catalog already published"
    ;;
  stable)
    # Build a fast-forward snapshot of the signed source tree on stable.
    # No commits or PRs are pushed to protected main.
    tree="$(git rev-parse 'HEAD^{tree}')"
    release_sha="$(printf 'chore: publish signed stable snapshot\n\nSource main commit: %s\n' "$source_sha" | git commit-tree "$tree" -p "$stable_sha")"
    git push origin "$release_sha:refs/heads/stable"
    ;;
  *) exit 1 ;;
esac
