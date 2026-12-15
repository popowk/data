#!/usr/bin/env python3
"""Fail-closed cleanup using the signed current catalog and pinned Pages inventories."""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path

REPO = "popowk/data"
LATEST = "phonehub-latest"
COMPONENTS = "phonehub-components"
PUBLIC_KEY = "Su3zkY8m4VJjPs2sSwVSCvSU6WOzyHbLnVW4Y3Bk8bk="
# Historical Pages inventories are immutable Git commits, not signed update
# envelopes. Only the five component families covered by ALL inventories may
# be considered; retain all other families and every legacy installer.
PAGES_REPO = "popowk/phonehub-downloads"
RETAIN_COUNT = 2
RETENTION_POLICY = "verified-versions-v2"
MAX_HISTORY_COMMITS = 80
COMMIT = re.compile(r"[a-f0-9]{40}")
VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
COVERED = frozenset(("runtime", "workbench", "libraries", "assets", "agent"))
# New Pages inventories may include the updater engine. Validate it, but
# keep all updater-engine assets until historical coverage is established.
PAGES_OPTIONAL = frozenset(("updater-engine",))
HASH = re.compile(r"[a-f0-9]{64}")
COMPONENT = re.compile(r"(runtime|workbench|libraries|assets|agent|updater-engine|tools)-([a-f0-9]{64})\.zip")
BOOTSTRAP = re.compile(r"phonehub-bootstrap-(\d+)\.(\d+)\.(\d+)")
LAUNCHER = re.compile(r"phonehub-launcher-([a-f0-9]{16})")

class InventoryChanged(RuntimeError):
    """A read-only inventory raced a live publication."""


def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def run(*args):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    require(result.returncode == 0, "Command failed: " + args[0])
    return result.stdout

def curl_download(label, url, target, *, max_bytes, timeout):
    # Report only the operation label and numeric status; never log signed URLs,
    # stage paths, credentials or remote response bodies.
    result = subprocess.run(["curl", "--fail", "--silent", "--show-error",
        "--location", "--max-redirs", "3", "--proto", "=https", "--proto-redir", "=https",
        "--connect-timeout", "8", "--max-time", str(timeout),
        "--retry", "2", "--retry-delay", "2", "--retry-max-time", str(timeout),
        "--max-filesize", str(max_bytes), "-H", "Cache-Control: no-cache",
        "--output", str(target), "--write-out", "%{http_code}", url],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    status = result.stdout.decode("ascii", errors="replace")[-3:]
    status = status if re.fullmatch(r"\d{3}", status) else "000"
    require(result.returncode == 0 and status == "200",
            f"{label}: curl exit {result.returncode}, HTTP {status}")
    require(target.is_file() and 0 < target.stat().st_size <= max_bytes,
            f"{label}: invalid response size")

def api(path, paginate=False):
    args = ["gh", "api", "repos/" + REPO + "/" + path]
    if paginate:
        args += ["--paginate", "--slurp"]
    data = json.loads(run(*args))
    if paginate:
        require(isinstance(data, list) and all(isinstance(p, list) for p in data), "Invalid paginated response")
        return [entry for page in data for entry in page]
    return data

def assets(release):
    return api("releases/" + str(release["id"]) + "/assets?per_page=100", True)

def release(tag):
    return api("releases/tags/" + tag)

def latest_asset():
    found = [a for a in assets(release(LATEST)) if a["name"] == "latest.json"]
    require(len(found) == 1, "Missing or ambiguous latest catalog")
    return found[0]

def sha(data):
    return hashlib.sha256(data).hexdigest()

def verify_catalog(data, version, expected, directory):
    require(isinstance(expected, str) and HASH.fullmatch(expected) and sha(data) == expected,
            "Current catalog SHA256 differs from GitHub asset metadata")
    envelope = json.loads(data)
    manifest = base64.b64decode(envelope["manifest"], validate=True)
    signature = base64.b64decode(envelope["signature"], validate=True)
    require(len(signature) == 64, "Invalid catalog signature length")
    (directory / "manifest.json").write_bytes(manifest)
    (directory / "catalog.sig").write_bytes(signature)
    (directory / "pub.der").write_bytes(bytes.fromhex("302a300506032b6570032100") + base64.b64decode(PUBLIC_KEY))
    run("openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey",
        str(directory / "pub.der"), "-rawin", "-in", str(directory / "manifest.json"),
        "-sigfile", str(directory / "catalog.sig"))
    doc = json.loads(manifest)
    require(doc["main_version"] == version and len(doc["required"]) == 6 and len(doc["components"]) == 7,
            "Unexpected catalog schema/version")
    result = {}
    for component in doc["components"]:
        digest, name, size = component["sha256"], component["id"], component["size"]
        require(isinstance(digest, str) and HASH.fullmatch(digest) and type(size) is int and size > 0,
                "Invalid component digest or size")
        filename = name + "-" + digest + ".zip"
        require(COMPONENT.fullmatch(filename) and name not in result, "Unknown or duplicate component")
        result[name] = (filename, digest, size)
    require(len(result) == 7, "Incomplete component list")
    # Conservatively protect any bootstrap URL/tag mentioned anywhere in the signed manifest.
    tags = set(re.findall(r"phonehub-bootstrap-\d+\.\d+\.\d+", manifest.decode("utf-8")))
    return list(result.values()), tags

def pages_head():
    doc = json.loads(run("gh", "api", "repos/" + PAGES_REPO + "/branches/main"))
    head = doc["commit"]["sha"]
    require(isinstance(head, str) and COMMIT.fullmatch(head), "Invalid Pages head")
    return head

def pages_file(ref, path):
    source = json.loads(run("gh", "api", "repos/" + PAGES_REPO + "/contents/" + path + "?ref=" + ref))
    require(source.get("encoding") == "base64" and source.get("type") == "file", "Invalid Pages inventory source")
    raw = base64.b64decode(source["content"])
    require(len(raw) == source["size"] and len(raw) <= 1048576, "Invalid Pages inventory length")
    return raw

def pages_parent(ref):
    doc = json.loads(run("gh", "api", "repos/" + PAGES_REPO + "/commits/" + ref))
    require(doc.get("sha") == ref and isinstance(doc.get("parents"), list), "Invalid Pages commit history")
    parents = doc["parents"]
    if not parents:
        return None
    parent = parents[0]["sha"]
    require(isinstance(parent, str) and COMMIT.fullmatch(parent), "Invalid Pages first parent")
    return parent

def version_key(version):
    require(isinstance(version, str) and VERSION.fullmatch(version) and len(version) <= 32,
            "Unsupported Pages release version")
    return tuple(map(int, version.split(".")))

def retention_history(head, read_manifest, first_parent):
    # Follow the actual first-parent publication lineage, not timestamps,
    # unordered commit lists, tag sorting or assumed consecutive numbers.
    # A same-version metadata-only commit is fine; a changed inventory for the
    # same version, rollback, missing manifest or truncated history blocks deletion.
    history = []
    seen = set()
    ref = head
    for _ in range(MAX_HISTORY_COMMITS):
        require(isinstance(ref, str) and COMMIT.fullmatch(ref) and ref not in seen,
                "Incomplete or cyclic Pages release history")
        seen.add(ref)
        doc = read_manifest(ref)
        require(isinstance(doc, dict) and doc.get("schema") == 1 and isinstance(doc.get("files"), list),
                "Invalid Pages release history manifest")
        version = doc.get("version")
        key = version_key(version)
        if history and version == history[-1][0]:
            require(doc == history[-1][2], "Pages inventory changed without a new version")
        else:
            require(not history or key < version_key(history[-1][0]), "Pages release history is not strictly descending")
            history.append((version, ref, doc))
            if len(history) == RETAIN_COUNT:
                return history
        ref = first_parent(ref)
    raise RuntimeError("Cannot establish current and rollback Pages releases")

def inventory_rows(doc, version, load_parts, directory):
    require(doc.get("schema") == 1 and doc.get("version") == version and isinstance(doc.get("files"), list),
            "Pages inventory schema/version mismatch")
    names = {}
    rows = {}
    parts = {}
    launcher = None
    for item in doc["files"]:
        path, digest, size = item["path"], item["sha256"], item["size"]
        require(isinstance(path, str) and path not in names and isinstance(digest, str) and HASH.fullmatch(digest)
                and type(size) is int and 0 < size <= 25000000, "Invalid Pages inventory entry")
        names[path] = (digest, size)
        if path == "phonehub/PhoneHub.exe":
            launcher = (digest, size)
            continue
        match = re.fullmatch(r"phonehub/components/(runtime|workbench|libraries|assets|agent|updater-engine)-([a-f0-9]{64})\.zip", path)
        if match:
            family, expected = match.groups()
            require(family not in rows and expected == digest, "Duplicate or mismatched Pages component")
            rows[family] = (path.rsplit("/", 1)[1], digest, size)
            continue
        match = re.fullmatch(r"phonehub/components/(libraries-[a-f0-9]{64})/(parts\.json|part-\d{2}\.bin)", path)
        require(match is not None, "Unsupported Pages component path")
        folder, name = match.groups()
        parts.setdefault(folder, {})[name] = (digest, size)
    for folder, files in parts.items():
        require("libraries" not in rows and "parts.json" in files, "Ambiguous split libraries")
        raw = load_parts("public/phonehub/components/" + folder + "/parts.json")
        require((sha(raw), len(raw)) == files["parts.json"], "Split libraries inventory digest mismatch")
        envelope = json.loads(raw)
        manifest = base64.b64decode(envelope["manifest"], validate=True)
        signature = base64.b64decode(envelope["signature"], validate=True)
        require(len(signature) == 64, "Invalid split libraries signature")
        (directory / "parts-manifest.json").write_bytes(manifest)
        (directory / "parts.sig").write_bytes(signature)
        (directory / "pub.der").write_bytes(bytes.fromhex("302a300506032b6570032100") + base64.b64decode(PUBLIC_KEY))
        run("openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey",
            str(directory / "pub.der"), "-rawin", "-in", str(directory / "parts-manifest.json"),
            "-sigfile", str(directory / "parts.sig"))
        split = json.loads(manifest)
        digest = folder.removeprefix("libraries-")
        require(split["schema"] == 1 and split["sha256"] == digest and isinstance(split["parts"], list), "Invalid signed split libraries")
        expected = {f"part-{i:02d}.bin": (part["sha256"], part["size"]) for i, part in enumerate(split["parts"], 1)}
        require(expected and {k: v for k, v in files.items() if k != "parts.json"} == expected
                and sum(v[1] for v in expected.values()) == split["size"], "Split libraries part mismatch")
        rows["libraries"] = (folder + ".zip", digest, split["size"])
    require(COVERED <= set(rows) <= COVERED | PAGES_OPTIONAL and launcher is not None, "Incomplete Pages dependency inventory")
    return rows, launcher

def pages_inventory(version, ref, doc, directory):
    return inventory_rows(doc, version, lambda path: pages_file(ref, path), directory)

def asset_record(tag, item):
    return {"tag": tag, "id": item["id"], "name": item["name"],
            "size": item["size"], "digest": item["digest"], "updated_at": item["updated_at"]}

def eligible(tag, item, protected_names, protected_tags):
    if item.get("state") != "uploaded":
        return False
    digest = item.get("digest") or ""
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
        return False
    if tag == COMPONENTS:
        match = COMPONENT.fullmatch(item["name"])
        return bool(match and digest == "sha256:" + match[2] and item["name"] not in protected_names)
    return bool(BOOTSTRAP.fullmatch(tag) and tag not in protected_tags and item["name"] == "PhoneHub.exe")

def public_download():
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "download.json"
        curl_download("Public installer URL", "https://data.tmd.pet/license/api/phonehub.php?action=main_program_download",
                      target, max_bytes=1048576, timeout=30)
        try:
            data = json.loads(target.read_bytes())
        except (ValueError, UnicodeError):
            raise RuntimeError("Public installer URL: invalid JSON response") from None
    require(isinstance(data, dict), "Public installer URL: invalid response")
    url = data.get("download_url")
    require(data.get("ok") is True and isinstance(url, str) and url.startswith("https://"),
            "Cannot verify configured main-program download")
    return url

TAG_ITEM = "Git tag"

def bootstrap_refs():
    return api("git/matching-refs/tags/phonehub-bootstrap-", True)

def orphan_tag_record(ref, release_tags, protected_tags, oldest, download):
    name = ref.get("ref", "").removeprefix("refs/tags/")
    match = BOOTSTRAP.fullmatch(name)
    obj = ref.get("object", {})
    if (not match or ref.get("ref") != "refs/tags/" + name or
            obj.get("type") != "commit" or not COMMIT.fullmatch(obj.get("sha", "")) or
            name in release_tags or name in protected_tags or name in download or
            tuple(map(int, match.groups())) >= version_key(oldest)):
        return None
    return {"tag": name, "name": TAG_ITEM, "size": 0, "sha": obj["sha"]}

def tag_ancestor(sha):
    result = api("compare/" + sha + "...main?per_page=1")
    return result.get("status") in ("ahead", "identical") and result.get("behind_by") == 0

def orphan_tags(releases, protected, oldest, download):
    release_tags = {r["tag_name"] for r in releases}
    result = []
    for ref in bootstrap_refs():
        item = orphan_tag_record(ref, release_tags, protected, oldest, download)
        if item and tag_ancestor(item["sha"]):
            result.append(item)
    return result

def launcher_refs():
    return api("git/matching-refs/tags/phonehub-launcher-", True)

def launcher_tag_record(ref, release_tags, protected, download):
    name = ref.get("ref", "").removeprefix("refs/tags/")
    obj = ref.get("object", {})
    if (not LAUNCHER.fullmatch(name) or ref.get("ref") != "refs/tags/" + name or
            obj.get("type") != "commit" or not COMMIT.fullmatch(obj.get("sha", "")) or
            name in release_tags or name in protected or not known_installer_url(download) or name in download):
        return None
    return {"tag": name, "name": TAG_ITEM, "size": 0, "sha": obj["sha"]}

def launcher_history_preserved(head):
    if tag_ancestor(head):
        return True
    archive = archive_head()
    return bool(archive and (archive == head or reachable_from(head, archive)))

def launcher_release_record(row, ref, protected, download, get_assets):
    tag = row.get("tag_name", "")
    match = LAUNCHER.fullmatch(tag)
    if not match or row.get("draft") is not False or row.get("immutable") is True:
        return None
    record = launcher_tag_record(ref, set(), protected, download)
    if not record or record["tag"] != tag:
        return None
    entries = get_assets(row)
    if len(entries) != 1:
        return None
    a = entries[0]
    digest = a.get("digest", "")
    if (a.get("name") != "PhoneHub.exe" or a.get("state") != "uploaded" or
            not re.fullmatch(r"sha256:[a-f0-9]{64}", digest or "") or
            not digest[7:].startswith(match[1]) or type(a.get("id")) is not int or
            type(a.get("size")) is not int or a["size"] <= 0 or type(row.get("id")) is not int):
        return None
    return dict(asset_record(tag, a), release_id=row["id"], sha=record["sha"])

def launcher_candidates(releases, protected, download, limit):
    if not known_installer_url(download):
        return []
    refs = {r["ref"]: r for r in launcher_refs()}
    release_tags = {r["tag_name"] for r in releases}
    result = []
    for row in sorted(releases, key=lambda r: r["tag_name"]):
        if sum(a["name"] == "PhoneHub.exe" for a in result) >= limit:
            break
        tag = row["tag_name"]
        if not LAUNCHER.fullmatch(tag):
            continue
        item = launcher_release_record(row, refs.get("refs/tags/" + tag, {}), protected, download, assets)
        if item and launcher_history_preserved(item["sha"]):
            result.extend([item, {"tag":tag,"name":TAG_ITEM,"size":0,"sha":item["sha"]}])
    for ref in refs.values():
        item = launcher_tag_record(ref, release_tags, protected, download)
        if item and launcher_history_preserved(item["sha"]):
            result.append(item)
    return result

def delete_launcher(item, plan):
    tag = item["tag"]
    require(LAUNCHER.fullmatch(tag) and tag not in plan["protected_launchers"], "Protected launcher")
    ref = api("git/ref/tags/" + tag)
    download = public_download()
    require(sha(download.encode()) == plan["public_download_digest"], "Main program download changed")
    protected = set(plan["protected_launchers"])
    if item["name"] == "PhoneHub.exe":
        row = api("releases/" + str(item["release_id"]))
        require(launcher_release_record(row, ref, protected, download, assets) == item
                and launcher_history_preserved(item["sha"]), "Launcher Release changed or protected")
        run("gh", "api", "--method", "DELETE", "repos/" + REPO + "/releases/" + str(item["release_id"]))
    else:
        releases = api("releases?per_page=100", True)
        require(launcher_tag_record(ref, {r["tag_name"] for r in releases}, protected, download) == item
                and launcher_history_preserved(item["sha"]), "Launcher tag changed or protected")
        run("gh", "api", "--method", "DELETE", "repos/" + REPO + "/git/refs/tags/" + tag)

def delete_orphan_tag(item, plan):
    require(item["name"] == TAG_ITEM and item["size"] == 0 and BOOTSTRAP.fullmatch(item["tag"]),
            "Invalid orphan tag target")
    # Never delete a tag backing any release, including draft releases.
    releases = api("releases?per_page=100", True)
    release_tags = {r["tag_name"] for r in releases}
    ref = api("git/ref/tags/" + item["tag"])
    download = public_download()
    require(sha(download.encode()) == plan["public_download_digest"], "Main program download changed")
    require(orphan_tag_record(ref, release_tags, set(plan["protected_bootstraps"]),
                              plan["versions"][-1], download) == item and tag_ancestor(item["sha"]),
            "Tag changed, referenced by a release, or not in main history")
    run("gh", "api", "--method", "DELETE", "repos/" + REPO + "/git/refs/tags/" + item["tag"])

LEGACY_BATCH_LIMIT = 50
LEGACY_KEEP = 2

def known_installer_url(url):
    # An arbitrary mirror may redirect to a historical Release; keep all in
    # that case. Only known current distribution paths can authorize retirement.
    return bool(url == "https://down.tmd.pet/phonehub/PhoneHub.exe" or
                re.fullmatch(r"https://github\.com/popowk/data/releases/download/phonehub-launcher-[a-f0-9]{16}/PhoneHub\.exe", url))

def legacy_release_record(release_row, ref, protected, oldest, download, get_assets):
    tag = release_row.get("tag_name", "")
    match = BOOTSTRAP.fullmatch(tag)
    if not known_installer_url(download) or not match or tag in protected or tag in download or \
            tuple(map(int, match.groups())) >= version_key(oldest) or release_row.get("draft") is not False or \
            release_row.get("prerelease") is not True or release_row.get("immutable") is True:
        return None
    # Reuse the lightweight tag + retained commit checks, but permit this
    # particular Release only after validating all of its payload.
    tag_record = orphan_tag_record(ref, set(), protected, oldest, download)
    if not tag_record or tag_record["tag"] != tag:
        return None
    rows = get_assets(release_row)
    if len(rows) != 1 or not eligible(tag, rows[0], set(), protected):
        return None
    if type(release_row.get("id")) is not int or type(rows[0].get("id")) is not int:
        return None
    return dict(asset_record(tag, rows[0]), release_id=release_row["id"], sha=tag_record["sha"])

def legacy_candidates(releases, signed_tags, oldest, download):
    bootstrap = sorted((r for r in releases if BOOTSTRAP.fullmatch(r["tag_name"])),
                       key=lambda r: tuple(map(int, BOOTSTRAP.fullmatch(r["tag_name"]).groups())))
    protected = set(signed_tags) | {r["tag_name"] for r in bootstrap[-LEGACY_KEEP:]}
    if not known_installer_url(download):
        return [], protected | {r["tag_name"] for r in bootstrap}
    refs = {r["ref"]: r for r in bootstrap_refs()}
    selected = []
    for r in bootstrap:
        if len(selected) >= LEGACY_BATCH_LIMIT:
            break
        item = legacy_release_record(r, refs.get("refs/tags/" + r["tag_name"], {}),
                                     protected, oldest, download, assets)
        if item and tag_ancestor(item["sha"]):
            selected.append(item)
    # All unselected release-backed tags stay protected.
    protected.update(r["tag_name"] for r in bootstrap if r["tag_name"] not in {x["tag"] for x in selected})
    return selected, protected

def delete_legacy_release(item, plan):
    require(item["name"] == "PhoneHub.exe" and BOOTSTRAP.fullmatch(item["tag"]) and
            type(item.get("release_id")) is int, "Invalid legacy Release")
    row = api("releases/" + str(item["release_id"]))
    ref = api("git/ref/tags/" + item["tag"])
    download = public_download()
    require(sha(download.encode()) == plan["public_download_digest"], "Main program download changed")
    # Re-evaluate the newest two from the live release list, including
    # newly created installers; do not retire them.
    live = api("releases?per_page=100", True)
    newest = sorted((r["tag_name"] for r in live if BOOTSTRAP.fullmatch(r["tag_name"])),
                    key=lambda tag: tuple(map(int, BOOTSTRAP.fullmatch(tag).groups())))[-LEGACY_KEEP:]
    protected = set(plan["protected_bootstraps"]) | set(newest)
    require(legacy_release_record(row, ref, protected, plan["versions"][-1], download, assets) == item
            and tag_ancestor(item["sha"]), "Legacy Release changed or is protected")
    run("gh", "api", "--method", "DELETE", "repos/" + REPO + "/releases/" + str(item["release_id"]))

BRANCH_ITEM = "Git branch"
DEV_BRANCH = re.compile(r"(?:feature|feat|fix|docs|maintenance|perf|refactor|ui)[/-][A-Za-z0-9][A-Za-z0-9._/-]{0,150}|phonehub-(?:compatible-|feedback-|retire-|v\d)[A-Za-z0-9._-]{1,120}")
BRANCH_BATCH_LIMIT = 100

def branch_name_ok(name):
    return isinstance(name, str) and DEV_BRANCH.fullmatch(name) and ".." not in name and "//" not in name and not name.endswith(("/", ".", ".lock"))

def branch_record(branch, pr, open_refs):
    name = branch.get("name", "")
    head = branch.get("commit", {}).get("sha", "")
    if not branch_name_ok(name) or branch.get("protected") is not False or name in open_refs or not COMMIT.fullmatch(head):
        return None
    h, base = pr.get("head", {}), pr.get("base", {})
    merged = pr.get("merged_at")
    merge_sha = pr.get("merge_commit_sha") or ""
    if (h.get("ref") != name or h.get("sha") != head or (h.get("repo") or {}).get("full_name") != REPO or
            base.get("ref") != "main" or (base.get("repo") or {}).get("full_name") != REPO or
            not merged or not COMMIT.fullmatch(merge_sha) or
            type(pr.get("number")) is not int):
        return None
    return {"tag": name, "name": BRANCH_ITEM, "size": 0, "sha": head, "pr": pr["number"], "merge_sha": merge_sha}

def ancestor_branch_record(branch, open_refs):
    name = branch.get("name", "")
    head = branch.get("commit", {}).get("sha", "")
    if not branch_name_ok(name) or branch.get("protected") is not False or name in open_refs or not COMMIT.fullmatch(head):
        return None
    if not tag_ancestor(head):
        return None
    return {"tag": name, "name": BRANCH_ITEM, "size": 0, "sha": head, "main_ancestor": True}

def open_branch_refs():
    refs = set()
    for pr in api("pulls?state=open&per_page=100", True):
        for side in ("head", "base"):
            entry = pr.get(side, {})
            if (entry.get("repo") or {}).get("full_name") == REPO:
                refs.add(entry["ref"])
    return refs

def merged_branch_candidates(diagnostics=None):
    refs = open_branch_refs()
    branches = api("branches?per_page=100", True)
    closed = api("pulls?state=closed&per_page=100", True)
    by_ref = {}
    for pr in closed:
        by_ref.setdefault(pr.get("head", {}).get("ref"), []).append(pr)
    counts = {"dev_total": 0, "dev_protected_or_open": 0, "dev_no_verified_merge": 0, "dev_batch_remaining": 0, "dev_main_ancestor": 0}
    result = []
    for branch in sorted(branches, key=lambda b: b["name"]):
        name = branch["name"]
        if not branch_name_ok(name):
            continue
        counts["dev_total"] += 1
        if branch.get("protected") is not False or name in refs:
            counts["dev_protected_or_open"] += 1
            continue
        if len(result) >= BRANCH_BATCH_LIMIT:
            counts["dev_batch_remaining"] += 1
            continue
        for pr in by_ref.get(name, []):
            item = branch_record(branch, pr, refs)
            if item and tag_ancestor(item["merge_sha"]):
                result.append(item)
                break
        else:
            item = ancestor_branch_record(branch, refs)
            if item:
                result.append(item)
                counts["dev_main_ancestor"] += 1
            else:
                counts["dev_no_verified_merge"] += 1
    if diagnostics is not None:
        diagnostics.update(counts)
    return result

PUBLISH_PREFIX = "phonehub-publish-"

def publish_version(name):
    if not isinstance(name, str) or not name.startswith(PUBLISH_PREFIX):
        return None
    version = name[len(PUBLISH_PREFIX):]
    return version_key(version) if VERSION.fullmatch(version) and len(version) <= 32 else None

def publish_branches(branches):
    return {b["name"]: b for b in branches if publish_version(b.get("name")) is not None}

def newest_publish_names(branches):
    return set(sorted(branches, key=publish_version, reverse=True)[:RETAIN_COUNT])

def lineage_anchors(branches, parents):
    # Only direct, verified Git parent edges between live publication heads
    # count. Keep the newest terminal of each lineage; never discard an
    # independent historical commit just because its publication is old.
    by_sha = {}
    for name, row in branches.items():
        by_sha.setdefault(row["commit"]["sha"], []).append(name)
    children = {name: [] for name in branches}
    for child, links in parents.items():
        for sha in links:
            for parent in by_sha.get(sha, []):
                if publish_version(parent) < publish_version(child):
                    children[parent].append(child)
    anchors = {}
    for name in sorted(branches, key=publish_version, reverse=True):
        newer = sorted(children[name], key=publish_version, reverse=True)
        anchors[name] = anchors[newer[0]] if newer else name
    return anchors

def publication_record(branch, anchor, workflow, refs, protected, oldest):
    name = branch.get("name", "")
    version = publish_version(name)
    head = branch.get("commit", {}).get("sha", "")
    target = anchor.get("name", "")
    target_version = publish_version(target)
    anchor_sha = anchor.get("commit", {}).get("sha", "")
    if (version is None or target_version is None or target_version <= version or
            version >= version_key(oldest) or name in protected or name in refs or
            branch.get("protected") is not False or not COMMIT.fullmatch(head) or
            not COMMIT.fullmatch(anchor_sha) or anchor_sha == head):
        return None
    if (workflow.get("head_branch") != name or workflow.get("head_sha") != head or
            workflow.get("event") != "push" or workflow.get("status") != "completed" or
            workflow.get("conclusion") != "success" or
            workflow.get("name") != "PhoneHub V" + name[len(PUBLISH_PREFIX):] + " release staging" or
            type(workflow.get("id")) is not int or not workflow.get("updated_at")):
        return None
    return {"tag": name, "name": BRANCH_ITEM, "size": 0, "sha": head,
            "publication_run": workflow["id"], "anchor": target, "anchor_sha": anchor_sha}

def reachable_from(sha, anchor_sha):
    result = api("compare/" + sha + "..." + anchor_sha + "?per_page=1")
    return result.get("status") == "ahead" and result.get("behind_by") == 0

ARCHIVE_BRANCH = "archive/phonehub-publications"

def archive_publication_record(branch, commit, refs, protected, oldest):
    name = branch.get("name", "")
    head = branch.get("commit", {}).get("sha", "")
    version = publish_version(name)
    if (version is None or version >= version_key(oldest) or name in protected or name in refs or
            branch.get("protected") is not False or not COMMIT.fullmatch(head) or commit.get("sha") != head):
        return None
    return {"tag": name, "name": BRANCH_ITEM, "size": 0, "sha": head, "archive_required": True}

def archive_head():
    ref = "refs/heads/" + ARCHIVE_BRANCH
    matches = [r for r in api("git/matching-refs/heads/" + ARCHIVE_BRANCH, True) if r.get("ref") == ref]
    require(len(matches) <= 1, "Ambiguous archive branch")
    if not matches:
        return None
    obj = matches[0].get("object", {})
    require(obj.get("type") == "commit" and COMMIT.fullmatch(obj.get("sha", "")), "Invalid archive reference")
    return obj["sha"]

def git_write(method, path, payload):
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / "request.json"
        source.write_text(json.dumps(payload), encoding="utf-8")
        return json.loads(run("gh", "api", "--method", method, "repos/" + REPO + "/" + path,
                              "--input", str(source)))

def verify_archive_item(item, plan):
    name = item["tag"]
    require(item.get("archive_required") is True and item["name"] == BRANCH_ITEM and
            publish_version(name) is not None and item["size"] == 0, "Invalid archive target")
    branches = publish_branches(api("branches?per_page=100", True))
    commit = api("git/commits/" + item["sha"])
    require(archive_publication_record(branches.get(name, {}), commit, open_branch_refs(),
                newest_publish_names(branches), plan["versions"][-1]) == item,
            "Archive target changed, protected or too recent")
    require_branch_idle(name)

def archive_publication_heads(plan, receipt=None, receipt_path=None):
    items = [item for item in plan["candidates"] if item.get("archive_required") is True]
    if not items:
        return
    # First preserve every selected head; no source ref is removed during this phase.
    # Synthetic merge commits retain exact parent history and an explicit name/SHA map.
    for item in items:
        no_publisher()
        check_current(plan)
        verify_archive_item(item, plan)
    for offset in range(0, len(items), 20):
        chunk = items[offset:offset + 20]
        no_publisher()
        check_current(plan)
        previous = archive_head()
        base = previous
        if base is None:
            branches = publish_branches(api("branches?per_page=100", True))
            require(bool(branches), "No publication history anchor")
            newest = max(branches, key=publish_version)
            base = branches[newest]["commit"]["sha"]
        require(COMMIT.fullmatch(base), "Invalid archive base")
        tree = api("git/commits/" + base).get("tree", {}).get("sha", "")
        require(COMMIT.fullmatch(tree), "Invalid archive tree")
        parents = list(dict.fromkeys([base] + [item["sha"] for item in chunk]))
        message = "Archive PhoneHub publication refs (history only)\n\n" + "\n".join(
            item["tag"] + " " + item["sha"] for item in chunk)
        created = git_write("POST", "git/commits", {"message": message, "tree": tree, "parents": parents})
        head = created.get("sha", "")
        require(COMMIT.fullmatch(head) and created.get("tree", {}).get("sha") == tree and
                [p.get("sha") for p in created.get("parents", [])] == parents, "Archive commit not verified")
        require(archive_head() == previous, "Archive branch changed; preview again")
        if previous is None:
            git_write("POST", "git/refs", {"ref": "refs/heads/" + ARCHIVE_BRANCH, "sha": head})
        else:
            git_write("PATCH", "git/refs/heads/" + ARCHIVE_BRANCH, {"sha": head, "force": False})
        require(archive_head() == head, "Archive reference not verified")
        # Independently read back the persisted commit, including the name/SHA
        # map, rather than trusting only the response that created it.
        saved = api("git/commits/" + head)
        require(saved.get("sha") == head and saved.get("message") == message and
                saved.get("tree", {}).get("sha") == tree and
                [p.get("sha") for p in saved.get("parents", [])] == parents, "Persisted archive commit differs")
        for item in chunk:
            require(reachable_from(item["sha"], head), "Archived commit is not reachable")
        if receipt is not None:
            receipt["archive_head"] = head
            receipt.setdefault("archived", []).extend({"tag": item["tag"], "sha": item["sha"]} for item in chunk)
            write_receipt(receipt_path, receipt)
    head = archive_head()
    require(head is not None and all(reachable_from(item["sha"], head) for item in items),
            "Archive does not preserve every selected publication")

def delete_archived_publication_branch(item, plan):
    verify_archive_item(item, plan)
    head = archive_head()
    require(head is not None and reachable_from(item["sha"], head), "Verified archive required")
    run("gh", "api", "--method", "DELETE", "repos/" + REPO + "/git/refs/heads/" + item["tag"])

def publication_candidates(oldest, limit, diagnostics=None):
    branches = publish_branches(api("branches?per_page=100", True))
    counts = {"publish_total": len(branches), "publish_current": 0, "publish_independent": 0,
              "publish_protected_or_open": 0, "publish_no_verified_workflow": 0, "publish_batch_remaining": 0,
              "publish_archive_candidates": 0, "publish_archive_unverified": 0}
    protected = newest_publish_names(branches)
    refs = open_branch_refs()
    parents = {}
    commits = {}
    for name, row in branches.items():
        head = row["commit"]["sha"]
        require(COMMIT.fullmatch(head), "Invalid publication branch head")
        commit = api("git/commits/" + head)
        require(commit.get("sha") == head and isinstance(commit.get("parents"), list),
                "Invalid publication commit graph")
        links = [parent["sha"] for parent in commit["parents"]]
        require(all(COMMIT.fullmatch(link) for link in links), "Invalid publication parent")
        parents[name] = links
        commits[name] = commit
    anchors = lineage_anchors(branches, parents)
    result = []
    for name in sorted(branches, key=publish_version):
        if name in protected or publish_version(name) >= version_key(oldest):
            counts["publish_current"] += 1
            continue
        if name in refs or branches[name].get("protected") is not False:
            counts["publish_protected_or_open"] += 1
            continue
        anchor = anchors[name]
        if anchor == name:
            counts["publish_independent"] += 1
        # If a lineage anchor is itself an old, unprotected reference, use
        # archive preservation for its ancestors as well; never depend on a
        # reference that could be retired in the same batch.
        if anchor == name or (anchor not in protected and anchor not in refs and
                              publish_version(anchor) < version_key(oldest) and
                              branches[anchor].get("protected") is False):
            if len(result) >= limit:
                counts["publish_batch_remaining"] += 1
                continue
            item = archive_publication_record(branches[name], commits[name], refs, protected, oldest)
            if item:
                result.append(item)
                counts["publish_archive_candidates"] += 1
            else:
                counts["publish_archive_unverified"] += 1
            continue
        if len(result) >= limit:
            counts["publish_batch_remaining"] += 1
            continue
        row = branches[name]
        runs = api("actions/runs?branch=" + name + "&head_sha=" + row["commit"]["sha"] + "&event=push&per_page=100")
        for workflow in sorted(runs.get("workflow_runs", []), key=lambda r: r["id"]):
            item = publication_record(row, branches[anchors[name]], workflow, refs, protected, oldest)
            if item and reachable_from(item["sha"], item["anchor_sha"]):
                result.append(item)
                break
        else:
            counts["publish_no_verified_workflow"] += 1
    if diagnostics is not None:
        diagnostics.update(counts)
    return result

def delete_publication_branch(item, plan):
    name = item["tag"]
    require(publish_version(name) is not None and item["name"] == BRANCH_ITEM and item["size"] == 0,
            "Invalid publication branch")
    require(item["anchor"] not in {row["tag"] for row in plan["candidates"] if row["name"] == BRANCH_ITEM},
            "Publication history anchor must be retained")
    branches = publish_branches(api("branches?per_page=100", True))
    workflow = api("actions/runs/" + str(item["publication_run"]))
    require(publication_record(branches.get(name, {}), branches.get(item["anchor"], {}), workflow,
                               open_branch_refs(), newest_publish_names(branches), plan["versions"][-1]) == item and reachable_from(item["sha"], item["anchor_sha"]),
            "Publication branch or retained history changed")
    require_branch_idle(name)
    run("gh", "api", "--method", "DELETE", "repos/" + REPO + "/git/refs/heads/" + name)

def require_branch_idle(name):
    from urllib.parse import quote
    for status in ("queued", "in_progress", "waiting", "requested", "pending"):
        runs = api("actions/runs?branch=" + quote(name, safe="") + "&status=" + status + "&per_page=1")
        require(runs.get("total_count") == 0, "Branch has active workflow")

def delete_merged_branch(item, plan):
    require(branch_name_ok(item["tag"]) and item["name"] == BRANCH_ITEM and item["size"] == 0,
            "Invalid development branch target")
    name = item["tag"]
    # Branch name comes from the restricted allowlist, not arbitrary user input.
    branch = api("branches/" + name)
    if item.get("main_ancestor") is True:
        require(ancestor_branch_record(branch, open_branch_refs()) == item, "Branch changed or no longer in main history")
    else:
        pr = api("pulls/" + str(item["pr"]))
        require(branch_record(branch, pr, open_branch_refs()) == item
                and tag_ancestor(item["merge_sha"]), "Branch changed, protected or not fully merged")
    require_branch_idle(name)
    run("gh", "api", "--method", "DELETE", "repos/" + REPO + "/git/refs/heads/" + name)

def installer_status():
    try:
        return public_download(), ""
    except (RuntimeError, OSError) as exc:
        # Do not disclose URLs, credentials or response bodies.
        reason = str(exc) if isinstance(exc, RuntimeError) else "Public installer URL: request unavailable"
        return None, reason

def select_candidates(components, releases, protected, protected_tags, signed_tags, history, blockers, download, diagnostics=None):
    # A catalog failure is still a global stop. An installer endpoint failure
    # permits ONLY independently verified branch references, never assets,
    # releases or tags, including orphan tags.
    if blockers:
        return [], protected_tags
    development = merged_branch_candidates(diagnostics)
    candidates = development + publication_candidates(history[-1][0], BRANCH_BATCH_LIMIT - len(development), diagnostics)
    if download is None:
        return candidates, protected_tags
    candidates.extend(asset_record(COMPONENTS, item) for item in components
                      if eligible(COMPONENTS, item, protected, set(protected_tags)))
    candidates.extend(orphan_tags(releases, set(protected_tags), history[-1][0], download))
    legacy, legacy_protected = legacy_candidates(releases, signed_tags, history[-1][0], download)
    for item in legacy:
        candidates.append(item)
        candidates.append({"tag": item["tag"], "name": TAG_ITEM, "size": 0, "sha": item["sha"]})
    return candidates, sorted(legacy_protected)

def plan_digest(plan):
    # Diagnostic text can vary (525, 522, timeout) without changing the
    # permitted scope. The availability flag and all candidate metadata are
    # still bound to the confirmed digest. Recovery requires a new preview
    # if the scope expands.
    ignored = {"installer_warning", "diagnostics"}
    # Bind the exact version-based policy and candidate records, including
    # mutable asset identities; any changed scope requires a fresh preview.
    stable = {key: value for key, value in plan.items() if key not in ignored}
    return sha(json.dumps(stable, sort_keys=True, separators=(",", ":")).encode())

def build_plan(directory):
    current = latest_asset()
    digest = current.get("digest")
    require(current.get("state") == "uploaded" and isinstance(digest, str)
            and re.fullmatch(r"sha256:[a-f0-9]{64}", digest)
            and type(current.get("size")) is int and 0 < current["size"] <= 1048576,
            "Invalid current catalog asset metadata")
    head = pages_head()
    history = retention_history(head, lambda ref: json.loads(pages_file(ref, "pages-assets.json")), pages_parent)
    run("gh", "release", "download", LATEST, "--repo", REPO, "--pattern", "latest.json", "--dir", str(directory))
    catalog = (directory / "latest.json").read_bytes()
    require(len(catalog) == current["size"], "Current catalog size mismatch")
    signed, signed_tags = verify_catalog(catalog, history[0][0], digest.split(":", 1)[1], directory)
    protected = {name: (digest, size) for name, digest, size in signed}
    signed_covered = {COMPONENT.fullmatch(name)[1]: (name, digest, size)
                      for name, digest, size in signed if COMPONENT.fullmatch(name)[1] in COVERED}
    require(set(signed_covered) == COVERED, "Current signed catalog coverage mismatch")
    protected_launchers = set(re.findall(r"phonehub-launcher-[a-f0-9]{16}", (directory / "manifest.json").read_text("utf-8")))
    verified_versions = []
    blockers = []
    for version, ref, doc in history:
        try:
            rows, launcher = pages_inventory(version, ref, doc, directory)
            if version == history[0][0]:
                require({k: v for k, v in rows.items() if k in COVERED} == signed_covered,
                        "Current signed catalog and Pages inventory disagree")
                signed_by_name = {COMPONENT.fullmatch(name)[1]: (name, digest, size) for name, digest, size in signed}
                require(all(rows[k] == signed_by_name.get(k) for k in PAGES_OPTIONAL & rows.keys()),
                        "Current optional Pages component differs from signed catalog")
            launcher_tag = "phonehub-launcher-" + launcher[0][:16]
            if version == history[0][0]:
                protected_launchers.add(launcher_tag)
                require(any(a["name"] == "PhoneHub.exe" and a.get("digest") == "sha256:" + launcher[0]
                            and a["size"] == launcher[1] and a["state"] == "uploaded" for a in assets(release(launcher_tag))),
                        "Current launcher missing")
            else:
                # Keep the exact prior launcher in immutable Pages history, not
                # a redundant public Release. Verify its bytes before retirement.
                previous = pages_file(ref, "public/phonehub/PhoneHub.exe")
                require((sha(previous), len(previous)) == launcher, "Historical launcher bytes mismatch")
            for name, digest, size in rows.values():
                require(name not in protected or protected[name] == (digest, size), "Conflicting component metadata")
                protected[name] = (digest, size)
            verified_versions.append(version)
        except (RuntimeError, OSError, ValueError, KeyError, TypeError) as exc:
            reason = str(exc) if isinstance(exc, RuntimeError) else "invalid or unavailable Pages inventory"
            blockers.append("Pages " + version + ": " + reason)
            print("Protected:", blockers[-1], flush=True)
    components = assets(release(COMPONENTS))
    indexed = {a["name"]: a for a in components}
    require(len(indexed) == len(components), "Duplicate component asset names")
    for name, (digest, size) in protected.items():
        item = indexed.get(name, {})
        require(item.get("digest") == "sha256:" + digest and item.get("size") == size and item.get("state") == "uploaded",
                "Protected asset unavailable: " + name)
    releases = api("releases?per_page=100", True)
    protected_tags = sorted(signed_tags | {r["tag_name"] for r in releases if BOOTSTRAP.fullmatch(r["tag_name"])})
    download, installer_warning = installer_status()
    if installer_warning:
        print("Installer resources protected:", installer_warning, flush=True)
    # Historical signed envelopes were not retained. The independent Pages
    # inventory is a complete allowlist for its five families only. Never
    # infer dependencies for tools, updater-engine or unknown assets.
    # Legacy standalone installers have a separate bounded retirement path.
    for item in components:
        match = COMPONENT.fullmatch(item["name"])
        if not match or match[1] not in COVERED:
            protected[item["name"]] = (item.get("digest"), item["size"])
    diagnostics = {}
    candidates, protected_tags = select_candidates(components, releases, protected, protected_tags,
        signed_tags, history, blockers, download, diagnostics)
    if not blockers and download is not None:
        candidates.extend(launcher_candidates(releases, protected_launchers, download,
            LEGACY_BATCH_LIMIT - sum(a["name"] == "PhoneHub.exe" for a in candidates)))
    diagnostics.update({"launcher_total": sum(bool(LAUNCHER.fullmatch(r["tag_name"])) for r in releases),
                        "launcher_candidates": sum(a["name"] == "PhoneHub.exe" and bool(LAUNCHER.fullmatch(a["tag"])) for a in candidates),
                        "component_total": len(components),
                        "component_protected": len(protected),
                        "component_candidates": sum(a["tag"] == COMPONENTS for a in candidates),
                        "bootstrap_total": sum(bool(BOOTSTRAP.fullmatch(r["tag_name"])) for r in releases),
                        "bootstrap_candidates": sum(a["name"] == "PhoneHub.exe" and bool(BOOTSTRAP.fullmatch(a["tag"])) for a in candidates)})
    now = latest_asset()
    if now["id"] != current["id"] or now["digest"] != current["digest"] or pages_head() != head:
        raise InventoryChanged("Catalog or Pages release changed during inventory")
    return {"catalog_id": current["id"], "catalog_digest": current["digest"], "versions": [x[0] for x in history],
            "pages_head": head, "pages_history": [[v, r] for v, r, _ in history],
            "public_download_digest": sha(download.encode()) if download is not None else None,
            "installer_warning": installer_warning, "diagnostics": diagnostics,
            "retention_policy": RETENTION_POLICY,
            "protected_components": sorted(indexed if blockers or download is None else protected),
            "protected_bootstraps": protected_tags, "protected_launchers": sorted(protected_launchers), "verified_versions": verified_versions,
            "signed_versions": [history[0][0]], "covered_families": sorted(COVERED), "blockers": blockers,
            "candidates": sorted(candidates, key=lambda a: (a["tag"], a["name"] == TAG_ITEM, a["name"]))}

def no_publisher():
    own = int(os.environ.get("GITHUB_RUN_ID", "0"))
    for status in ("queued", "in_progress", "waiting", "requested", "pending"):
        data = json.loads(run("gh", "api", "repos/" + REPO + "/actions/runs?status=" + status + "&per_page=100", "--paginate", "--slurp"))
        for page in data:
            for job in page["workflow_runs"]:
                require(job["id"] == own or not (job.get("head_branch") or "").startswith("phonehub-"),
                        "A client publishing/retirement workflow is active")

def check_current(plan):
    item = latest_asset()
    require(item["id"] == plan["catalog_id"] and item["digest"] == plan["catalog_digest"],
            "Current catalog changed; stop cleanup")
    require(pages_head() == plan["pages_head"], "Pages release changed; stop cleanup")
    # Branch-only plans never rely on the external installer endpoint.
    # Full-scope plans still recheck the original download before deletion.
    if plan["public_download_digest"] is not None:
        require(sha(public_download().encode()) == plan["public_download_digest"],
                "Main program download changed; stop cleanup")

def write_receipt(path, receipt):
    if not path:
        return
    target = Path(path)
    temporary = target.with_suffix(".tmp")
    temporary.write_text(json.dumps(receipt, separators=(",", ":")), encoding="utf-8")
    temporary.replace(target)

def apply_plan(plan, receipt=None, receipt_path=None):
    require(not plan.get("blockers") and plan.get("verified_versions") == plan.get("versions"),
            "Incomplete dependency verification; no deletion permitted")
    if plan.get("public_download_digest") is None:
        require(all(item["name"] == BRANCH_ITEM for item in plan["candidates"]),
                "Installer URL unavailable; only verified branch cleanup permitted")
    archive_publication_heads(plan, receipt, receipt_path)
    # The operator must pause client publishers before applying. Recheck live
    # catalog identity and publisher state before each irreversible deletion.
    for item in plan["candidates"]:
        no_publisher()
        check_current(plan)
        if item["name"] == BRANCH_ITEM:
            if item.get("archive_required") is True:
                delete_archived_publication_branch(item, plan)
            elif "publication_run" in item:
                delete_publication_branch(item, plan)
            else:
                delete_merged_branch(item, plan)
        elif LAUNCHER.fullmatch(item["tag"]):
            delete_launcher(item, plan)
        elif item["name"] == TAG_ITEM:
            delete_orphan_tag(item, plan)
        elif item["name"] == "PhoneHub.exe":
            delete_legacy_release(item, plan)
        else:
            match = COMPONENT.fullmatch(item["name"])
            require(item["tag"] == COMPONENTS and match and match[1] in COVERED,
                    "Candidate outside verified Pages families")
            current = api("releases/assets/" + str(item["id"]))
            require(asset_record(item["tag"], current) == item, "Asset changed since preview")
            run("gh", "api", "--method", "DELETE", "repos/" + REPO + "/releases/assets/" + str(item["id"]))
        if receipt is not None:
            receipt["deleted"].append({key: item[key] for key in ("tag", "name", "size")})
            write_receipt(receipt_path, receipt)
        print("Deleted", item["tag"], item["name"], flush=True)
    check_current(plan)
    # Independently confirm all targeted asset IDs are absent from the release.
    remaining = {item["id"] for item in assets(release(COMPONENTS))}
    require(not remaining.intersection(item["id"] for item in plan["candidates"] if item["tag"] == COMPONENTS),
            "Some targeted assets still exist after cleanup")
    retired = {item["release_id"] for item in plan["candidates"] if item["name"] == "PhoneHub.exe"}
    if retired:
        require(not retired.intersection(r["id"] for r in api("releases?per_page=100", True)),
                "Some retired Releases still exist")
    target_branches = {item["tag"] for item in plan["candidates"] if item["name"] == BRANCH_ITEM}
    if target_branches:
        require(not target_branches.intersection(b["name"] for b in api("branches?per_page=100", True)),
                "Some targeted branches still exist after cleanup")
    target_tags = {"refs/tags/" + item["tag"] for item in plan["candidates"] if item["name"] == TAG_ITEM}
    if target_tags:
        remaining_tags = bootstrap_refs()
        if any("refs/tags/phonehub-launcher-" in tag for tag in target_tags):
            remaining_tags += launcher_refs()
        require(not target_tags.intersection(r["ref"] for r in remaining_tags),
                "Some targeted tags still exist after cleanup")

def self_test():
    old = {"name": "runtime-" + "a"*64 + ".zip", "digest": "sha256:" + "a"*64,
           "updated_at": "2026-12-01T00:00:00Z", "state": "uploaded"}
    assert eligible(COMPONENTS, old, set(), set())
    assert not eligible(COMPONENTS, old, {old["name"]}, set())
    assert not eligible(COMPONENTS, dict(old, digest="sha256:"+"b"*64), set(), set())
    assert eligible(COMPONENTS, dict(old, updated_at="2026-12-09T00:00:00Z"), set(), set())
    assert not eligible(LATEST, old, set(), set())
    boot = dict(old, name="PhoneHub.exe")
    assert eligible("phonehub-bootstrap-0.17.2", boot, set(), set())
    assert not eligible("phonehub-bootstrap-0.17.2", boot, set(), {"phonehub-bootstrap-0.17.2"})
    assert not eligible("phonehub-launcher-example", boot, set(), set())
    launcher_tag = "phonehub-launcher-" + "a"*16
    launcher_ref = {"ref":"refs/tags/"+launcher_tag,"object":{"type":"commit","sha":"b"*40}}
    launcher_row = {"tag_name":launcher_tag,"draft":False,"id":8}
    launcher_asset = dict(boot, id=9, size=100)
    direct_launcher = "https://down.tmd.pet/phonehub/PhoneHub.exe"
    assert launcher_release_record(launcher_row,launcher_ref,set(),direct_launcher,lambda _: [launcher_asset])
    assert launcher_release_record(launcher_row,launcher_ref,{launcher_tag},direct_launcher,lambda _: [launcher_asset]) is None
    assert launcher_release_record(launcher_row,launcher_ref,set(),direct_launcher,lambda _: [dict(launcher_asset,digest="sha256:"+"b"*64)]) is None
    assert launcher_tag_record(launcher_ref,{launcher_tag},set(),direct_launcher) is None
    assert launcher_tag_record(launcher_ref,set(),set(),"https://github.com/popowk/data/releases/download/"+launcher_tag+"/PhoneHub.exe") is None
    try:
        apply_plan({"blockers": ["Historical catalog unavailable"], "candidates": [old]})
    except RuntimeError as exc:
        assert "no deletion" in str(exc)
    else:
        raise AssertionError("Blocked inventory allowed deletion")
    # A missing or duplicate family must not authorize cleanup.
    with tempfile.TemporaryDirectory() as tmp:
        try:
            inventory_rows({"schema":1,"version":"0.17.69","files":[]}, "0.17.69", None, Path(tmp))
        except RuntimeError:
            pass
        else:
            raise AssertionError("Incomplete Pages inventory accepted")
    # New inventories contain a whole updater-engine ZIP; old inventories do not.
    # Unknown paths, incorrect digest names and missing required families still fail.
    with tempfile.TemporaryDirectory() as tmp:
        files = [{"path":"phonehub/components/"+family+"-"+"a"*64+".zip","sha256":"a"*64,"size":100}
                 for family in sorted(COVERED)]
        files.append({"path":"phonehub/PhoneHub.exe","sha256":"b"*64,"size":100})
        optional = {"path":"phonehub/components/updater-engine-"+"c"*64+".zip","sha256":"c"*64,"size":100}
        for entries in (files, files+[optional]):
            rows, _ = inventory_rows({"schema":1,"version":"0.17.95","files":entries}, "0.17.95", None, Path(tmp))
            assert set(rows) == (COVERED | (PAGES_OPTIONAL if len(entries)>len(files) else set()))
        for entries in (files+[dict(optional,sha256="d"*64)], files+[dict(optional,path="phonehub/components/unknown-"+"c"*64+".zip")], files[1:]+[optional]):
            try:
                inventory_rows({"schema":1,"version":"0.17.95","files":entries}, "0.17.95", None, Path(tmp))
            except RuntimeError:
                pass
            else:
                raise AssertionError("Unsafe optional component inventory accepted")
    # Distinct versions, gaps, metadata-only commits, and future versions.
    refs = [str(i) * 40 for i in range(1, 7)]
    docs = {r: {"schema": 1, "version": v, "files": []}
            for r, v in zip(refs, ["0.18.2", "0.18.2", "0.18.0", "0.17.99", "0.17.98", "0.17.97"])}
    parents = dict(zip(refs, refs[1:] + [None]))
    selected = retention_history(refs[0], docs.__getitem__, parents.__getitem__)
    assert [v for v, _, _ in selected] == ["0.18.2", "0.18.0"]
    for changed in ({"schema": 1, "version": "0.18.2", "files": [{"changed": True}]},
                    {"schema": 1, "version": "0.18.3", "files": []}):
        bad = dict(docs, **{refs[1]: changed})
        try:
            retention_history(refs[0], bad.__getitem__, parents.__getitem__)
        except RuntimeError:
            pass
        else:
            raise AssertionError("Unsafe historical change accepted")
    try:
        retention_history(refs[0], docs.__getitem__, lambda _: None)
    except RuntimeError:
        pass
    else:
        raise AssertionError("Truncated history accepted")
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "result.json"
        sample = {"digest": "a" * 64, "deleted": [], "complete": False}
        write_receipt(target, sample)
        assert json.loads(target.read_text()) == sample
        sample["deleted"].append({"tag": COMPONENTS, "name": old["name"], "size": 100})
        write_receipt(target, sample)
        assert json.loads(target.read_text()) == sample and not target.with_suffix(".tmp").exists()
    # Exercise the actual apply loop with a fake transport, never a live DELETE.
    from unittest.mock import patch
    first = dict(old, id=1, size=100)
    second = dict(old, id=2, size=200, name="runtime-" + "b"*64 + ".zip", digest="sha256:"+"b"*64)
    candidates = [asset_record(COMPONENTS, item) for item in (first, second)]
    plan = {"blockers": [], "verified_versions": ["a"], "versions": ["a"], "candidates": candidates,
            "public_download_digest": "a"*64}
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "result.json"
        for interrupted in (True, False):
            receipt = {"digest": "a"*64, "deleted": [], "complete": False}
            def fake_delete(*args):
                if interrupted and args[-1].endswith("/2"):
                    raise RuntimeError("simulated interruption")
            with patch(__name__ + ".no_publisher"), patch(__name__ + ".check_current"), \
                 patch(__name__ + ".api", side_effect=[first, second]), \
                 patch(__name__ + ".run", side_effect=fake_delete), \
                 patch(__name__ + ".release"), patch(__name__ + ".assets", return_value=[]):
                try:
                    apply_plan(plan, receipt, target)
                except RuntimeError as exc:
                    assert interrupted and str(exc) == "simulated interruption"
                else:
                    assert not interrupted
            assert json.loads(target.read_text()) == receipt
            assert len(receipt["deleted"]) == (1 if interrupted else 2)
    sample_ref = {"ref": "refs/tags/phonehub-bootstrap-0.16.4", "object": {"type": "commit", "sha": "a"*40}}
    tag = orphan_tag_record(sample_ref, set(), set(), "0.17.67", "")
    assert tag and tag["size"] == 0
    assert orphan_tag_record(sample_ref, {tag["tag"]}, set(), "0.17.67", "") is None
    assert orphan_tag_record(sample_ref, set(), {tag["tag"]}, "0.17.67", "") is None
    assert orphan_tag_record(sample_ref, set(), set(), "0.16.4", "") is None
    assert orphan_tag_record(sample_ref, set(), set(), "0.17.67", "https://example.com/" + tag["tag"]) is None
    assert orphan_tag_record(dict(sample_ref, object={"type": "tag", "sha": "a"*40}), set(), set(), "0.17.67", "") is None
    # No network calls in legacy candidate tests.
    old_release = {"tag_name": "phonehub-bootstrap-0.16.4", "id": 7, "draft": False, "prerelease": True}
    installer = dict(old, name="PhoneHub.exe", id=12, size=500)
    direct = "https://down.tmd.pet/phonehub/PhoneHub.exe"
    record = legacy_release_record(old_release, sample_ref, set(), "0.17.67", direct, lambda _: [installer])
    assert record and record["release_id"] == 7
    assert legacy_release_record(old_release, sample_ref, set(), "0.17.67", "https://mirror.example/installer", lambda _: [installer]) is None
    assert legacy_release_record(old_release, sample_ref, {old_release["tag_name"]}, "0.17.67", direct, lambda _: [installer]) is None
    assert legacy_release_record(dict(old_release, draft=True), sample_ref, set(), "0.17.67", direct, lambda _: [installer]) is None
    assert legacy_release_record(old_release, sample_ref, set(), "0.17.67", direct, lambda _: [installer, installer]) is None
    assert legacy_release_record(old_release, sample_ref, set(), "0.16.4", direct, lambda _: [installer]) is None
    sample_branch = {"name":"feature/old", "commit":{"sha":"a"*40}, "protected":False}
    sample_pr = {"number":1,"merged_at":"2026-12-01T00:00:00Z","merge_commit_sha":"b"*40,
                 "head":{"ref":"feature/old","sha":"a"*40,"repo":{"full_name":REPO}},
                 "base":{"ref":"main","repo":{"full_name":REPO}}}
    assert branch_record(sample_branch,sample_pr,set())["name"] == BRANCH_ITEM
    assert branch_name_ok("feat/merged-change") and branch_name_ok("ui/compact-layout")
    assert branch_name_ok("phonehub-compatible-xhs-packages-0567") and branch_name_ok("phonehub-v0.5.53-guest-announcements")
    with patch(__name__ + ".tag_ancestor", return_value=True):
        assert ancestor_branch_record(sample_branch,set())["main_ancestor"] is True
        assert ancestor_branch_record(sample_branch,{"feature/old"}) is None
        assert ancestor_branch_record(dict(sample_branch,protected=True),set()) is None
    with patch(__name__ + ".tag_ancestor", return_value=False):
        assert ancestor_branch_record(sample_branch,set()) is None
    assert RETAIN_COUNT == LEGACY_KEEP == 2 and LEGACY_BATCH_LIMIT == 50 and BRANCH_BATCH_LIMIT == 100
    assert branch_record(sample_branch,sample_pr,{"feature/old"}) is None
    assert branch_record(dict(sample_branch,protected=True),sample_pr,set()) is None
    assert branch_record(dict(sample_branch,commit={"sha":"c"*40}),sample_pr,set()) is None
    assert branch_record(sample_branch,dict(sample_pr,merged_at=None),set()) is None
    assert branch_record(sample_branch,dict(sample_pr,merge_commit_sha=None),set()) is None
    for name in ("main","stable","phonehub-publish-0.17.32","feature/../main"):
        assert not branch_name_ok(name)
    # Test publication lineage without touching GitHub.
    versions = ["0.17.50", "0.17.51", "0.17.52", "0.17.53"]
    publish = {PUBLISH_PREFIX+v: {"name":PUBLISH_PREFIX+v, "commit":{"sha":str(i+1)*40}, "protected":False}
               for i,v in enumerate(versions)}
    first, second, terminal, independent = publish
    assert newest_publish_names(publish) == {terminal, independent}
    anchors = lineage_anchors(publish, {first:[],second:["1"*40],terminal:["2"*40],independent:[]})
    assert anchors[first] == anchors[second] == anchors[terminal] == terminal
    assert anchors[independent] == independent
    workflow = {"id":1,"name":"PhoneHub V0.17.50 release staging","head_branch":first,"head_sha":"1"*40,
                "event":"push","status":"completed","conclusion":"success","updated_at":"2026-12-01T00:00:00Z"}
    record = publication_record(publish[first],publish[terminal],workflow,set(),set(),"0.17.67")
    assert record and record["anchor"] == terminal
    assert publication_record(publish[first],publish[terminal],workflow,set(),{first},"0.17.67") is None
    assert publication_record(publish[first],publish[terminal],workflow,{first},set(),"0.17.67") is None
    assert publication_record(publish[first],publish[terminal],workflow,set(),set(),"0.17.50") is None
    assert publication_record(publish[first],publish[first],workflow,set(),set(),"0.17.67") is None
    assert publication_record(publish[first],publish[terminal],dict(workflow,conclusion="failure"),set(),set(),"0.17.67") is None
    assert publication_record(publish[first],publish[terminal],dict(workflow,head_sha="9"*40),set(),set(),"0.17.67") is None
    # Reproduce HTTP 525 without live network I/O. Branch-only scope may
    # not call any asset/tag/legacy selection or delete path.
    with patch(__name__ + ".public_download", side_effect=RuntimeError("Public installer URL: curl exit 22, HTTP 525")):
        download, warning = installer_status()
    assert download is None and "525" in warning
    dev = branch_record(sample_branch,sample_pr,set())
    with patch(__name__ + ".merged_branch_candidates", return_value=[dev]) as merged, \
         patch(__name__ + ".publication_candidates", return_value=[record]), \
         patch(__name__ + ".orphan_tags", side_effect=AssertionError("tags must remain protected")), \
         patch(__name__ + ".legacy_candidates", side_effect=AssertionError("legacy releases must remain protected")), \
         patch(__name__ + ".eligible", side_effect=AssertionError("assets must remain protected")):
        rows, tags = select_candidates([first], [], {}, ["keep"], set(), [("0.17.67",None,None)], [], download)
        assert rows == [dev, record] and tags == ["keep"]
        merged.reset_mock()
        assert select_candidates([first], [], {}, ["keep"], set(), [], ["Missing catalog"], download)[0] == []
        merged.assert_not_called()
    partial = {"blockers": [], "verified_versions":["a"], "versions":["a"], "public_download_digest":None,
               "candidates":[dev], "installer_warning":warning, "catalog_id":1, "catalog_digest":"a", "pages_head":"b"}
    assert plan_digest(partial) == plan_digest(dict(partial, installer_warning="Public installer URL: HTTP 522"))
    assert plan_digest(partial) != plan_digest(dict(partial, public_download_digest="a"*64))
    assert plan_digest(partial) == plan_digest(dict(partial, diagnostics={"publish_total": 28}))
    versioned = dict(partial, retention_policy=RETENTION_POLICY)
    assert plan_digest(versioned) != plan_digest(dict(versioned, candidates=[]))
    assert plan_digest(versioned) != plan_digest(dict(versioned, retention_policy="different-policy"))
    assert plan_digest(versioned) != plan_digest(partial)
    with patch(__name__ + ".latest_asset", return_value={"id":1,"digest":"a"}), \
         patch(__name__ + ".pages_head", return_value="b"), \
         patch(__name__ + ".public_download", side_effect=AssertionError("branch-only execution must not query installer")):
        check_current(partial)
    with patch(__name__ + ".no_publisher", side_effect=AssertionError("must reject mixed scope before deleting")):
        try:
            apply_plan(dict(partial, candidates=[dev, candidates[0]]))
        except RuntimeError as exc:
            assert "only verified branch cleanup" in str(exc)
        else:
            raise AssertionError("mixed scope was allowed")
    with patch(__name__ + ".no_publisher"), patch(__name__ + ".check_current"), \
         patch(__name__ + ".delete_merged_branch") as delete, \
         patch(__name__ + ".assets", return_value=[]), patch(__name__ + ".release"), \
         patch(__name__ + ".api", return_value=[]):
        apply_plan(partial)
        delete.assert_called_once_with(dev, partial)
    # Archive path preserves exact old heads, and must fail closed on any
    # unverified history before the cleanup loop proceeds.
    old_commit = {"sha": "1"*40, "committer": {"date": "2026-12-01T00:00:00Z"}}
    archived = archive_publication_record(publish[first], old_commit, set(), set(), "0.17.67")
    assert archived and archived["archive_required"] is True
    assert archive_publication_record(publish[first], old_commit, {first}, set(), "0.17.67") is None
    assert archive_publication_record(publish[first], old_commit, set(), {first}, "0.17.67") is None
    assert archive_publication_record(publish[first], old_commit, set(), set(), "0.17.50") is None
    assert archive_publication_record(publish[first], dict(old_commit, sha="9"*40), set(), set(), "0.17.67") is None
    assert archive_publication_record(publish[first], dict(old_commit, committer={"date":"2026-12-09T00:00:00Z"}), set(), set(), "0.17.67") == archived
    arch_plan = dict(partial, candidates=[archived], versions=["0.17.67"], verified_versions=["0.17.67"], retention_policy=RETENTION_POLICY)
    with patch(__name__ + ".no_publisher"), patch(__name__ + ".check_current"), \
         patch(__name__ + ".verify_archive_item"), \
         patch(__name__ + ".archive_head", side_effect=[None, None, "f"*40, "f"*40]), \
         patch(__name__ + ".api", side_effect=[list(publish.values()), {"tree":{"sha":"e"*40}},
             {"sha":"f"*40,"tree":{"sha":"e"*40},"parents":[{"sha":"4"*40},{"sha":"1"*40}],
              "message":"Archive PhoneHub publication refs (history only)\n\n"+first+" "+"1"*40}]), \
         patch(__name__ + ".git_write", side_effect=[{"sha":"f"*40,"tree":{"sha":"e"*40},"parents":[{"sha":"4"*40},{"sha":"1"*40}]}, {}]) as write, \
         patch(__name__ + ".reachable_from", return_value=True), \
         patch(__name__ + ".run", side_effect=AssertionError("archive phase must not remove source refs")):
        receipt = {"deleted": [], "complete": False}
        archive_publication_heads(arch_plan, receipt)
        assert receipt["archive_head"] == "f"*40
        assert receipt["archived"] == [{"tag":first,"sha":"1"*40}]
        assert not receipt["deleted"] and not receipt["complete"]
        assert write.call_count == 2
        assert write.call_args_list[0].args[2]["parents"] == ["4"*40,"1"*40]
        assert write.call_args_list[1].args[2] == {"ref":"refs/heads/"+ARCHIVE_BRANCH,"sha":"f"*40}
    with patch(__name__ + ".archive_publication_heads", side_effect=RuntimeError("archive not verified")), \
         patch(__name__ + ".delete_archived_publication_branch", side_effect=AssertionError("must not remove unarchived refs")):
        try:
            apply_plan(arch_plan)
        except RuntimeError as exc:
            assert str(exc) == "archive not verified"
        else:
            raise AssertionError("archive failure did not stop cleanup")
    with patch(__name__ + ".verify_archive_item"), patch(__name__ + ".archive_head", return_value="f"*40), \
         patch(__name__ + ".reachable_from", return_value=False), \
         patch(__name__ + ".run", side_effect=AssertionError("must not remove unreachable history")):
        try:
            delete_archived_publication_branch(archived, arch_plan)
        except RuntimeError as exc:
            assert "archive required" in str(exc).lower()
        else:
            raise AssertionError("unreachable history accepted")
    # Preview may retry only a known inventory race; apply and other
    # validation failures must stop without retrying.
    sample_plan = {"versions": ["0.17.86", "0.17.85"]}
    with patch(__name__ + ".build_plan", side_effect=[InventoryChanged("changed"), sample_plan]) as build, \
         patch("time.sleep") as sleep:
        assert build_stable_plan(preview=True) == sample_plan
        assert build.call_count == 2 and sleep.call_count == 1
        assert build.call_args_list[0].args[0] != build.call_args_list[1].args[0]
    for preview, error, expected_calls in [(False, InventoryChanged("changed"), 1),
                                            (True, InventoryChanged("changed"), 3),
                                            (True, RuntimeError("signature invalid"), 1)]:
        with patch(__name__ + ".build_plan", side_effect=error) as build, patch("time.sleep") as sleep:
            try:
                build_stable_plan(preview=preview)
            except RuntimeError as exc:
                assert exc is error
            else:
                raise AssertionError("Unsafe inventory accepted")
            assert build.call_count == expected_calls and sleep.call_count == expected_calls - 1
    print("PASS: retention, verified archival, branch lineage, receipts, preview race retries and HTTP 525 branch-only scope guards")

def build_stable_plan(*, preview):
    # Retry only an explicitly detected publication race during read-only
    # preview. A fresh directory prevents mixing files from two inventories.
    attempts = 3 if preview else 1
    for attempt in range(attempts):
        try:
            with tempfile.TemporaryDirectory() as tmp:
                return build_plan(Path(tmp))
        except InventoryChanged:
            if attempt + 1 == attempts:
                raise
            print("Publication changed during preview; rebuilding inventory (" +
                  str(attempt + 2) + "/" + str(attempts) + ")", flush=True)
            time.sleep(3 * (attempt + 1))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", metavar="PLAN_SHA256")
    mode.add_argument("--auto", action="store_true", help="Scan and execute one verified cleanup batch")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    require(os.environ.get("GH_REPO") == REPO, "Wrong repository")
    plan = build_stable_plan(preview=args.apply is None)
    digest = plan_digest(plan)
    summary = ["## PhoneHub historical asset cleanup", "", "Retained catalog versions: " + ", ".join(plan["versions"]),
               "", "Plan SHA256: " + digest, "", "Candidates: " + str(len(plan["candidates"])),
               "Bytes: " + str(sum(a["size"] for a in plan["candidates"])), ""]
    summary.append("Signed current catalog: " + ", ".join(plan["signed_versions"]))
    summary.append("Verified Pages inventories: " + ", ".join(plan["verified_versions"]))
    summary.extend("- Retained " + version + " at " + ref for version, ref in plan["pages_history"])
    summary.append("Covered component families: " + ", ".join(plan["covered_families"]))
    summary.append("Retention: verified version and dependency references; no minimum age")
    summary.append("Unknown component families, current launcher references and newest legacy installers remain protected.")
    summary.extend("- " + key + ": " + str(value) for key, value in sorted(plan["diagnostics"].items()))
    summary.append("Legacy Releases to retire: " + str(sum(a["name"] == "PhoneHub.exe" for a in plan["candidates"])))
    summary.append("Orphan tags: " + str(sum(a["name"] == TAG_ITEM for a in plan["candidates"])))
    summary.append("Merged development branches: " + str(sum(a["name"] == BRANCH_ITEM and "publication_run" not in a and not a.get("archive_required") for a in plan["candidates"])))
    summary.append("Publication branches to archive first: " + str(sum(bool(a.get("archive_required")) for a in plan["candidates"])))
    summary.append("Retired publication branches: " + str(sum("publication_run" in a for a in plan["candidates"])))
    if plan["installer_warning"]:
        summary.append("Installer endpoint unavailable; all assets, Releases and tags retained. Only verified branches may be removed.")
        summary.append(plan["installer_warning"])
    if plan["blockers"]:
        summary.append("Cleanup blocked; all possible dependencies retained.")
        summary.extend("- " + reason for reason in plan["blockers"])
    summary.extend("- " + a["tag"] + "/" + a["name"] + " (" + str(a["size"]) + " bytes)" for a in plan["candidates"])
    report = "\n".join(summary) + "\n"
    print(report)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
            out.write(report)
    if args.apply is None:
        # Auto mode publishes the exact plan used by its execution receipt.
        output = os.environ.get("PHONEHUB_PREVIEW_JSON")
        if args.auto:
            require(bool(output) and bool(os.environ.get("PHONEHUB_APPLY_JSON")), "Auto cleanup requires report and receipt paths")
        if output:
            write_receipt(output, {"digest": digest, "versions": plan["versions"],
                "verified_versions": plan["verified_versions"], "signed_versions": plan["signed_versions"],
                "covered_families": plan["covered_families"], "blockers": plan["blockers"],
                "installer_warning": plan["installer_warning"], "diagnostics": plan["diagnostics"],
                "protected_launchers": plan["protected_launchers"],
                "candidates": [{"tag": a["tag"], "name": a["name"], "size": a["size"],
                    **({"archive_required": True, "archive_sha": a["sha"]} if a.get("archive_required") else {})} for a in plan["candidates"]]})
    if args.apply is not None or args.auto:
        receipt_path = os.environ.get("PHONEHUB_APPLY_JSON")
        expected = digest if args.auto else args.apply
        receipt = {"digest": expected, "deleted": [], "complete": False}
        require(HASH.fullmatch(expected), "Invalid preview digest")
        write_receipt(receipt_path, receipt)
        require(expected == digest, "Preview digest changed or absent; no deletion")
        if args.auto:
            no_publisher()
            check_current(plan)
        apply_plan(plan, receipt, receipt_path)
        receipt["complete"] = True
        write_receipt(receipt_path, receipt)
    else:
        print("Dry run only: nothing deleted.")

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Avoid exposing staging URLs in exceptions and workflow logs.
        print("Cleanup stopped:", type(exc).__name__, str(exc) if isinstance(exc, RuntimeError) else "invalid or unavailable release data")
        raise SystemExit(1)
