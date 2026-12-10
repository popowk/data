#!/usr/bin/env python3
"""Fail-closed cleanup using the signed current catalog and pinned Pages inventories."""
import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

REPO = "popowk/data"
LATEST = "phonehub-latest"
COMPONENTS = "phonehub-components"
PUBLIC_KEY = "Su3zkY8m4VJjPs2sSwVSCvSU6WOzyHbLnVW4Y3Bk8bk="
# Historical Pages inventories are immutable Git commits, not signed update
# envelopes. Only the five component families covered by ALL inventories may
# be considered; retain all other families and every legacy installer.
PAGES_REPO = "popowk/phonehub-downloads"
PAGES_HISTORY = [
    ("0.17.69", "45f140758af36c0278be49f4c80b3d673816c7d8"),
    ("0.17.68", "e96a3aba29b7350616185b0d0875231f3e8035c8"),
    ("0.17.67", "66edb3a54557e86612c51e181d6b7137893514fa"),
    ("0.17.66", "dcb565708c42fba85b5b6b63ca67d8b6f055540f"),
]
CURRENT_CATALOG_SHA = "7a1d0e673d2d1e3bfc4d790cd66662d3cedb332d7b8c8a281b83428bba5477ea"
COVERED = frozenset(("runtime", "workbench", "libraries", "assets", "agent"))
HASH = re.compile(r"[a-f0-9]{64}")
COMPONENT = re.compile(r"(runtime|workbench|libraries|assets|agent|updater-engine|tools)-([a-f0-9]{64})\.zip")
BOOTSTRAP = re.compile(r"phonehub-bootstrap-(\d+)\.(\d+)\.(\d+)")
LAUNCHER = "phonehub-launcher-4cd449a4423c9a20"
LAUNCHER_SHA = "4cd449a4423c9a20f38cd38e63d92499ed4e9d31c9b88d400215488fb8c19f25"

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
    require(sha(data) == expected, "Catalog digest differs for " + version)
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
    return doc["commit"]["sha"]

def pages_file(ref, path):
    source = json.loads(run("gh", "api", "repos/" + PAGES_REPO + "/contents/" + path + "?ref=" + ref))
    require(source.get("encoding") == "base64" and source.get("type") == "file", "Invalid Pages inventory source")
    raw = base64.b64decode(source["content"])
    require(len(raw) == source["size"] and len(raw) <= 1048576, "Invalid Pages inventory length")
    return raw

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
        match = re.fullmatch(r"phonehub/components/(runtime|workbench|libraries|assets|agent)-([a-f0-9]{64})\.zip", path)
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
    require(set(rows) == COVERED and launcher is not None, "Incomplete Pages dependency inventory")
    return rows, launcher

def pages_inventory(version, ref, directory):
    doc = json.loads(pages_file(ref, "pages-assets.json"))
    return inventory_rows(doc, version, lambda path: pages_file(ref, path), directory)

def timestamp(value):
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))

def asset_record(tag, item):
    return {"tag": tag, "id": item["id"], "name": item["name"],
            "size": item["size"], "digest": item["digest"], "updated_at": item["updated_at"]}

def eligible(tag, item, protected_names, protected_tags, cutoff):
    if item.get("state") != "uploaded" or timestamp(item["updated_at"]) >= cutoff:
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

def build_plan(directory):
    current = latest_asset()
    require(current["digest"] == "sha256:" + CURRENT_CATALOG_SHA,
            "Current catalog changed; update the retention window before cleanup")
    require(pages_head() == PAGES_HISTORY[0][1], "Pages release changed; update retention window")
    run("gh", "release", "download", LATEST, "--repo", REPO, "--pattern", "latest.json", "--dir", str(directory))
    signed, _ = verify_catalog((directory / "latest.json").read_bytes(), PAGES_HISTORY[0][0], CURRENT_CATALOG_SHA, directory)
    protected = {name: (digest, size) for name, digest, size in signed}
    signed_covered = {COMPONENT.fullmatch(name)[1]: (name, digest, size)
                      for name, digest, size in signed if COMPONENT.fullmatch(name)[1] in COVERED}
    require(set(signed_covered) == COVERED, "Current signed catalog coverage mismatch")
    verified_versions = []
    blockers = []
    for version, ref in PAGES_HISTORY:
        try:
            rows, launcher = pages_inventory(version, ref, directory)
            if version == PAGES_HISTORY[0][0]:
                require(rows == signed_covered and launcher == (LAUNCHER_SHA, 111104),
                        "Current signed catalog and Pages inventory disagree")
            launcher_tag = "phonehub-launcher-" + launcher[0][:16]
            require(any(a["name"] == "PhoneHub.exe" and a.get("digest") == "sha256:" + launcher[0]
                        and a["size"] == launcher[1] and a["state"] == "uploaded" for a in assets(release(launcher_tag))),
                    "Retained launcher missing")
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
    protected_tags = sorted(r["tag_name"] for r in releases if BOOTSTRAP.fullmatch(r["tag_name"]))
    download = ""
    try:
        download = public_download()
    except RuntimeError as exc:
        blockers.append(str(exc))
    # Historical signed envelopes were not retained. The independent Pages
    # inventory is a complete allowlist for its five families only. Never
    # infer dependencies for tools, updater-engine, unknown assets or installers.
    for item in components:
        match = COMPONENT.fullmatch(item["name"])
        if not match or match[1] not in COVERED:
            protected[item["name"]] = (item.get("digest"), item["size"])
    cutoff = timestamp(current["updated_at"]) - dt.timedelta(hours=24)
    candidates = [] if blockers else [
        asset_record(COMPONENTS, item) for item in components
        if eligible(COMPONENTS, item, protected, set(protected_tags), cutoff)
    ]
    require(latest_asset()["digest"] == current["digest"] and pages_head() == PAGES_HISTORY[0][1],
            "Catalog or Pages release changed during inventory")
    return {"catalog_id": current["id"], "catalog_digest": current["digest"], "versions": [x[0] for x in PAGES_HISTORY],
            "pages_head": PAGES_HISTORY[0][1], "public_download_digest": sha(download.encode()),
            "protected_components": sorted(indexed if blockers else protected),
            "protected_bootstraps": protected_tags, "verified_versions": verified_versions,
            "signed_versions": [PAGES_HISTORY[0][0]], "covered_families": sorted(COVERED), "blockers": blockers,
            "candidates": sorted(candidates, key=lambda a: (a["tag"], a["name"], a["id"]))}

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
    require(sha(public_download().encode()) == plan["public_download_digest"],
            "Main program download changed; stop cleanup")

def apply_plan(plan):
    require(not plan.get("blockers") and plan.get("verified_versions") == plan.get("versions"),
            "Incomplete dependency verification; no deletion permitted")
    # The operator must pause client publishers before applying. Recheck live
    # catalog identity and publisher state before each irreversible deletion.
    for item in plan["candidates"]:
        match = COMPONENT.fullmatch(item["name"])
        require(item["tag"] == COMPONENTS and match and match[1] in COVERED,
                "Candidate outside verified Pages families")
        no_publisher()
        check_current(plan)
        current = api("releases/assets/" + str(item["id"]))
        require(asset_record(item["tag"], current) == item, "Asset changed since preview")
        run("gh", "api", "--method", "DELETE", "repos/" + REPO + "/releases/assets/" + str(item["id"]))
        print("Deleted", item["tag"], item["name"], flush=True)
    check_current(plan)

def self_test():
    old = {"name": "runtime-" + "a"*64 + ".zip", "digest": "sha256:" + "a"*64,
           "updated_at": "2026-12-01T00:00:00Z", "state": "uploaded"}
    cutoff = timestamp("2026-12-08T00:00:00Z")
    assert eligible(COMPONENTS, old, set(), set(), cutoff)
    assert not eligible(COMPONENTS, old, {old["name"]}, set(), cutoff)
    assert not eligible(COMPONENTS, dict(old, digest="sha256:"+"b"*64), set(), set(), cutoff)
    assert not eligible(COMPONENTS, dict(old, updated_at="2026-12-09T00:00:00Z"), set(), set(), cutoff)
    assert not eligible(LATEST, old, set(), set(), cutoff)
    boot = dict(old, name="PhoneHub.exe")
    assert eligible("phonehub-bootstrap-0.17.2", boot, set(), set(), cutoff)
    assert not eligible("phonehub-bootstrap-0.17.2", boot, set(), {"phonehub-bootstrap-0.17.2"}, cutoff)
    assert not eligible(LAUNCHER, boot, set(), set(), cutoff)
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
    print("PASS: protected names, bootstrap tags, digest, age, unknown-release and incomplete-catalog guards")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--apply", metavar="PLAN_SHA256")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    require(os.environ.get("GH_REPO") == REPO, "Wrong repository")
    with tempfile.TemporaryDirectory() as tmp:
        plan = build_plan(Path(tmp))
    digest = sha(json.dumps(plan, sort_keys=True, separators=(",", ":")).encode())
    summary = ["## PhoneHub historical asset cleanup", "", "Retained catalog versions: " + ", ".join(plan["versions"]),
               "", "Plan SHA256: " + digest, "", "Candidates: " + str(len(plan["candidates"])),
               "Bytes: " + str(sum(a["size"] for a in plan["candidates"])), ""]
    summary.append("Signed current catalog: " + ", ".join(plan["signed_versions"]))
    summary.append("Pinned Pages inventories: " + ", ".join(plan["verified_versions"]))
    summary.append("Covered component families: " + ", ".join(plan["covered_families"]))
    summary.append("Other families and all legacy installers remain protected.")
    if plan["blockers"]:
        summary.append("Cleanup blocked; all possible dependencies retained.")
        summary.extend("- " + reason for reason in plan["blockers"])
    summary.extend("- " + a["tag"] + "/" + a["name"] + " (" + str(a["size"]) + " bytes)" for a in plan["candidates"])
    report = "\n".join(summary) + "\n"
    print(report)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
            out.write(report)
    if args.apply is not None:
        require(HASH.fullmatch(args.apply) and args.apply == digest, "Preview digest changed or absent; no deletion")
        apply_plan(plan)
    else:
        # Report contains public filenames and metadata only, never tokens or staging URLs.
        output = os.environ.get("PHONEHUB_PREVIEW_JSON")
        if output:
            Path(output).write_text(json.dumps({"digest": digest, "versions": plan["versions"],
                "verified_versions": plan["verified_versions"], "signed_versions": plan["signed_versions"],
                "covered_families": plan["covered_families"], "blockers": plan["blockers"],
                "candidates": [{"tag": a["tag"], "name": a["name"], "size": a["size"]} for a in plan["candidates"]]},
                separators=(",", ":")), encoding="utf-8")
        print("Dry run only: nothing deleted.")

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Avoid exposing staging URLs in exceptions and workflow logs.
        print("Cleanup stopped:", type(exc).__name__, str(exc) if isinstance(exc, RuntimeError) else "invalid or unavailable release data")
        raise SystemExit(1)
