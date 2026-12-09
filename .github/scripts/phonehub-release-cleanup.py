#!/usr/bin/env python3
"""One-time, fail-closed cleanup for the 0.17.65–0.17.68 public catalog window."""
import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import tempfile
import zipfile
from pathlib import Path

REPO = "popowk/data"
LATEST = "phonehub-latest"
COMPONENTS = "phonehub-components"
PUBLIC_KEY = "Su3zkY8m4VJjPs2sSwVSCvSU6WOzyHbLnVW4Y3Bk8bk="
CATALOGS = [
    ("0.17.68", "71852db626a978944dc25c8804bbccbfae0c2aba", "phonehub-release-01768.yml", "d3881b495977ac748a6c4835a93fdef117dc453086cbd0b251bf388b7054d285"),
    ("0.17.67", "189cbae84d6401f8446d56a1bbe1c878f22f61cd", "phonehub-release-01767.yml", "9d240a14f014e86d23d952e19d17e7fcae5ff5d10843a31e36940583a051e272"),
    ("0.17.66", "0842320524ccc2b7a3c932e0ce24bd3614e84df7", "phonehub-release-01766.yml", "669ad13a148f07075e9f681fe021ca3d7b3271d591989cc56d496260112941c6"),
    ("0.17.65", "00ad631abd9f045b6c2c352bbe248023cbab7854", "phonehub-01765.yml", "c7fca45a810689f709048c855af84f1e759d52c5e864fdba9e6bfd465a5d76a2"),
]
HASH = re.compile(r"[a-f0-9]{64}")
COMPONENT = re.compile(r"(runtime|workbench|libraries|assets|agent|updater-engine|tools)-([a-f0-9]{64})\.zip")
BOOTSTRAP = re.compile(r"phonehub-bootstrap-(\d+)\.(\d+)\.(\d+)")
LAUNCHER = "phonehub-launcher-65bb70d712ae040a"
LAUNCHER_SHA = "65bb70d712ae040a6430efce9f8eab1514df6fa6b6eaf98b0c655f1e30fbb01a"

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def run(*args):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    require(result.returncode == 0, "Command failed: " + args[0])
    return result.stdout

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

def recover_catalog(entry, directory):
    version, ref, workflow, expected = entry
    source = api("contents/.github/workflows/" + workflow + "?ref=" + ref)
    workflow_text = base64.b64decode(source["content"]).decode("utf-8")
    urls = set(re.findall(r"https://data\.tmd\.pet/phonehub-release-stage-[a-f0-9]{32}/public\.zip", workflow_text))
    checks = set(re.findall(r"echo '([a-f0-9]{64})  '", workflow_text))
    require(len(urls) == len(checks) == 1 and "expected=" + expected in workflow_text,
            "Cannot identify pinned release archive for " + version)
    archive = directory / "public.zip"
    # Read the immutable source metadata only; never execute historical workflow text.
    # No URLs or response bodies are printed in logs.
    run("curl", "--fail", "--silent", "--show-error", "--proto", "=https",
        "--max-time", "180", "--max-filesize", "314572800", "--output", str(archive), next(iter(urls)))
    with archive.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    require(digest == next(iter(checks)), "Historical archive digest mismatch")
    with zipfile.ZipFile(archive) as z:
        item = z.getinfo("latest.json")
        require(item.file_size <= 1048576, "Oversized catalog")
        data = z.read(item)
    archive.unlink()
    return data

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
    raw = run("curl", "--fail", "--silent", "--show-error", "--proto", "=https",
              "--max-time", "30", "--max-filesize", "1048576", "-H", "Cache-Control: no-cache",
              "https://data.tmd.pet/license/api/phonehub.php?action=main_program_download")
    data = json.loads(raw)
    url = data.get("download_url")
    require(data.get("ok") is True and isinstance(url, str) and url.startswith("https://"),
            "Cannot verify configured main-program download")
    return url

def build_plan(directory):
    current = latest_asset()
    expected = CATALOGS[0][3]
    require(current["digest"] == "sha256:" + expected,
            "Current catalog changed; update the pinned retention window before cleanup")
    run("gh", "release", "download", LATEST, "--repo", REPO, "--pattern", "latest.json", "--dir", str(directory))
    protected = {}
    protected_tags = set()
    for entry in CATALOGS:
        version = entry[0]
        data = (directory / "latest.json").read_bytes() if entry == CATALOGS[0] else recover_catalog(entry, directory)
        rows, tags = verify_catalog(data, version, entry[3], directory)
        protected_tags.update(tags)
        for name, digest, size in rows:
            require(name not in protected or protected[name] == (digest, size), "Conflicting component metadata")
            protected[name] = (digest, size)
    components = assets(release(COMPONENTS))
    indexed = {a["name"]: a for a in components}
    require(len(indexed) == len(components), "Duplicate component asset names")
    for name, (digest, size) in protected.items():
        item = indexed.get(name, {})
        require(item.get("digest") == "sha256:" + digest and item.get("size") == size and item.get("state") == "uploaded",
                "Protected asset unavailable: " + name)
    launch = assets(release(LAUNCHER))
    require(any(a["name"] == "PhoneHub.exe" and a.get("digest") == "sha256:" + LAUNCHER_SHA and
                a["size"] == 111104 and a["state"] == "uploaded" for a in launch), "Current launcher unavailable")
    releases = api("releases?per_page=100", True)
    bootstraps = [r for r in releases if BOOTSTRAP.fullmatch(r["tag_name"]) and r["prerelease"] and not r["draft"]]
    bootstraps.sort(key=lambda r: tuple(map(int, BOOTSTRAP.fullmatch(r["tag_name"]).groups())), reverse=True)
    # Keep the newest three legacy bootstrap installers in addition to all launchers
    # and every installer explicitly mentioned by the signed retention catalogs.
    protected_tags.update(r["tag_name"] for r in bootstraps[:3])
    download = public_download()
    direct = re.fullmatch(r"https://github\.com/popowk/data/releases/download/(phonehub-(?:bootstrap|launcher)-[a-z0-9.]+)/PhoneHub\.exe", download)
    if direct:
        protected_tags.add(direct[1])
    else:
        # A mirror or other indirection may reference any historical installer.
        protected_tags.update(r["tag_name"] for r in bootstraps)
    cutoff = timestamp(current["updated_at"]) - dt.timedelta(hours=24)
    candidates = [asset_record(COMPONENTS, a) for a in components if eligible(COMPONENTS, a, protected, protected_tags, cutoff)]
    for r in bootstraps:
        tag = r["tag_name"]
        if tag not in protected_tags:
            candidates.extend(asset_record(tag, a) for a in assets(r) if eligible(tag, a, protected, protected_tags, cutoff))
    require(latest_asset()["digest"] == current["digest"], "Catalog changed during inventory")
    return {"catalog_id": current["id"], "catalog_digest": current["digest"], "versions": [x[0] for x in CATALOGS],
            "public_download_digest": sha(download.encode()), "protected_components": sorted(protected),
            "protected_bootstraps": sorted(protected_tags),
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
    require(sha(public_download().encode()) == plan["public_download_digest"],
            "Main program download changed; stop cleanup")

def apply_plan(plan):
    # The operator must pause client publishers before applying. Recheck live
    # catalog identity and publisher state before each irreversible deletion.
    for item in plan["candidates"]:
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
    print("PASS: protected names, bootstrap tags, digest, age and unknown-release guards")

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
