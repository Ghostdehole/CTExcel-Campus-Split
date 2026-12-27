"""Read release metadata on Ubuntu before scheduling the Windows build."""
from hashlib import sha256
import json
import os
import re
import subprocess
import time

from .fetch_release import MIB, SHA, _assets, _check_document, _json, _published, _receipt
from .publish import INPUTS, OUTPUTS, REPO, UPSTREAM, _require

TAG = re.compile(r"split-([0-9]{12}-[0-9a-f]{12})-r[1-9][0-9]{0,17}")


def _get(endpoint, *, binary=False, allow_missing=False, paginate=False):
    headers = ["-H", "Accept: application/octet-stream"] if binary else []
    pages = ["--paginate", "--slurp"] if paginate else []
    # Repeat only the same read on a timeout or transient HTTP failure.
    # A permissions error, missing asset or invalid response is definitive.
    for pause in (0, 1, 3):
        if pause:
            time.sleep(pause)
        try:
            result = subprocess.run(
                ["gh", "api", "--method", "GET", *headers, *pages, endpoint], stdin=subprocess.DEVNULL,
                capture_output=True, timeout=90,
                env={**os.environ, "GH_HOST": "github.com", "GH_PROMPT_DISABLED": "1"},
            )
        except subprocess.TimeoutExpired:
            continue
        if not result.returncode:
            return result.stdout
        if allow_missing and b"(HTTP 404)" in result.stderr:
            return None
        if not re.search(rb"\(HTTP (?:408|500|502|503|504)\)", result.stderr):
            break
    raise RuntimeError("Could not verify GitHub release metadata")


def _document(repo, asset, limit):
    aid = asset["id"]
    _require(type(aid) is int and aid > 0 and type(asset["size"]) is int and 0 < asset["size"] <= limit
             and asset["state"] == "uploaded", "Invalid metadata asset")
    raw = _get(f"repos/{repo}/releases/assets/{aid}", binary=True)
    _require(len(raw) == asset["size"] and "sha256:" + sha256(raw).hexdigest() == asset["digest"],
             "Asset changed during the update check")
    return raw


def _same_upstream(previous, latest, assets):
    """A new ID can represent a rebuild. A reused tag must not change its contents."""
    if not isinstance(previous, dict) or previous.get("repo") != UPSTREAM:
        return False
    before, after = previous.get("release_id"), latest["id"]
    known_id = type(before) is int and before > 0
    _require(not known_id or before <= after, "Refusing an older upstream release ID")
    then = previous.get("published_at")
    if isinstance(then, str):
        try:
            _published(then)
        except ValueError:
            then = None
        else:
            _require(then <= latest["published_at"], "Refusing an older upstream publication")
    if previous.get("tag") != latest["tag_name"]:
        _require(not known_id or before != after, "Upstream release ID now identifies another tag")
        return False
    commit, hashes = previous.get("commit"), previous.get("sha256")
    if isinstance(commit, str) and re.fullmatch("[0-9a-f]{40}", commit):
        _require(commit == latest["target_commitish"], "Upstream tag changed its commit")
    expected = {k: assets[k]["digest"][7:] for k in INPUTS}
    if isinstance(hashes, dict):
        # A malformed field must not hide a conflict in another known digest.
        for k, value in hashes.items():
            if k in expected and isinstance(value, str) and SHA.fullmatch(value):
                _require(value == expected[k], "Upstream tag changed its assets")
    sizes = previous.get("bytes")
    return (known_id and before == after and commit == latest["target_commitish"] and hashes == expected
            and isinstance(sizes, dict) and sizes.keys() == INPUTS
            and all(type(sizes[k]) is int and sizes[k] == assets[k]["size"] for k in INPUTS)
            and then == latest["published_at"])


def _sources(doc, assets):
    template = doc.get("template")
    if not (type(doc.get("schema")) is int and doc["schema"] == 1 and doc.get("format") == "ctexcel-inline-v1"
            and isinstance(template, dict) and type(template.get("bytes")) is int and MIB <= template["bytes"] <= 256 * MIB
            and isinstance(template.get("sha256"), str) and SHA.fullmatch(template["sha256"])
            and all(isinstance(doc.get(k), dict) and doc[k] for k in ("counts", "selection", "guards"))
            and all(isinstance(doc["selection"].get(k), list) and doc["selection"][k] for k in ("options", "plan"))):
        return False
    pin = doc["upstream"]
    raw = _document(UPSTREAM, assets["release.json"], 1 << 20)
    receipt = _receipt(raw, pin["tag"], pin["commit"])
    _require(receipt["sha256"] == {n: a["digest"][7:] for n, a in assets.items() if n != "release.json"},
             "Upstream release receipt disagrees with GitHub")
    if any(pin.get(k) != receipt["refs"][k] for k in ("feed", "extensions")):
        return False
    raw = _document(UPSTREAM, assets["extensions-index.json"], 4 * MIB)
    index = _check_document("extensions-index.json", raw, receipt, {})
    guards = [g["files"]["sing-box"] for g in index["groups"]["balanced-combined"]["ad_guards"]]
    expected = {g["path"]: g["sha256"] for g in guards}
    _require(len(guards) == 2 and set(expected) == {"sing-box/ad-guard-cn.json", "sing-box/ad-guard-world.json"}
             and all(SHA.fullmatch(v) for v in expected.values()), "Unexpected upstream guard table")
    return doc["guards"] == expected


def _intact(row, assets, revision):
    if (row["target_commitish"] != revision or row.get("author", {}).get("login") != "github-actions[bot]"
            or assets.keys() != OUTPUTS or len(row["assets"]) != len(OUTPUTS)):
        return False
    if any(type(a.get("id")) is not int or a["id"] <= 0 or a["state"] != "uploaded"
           or type(a["size"]) is not int or a["size"] <= 0
           or not re.fullmatch(r"sha256:[0-9a-f]{64}", a.get("digest") or "") for a in assets.values()):
        return False
    if (len({a["id"] for a in assets.values()}) != len(assets)
            or assets["CTExcel-Campus-Split.zip"]["size"] > 96 * MIB or assets["sources.json"]["size"] > 4 * MIB):
        return False
    raw = _document(REPO, assets["SHA256SUMS"], 1024)
    lines = raw.splitlines()
    expected = {f"{a['digest'][7:]}  {k}".encode("ascii") for k, a in assets.items() if k != "SHA256SUMS"}
    if len(lines) != len(expected) or set(lines) != expected:
        return False
    tag = row["tag_name"]
    refs = json.loads(_get(f"repos/{REPO}/git/matching-refs/tags/{tag}"))
    matches = [r["object"] for r in refs if r["ref"] == "refs/tags/" + tag]
    return len(matches) == 1 and matches[0]["type"] == "commit" and matches[0]["sha"] == revision


def should_build(event):
    repo = _json(_get(f"repos/{REPO}"))
    main = _json(_get(f"repos/{REPO}/git/ref/heads/main"))
    _require(repo["full_name"] == REPO and repo["default_branch"] == "main"
             and main["ref"] == "refs/heads/main" and main["object"]["type"] == "commit"
             and re.fullmatch(r"[0-9a-f]{40}", main["object"]["sha"]), "Invalid main branch")
    latest = _json(_get(f"repos/{UPSTREAM}/releases/latest"))
    assets = _assets(latest)
    _require(INPUTS <= assets.keys() and assets["SHA256SUMS"]["digest"][7:19] == latest["tag_name"][-12:],
             "Incomplete or inconsistent upstream publication")
    raw = _get(f"repos/{REPO}/releases/latest", allow_missing=True)
    if raw is None:
        # Even a full first page of drafts can hide a previous public release.
        pages = json.loads(_get(f"repos/{REPO}/releases?per_page=100", paginate=True))
        _require(isinstance(pages, list) and pages and all(isinstance(page, list) for page in pages)
                 and all(type(r["draft"]) is bool and type(r["prerelease"]) is bool
                         and (r["draft"] or r["prerelease"]) for page in pages for r in page),
                 "Could not confirm absence of published releases")
        return True
    row = _json(raw)
    _require(row["draft"] is False and row["prerelease"] is False, "Invalid current release")
    match = TAG.fullmatch(row["tag_name"])
    if not match:
        return True
    _require(match[1][:12] <= latest["tag_name"][6:18], "Refusing an older upstream tag")
    outputs = {a["name"]: a for a in row["assets"]}
    if "sources.json" not in outputs:
        return True
    source = _document(REPO, outputs["sources.json"], 16 << 20)
    try:
        provenance = _json(source)
    except ValueError:
        return True
    same = _same_upstream(provenance.get("upstream"), latest, assets)
    return not (event == "schedule" and same and provenance.get("release") == row["tag_name"]
                and "rules-" + match[1] == latest["tag_name"] and _intact(row, outputs, main["object"]["sha"])
                and _sources(provenance, assets))


def main():
    try:
        _require(os.environ.get("GH_TOKEN") and os.environ.get("GITHUB_REPOSITORY", REPO) == REPO,
                 "Invalid Actions update context")
        output = os.environ["GITHUB_OUTPUT"]
        build = should_build(os.environ["GITHUB_EVENT_NAME"])
        with open(output, "a", encoding="utf-8") as stream:
            stream.write("build=" + str(build).lower() + "\n")
        print("Build requested" if build else "Current main and upstream release already verified")
    except (KeyError, TypeError, AttributeError, IndexError):
        raise SystemExit("Malformed Actions context or release metadata") from None
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        raise SystemExit(str(exc)) from None


if __name__ == "__main__":
    main()
