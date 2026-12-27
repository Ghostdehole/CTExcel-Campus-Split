"""Publish a verified Windows bundle from an Ubuntu Actions job using the GitHub CLI."""
import argparse
from hashlib import sha256
from http.client import HTTPException, HTTPSConnection
import json
import os
from pathlib import Path
import re
import subprocess
import time

from .fetch_release import REPO as UPSTREAM, SHA, _assets, _json

REPO = "Ghostdehole/CTExcel-Campus-Split"
INPUTS = {
    "release.json", "SHA256SUMS", "feed-SHA256SUMS", "extensions-SHA256SUMS",
    "manifest.json", "catalog.json", "policy.json", "tag-index.json", "NOTICES.txt",
    "router.tar.gz", "router-manifest.json", "feed-NOTICES.txt", "cn-bgp-provenance.json",
    "geodata-mrs.tar.gz", "geodata-srs.tar.gz", "native-coverage.json", "platform-coverage.json",
    "extensions-index.json", "extensions-NOTICES.txt", "clients.tar.gz", "source.tar.gz",
}
OUTPUTS = {"CTExcel-Campus-Split.zip", "source.zip", "sources.json", "SHA256SUMS"}


def upstream_provenance(pin):
    """Keep references usable when routing-rules retires the release attachments."""
    repo = f"https://github.com/{UPSTREAM}"
    return (f"上游 `{pin['tag']}` · [源码提交]({repo}/commit/{pin['commit']}) · "
            f"[基础索引]({repo}/blob/{pin['feed']}/index.json) · "
            f"[扩展索引]({repo}/blob/{pin['extensions']}/index.json)\n\n"
            "上游旧发布可能转为草稿。复现时请用本版 `SHA256SUMS` 校验 `sources.json` 和 `source.zip`。"
            "压缩包的 `source/upstream/` 保留本批输入，`source/guards/` 保留广告例外。")


def _require(value, message):
    if not value:
        raise ValueError(message)


def _gh(*args, allow_missing=False):
    result = subprocess.run(
        ["gh", *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=600,
        env={**os.environ, "GH_HOST": "github.com", "GH_PROMPT_DISABLED": "1"},
    )
    if result.returncode:
        if allow_missing and b"(HTTP 404)" in result.stderr:
            return None
        raise RuntimeError(f"GitHub CLI {args[0]} failed with status {result.returncode}")
    return result.stdout


def _local(folder, run):
    _require(not folder.is_symlink() and folder.is_dir()
             and {p.name for p in folder.iterdir()} == OUTPUTS, "Unexpected release files")
    expected, documents = {}, {}
    for name in OUTPUTS:
        path = folder / name
        _require(not path.is_symlink() and path.is_file() and path.stat().st_size > 0,
                 "Expected a nonempty regular release file")
        with path.open("rb") as stream:
            if name.endswith(".zip"):
                h = sha256()
                for block in iter(lambda: stream.read(1 << 20), b""):
                    h.update(block)
            else:
                limit = (16 << 20) if name == "sources.json" else 1024
                documents[name] = stream.read(limit + 1)
                _require(len(documents[name]) <= limit, "Oversized release metadata")
                h = sha256(documents[name])
            expected[name] = (stream.tell(), "sha256:" + h.hexdigest())
    lines = documents["SHA256SUMS"].decode("ascii").splitlines()
    _require(len(lines) == 3 and set(lines) == {f"{h[7:]}  {k}" for k, (_, h) in expected.items()
                                               if k != "SHA256SUMS"}, "Incomplete or changed release checksums")
    sources = _json(documents["sources.json"])
    upstream = sources.get("upstream")
    _require(isinstance(upstream, dict), "Missing upstream provenance")
    tag, hashes = upstream.get("tag"), upstream.get("sha256")
    _require(upstream.get("repo") == UPSTREAM and isinstance(tag, str)
             and re.fullmatch(r"rules-[0-9]{12}-[0-9a-f]{12}", tag)
             and type(upstream.get("release_id")) is int and upstream["release_id"] > 0
             and isinstance(upstream.get("commit"), str) and re.fullmatch(r"[0-9a-f]{40}", upstream["commit"])
             and isinstance(hashes, dict) and hashes.keys() == INPUTS
             and all(isinstance(h, str) and SHA.fullmatch(h) for h in hashes.values())
             and hashes["SHA256SUMS"].startswith(tag[-12:]), "Invalid upstream provenance")
    for key, prefix in (("feed", "feeds"), ("extensions", "extensions")):
        ref = upstream.get(key)
        _require(isinstance(ref, str) and re.fullmatch(prefix + "-" + tag[6:] + "-[0-9a-f]{16}", ref),
                 "Invalid upstream index reference")
    release = f"split-{tag[6:]}-r{run}"
    _require(sources.get("release") == release, "Release does not belong to this build")
    return release, upstream, expected


def _tag_ref(tag, revision):
    refs = json.loads(_gh("api", f"repos/{REPO}/git/matching-refs/tags/{tag}"))
    _require(isinstance(refs, list), "Invalid release references")
    exact = [r["object"] for r in refs if r["ref"] == "refs/tags/" + tag]
    _require(not exact or (len(exact) == 1 and exact[0]["type"] == "commit"
             and exact[0]["sha"] == revision), "Conflicting release tag")
    return bool(exact)


def _guard(tag, revision, upstream):
    _tag_ref(tag, revision)
    repo = _json(_gh("api", f"repos/{REPO}"))
    tip = _json(_gh("api", f"repos/{REPO}/git/ref/heads/main"))
    _require(repo["full_name"] == REPO and repo["default_branch"] == "main"
             and tip["ref"] == "refs/heads/main" and tip["object"]["type"] == "commit"
             and tip["object"]["sha"] == revision, "The main branch changed during the build")
    latest = _json(_gh("api", f"repos/{UPSTREAM}/releases/latest"))
    assets = _assets(latest)
    _require(upstream["release_id"] == latest["id"] and upstream["tag"] == latest["tag_name"]
             and upstream["commit"] == latest["target_commitish"]
             and all(assets[k]["digest"] == "sha256:" + h for k, h in upstream["sha256"].items()),
             "Upstream release or assets changed during the build")
    if "bytes" in upstream:
        _require(upstream["bytes"] == {k: assets[k]["size"] for k in INPUTS}, "Upstream sizes changed")
    if "published_at" in upstream:
        _require(upstream["published_at"] == latest["published_at"], "Upstream publication time changed")


def _find(tag, run):
    pages = json.loads(_gh("api", "--paginate", "--slurp", f"repos/{REPO}/releases?per_page=100"))
    _require(isinstance(pages, list) and all(isinstance(p, list) for p in pages), "Invalid release list")
    found = []
    for page in pages:
        for row in page:
            if row["tag_name"] == tag:
                found.append(row)
            other = re.fullmatch(r"split-[0-9]{12}-[0-9a-f]{12}-r([0-9]+)", row["tag_name"])
            if other and row["tag_name"] != tag:
                _require(int(other[1]) != int(run), "Run already bound to another upstream release")
                if not row["draft"] and not row["prerelease"]:
                    _require(int(other[1]) < int(run), "A newer run has already been published")
    _require(len(found) <= 1, "Ambiguous release tag")
    return found[0] if found else None


def _missing(row, tag, revision, expected, *, draft, release_id=None):
    _require(row and type(row["id"]) is int and row["id"] > 0 and row["tag_name"] == tag
             and (release_id is None or row["id"] == release_id) and row["draft"] is draft
             and row["prerelease"] is False and row["target_commitish"] == revision
             and row["author"]["login"] == "github-actions[bot]" and isinstance(row["assets"], list)
             and (not draft or (not row["published_at"] and not row.get("immutable"))),
             "Conflicting release identity or owner")
    remaining = dict(expected)
    for asset in row["assets"]:
        name = asset["name"]
        if draft and name in expected and asset["state"] == "starter" and asset["size"] == 0:
            raise ValueError(f"GitHub left a partial upload of {name}. Draft preserved. "
                             "Start a new run after verification, do not replace the asset.")
        _require(name in remaining and asset["state"] == "uploaded" and type(asset["size"]) is int
                 and remaining.pop(name) == (asset["size"], asset["digest"]), "Conflicting release asset")
    return remaining


def _upload(folder, row, missing):
    # Upload directly to the verified draft ID. A CLI lookup by pending tag
    # would depend on the same delayed index that hid the new draft.
    path = f"/repos/{REPO}/releases/{row['id']}/assets"
    _require(row["upload_url"] == "https://uploads.github.com" + path + "{?name,label}"
             and missing.keys() <= OUTPUTS, "Unexpected upload destination")
    for name, (size, checksum) in sorted(missing.items()):
        conn = HTTPSConnection("uploads.github.com", timeout=300)
        try:
            with (folder / name).open("rb") as stream:
                conn.request("POST", path + "?name=" + name, body=stream, headers={
                    "User-Agent": "CTExcel-Campus-Split",
                    "Authorization": "Bearer " + os.environ["GH_TOKEN"],
                    "Content-Type": "application/octet-stream", "Content-Length": str(size),
                })
                response = conn.getresponse()
                _require(response.status == 201, f"Upload failed for {name} (HTTP {response.status})")
                asset = _json(response.read(1 << 20))
                # Some upload responses lack a digest. The subsequent GET
                # must contain every exact digest before PATCH is allowed.
                _require(asset["name"] == name and asset["state"] == "uploaded"
                         and asset["size"] == size and asset.get("digest") in (None, checksum),
                         "Unexpected uploaded asset")
        except (HTTPException, OSError):
            raise RuntimeError(f"Interrupted upload of {name}") from None
        finally:
            conn.close()


def _wait_for_release(tag, revision, expected, release_id, *, draft):
    # New drafts, uploaded assets, latest and the tag ref can become visible at
    # different times. Only repeat reads, never a create, upload or promotion.
    endpoint = f"repos/{REPO}/releases/" + (str(release_id) if draft else "latest")
    for pause in (0, 1, 2, 4, 8, 15):
        if pause:
            time.sleep(pause)
        raw = _gh("api", "-H", "Cache-Control: no-cache", endpoint, allow_missing=True)
        if raw is None:
            continue
        row = _json(raw)
        if not draft and row["id"] != release_id and row["tag_name"] != tag:
            continue  # The previous public release may still be cached.
        if not _missing(row, tag, revision, expected, draft=draft, release_id=release_id):
            if draft or _tag_ref(tag, revision):
                return
    raise ValueError("Incomplete release draft" if draft else "Published release or tag not visible")


def publish(folder):
    revision, run = os.environ["GITHUB_SHA"], os.environ["GITHUB_RUN_NUMBER"]
    _require(os.environ.get("GH_TOKEN") and os.environ.get("GITHUB_REPOSITORY", REPO) == REPO
             and os.environ.get("GITHUB_REF", "refs/heads/main") == "refs/heads/main"
             and re.fullmatch(r"[0-9a-f]{40}", revision) and re.fullmatch(r"[1-9][0-9]*", run),
             "Invalid Actions publish context")
    folder = Path(folder).absolute()
    tag, upstream, expected = _local(folder, run)
    row = _find(tag, run)
    _guard(tag, revision, upstream)
    if row is None:
        notes = ("Windows 用户请用 `SHA256SUMS` 校验 `CTExcel-Campus-Split.zip`，完整解压后运行 `Generate.cmd`。\n\n"
                 + upstream_provenance(upstream))
        # The list endpoint may still omit a just-created draft. Bind this run
        # to the identity returned by POST, not a second lookup by tag.
        row = _json(_gh("api", "--method", "POST", "-f", f"tag_name={tag}",
                        "-f", f"target_commitish={revision}", "-f", f"name={tag}",
                        "-f", f"body={notes}", "-F", "draft=true", f"repos/{REPO}/releases"))
        _require(row.get("draft") is True, "Expected a new draft")
    release_id = row["id"]
    if row["draft"] is True:
        missing = _missing(row, tag, revision, expected, draft=True)
        if missing:
            _guard(tag, revision, upstream)
            _upload(folder, row, missing)
        _wait_for_release(tag, revision, expected, release_id, draft=True)
        _guard(tag, revision, upstream)
        published = _json(_gh("api", "--method", "PATCH", "-F", "draft=false", "-f", "make_latest=true",
                              f"repos/{REPO}/releases/{release_id}"))
        _missing(published, tag, revision, expected, draft=False, release_id=release_id)
    else:
        _require(not _missing(row, tag, revision, expected, draft=False), "Published release is incomplete")
    _wait_for_release(tag, revision, expected, release_id, draft=False)
    print("Verified release", tag, len(expected), "files")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path)
    args = parser.parse_args()
    try:
        publish(args.dist)
    except (KeyError, TypeError, AttributeError, IndexError):
        raise SystemExit("Malformed Actions context or release metadata") from None
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        raise SystemExit(str(exc)) from None


if __name__ == "__main__":
    main()
