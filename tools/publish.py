"""Publish a verified Windows bundle from an Ubuntu Actions job using the GitHub CLI."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess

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


def _require(value, message):
    if not value:
        raise ValueError(message)


def _gh(*args):
    result = subprocess.run(
        ["gh", *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=600,
        env={**os.environ, "GH_HOST": "github.com", "GH_PROMPT_DISABLED": "1"},
    )
    if result.returncode:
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
    release = f"split-{tag[6:]}-r{run}"
    _require(sources.get("release") == release, "Release does not belong to this build")
    return release, upstream, expected


def _tag_ref(tag, revision, *, required=False):
    refs = json.loads(_gh("api", f"repos/{REPO}/git/matching-refs/tags/{tag}"))
    _require(isinstance(refs, list), "Invalid release references")
    exact = [r["object"] for r in refs if r["ref"] == "refs/tags/" + tag]
    _require((not exact and not required) or (len(exact) == 1 and exact[0]["type"] == "commit"
             and exact[0]["sha"] == revision), "Conflicting or missing release tag")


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
        _require(name in remaining and asset["state"] == "uploaded" and type(asset["size"]) is int
                 and remaining.pop(name) == (asset["size"], asset["digest"]), "Conflicting release asset")
    return remaining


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
        notes = ("Windows 用户请下载并完整解压 CTExcel-Campus-Split.zip，再运行 Generate.cmd。\n\n"
                 f"[上游规则](https://github.com/{UPSTREAM}/releases/tag/{upstream['tag']})"
                 " 的版本和文件摘要见 sources.json。下载文件可用 SHA256SUMS 核对。")
        _gh("release", "create", tag, "--repo", REPO, "--draft", "--target", revision,
            "--title", tag, "--notes", notes)
        row = _find(tag, run)
    _require(row is not None, "Created draft could not be verified")
    release_id = row["id"]
    if row["draft"] is True:
        missing = _missing(row, tag, revision, expected, draft=True)
        if missing:
            _guard(tag, revision, upstream)
            _gh("release", "upload", tag, "--repo", REPO, *(str(folder / n) for n in sorted(missing)))
        staged = _find(tag, run)
        _require(not _missing(staged, tag, revision, expected, draft=True, release_id=release_id),
                 "Incomplete release draft")
        _guard(tag, revision, upstream)
        _gh("release", "edit", tag, "--repo", REPO, "--draft=false", "--latest")
    else:
        _require(not _missing(row, tag, revision, expected, draft=False), "Published release is incomplete")
    latest = _json(_gh("api", f"repos/{REPO}/releases/latest"))
    _require(not _missing(latest, tag, revision, expected, draft=False, release_id=release_id),
             "Published release is not complete and current")
    _tag_ref(tag, revision, required=True)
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
