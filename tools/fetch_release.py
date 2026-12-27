"""Download one verified public Ghostdehole/routing-rules release using only the stdlib."""
from __future__ import annotations

from datetime import datetime
import hashlib
from http.client import HTTPException, IncompleteRead
import json
import os
from pathlib import Path
import re
import secrets
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


REPO = "Ghostdehole/routing-rules"
API = f"https://api.github.com/repos/{REPO}/releases"
WEB = f"https://github.com/{REPO}/releases/download"
CDN = {"release-assets.githubusercontent.com", "objects.githubusercontent.com",
       "github-releases.githubusercontent.com"}
MIB = 1 << 20
PARTITIONS = {"core": "SHA256SUMS", "feed": "feed-SHA256SUMS", "extensions": "extensions-SHA256SUMS"}
MANIFESTS = {"manifest.json", "router-manifest.json", "extensions-index.json"}
# Same contract as routing_rules.delivery.router_package.PASSWALL.
PASSWALL = {"geosite.dat", "geoip.dat", "cn-supplement.srs", "education-direct.srs",
            "ads.srs", "policy.json", "catalog.json"}
SHA = re.compile(r"[0-9a-f]{64}")


def _limit(name):
    if name in PARTITIONS.values() or name == "release.json":
        return MIB
    if name == "router.tar.gz":
        return 12 * MIB
    if name in MANIFESTS or name in ("NOTICES.txt", "feed-NOTICES.txt", "extensions-NOTICES.txt", "native-coverage.json"):
        return 4 * MIB
    if name in ("source.tar.gz", "geodata-srs.tar.gz", "geodata-mrs.tar.gz"):
        return 32 * MIB
    return 128 * MIB


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _published(value):
    # strptime alone accepts unpadded fields and lowercase t/z. Windows uses
    # ParseExact and the scheduler compares the canonical UTC strings.
    _require(isinstance(value, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value),
             "Invalid release publication time")
    datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")


def _json(raw):
    def unique(pairs):
        obj = dict(pairs)
        _require(len(obj) == len(pairs), "Duplicate release metadata field")
        return obj
    result = json.loads(raw, object_pairs_hook=unique)
    _require(isinstance(result, dict), "Expected a release metadata object")
    return result


def _filename(name):
    return (isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,159}", name)
            and not name.endswith(".") and ".." not in name
            and not re.fullmatch(r"CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]", name.split(".")[0], re.I))


class _AssetRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        dest = urlsplit(newurl)
        _require(dest.scheme == "https" and dest.netloc in CDN, "Refused non-GitHub asset redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _get(url, limit, *, size=None, mirror=None):
    """Retry transport failures only. A mirror is the same named asset at the pinned tag."""
    opener = build_opener(_AssetRedirect())
    for attempt in range(4):
        link = mirror if mirror and attempt % 2 else url
        req = Request(link, headers={"User-Agent": "CTExcel-Campus-Split",
                      "Accept": "application/vnd.github+json" if size is None else "application/octet-stream"})
        token = os.environ.get("GITHUB_API_READ_TOKEN")
        if token and urlsplit(link).netloc == "api.github.com":
            _require(token.isascii() and token.isprintable() and not any(c.isspace() for c in token),
                     "Invalid GitHub API credential format")
            req.add_unredirected_header("Authorization", "Bearer " + token)
        delay = 2 ** attempt
        try:
            with opener.open(req, timeout=45) as response:
                _require(response.status == 200, "Unexpected release response")
                length = response.headers.get("Content-Length")
                if length is not None:
                    _require(length.isdecimal() and int(length) <= limit, "Invalid release content length")
                raw = response.read(limit + 1)
                _require(len(raw) <= limit, "Oversized release response")
                if not raw or (length is not None and int(length) != len(raw)) or (size and len(raw) != size):
                    raise IncompleteRead(b"")
                return raw
        except HTTPError as exc:
            # Do not expose temporary signed CDN URLs in logs or exceptions.
            status, headers = exc.code, exc.headers or {}
            exc.close()
            limited = status == 429 or status == 403 and (
                "Retry-After" in headers or headers.get("X-RateLimit-Remaining") == "0")
            if limited:
                wait, reset = headers.get("Retry-After", ""), headers.get("X-RateLimit-Reset", "")
                delay = max(delay, int(wait) if wait.isdecimal() else
                            int(reset) - int(time.time()) + 1 if reset.isdecimal() else 60)
            elif status not in (408, 500, 502, 503, 504) and not (mirror and status in (403, 404)):
                raise RuntimeError(f"GitHub release request failed (HTTP {status})") from None
        except (OSError, HTTPException):
            pass
        if delay > 180 or attempt == 3:
            raise RuntimeError("GitHub release download unavailable or incomplete") from None
        time.sleep(delay)


def _assets(meta):
    tag, rid, rows = meta["tag_name"], meta["id"], meta["assets"]
    _require(type(rid) is int and rid > 0 and meta["url"] == f"{API}/{rid}"
             and meta["draft"] is False and meta["prerelease"] is False
             and re.fullmatch(r"rules-[0-9]{12}-[0-9a-f]{12}", tag)
             and re.fullmatch(r"[0-9a-f]{40}", meta["target_commitish"])
             and isinstance(rows, list) and 0 < len(rows) <= 64, "Invalid public release identity")
    datetime.strptime(tag[6:18], "%Y%m%d%H%M")
    _published(meta["published_at"])
    assets = {}
    for row in rows:
        name, aid = row["name"], row["id"]
        _require(_filename(name) and type(aid) is int and aid > 0 and row["state"] == "uploaded"
                 and type(row["size"]) is int and 0 < row["size"] <= _limit(name)
                 and re.fullmatch(r"sha256:[0-9a-f]{64}", row["digest"])
                 and row["url"] == f"{API}/assets/{aid}"
                 and row["browser_download_url"] == f"{WEB}/{tag}/{name}", "Invalid release asset")
        assets[name] = row
    _require(len(rows) == len({k.lower() for k in assets}) == len({a["id"] for a in rows})
             and "release.json" in assets, "Missing receipt or duplicate release assets")
    return assets


def _download(row, limit=128 * MIB):
    size = row["size"]
    _require(size <= limit, "Release asset exceeds permitted size")
    raw = _get(row["url"], size, size=size, mirror=row["browser_download_url"])
    _require(len(raw) == size and "sha256:" + hashlib.sha256(raw).hexdigest() == row["digest"],
             "Unverified GitHub digest for " + row["name"])
    return raw


def _public(scope, name):
    # Matches routing-rules delivery.publish.asset_name. Files such as
    # platform-coverage.json can belong to two partitions with the same bytes.
    if scope == "feed" and name in ("SHA256SUMS", "NOTICES.txt"):
        return "feed-" + name
    if scope == "extensions" and name not in ("source.tar.gz", "clients.tar.gz"):
        return "extensions-" + name
    return name


def _receipt(raw, tag, commit):
    receipt = _json(raw)
    refs, files, hashes = receipt["refs"], receipt["files"], receipt["sha256"]
    _require(type(receipt["schema"]) is int and receipt["schema"] == 1
             and re.fullmatch(r"rules-[0-9]{12}-[0-9a-f]{12}", tag)
             and re.fullmatch(r"[0-9a-f]{40}", commit)
             and refs["canonical"] == tag and refs["commit"] == commit
             and isinstance(files, dict) and set(files) == set(PARTITIONS)
             and isinstance(hashes, dict) and len(hashes) < 64
             and len({k.lower() for k in hashes} | {"release.json"}) == len(hashes) + 1
             and all(isinstance(v, str) and SHA.fullmatch(v) for v in hashes.values()),
             "Receipt does not identify this release")
    datetime.strptime(tag[6:18], "%Y%m%d%H%M")
    for key, prefix in (("feed", "feeds"), ("extensions", "extensions")):
        _require(re.fullmatch(prefix + "-" + tag[6:] + "-[0-9a-f]{16}", refs[key])
                 and SHA.fullmatch(refs[key + "_index_sha256"]), "Mixed release references")
    mapped = {}
    for scope, entries in files.items():
        _require(isinstance(entries, dict) and {"SHA256SUMS", "NOTICES.txt"} <= entries.keys(),
                 "Missing release partition files")
        for name, public in entries.items():
            _require(_filename(name) and _filename(public) and public == _public(scope, name)
                     and mapped.setdefault(public, name) == name
                     and public not in ("release.json", "subscriptions.html"), "Invalid asset mapping")
    _require({"manifest.json", "catalog.json", "policy.json", "geosite.dat", "geoip.dat"} <= files["core"].keys()
             and {"coverage.json", "router.tar.gz", "router-manifest.json"} <= files["feed"].keys()
             and files["extensions"].get("index.json") == "extensions-index.json"
             and {"clients.tar.gz", "source.tar.gz"} <= files["extensions"].keys()
             and set(hashes) == mapped.keys() | {"subscriptions.html"}
             and hashes["SHA256SUMS"].startswith(tag[-12:])
             and refs["extensions_index_sha256"] == hashes["extensions-index.json"],
             "Incomplete or mixed release digests")
    return receipt


def _check_partition(receipt, scope, raw):
    actual = {}
    for line in raw.decode("ascii").splitlines():
        value, name = line.split("  ")
        _require(SHA.fullmatch(value) and name not in actual, "Invalid or duplicate partition checksum")
        actual[name] = value
    expected = {name: receipt["sha256"][public] for name, public in receipt["files"][scope].items()
                if name != "SHA256SUMS"}
    _require(actual == expected, "Release partition mismatch: " + scope)


def _check_document(name, raw, receipt, sizes):
    """Cross-check internal identities even when every file has a valid external digest."""
    if name not in MANIFESTS:
        return
    doc = _json(raw)
    refs, hashes = receipt["refs"], receipt["sha256"]
    tag = refs["canonical"]
    _require(type(doc.get("schema")) is int, "Invalid manifest schema")
    if name == "router-manifest.json":
        router, native = doc.get("router"), doc.get("native")
        _require(doc["schema"] == 2 and doc.get("canonical_tag") == tag
                 and isinstance(router, dict) and router.get("asset") == "router.tar.gz"
                 and type(router.get("bytes")) is int and 0 < router["bytes"] <= _limit("router.tar.gz")
                 and router["bytes"] == sizes.get("router.tar.gz", router["bytes"])
                 and router.get("sha256") == hashes["router.tar.gz"], "Mismatched router archive")
        _require(isinstance(native, dict) and type(native.get("selectors")) is int
                 and 0 < native["selectors"] <= 4000 and SHA.fullmatch(native["selectors_sha256"]),
                 "Invalid router selector table")
        _require(isinstance(doc.get("passwall"), dict) and doc["passwall"].keys() == PASSWALL,
                 "Router references missing or from a different release")
        for key, asset in doc["passwall"].items():
            _require(key in receipt["files"]["core"] and asset["sha256"] == hashes[key]
                     and asset["url"] == f"{WEB}/{tag}/{key}" and type(asset["bytes"]) is int
                     and 0 < asset["bytes"] == sizes.get(key, asset["bytes"]),
                     "Router reference belongs to a different release")
    elif name == "manifest.json":
        assets = doc.get("assets")
        _require(doc["schema"] == 1 and doc.get("upstream_geosite") == tag[6:18]
                 and doc.get("build", {}).get("commit") == refs["commit"]
                 and isinstance(assets, dict)
                 and set(assets) == receipt["files"]["core"].keys() - {"SHA256SUMS", "manifest.json"}
                 and all(a["sha256"] == hashes[k] and type(a["size"]) is int and a["size"] > 0
                         and sizes.get(k, a["size"]) == a["size"] for k, a in assets.items()),
                 "Core manifest belongs to a different release")
    else:
        core = doc["core"]
        body = {k: v for k, v in doc.items() if k not in ("tag", "pinned", "download")}
        compact = json.dumps(body, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()
        feed = (core["client_checksums_sha256"] + hashes["feed-SHA256SUMS"]).encode()
        _require(doc["schema"] == 1 and doc["scope"] == "sidecar" and doc["enabled"] is False
                 and core["canonical_tag"] == tag and core["feed_tag"] == refs["feed"]
                 and core["data_checksums_sha256"] == hashes["feed-SHA256SUMS"]
                 and SHA.fullmatch(core["client_checksums_sha256"]) and SHA.fullmatch(core["policy_sha256"])
                 and refs["feed"].endswith(hashlib.sha256(feed).hexdigest()[:16])
                 and doc["source_commit"] == refs["commit"] and doc["tag"] == refs["extensions"]
                 and doc["tag"].endswith(hashlib.sha256(compact).hexdigest()[:16])
                 and doc["pinned"] == f"https://raw.githubusercontent.com/{REPO}/{refs['extensions']}/"
                 and doc["archive"] == "clients.tar.gz" and doc["source"] == "source.tar.gz"
                 and doc["archives_sha256"] == {k: hashes[k] for k in ("source.tar.gz", "clients.tar.gz")},
                 "Extension index belongs to a different release")
    return doc


def fetch_release(target: Path, names: set[str]) -> dict:
    """Materialize selected public asset names in a new or empty directory, never over an old batch."""
    target = Path(target)
    _require(isinstance(names, (set, frozenset)) and names and all(_filename(n) for n in names),
             "Expected a nonempty set of public file names")
    _require(not target.is_symlink() and (not target.exists() or target.is_dir() and not any(target.iterdir())),
             "Choose a new or empty release directory")
    try:
        meta = _json(_get(API + "/latest", 4 * MIB))
        assets = _assets(meta)
        _require(names <= assets.keys() and "subscriptions.html" not in names, "Unknown or unpartitioned asset")
        raw = _download(assets["release.json"], MIB)
        receipt = _receipt(raw, meta["tag_name"], meta["target_commitish"])
        _require(receipt["sha256"] == {k: a["digest"][7:] for k, a in assets.items() if k != "release.json"},
                 "Release digests do not match GitHub")
        sizes = {k: a["size"] for k, a in assets.items()}
    except (KeyError, TypeError, AttributeError):
        raise ValueError("Malformed release metadata") from None
    selected = names | set(PARTITIONS.values()) | {"release.json"}
    target.parent.mkdir(parents=True, exist_ok=True)
    # A normal sibling inherits the destination's parent permissions on
    # Windows. Renaming a private temporary directory would retain its ACL.
    stage = target.with_name(".release-" + secrets.token_hex(12))
    stage.mkdir()
    try:
        (stage / "release.json").write_bytes(raw)
        for scope, name in PARTITIONS.items():
            raw = _download(assets[name], MIB)
            _check_partition(receipt, scope, raw)
            (stage / name).write_bytes(raw)
        # Reject mixed or incomplete manifests before paying for bulk archives.
        remaining = selected - set(PARTITIONS.values()) - {"release.json"}
        for name in sorted(remaining, key=lambda n: (n not in MANIFESTS, n)):
            raw = _download(assets[name], _limit(name))
            try:
                _check_document(name, raw, receipt, sizes)
            except (KeyError, TypeError, AttributeError):
                raise ValueError("Malformed release manifest: " + name) from None
            (stage / name).write_bytes(raw)
        if target.exists():
            target.rmdir()  # Only an empty destination can be replaced.
        stage.rename(target)
    except BaseException:
        for name in selected:
            (stage / name).unlink(missing_ok=True)
        stage.rmdir()
        raise
    refs = receipt["refs"]
    return {"repo": REPO, "tag": meta["tag_name"], "release_id": meta["id"],
            "published_at": meta["published_at"], "commit": refs["commit"],
            "feed": refs["feed"], "extensions": refs["extensions"],
            "sha256": {n: assets[n]["digest"][7:] for n in sorted(selected)},
            "bytes": {n: assets[n]["size"] for n in sorted(selected)}}
