"""Read the checked SRS archive by content address. Never extract archive paths."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import tarfile
from tempfile import TemporaryDirectory

from .fetch_release import (MIB, PARTITIONS, REPO, SHA, _check_document, _check_partition,
                            _json, _limit, _published, _receipt)

ASSETS = {"router.tar.gz", "router-manifest.json", "manifest.json", "NOTICES.txt", "feed-NOTICES.txt"}
EXTRA = {"PfTaboola", "ads-cn-extra", "reviewed-cn"}
LINK = re.compile(r"(?:sing-box/[A-Za-z0-9-]+\.srs|(?:split|network)/[A-Za-z0-9.-]+\.srs|"
                  r"(?:policy|strict-policy|options|dns|sing-box|strict)\.json|NOTICES\.txt)")
SELECTOR = re.compile(r"geo(?:site|ip)-[a-z0-9!_-]+(?:@[a-z0-9!_-]+)?")


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(blob):
    return sha256(blob).hexdigest()


def read_pinned(folder, meta):
    """Recheck immutable inputs, including a local rebuild after a release has been retired."""
    try:
        return _read_pinned(Path(folder), meta)
    except (KeyError, TypeError, AttributeError):
        raise ValueError("Malformed pinned release") from None


def _read_pinned(folder, meta):
    sizes, hashes = meta["bytes"], meta["sha256"]
    require(meta["repo"] == REPO and type(meta["release_id"]) is int and meta["release_id"] > 0
            and isinstance(sizes, dict) and isinstance(hashes, dict) and sizes.keys() == hashes.keys()
            and ASSETS | set(PARTITIONS.values()) | {"release.json"} <= sizes.keys(),
            "Incomplete routing-rules release")
    _published(meta["published_at"])

    def read(name):
        file = folder / name
        size = sizes[name]
        require(type(size) is int and 0 < size <= _limit(name)
                and not file.is_symlink() and file.is_file() and file.stat().st_size == size,
                "Unexpected asset size: " + name)
        with file.open("rb") as stream:
            raw = stream.read(size + 1)
        require(len(raw) == size and digest(raw) == hashes[name], "Changed release asset: " + name)
        return raw

    files = {"release.json": read("release.json")}
    receipt = _receipt(files["release.json"], meta["tag"], meta["commit"])
    refs = receipt["refs"]
    require(refs["feed"] == meta["feed"] and refs["extensions"] == meta["extensions"],
            "Release identity mismatch")
    selected = hashes.keys() - {"release.json"}
    require(selected <= receipt["sha256"].keys() - {"subscriptions.html"}
            and all(hashes[n] == receipt["sha256"][n] for n in selected), "Receipt mismatch")
    for part, name in PARTITIONS.items():
        files[name] = read(name)
        _check_partition(receipt, part, files[name])
    documents = {}
    for name in sorted(selected - files.keys()):
        files[name] = read(name)
        doc = _check_document(name, files[name], receipt, sizes)
        if doc is not None:
            documents[name] = doc
    manifest = documents["router-manifest.json"]
    native = manifest["native"]
    detail = dict(manifest["router"], _selectors=native["selectors"],
                  _selectors_sha256=native["selectors_sha256"])
    if "extensions-index.json" in documents:
        detail["_policy_sha256"] = documents["extensions-index.json"]["core"]["policy_sha256"]
    return files, detail


def unpack(archive, tag, detail):
    import io
    import gzip
    require(type(detail.get("bytes")) is int and len(archive) <= _limit("router.tar.gz")
            and len(archive) == detail["bytes"]
            and digest(archive) == detail["sha256"], "Mismatched or oversize snapshot")
    # Limit even tar metadata before the tar parser attempts to read an entry.
    with gzip.GzipFile(fileobj=io.BytesIO(archive)) as src:
        data = src.read(24 * MIB + 1)
    require(len(data) <= 24 * MIB and len(data) % 512 == 0, "Invalid uncompressed tar size")
    items = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as bundle:
        for f in bundle:
            require(f.type == tarfile.REGTYPE and not f.pax_headers and f.offset_data == f.offset + 512
                    and (f.name == "layout.json" if not items else re.fullmatch(r"objects/[0-9a-f]{64}", f.name))
                    and 0 < f.size <= (4 if items else 1) * MIB and f.name not in items
                    and len(items) <= 5000, "Unsupported or duplicate archive entry")
            blob = bundle.extractfile(f).read()
            require(len(blob) == f.size, "Truncated object")
            if f.name != "layout.json":
                require(f.name == "objects/" + digest(blob), "Corrupt content-addressed object")
            items[f.name] = blob
        require(items and len(data) - bundle.offset >= 1024 and not data[bundle.offset:].strip(b"\0"),
                "Truncated archive or trailing payload")
    raw = items.pop("layout.json")
    require(digest(raw) == detail["layout_sha256"], "Layout mismatch")
    layout = _json(raw)
    require(type(layout.get("schema")) is int and layout["schema"] == 2
            and layout.get("canonical_tag") == tag, "Wrong layout version")
    links, selectors = layout.get("links"), layout.get("selectors")
    require(isinstance(links, dict) and 0 < len(links) <= 5000
            and all(LINK.fullmatch(k) and ".." not in k and isinstance(v, str) and SHA.fullmatch(v)
                    for k, v in links.items()), "Invalid router paths")
    srs = {v for k, v in links.items() if k.endswith(".srs")}
    require(isinstance(selectors, dict) and 0 < len(selectors) <= 4000
            and "geoip-cn-without-bgp" not in selectors
            and all(len(k) <= 122 and SELECTOR.fullmatch(k) and isinstance(v, str) and v in srs
                    for k, v in selectors.items()), "Invalid or orphaned selector")
    if "_selectors" in detail or "_selectors_sha256" in detail:
        table = json.dumps(selectors, sort_keys=True, separators=(",", ":")).encode()
        require(type(detail.get("_selectors")) is int and len(selectors) == detail["_selectors"]
                and digest(table) == detail.get("_selectors_sha256"), "Mismatched native selectors")
    require("_policy_sha256" not in detail or links.get("policy.json") == detail["_policy_sha256"],
            "Mismatched extension policy")
    size = sum(map(len, items.values()))
    require(set(items) == {"objects/" + value for value in links.values()} and size <= 16 * MIB
            and all(type(detail.get(k)) is int and detail[k] == n for k, n in
                    (("files", len(links)), ("objects", len(items)), ("uncompressed_bytes", size))),
            "Missing or orphaned rules")
    return {k: items["objects/" + v] for k, v in links.items()}


def read_order(blobs):
    policy = _json(blobs["policy.json"])
    order = policy.get("order")
    require(type(policy.get("schema")) is int and policy["schema"] == 2 and policy.get("final") == "default"
            and policy.get("dns_final") == "remote", "Unknown default policy")
    require(isinstance(order, list) and all(isinstance(r, dict) and type(r.get("priority")) is int
            and r["priority"] == i for i, r in enumerate(order, 1)), "Discontinuous priorities")
    seen = set()
    for rule in order:
        key, part, action = rule.get("id"), rule.get("part"), rule.get("outbound")
        require(isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9_-]+", key)
                and isinstance(part, str) and (key, part) not in seen, "Invalid or repeated policy row")
        seen.add((key, part))
        require(action in ("direct", "reject", "default", "hy2"), "Unknown outbound")
        fields = {"priority", "id", "part", "outbound"}
        if part == "names":
            expected = {"direct": "adg", "reject": "reject"}.get(action, "remote")
            require(rule.get("dns") == expected, f"{key} route and DNS disagree")
            fields.add("dns")
            if key == "firefox-canary":
                require(rule.get("dns_rcode") == "NXDOMAIN" and action == "reject", "Invalid canary rule")
                fields.add("dns_rcode")
        if part == "protocol":
            require(key == "stun-protocol" and rule.get("protocol") == "stun" and action == "default"
                    and rule.keys() == fields | {"protocol"}, "Unsupported protocol policy")
            continue
        filename = f"split/{key}.{part}.srs"
        if part == "transport":
            filename = f"network/{key}.srs"
        elif filename not in blobs:
            filename = f"sing-box/{key}.srs"
        require(part in {"names", "transport", "ranges"} and rule.keys() == fields | {"file"}
                and rule["file"] == filename and filename in blobs,
                "Unknown policy file: " + key)
    require({("PfWechat", "names"), ("PfEducationBistu", "names"), ("PfAdsSafe", "names"),
             ("dns-public-world", "ranges"), ("dns-public-cn", "ranges"), ("cn-ip", "ranges"),
             ("cn-supplement", "ranges"), ("PfGithub", "names"), ("dot-doq", "transport"),
             ("stun-turn-ports", "transport"), ("firefox-canary", "names")} <= seen,
            "Mandatory upstream groups missing")
    return order


def decode(core, blobs, order=None):
    """Decode each distinct SRS once. Omit order for the complete published collection."""
    if order is None:
        files = {name for name in blobs if name.endswith(".srs")}
    else:
        files = {r["file"] for r in order if "file" in r} | {"sing-box/" + key + ".srs" for key in EXTRA}
    require(files, "No SRS objects to decode")
    hashes = {k: digest(blobs[k]) for k in sorted(files)}
    objects = {h: blobs[k] for k, h in hashes.items()}
    binary = str(Path(core).resolve(strict=True))
    version = subprocess.check_output([binary, "version"], timeout=15).decode().splitlines()[0]
    require(version.strip() == "sing-box version 1.14.9", "Use the pinned upstream compiler")
    with TemporaryDirectory() as tmp:
        def read_one(key):
            input_file, output = Path(tmp, key + ".srs"), Path(tmp, key + ".json")
            input_file.write_bytes(objects[key])
            subprocess.run([binary, "rule-set", "decompile", str(input_file), "-o", str(output)],
                           cwd=tmp, timeout=45, check=True, stdout=subprocess.DEVNULL)
            require(0 < output.stat().st_size < 32 * MIB, "Unexpected decoded size")
            rules = _json(output.read_bytes())["rules"]
            require(isinstance(rules, list) and rules, "No contents for " + key)
            return key, rules

        with ThreadPoolExecutor(max_workers=4) as pool:
            decoded = dict(pool.map(read_one, sorted(objects)))
    return {name: decoded[key] for name, key in hashes.items()}
