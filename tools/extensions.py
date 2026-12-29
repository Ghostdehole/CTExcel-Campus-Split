"""Verify the optional extension sidecar without extracting or executing its archives."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from functools import wraps
import gzip
import io
import ipaddress
from pathlib import Path
import re
import tarfile
from tempfile import NamedTemporaryFile
import zlib

from .fetch_release import REPO, SHA, _check_document, _check_partition, _filename, _get, _json, _receipt
from .release_rules import MIB, digest, require
from .verify import app_bindings

GUARDS = ("ad-guard-cn", "ad-guard-world")
AD_GROUPS = ("balanced-combined", "cn-app-lite", "global-pro", "global-pro-plus")
AD_FORMATS = {"classical", "classical-yaml", "mihomo", "egern", "quantumult-x", "v2ray-routing"}
AD_EXAMPLES = {f"examples/{key}.conf" for key in AD_GROUPS}
BEHAVIOR = {"names": "domain", "ranges": "ipcidr"}
ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,95}")
ASSETS = {"release.json", "extensions-index.json", "extensions-SHA256SUMS",
          "extensions-NOTICES.txt", "clients.tar.gz", "source.tar.gz"}
SERVICE_PATH = "build/policies/public-services.json"
ENDPOINTS_PATH = "build/policies/app-endpoints.json"


def _validated(fn):
    @wraps(fn)
    def checked(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except (KeyError, TypeError, AttributeError, IndexError, EOFError,
                gzip.BadGzipFile, zlib.error, tarfile.TarError, RecursionError) as exc:
            raise ValueError("Malformed or incomplete extension package") from exc
    return checked


def _checked(blob, ref):
    require(len(blob) == ref["bytes"] and digest(blob) == ref["sha256"],
            "Invalid extension contents: " + ref["path"])
    if ref["path"].endswith(".mrs"):
        require(len(blob) > 4 and blob.startswith(b"\x28\xb5\x2f\xfd"), "Invalid MRS frame")
    return blob


def _ref(item, kind):
    key = item["id"]
    suffix = BEHAVIOR[item["part"]]
    expected = {"mrs": f"mrs/{key}.{suffix}.mrs", "sing-box": f"sing-box/{key}.json",
                "mihomo": f"classical/{key}.list", "egern": f"egern/{key}.yaml",
                "quantumult-x": f"quantumult-x/{key}.list", "v2ray-routing": f"v2ray-routing/{key}.json",
                "classical-yaml": f"classical-yaml/{key}.yaml", "classical": f"classical/{key}.list"}
    ref = item["files" if kind in ("mrs", "sing-box") else "archive"][kind]
    require(ref["path"] == expected[kind] and _filename(ref["path"].split("/")[1])
            and type(ref["bytes"]) is int and 0 < ref["bytes"] <= 3 * MIB
            and SHA.fullmatch(ref["sha256"]), "Unsafe or invalid extension file: " + key)
    return ref


def _index(raw):
    refs = _json(raw["release.json"])["refs"]
    receipt = _receipt(raw["release.json"], refs["canonical"], refs["commit"])
    for name in ("extensions-index.json", "extensions-SHA256SUMS"):
        require(0 < len(raw[name]) <= 4 * MIB and digest(raw[name]) == receipt["sha256"][name],
                "Changed " + name)
    _check_partition(receipt, "extensions", raw["extensions-SHA256SUMS"])
    index = _check_document("extensions-index.json", raw["extensions-index.json"], receipt, {})
    return index, receipt


def _parts(index):
    groups = index["groups"]
    require(0 < len(groups) <= 1000 and set(AD_GROUPS) <= groups.keys(), "Missing extension groups")
    normal, guards = {}, {}
    for key, group in groups.items():
        require(ID.fullmatch(key) and group["enabled"] is False and group["part"] in BEHAVIOR
                and group["policy"] in ("reject", "direct", "proxy")
                and isinstance(group["choices"], list) and group["choices"]
                and (group["choices"] == ["reject"] if group["policy"] == "reject"
                     else set(group["choices"]) <= {"direct", "default", "hy2"})
                and (key not in AD_GROUPS or group["policy"] == "reject")
                and type(group["count"]) is int and group["count"] > 0 and group["shards"],
                "Invalid extension group: " + key)
        total = 0
        for number, part in enumerate(group["shards"], 1):
            sid = part["id"]
            require(sid == f"{key}-{number:03d}" and part["part"] == group["part"]
                    and sid not in normal and len(normal) < 4096
                    and type(part["count"]) is int and part["count"] > 0, "Invalid shard: " + key)
            normal[sid] = part
            total += part["count"]
        require(total == group["count"], "Wrong shard counts: " + key)
        if key == "balanced-combined":
            require(group["ad_guard_for"] == list(AD_GROUPS)
                    and [g["id"] for g in group["ad_guards"]] == list(GUARDS), "Missing ad guards")
            for guard in group["ad_guards"]:
                require(guard["part"] == "names" and type(guard["count"]) is int
                        and 0 < guard["count"] <= 2048, "Invalid ad guard")
                guards[guard["id"]] = guard
        else:
            require("ad_guards" not in group and "ad_guard_for" not in group,
                    "Unexpected guard scope: " + key)
    return normal, guards


def _fetch(index, refs, cache):
    def one(ref):
        name = ref["path"]
        if cache is not None:
            root = Path(cache)
            path = root / name
            require(not root.is_symlink() and not path.parent.is_symlink() and not path.is_symlink()
                    and path.resolve().is_relative_to(root.resolve()), "Unsafe extension cache")
            if path.is_file() and path.stat().st_size == ref["bytes"]:
                data = path.read_bytes()
                if digest(data) == ref["sha256"]:
                    return name, data
        data = _checked(_get(index["pinned"] + name, ref["bytes"], size=ref["bytes"]), ref)
        if cache is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            staged = NamedTemporaryFile(dir=path.parent, delete=False)
            try:
                with staged:
                    staged.write(data)
                Path(staged.name).replace(path)
            finally:
                Path(staged.name).unlink(missing_ok=True)
        return name, data

    with ThreadPoolExecutor(max_workers=4) as pool:
        return dict(pool.map(one, refs))


@_validated
def fetch_mrs(raw: dict[str, bytes], cache: Path | None = None) -> dict[str, bytes]:
    """Optional binary pack, downloaded only from the extension tag bound to the receipt."""
    index, _ = _index(raw)
    normal, guards = _parts(index)
    refs = [_ref(s, "mrs") for s in (*normal.values(), *guards.values()) if "mrs" in s["files"]]
    require(sum(r["bytes"] for r in refs) <= 96 * MIB, "Oversize extension pack")
    return _fetch(index, refs, cache)


@_validated
def fetch_guards(raw: dict[str, bytes], cache: Path | None = None) -> dict[str, bytes]:
    """The two exact-name predicates have no classical shards in clients.tar.gz."""
    index, _ = _index(raw)
    _, guards = _parts(index)
    return _fetch(index, [_ref(s, "sing-box") for s in guards.values()], cache)


def _archive(blob, keep, budget, *, shared_budget=0, indexed=None, optional=()):
    """Stream once. Retain requested data and ad metadata, never extract paths."""
    # Keep the old limit on ordinary members, padding and the archive trailer.
    # Only the indexed positive-only views of the four ad groups may use extra room.
    limit = min(512 * MIB, budget + shared_budget)

    class Stream(gzip.GzipFile):
        def read(self, size=-1):
            require(0 <= size <= limit, "Invalid extension archive read")
            piece = super().read(min(size, limit + 1 - self.tell()))
            require(self.tell() <= limit, "Oversize extension archive")
            return piece

    found, sums, seen = {}, {}, set()
    shared_size = 0
    with Stream(fileobj=io.BytesIO(blob)) as source, tarfile.open(fileobj=source, mode="r|") as tar:
        for item in tar:
            name = item.name
            folded = name.lower()
            require(item.type == tarfile.REGTYPE and item.sparse is None and not item.pax_headers
                    and item.offset_data == item.offset + 512
                    and 0 <= item.size <= 16 * MIB
                    and item.offset_data + item.size <= limit and len(sums) < 10000
                    and folded not in seen and folded != "shared" and not folded.startswith("ad-exceptions.json/")
                    and len(name) <= 240
                    and all(not s.endswith(".") and re.fullmatch(r"[A-Za-z0-9_@!+-][A-Za-z0-9_@!.+-]*", s)
                            for s in name.split("/")), "Invalid extension archive entry")
            seen.add(folded)
            if folded.startswith("shared/"):
                require(name.startswith("shared/") and 0 < item.size <= 3 * MIB, "Invalid positive ad entry")
                shared_size += 512 + (item.size + 511) // 512 * 512
                require(shared_size <= shared_budget, "Oversize or unexpected positive ad archive")
            if folded == "ad-exceptions.json":
                require(shared_budget and name == folded and item.size > 0, "Invalid ad exception report")
            require(item.offset_data + item.size - shared_size <= budget, "Oversize base archive")
            data = tar.extractfile(item).read()
            require(len(data) == item.size, "Truncated extension archive entry")
            sums[name] = digest(data)
            if indexed and name in indexed:
                ref = indexed[name]
                require(item.size == ref["bytes"] and sums[name] == ref["sha256"], "Changed archive file: " + name)
            if name in ("SHA256SUMS", "ad-exceptions.json") or name in keep or name in optional or name in AD_EXAMPLES:
                found[name] = data
        while tail := tar.fileobj.read(MIB):
            require(not any(tail), "Unexpected data after extension archive")
        require(tar.fileobj.tell() - shared_size <= budget, "Oversize base archive")
        require(tar.fileobj.tell() % 512 == 0 and tar.fileobj.tell() - tar.offset >= 1024,
                "Truncated extension archive")
    require(keep <= found.keys() and "SHA256SUMS" in found and (not indexed or indexed.keys() <= sums.keys()),
            "Incomplete extension archive")
    sums.pop("SHA256SUMS")
    expected = {}
    for line in found.pop("SHA256SUMS").decode("ascii").splitlines():
        value, name = line.split("  ")
        require(name not in expected and SHA.fullmatch(value), "Duplicate or invalid archive digest")
        expected[name] = value
    require(sums == expected, "Mismatched extension archive checksums")
    return found, sums


def _ad_changes(group, profile):
    """Index the reported removals by shard, keeping exact names distinct from suffixes."""
    changes = {p["id"]: {} for p in group["shards"]}
    suffixes = 0
    require(isinstance(profile["removed"], list), "Invalid ad exception list")
    for row in profile["removed"]:
        sid, kind, value = row["shard"], row["kind"], row["value"]
        children = row["preserved_children"]
        exact = row.get("preserved_exact_children", [])
        suffix = kind == "domain_suffix"
        require(sid in changes and kind in ("domain", "domain_suffix")
                and len(value) <= 253 and HOST.fullmatch(value) and (kind, value) not in changes[sid]
                and row["includes_children"] is suffix and type(row["apex_retained"]) is bool
                and (suffix or (not row["apex_retained"] and not children and not exact))
                and all(isinstance(names, list) and names == sorted(set(names))
                        and all(len(h) <= 253 and HOST.fullmatch(h) and h.endswith("." + value) for h in names)
                        for names in (children, exact)),
                "Invalid ad exception detail")
        changes[sid][kind, value] = row
        suffixes += suffix
    require(type(profile["suffix_losses"]) is int and profile["suffix_losses"] == suffixes,
            "Wrong ad suffix loss count")
    return changes


def _check_ad_edits(shard, changes, files, sums):
    """Replay the loss report against the verified original, without retaining a second copy of the archive."""
    refs = shard["archive"]
    raw = _inline(shard, files[refs["classical-yaml"]["path"]])["payload"]
    safe = set(raw)
    for kind, value in changes:
        rule = ("+." if kind == "domain_suffix" else "") + value
        require(rule in safe, "Ad exception missing from original shard")
        safe.remove(rule)
    for (_, value), row in changes.items():
        if row["apex_retained"]:
            safe.add(value)
        safe.update("+." + child for child in row["preserved_children"])
        # Older reports omit this field. Exact PRO hosts must never become suffix rules.
        safe.update(row.get("preserved_exact_children", []))
    rules = sorted("DOMAIN-SUFFIX," + h[2:] if h.startswith("+.") else "DOMAIN," + h for h in safe)
    require(rules and digest(("\n".join(rules) + "\n").encode()) == sums["shared/" + refs["classical"]["path"]]
            and digest(("payload:\n" + "".join(f'  - "{r}"\n' for r in rules)).encode())
            == sums["shared/" + refs["classical-yaml"]["path"]], "Wrong projected ad rules")


def _positive_files(groups, sel, files, sums):
    """Account for formats shipped to other clients. Never substitute them for CT's exact guards."""
    shared = {name for name in sums if name.startswith("shared/")}
    positive = "positive_ad_files" in sel
    if positive or "snippets" in sel:
        snippets = {}
        for key, group in groups.items():
            prefix = "shared/" if positive and key in AD_GROUPS else ""
            snippets[key] = [f"RULE-SET,{prefix}classical/{p['id']}.list,{group['policy'].upper()}"
                             for p in group["shards"]]
        require(sel["snippets"] == snippets, "Wrong extension selection snippets")
    if not positive:
        require(not shared and "ad-exceptions.json" not in sums, "Missing positive ad index")
        return
    report = _json(files["ad-exceptions.json"])
    guards = groups["balanced-combined"]["ad_guards"]
    require(report["scope"] == "advertising only" and type(report["hosts"]) is int
            and report["hosts"] == sum(g["count"] for g in guards)
            and report["profiles"].keys() == set(AD_GROUPS), "Invalid ad exception report")
    expected = {}
    for key in AD_GROUPS:
        group = groups[key]
        require(group["family"] == "filter" and group["part"] == "names", "Invalid positive ad group")
        example = files[f"examples/{key}.conf"].decode("utf-8").splitlines()
        require([line for line in example if line and not line.startswith("#")] == snippets[key],
                "Unguarded ad example: " + key)
        changes = _ad_changes(group, report["profiles"][key])
        for shard in group["shards"]:
            sid, refs = shard["id"], shard["archive"]
            require(refs.keys() == AD_FORMATS, "Invalid positive ad formats: " + sid)
            paths = expected[sid] = {fmt: "shared/" + ref["path"] for fmt, ref in refs.items()}
            require(all((sums[path] != refs[fmt]["sha256"]) == bool(changes[sid])
                        for fmt, path in paths.items()), "Ad exception and list disagree: " + sid)
            if changes[sid]:
                _check_ad_edits(shard, changes[sid], files, sums)
    require(sel["positive_ad_files"] == expected
            and shared == {name for paths in expected.values() for name in paths.values()},
            "Wrong positive ad archive contents")


def _selection(index, files, sums):
    groups = index["groups"]
    sel = _json(files["selections.json"])
    _positive_files(groups, sel, files, sums)
    require(all(sel[k] == index[k] for k in ("schema", "enabled", "presets", "exclusive",
                                            "aliases", "platform_before_region"))
            and len(sel["order"]) == len(groups)
            and {s["id"] for s in sel["order"]} == groups.keys(), "Mismatched extension selection")
    for s in sel["order"]:
        g = groups[s["id"]]
        require(s["enabled"] is False and s["part"] == g["part"] and s["choices"] == g["choices"]
                and s["shards"] == [p["id"] for p in g["shards"]]
                and re.fullmatch(r"[A-Za-z0-9_-]+", s["before"]), "Invalid extension selection row")
    for keys in [*sel["presets"].values(), *sel["exclusive"], sel["aliases"].values(),
                 sel["platform_before_region"].values()]:
        require(set(keys) <= groups.keys(), "Unknown extension reference")
    windows = {k: g["validity"] for k, g in groups.items() if "validity" in g}
    require(windows == _json(files["validity.json"]), "Mismatched extension validity")
    for w in windows.values():
        start, refresh, end = (datetime.strptime(w[k], "%Y-%m-%dT%H:%M:%SZ")
                               for k in ("source_utc", "refresh_utc", "expires_utc"))
        require(start < refresh < end and set(w["on_expiry"]) <= groups.keys(), "Invalid expiry window")
    return sel["order"]


@_validated
def service_sources(blob: bytes, receipt: dict) -> tuple[str, str | None]:
    """Bind the offline witnesses to the same release. Never import archived code."""
    require(0 < len(blob) <= 32 * MIB and digest(blob) == receipt["sha256"]["source.tar.gz"],
            "Incorrect extension asset: source.tar.gz")
    files, sums = _archive(blob, {"CORE-INDEX.json", "NOTICES.txt", SERVICE_PATH}, 96 * MIB,
                           optional={ENDPOINTS_PATH})
    require(sums["CORE-INDEX.json"] == receipt["refs"]["feed_index_sha256"]
            and sums["NOTICES.txt"] == receipt["sha256"]["extensions-NOTICES.txt"],
            "Source and feed editions differ")
    # A relocated or second policy must not masquerade as a pre-declaration
    # release. Leave unrelated build inputs, core, notices and licenses alone.
    policies = {p.rsplit("/", 1)[-1]: p for p in (SERVICE_PATH, ENDPOINTS_PATH)}
    for path in sums:
        canonical = policies.get(path.rsplit("/", 1)[-1].lower())
        require(canonical is None or path == canonical, "Noncanonical service policy path: " + path)
    services = files[SERVICE_PATH].decode("utf-8")
    endpoints = files[ENDPOINTS_PATH].decode("utf-8") if ENDPOINTS_PATH in files else None
    app_bindings(services, endpoints)
    return services, endpoints


def _read(raw):
    index, receipt = _index(raw)
    parts, guards = _parts(index)
    for name, limit in (("clients.tar.gz", 128), ("extensions-NOTICES.txt", 4)):
        require(0 < len(raw[name]) <= limit * MIB and digest(raw[name]) == receipt["sha256"][name],
                "Incorrect extension asset: " + name)
    services = service_sources(raw["source.tar.gz"], receipt)
    indexed = {}
    for key, group in index["groups"].items():
        for part in group["shards"]:
            formats = {"classical", "classical-yaml"}
            if key in AD_GROUPS:
                formats.update(AD_FORMATS.intersection(part["archive"]))
            for fmt in formats:
                ref = _ref(part, fmt)
                # Domain-only Mihomo is the classical list, including its digest and size.
                require(indexed.setdefault(ref["path"], ref) == ref, "Conflicting archive references")
    yaml_files = {name for name in indexed if name.startswith("classical-yaml/")}
    files, sums = _archive(raw["clients.tar.gz"],
                           yaml_files | {"mrs-providers.yaml", "selections.json", "validity.json",
                                         "NOTICES.txt"}, 384 * MIB, shared_budget=192 * MIB, indexed=indexed)
    require(sums["NOTICES.txt"] == receipt["sha256"]["extensions-NOTICES.txt"]
            and {p for p in sums if p.startswith("classical/")} == {p for p in indexed if p.startswith("classical/")}
            and {p for p in sums if p.startswith("classical-yaml/")} == yaml_files,
            "Unindexed classical rule or mismatched notices")
    providers = {}
    for part in (*parts.values(), *guards.values()):
        if "mrs" in part["files"]:
            ref = _ref(part, "mrs")
            providers[part["id"]] = {"type": "file", "behavior": BEHAVIOR[part["part"]],
                                      "path": "./" + ref["path"], "format": "mrs"}
    require(_json(files["mrs-providers.yaml"])["rule-providers"] == providers,
            "Incomplete or different MRS provider set")
    return index, _selection(index, files, sums), files, guards, services


HOST = re.compile(r"[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63})*")


def _guard(guard, raw):
    ref = _ref(guard, "sing-box")
    doc = _json(_checked(raw[ref["path"]], ref))
    rules = doc["rules"]
    require(doc["version"] == 3 and len(rules) == 1 and set(rules[0]) == {"domain"},
            "Ad exceptions must be exact names only")
    names = rules[0]["domain"]
    require(isinstance(names, list) and len(names) == guard["count"] and names == sorted(set(names))
            and all(len(s) <= 253 and "." in s and HOST.fullmatch(s) for s in names),
            "Invalid exact ad exception")
    return names


def _file(part, ref, fmt, behavior):
    return {"id": part["id"], "count": part["count"], "format": fmt, "behavior": behavior,
            **{k: ref[k] for k in ("path", "bytes", "sha256")}}


@_validated
def inventory(raw: dict[str, bytes]) -> tuple[dict[str, bytes], dict]:
    """Catalog disabled groups, preserving shard order, expiry and ad-only predicates."""
    index, order, files, guards, (services, endpoints) = _read(raw)
    output, groups, guard_rows = {}, {}, {}
    native = {k for k in raw if k.startswith("mrs/")}
    supplied_guards = [k for k, g in guards.items() if _ref(g, "sing-box")["path"] in raw]
    require(not supplied_guards or len(supplied_guards) == len(guards), "Incomplete ad guard pair")
    guard_domains = {key: _guard(guards[key], raw) for key in supplied_guards}

    def materialize(part, guard=False):
        if native and "mrs" in part["files"]:
            ref = _ref(part, "mrs")
            path = ref["path"]
            require(path in raw, "Incomplete MRS pack: " + path)
            output[path] = _checked(raw[path], ref)
            return _file(part, ref, "mrs", BEHAVIOR[part["part"]])
        if not guard:
            ref = _ref(part, "classical-yaml")
            output[ref["path"]] = files[ref["path"]]
            return _file(part, ref, "yaml", "classical")
        if part["id"] not in guard_domains:
            return {**_file(part, _ref(part, "mrs"), "mrs", "domain"), "included": False}
        path = "domain/" + part["id"] + ".yaml"
        names = guard_domains[part["id"]]
        output[path] = data = ("payload:\n" + "".join(f'  - "{h}"\n' for h in names)).encode()
        ref = {"path": path, "bytes": len(data), "sha256": digest(data)}
        return {**_file(part, ref, "yaml", "domain"), "source": _ref(part, "sing-box")}

    for key, part in guards.items():
        guard_rows[key] = materialize(part, guard=True)
    for row in order:
        key = row["id"]
        group = index["groups"][key]
        groups[key] = {**row, "family": group["family"], "policy": group["policy"],
                       "count": group["count"], "validity": group.get("validity"),
                       "shards": [materialize(p) for p in group["shards"]],
                       "ad_guards": list(GUARDS) if key in AD_GROUPS else []}
    require(native <= output.keys(), "Unindexed MRS files")
    report = {k: index[k] for k in ("schema", "enabled", "tag", "source_commit", "aliases",
                                    "exclusive", "platform_before_region", "presets")}
    report.update(canonical_tag=index["core"]["canonical_tag"], groups=groups, guards=guard_rows,
                  public_services=services, app_endpoints=endpoints,
                  order=list(groups), files=len(output), index_sha256=digest(raw["extensions-index.json"]),
                  notices={"file": "extensions-NOTICES.txt", "sha256": digest(raw["extensions-NOTICES.txt"])},
                  counts={"groups": len(groups), "shards": sum(len(g["shards"]) for g in groups.values()),
                          "rules": sum(g["count"] for g in groups.values()),
                          "validity": sum(g["validity"] is not None for g in groups.values()),
                          "guards": len(guards), "guard_domains": sum(g["count"] for g in guards.values())})
    return output, report


def _inline(part, blob):
    """Read the published quoted-scalar subset, verifying the parallel plain list."""
    head, *lines = blob.decode("ascii").splitlines()
    require(head == "payload:" and len(lines) == part["count"], "Wrong extension payload count")
    payload, original = [], bytearray()
    for line in lines:
        require(line.startswith('  - "') and line.endswith('"'), "Unexpected extension YAML")
        value = line[5:-1]
        original.extend((value + "\n").encode("ascii"))
        kind, item = value.split(",", 1)
        if part["part"] == "names":
            require(kind in ("DOMAIN", "DOMAIN-SUFFIX") and len(item) <= 253 and HOST.fullmatch(item),
                    "Unexpected extension domain rule")
            payload.append(("+." if kind == "DOMAIN-SUFFIX" else "") + item)
        else:
            network = ipaddress.ip_network(item)
            require(kind == ("IP-CIDR" if network.version == 4 else "IP-CIDR6")
                    and network.prefixlen > 0, "Unexpected extension network rule")
            payload.append(item)
    _checked(original, _ref(part, "classical"))
    return {"behavior": BEHAVIOR[part["part"]], "payload": payload}


@_validated
def to_inline(raw: dict[str, bytes]) -> tuple[dict, dict]:
    """Return inactive Mihomo providers and selectable shard IDs, with no network I/O."""
    index, order, files, guards, _ = _read(raw)
    groups, labels = {}, {}
    for row in order:
        key = row["id"]
        labels[key] = []
        for part in index["groups"][key]["shards"]:
            name = "ext-" + part["id"]
            groups[name] = _inline(part, files[_ref(part, "classical-yaml")["path"]])
            labels[key].append(name)
    for key, guard in guards.items():
        groups["ext-" + key] = {"behavior": "domain", "payload": _guard(guard, raw)}
    return groups, labels
