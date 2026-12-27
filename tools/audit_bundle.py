"""Verify both ZIP inventories, provenance and runnable payload before upload."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
from zipfile import ZipFile

from .build import coverage, stats_for
from .bundle import APP, dumps, public_code
from .catalog import complete_core
from .catalog_page import directory
from .choices import TIMED, as_csv, validity_fields
from .fetch_release import _json
from .publish import _local
from .release_rules import digest, read_order, require, unpack
from .render import render

DATA = {"manifest.json": "manifest.json", "core-NOTICES.txt": "NOTICES.txt",
        "NOTICES.txt": "feed-NOTICES.txt", "extensions-NOTICES.txt": "extensions-NOTICES.txt",
        "cn-bgp-provenance.json": "cn-bgp-provenance.json"}
REPORTS = {"bindings.json", "checks.json", "coverage.md", "reachability.json"}
DECODED = {"core", "geodata", "extensions"}
POLICY = {"policy", "options", "strict", "strict-policy", "dns", "sing-box"}
GUARDS = {"sing-box/ad-guard-cn.json", "sing-box/ad-guard-world.json"}


def _inventory(zf, required):
    rows = zf.infolist()
    require(len(rows) == len(required) and set(zf.namelist()) == set(required),
            "Unexpected, duplicate or missing ZIP member")
    for row in rows:
        require(row.filename == row.orig_filename and not row.is_dir()
                and (row.external_attr >> 16) & 0o170000 == 0o100000
                and 0 < row.file_size <= 512 << 20 and not row.flag_bits & 1,
                "Not an ordinary file: " + row.filename)


def _hash(zf, name):
    h = sha256()
    with zf.open(name) as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _runtime(zf, code):
    for name, body in code.items():
        item = zf.read(name)
        if name.endswith((".cmd", ".ps1")):
            require(b"\n" not in item.replace(b"\r\n", b"") and
                    (not name.endswith(".ps1") or item.startswith(b"\xef\xbb\xbf")),
                    "PowerShell 5.1 / Windows encoding mismatch: " + name)
            item, body = (v.replace(b"\r\n", b"\n") for v in (item, body))
        require(item == body, "Changed runtime: " + name)


def _providers(app, metadata):
    template = metadata["template"]
    info = app.getinfo("data/rules.template")
    require(1_000_000 <= info.file_size == template["bytes"] <= 256 << 20, "Template size mismatch")
    body = app.read(info)
    require(digest(body) == template["sha256"], "Inline template does not match published metadata")
    names = re.findall(rb"(?m)^  ([a-z0-9_-]+):$", body.split(b"\nrule-providers:\n", 1)[1])
    groups = {name.decode("ascii") for name in names}
    selection, counts = metadata["selection"], metadata["counts"]
    active = [row["provider"] for row in selection["plan"] if "provider" in row]
    require(len(names) == len(groups) == counts["providers"]
            and len(set(active)) == len(active) == counts["active_providers"] and set(active) <= groups
            and set(selection["ip"]) <= groups, "Provider inventory mismatch")
    require(all(set(row["parts"]) <= groups and (not row["anchor"] or row["anchor"] in active)
                for row in selection["options"]), "Selector references a missing group or anchor")
    require(app.read("data/catalog.csv") == as_csv(selection), "Catalog and selection metadata differ")


def _windows(selection, index):
    """Bind both UTC boundaries and the fallback to the same archived release."""
    groups = index["groups"]
    require(TIMED <= groups.keys(), "Missing time-limited protections")
    expected = {"ext:" + key: validity_fields(key, record) for key, record in groups.items()
                if key in TIMED or record.get("validity")}
    fields = {"source_utc", "expires", "fallback"}
    rows = [row for row in selection["options"] if row["id"] in expected or fields & row.keys()]
    actual = {row["id"]: {k: row[k] for k in fields & row.keys()} for row in rows}
    require(len(rows) == len(actual) and actual == expected, "Changed protection windows or fallback")


def _policies(source, tag, index):
    """Check the editable copies against the same bounded, content-addressed router snapshot."""
    manifest = _json(source.read("source/upstream/router-manifest.json"))
    native = manifest["native"]
    detail = dict(manifest["router"], _selectors=native["selectors"],
                  _selectors_sha256=native["selectors_sha256"],
                  _policy_sha256=index["core"]["policy_sha256"])
    blobs = unpack(source.read("source/upstream/router.tar.gz"), tag, detail)
    policies = {k for k in blobs if k.endswith(".json")}
    require(policies == {k + ".json" for k in POLICY}, "Unexpected router policy inventory")
    for name in policies:
        require(source.read("source/policy/" + name) == blobs[name],
                "Archived policy differs from router snapshot: " + name)
    return blobs, native["srs"]


def _decoded_core(source, blobs):
    """A single binary is decoded once, including aliases that reuse another provider."""
    decoded = _json(source.read("source/decoded/core.json"))
    require(decoded.keys() == {k for k in blobs if k.endswith(".srs")}, "Decoded core inventory differs")
    seen = {}
    for path, rules in decoded.items():
        require(isinstance(rules, list) and rules and seen.setdefault(blobs[path], rules) == rules,
                "Invalid or inconsistent decoded core: " + path)
    return decoded


def _restore_template(source, metadata, groups, plan, regression):
    """Replay the builder's order; archived extensions already contain exact-host exceptions."""
    selection = metadata["selection"]
    require(dumps(selection["plan"]) == dumps(plan), "Archived core and selection plan differ")
    for section, prefix in (("geodata", "geo-"), ("extensions", "ext-")):
        extra = _json(source.read("source/decoded/" + section + ".json"))
        require(extra and not groups.keys() & extra.keys(), "Overlapping or empty " + section)
        for name, group in extra.items():
            require(name.startswith(prefix) and isinstance(group, dict)
                    and group.keys() == {"behavior", "payload"}
                    and group["behavior"] in ("domain", "classical", "ipcidr")
                    and isinstance(group["payload"], list) and group["payload"]
                    and all(isinstance(v, str) and v for v in group["payload"]),
                    "Invalid decoded provider: " + name)
        groups.update(extra)
    addresses = [k for k, g in groups.items() if g["behavior"] == "ipcidr"]
    require(selection["ip"] == addresses, "Changed address provider order")
    active = [row["provider"] for row in plan if "provider" in row]
    dns = sum(groups[k]["behavior"] != "ipcidr" for k in active)
    ports = sum(len(row.get("ports", [])) for row in plan)
    late = sum(row["lookup"] for row in plan if "provider" in row
               and groups[row["provider"]]["behavior"] == "ipcidr")
    totals = dict(providers=len(groups), active_providers=len(active),
                  matchers=sum(len(g["payload"]) for g in groups.values()),
                  active_matchers=sum(len(groups[k]["payload"]) for k in active),
                  rules=len(active) + ports + late + 1, dns_rules=dns, fake_rules=dns + 1)
    require(all(type(regression.get(k)) is int and regression[k] == v for k, v in totals.items()),
            "Decoded rule counts differ from checks.json")
    body = render(metadata["upstream"]["tag"], groups, plan).encode("utf-8")
    require(metadata["template"] == {"bytes": len(body), "sha256": digest(body)},
            "Decoded material does not reproduce the inline template")
    return totals


def _material(app, source, metadata, checks, index):
    """Verify the archived projection without launching a compiler or reading an external cache."""
    blobs, labels = _policies(source, metadata["upstream"]["tag"], index)
    raw = {name: source.read("source/upstream/" + name) for name in ("policy.json", "catalog.json")}
    decoded = _decoded_core(source, blobs)
    groups, plan, mapping = complete_core(raw, blobs, read_order(blobs), decoded)
    del decoded, blobs
    require(app.read("data/bindings.json") == dumps(mapping), "Decoded core and bindings differ")
    totals = _restore_template(source, metadata, groups, plan, checks["regression"])
    geo = {k.rsplit("-", 1)[0] for k in groups if k.startswith("geo-")}
    require(len(geo) == labels, "Decoded geographic labels differ from upstream")
    counts = stats_for(groups, plan, mapping, geo, index["groups"], totals)
    require(counts == metadata["counts"], "Decoded inventory and published counts differ")


def _coverage(app, metadata, checks):
    require(app.read("data/coverage.md") == coverage(metadata, checks).encode("utf-8"),
            "Coverage report differs from published metadata and checks")


def audit(folder, run):
    tag, pin, _ = _local(folder, str(run))
    metadata = json.loads((folder / "sources.json").read_bytes())
    code = public_code()
    guards = metadata["guards"]
    require(guards.keys() == GUARDS, "Incomplete advertising exceptions")
    expected = {"source/upstream/" + k: v for k, v in pin["sha256"].items()}
    expected.update({"source/guards/" + k: v for k, v in guards.items()})
    extra = {"source/decoded/" + k + ".json" for k in DECODED} | {
        "source/policy/" + k + ".json" for k in POLICY}
    app_files = {"data/" + k for k in DATA.keys() | REPORTS | {
        "rules.template", "catalog.csv", "catalog.html", "sources.json"}}
    with ZipFile(folder / APP) as app, ZipFile(folder / "source.zip") as source:
        _inventory(app, code.keys() | app_files)
        _inventory(source, code.keys() | expected.keys() | extra | {"source/upstream-meta.json"})
        _runtime(app, code)
        _runtime(source, code)
        require(source.read("source/upstream-meta.json") == dumps(pin)
                and app.read("data/sources.json") == dumps(metadata), "Mismatched release metadata")
        for name, sha in expected.items():
            require(_hash(source, name) == sha, "Archived input changed: " + name)
        for name, key in DATA.items():
            require(_hash(app, "data/" + name) == pin["sha256"][key], "Unverified notice or source: " + name)
        _providers(app, metadata)
        index = _json(source.read("source/upstream/extensions-index.json"))
        _windows(metadata["selection"], index)
        checks = _json(app.read("data/checks.json"))
        _material(app, source, metadata, checks, index)
        _coverage(app, metadata, checks)
        inventory = checks["availability"]
        witnesses = _json(app.read("data/reachability.json"))["witnesses"]
        require(app.read("data/catalog.html") == directory(metadata, inventory, witnesses, app.read("data/rules.template")),
                "Offline catalog and published rules differ")
    print("Verified Windows package, sources and hashes", tag)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path)
    parser.add_argument("--run", type=int, required=True)
    args = parser.parse_args()
    audit(args.dist, args.run)
