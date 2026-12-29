"""Produce deterministic, portable downloads. Never zip the working directory."""
import json
from pathlib import Path
import re
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo

from .project import ROOT
from .release_rules import digest, require

APP = "CTExcel-Campus-Split.zip"
PORTABLE = ("Generate.ps1", "Snapshot.ps1", "Choices.ps1", "Generate.cmd", "Generate-Active.cmd",
            "Check-Links.cmd", "Update-Rules.cmd", "Refresh-DNS.cmd", "README.md", "使用说明.txt",
            "THIRD_PARTY_NOTICES.md", "docs/双线排障.md", "Choices.example.txt", "Choices.metered.txt")
POLICIES = ("campus.json", "resolvers.json", "families.json", "precedence.json")
MODULES = ("__init__", "audit_bundle", "build", "bundle", "catalog", "catalog_page", "check_addresses", "check_notices",
           "check_update", "choices",
           "extensions", "fetch_release", "geodata", "inline_geo", "install_tools", "mihomo_regex",
           "precedence", "precedence_ip", "project", "publish", "reachability", "release_rules",
           "render", "selection_order", "storage", "verify")
SAMPLES = ("cases.json", "regional.json", "services.json")


def dumps(obj):
    return (json.dumps(obj, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n").encode()


def write_zip(path, records):
    names = set()
    with ZipFile(path, "w", allowZip64=True) as zf:
        for name, body in sorted(records.items()):
            require(name and not name.startswith("/") and not set(name.split("/")) & {"", ".", ".."}
                    and not re.search(r"[\\:\x00-\x1f]", name) and name.lower() not in names,
                    "Unsafe archive name " + name)
            names.add(name.lower())
            row = ZipInfo(name, (2020, 1, 1, 0, 0, 0))
            row.create_system, row.external_attr = 3, 0o100644 << 16
            if name.endswith(".ps1") or name.endswith(".cmd"):
                body = body.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
                if name.endswith(".ps1"):
                    require(body.startswith(b"\xef\xbb\xbf"), "Missing PS 5.1 UTF-8 BOM: " + name)
            zf.writestr(row, body, compress_type=ZIP_STORED if name.endswith(".gz") else ZIP_DEFLATED,
                        compresslevel=None if name.endswith(".gz") else 6)
    with ZipFile(path) as zf:
        require(zf.testzip() is None and set(zf.namelist()) == records.keys(), "ZIP round trip failed")


def public_code():
    paths = [*PORTABLE, "tools/catalog.html.in", *("tools/" + f + ".py" for f in MODULES), *("policy/" + f for f in POLICIES),
             *("tests/" + f for f in SAMPLES)]
    # Only license files already identified by check_notices can be distributed.
    paths.extend("LICENSES/" + p.name for p in sorted((ROOT / "LICENSES").glob("*.txt")))
    result = {}
    for name in paths:
        path = ROOT / name
        require(path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(ROOT)
                and path.stat().st_size <= 2**21, "Missing or unsafe public file: " + name)
        result[name] = path.read_bytes()
    return result


def bundle(out: Path, sources, template: bytes, csv: bytes, raw, guards, docs, material):
    """Only source.zip holds the archived inputs. It can reproduce this edition offline."""
    out.mkdir(exist_ok=True, parents=True)
    require(not any(out.iterdir()), "Use an empty output directory")
    report = dumps(sources)
    require(len(report) <= 4 << 20 and len(template) <= 256 << 20, "Windows update limit exceeded")
    code = public_code()
    base = dict(code)
    base.update({"data/rules.template": template, "data/sources.json": report,
                 "data/catalog.csv": csv, "data/manifest.json": raw["manifest.json"],
                 "data/core-NOTICES.txt": raw["NOTICES.txt"], "data/NOTICES.txt": raw["feed-NOTICES.txt"],
                 "data/extensions-NOTICES.txt": raw["extensions-NOTICES.txt"],
                 "data/cn-bgp-provenance.json": raw["cn-bgp-provenance.json"]})
    base.update({"data/" + name: value for name, value in docs.items()})
    write_zip(out / APP, base)
    require((out / APP).stat().st_size <= 96 << 20, "Client package is too large")
    archive = {**code, "source/upstream-meta.json": dumps(sources["upstream"])}
    archive.update({"source/upstream/" + k: v for k, v in raw.items()})
    archive.update({"source/guards/" + k: v for k, v in guards.items()})
    archive.update({"source/" + k: v for k, v in material.items()})
    write_zip(out / "source.zip", archive)
    (out / "sources.json").write_bytes(report)
    paths = sorted(out.iterdir())
    (out / "SHA256SUMS").write_text("".join(f"{digest(p.read_bytes())}  {p.name}\n" for p in paths),
                                    encoding="ascii", newline="\n")
