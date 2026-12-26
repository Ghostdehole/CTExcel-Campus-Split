"""Offline attribution checks for already authenticated upstream release files."""
import io
from pathlib import Path
import re
import tarfile
from urllib.parse import urlsplit

from .fetch_release import _json
from .release_rules import digest, require


# The release embeds its license texts verbatim under their upstream filenames.
# Never refresh these pins automatically. A changed grant needs a new review.
EMBEDDED = {
    "AWAvenue-GPL-3.0.txt": "589ed823e9a84c56feb95ac58e7cf384626b9cbf4fda2a907bc36e103de1bad2",
    "IPverse-CC0.txt": "a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499",
    "Loyalsoldier-CC-BY-SA-4.0.txt": "5e436ff8ffbb77d8607220e9bce20c8915d860010feeb6c1ebef5a85688e9b39",
    "Loyalsoldier-GPL-3.0.txt": "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986",
    "Misaka-CC-BY-SA-4.0.txt": "22df26751af5b0fce8ded5d850709cb669669b5b200bbcd3873e74232bd644ec",
    "PhishDestroy-MIT.txt": "362a139d27061c725cdaad49d3ba2e61501cdfb33bcdf640c153aa259c8716f4",
    "PhishIndex-MIT.txt": "6c896defc9d46fd705074d34a3bf617f78699459c0d3f458dcfed6dcf70aef24",
    "V2Fly.txt": "b9d84a22870d3f21c91a4c6e410c9cc51d00902f5233ad0c84011479244bf7d2",
    "XUEHANGAI-MIT.txt": "7ca87873938f4f6b8d0cc3d4b5df94f05e1a1794a948b5b1d1b0881832331c62",
    "anti-AD-MIT.txt": "e38459549a64f11ecf1477053768ef89eb2939a9aa5573f51a31461086357a34",
    "felixonmars-WTFPL.txt": "f9e00539c44942d94e3c6d20f0c90e63e810ea181b10f16a252c93e4ea5cefd7",
    "gaoyifan-MIT.txt": "8f4d03a581484143945a9fac471c3b669d5aada68361fd1f25886c3ddbdd786a",
}
LOCAL_NAMES = {"V2Fly.txt": "v2fly-MIT.txt", "felixonmars-WTFPL.txt": "felixonmars-WTFPL-2.0.txt"}
SUPPLEMENTAL = {
    "Chromium-BSD-3-Clause.txt": "368cca1106be99d39ecd32a38d8305585d802a475effb66380b91ffc9bcf709b",
    "DB-IP-CC-BY-4.0.txt": "9ba9550ad48438d0836ddab3da480b3b69ffa0aac7b7878b5a0039e7ab429411",
    "GFWList-COPYING.txt": "dc626520dcd53a22f727af3ee42c770e56c97a64fe3adb063799d8ab032fe551",
    "Loyalsoldier-domain-list-custom-MIT.txt": "35f18e0331a1ecd1835400c50e3b367c2ce09f6c13d91c4a0f3cb11f71d3bbc3",
    "WindowsSpyBlocker-MIT.txt": "2f39b073aeaa8761f239f5b598d8b08acb3188153b2a8c7aa8b10f03a4d74bc3",
}
SOURCE_FILES = {
    "anti-ad-license.txt": "anti-AD-MIT.txt",
    "terms-geoip-LICENSE": "Loyalsoldier-CC-BY-SA-4.0.txt",
    "terms-geoip-LICENSE-GPL": "Loyalsoldier-GPL-3.0.txt",
}
EXTENSION_TERMS = {
    "awa": ("GPL-3.0-only", "AWAvenue-GPL-3.0.txt"),
    "hagezi": ("GPL-3.0-only", "Loyalsoldier-GPL-3.0.txt"),
    "dlc": ("MIT", "V2Fly.txt"),
    "pd": ("MIT", "PhishDestroy-MIT.txt"),
}


def _local_notice(root, sections):
    directory = root / "LICENSES"
    notice = root / "THIRD_PARTY_NOTICES.md"
    require(not directory.is_symlink() and directory.is_dir() and
            not notice.is_symlink() and notice.is_file(), "Missing notice or unsafe license directory")
    names = {LOCAL_NAMES.get(key, key): value for key, value in EMBEDDED.items()}
    names.update(SUPPLEMENTAL)
    require({p.name for p in directory.iterdir()} == names.keys(), "Review the license inventory")
    for name, expected in names.items():
        path = directory / name
        require(not path.is_symlink() and path.is_file(), "Unsafe license file: " + name)
        text = path.read_bytes()
        require(digest(text) == expected, "Missing or changed license: " + name)
        if name not in SUPPLEMENTAL:
            require(text == sections[name], "Upstream license differs from the local text: " + name)

    body = notice.read_text(encoding="utf-8")
    links = re.findall(r"\]\(([^)\n]+)\)", body)
    require(len(links) == body.count("]("), "Malformed notice link")
    local = set()
    for link in links:
        if link.startswith(("https://", "http://")):
            require(urlsplit(link).hostname and not re.search(r"\s", link), "Invalid source URL")
        else:
            local.add(link)
    expected_links = {"LICENSES/" + name for name in names}
    require(local - {"LICENSES/"} == expected_links, "Missing or unapproved local notice link")
    require({"https://db-ip.com/", "https://github.com/Ghostdehole/routing-rules/releases",
             "http://someonewhocares.org/hosts/"} <= set(links)
            and all(term in body for term in ("CTExcel Campus Split", "2026-12-26", "GPL 第 3 版",
                                              "IP Geolocation by", "Dan Pollock", "resolverCatalog",
                                              "data/core-NOTICES.txt", "data/NOTICES.txt")),
            "Missing attribution, date, license or release notice reference")
    return len(local)


def _archive(name, blob, expected):
    """Compare the relevant members in place. No filesystem extraction or execution."""
    remaining = set(expected)
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r|gz") as archive:
        for i, info in enumerate(archive):
            require(i < 10000 and info.offset_data + info.size <= 512 * 1024 * 1024,
                    "Archive outside reviewed size limits: " + name)
            if info.name not in expected:
                continue
            payload = expected[info.name]
            require(info.name in remaining and info.isfile() and not info.sparse
                    and info.size == len(payload) and archive.extractfile(info).read() == payload,
                    "Invalid or duplicate license: " + name + "/" + info.name)
            remaining.remove(info.name)
    require(not remaining, f"Missing license material in {name}: {sorted(remaining)}")
    return len(expected)


def _archives(raw, sections):
    count = 0
    for name in ("geodata-srs.tar.gz", "geodata-mrs.tar.gz"):
        if name in raw:
            count += _archive(name, raw[name], {"NOTICES.txt": raw["feed-NOTICES.txt"]})
    for name in ("source.tar.gz", "clients.tar.gz"):
        if name not in raw:
            continue
        matches = {"licenses/" + key: value for key, value in sections.items()}
        matches["NOTICES.txt"] = raw["extensions-NOTICES.txt"]
        if name == "source.tar.gz":
            matches["CORE-NOTICES.txt"] = raw["NOTICES.txt"]
            for origin, (_, filename) in EXTENSION_TERMS.items():
                matches[f"inputs/{origin}/LICENSE"] = sections[filename]
        count += _archive(name, raw[name], matches)
    return count


def _extensions(raw, receipt):
    # Hash lists in the core download alone do not mean that any extension was used.
    if "clients.tar.gz" in raw or "source.tar.gz" in raw:
        require({"extensions-index.json", "extensions-NOTICES.txt", "source.tar.gz"} <= raw.keys(),
                "Distributing extensions requires their index, notices and corresponding source")
    if "extensions-index.json" not in raw:
        return 0
    index = _json(raw["extensions-index.json"])
    refs = receipt["refs"]
    require(index["tag"] == refs["extensions"] and index["licenses"] == "NOTICES.txt"
            and index["source_commit"] == refs["commit"] and index["core"]["feed_tag"] == refs["feed"]
            and index["source"] == "source.tar.gz" and index["groups"], "Unbound extension licenses")
    for key, group in index["groups"].items():
        attribution = group["attribution"]
        require(attribution["notice"] == "NOTICES.txt" and attribution["original_terms_apply"] is True,
                "Missing extension attribution: " + key)
        origins = {item.split("/")[0] for item in attribution["inputs"]}
        require(origins == attribution["terms"].keys(), "Uncredited extension input: " + key)
        for origin, terms in attribution["terms"].items():
            require(origin in EXTENSION_TERMS and terms["license"] == EXTENSION_TERMS[origin][0]
                    and terms["file"] == "licenses/" + EXTENSION_TERMS[origin][1],
                    "Review extension terms: " + key)
    return len(index["groups"])


def check_notices(root: Path, raw: dict[str, bytes], blobs: dict[str, bytes]) -> dict[str, int]:
    """Check the release/notice chain before rendering. Never read stale generated data/."""
    try:
        receipt = _json(raw["release.json"])
        manifest = _json(raw["manifest.json"])
        core, feed = raw["NOTICES.txt"], raw["feed-NOTICES.txt"]
        for key in ("manifest.json", "NOTICES.txt", "feed-NOTICES.txt", "cn-bgp-provenance.json",
                    "extensions-NOTICES.txt", "extensions-index.json", "clients.tar.gz", "source.tar.gz",
                    "geodata-srs.tar.gz", "geodata-mrs.tar.gz"):
            if key in raw:
                require(digest(raw[key]) == receipt["sha256"][key], "Receipt mismatch: " + key)
        require(blobs["NOTICES.txt"] == feed and feed.startswith(core + b"\n\n"),
                "Router, client and core notices disagree")
        require(manifest["assets"]["NOTICES.txt"] == {"sha256": digest(core), "size": len(core)},
                "Core notice does not match its manifest")

        # Upstream appends each text after two LF delimiters and the license name.
        # Split the whole section so prefixes, truncations and duplicates cannot pass.
        fields = re.split(rb"\n\n([A-Za-z0-9._-]+\.txt)\n\n", core)
        sections = {k.decode("ascii"): v for k, v in zip(fields[1::2], fields[2::2])}
        require(len(fields) == 1 + 2 * len(EMBEDDED) and sections.keys() == EMBEDDED.keys(),
                "Unknown or missing license in the upstream notices")
        for source, name in SOURCE_FILES.items():
            record = manifest["sources"][source]
            require(record["sha256"] == EMBEDDED[name] and record["size"] == len(sections[name]),
                    "Source license drift: " + source)
        if "cn-bgp-provenance.json" in raw:
            bgp = _json(raw["cn-bgp-provenance.json"])
            require(bgp["license"] == "CC-BY-SA-4.0" and
                    bgp["license_sha256"] == EMBEDDED["Misaka-CC-BY-SA-4.0.txt"],
                    "Changed cn-bgp-agreement terms")
        links = _local_notice(Path(root), {LOCAL_NAMES.get(k, k): v for k, v in sections.items()})
        extensions = _extensions(raw, receipt)
        return {"license_files": len(sections) + len(SUPPLEMENTAL), "embedded_licenses": len(sections),
                "supplemental_licenses": len(SUPPLEMENTAL), "manifest_licenses": len(SOURCE_FILES),
                "local_notice_links": links, "extension_groups": extensions,
                "archive_notice_files": _archives(raw, sections)}
    except (KeyError, AttributeError, TypeError, OSError, EOFError, tarfile.TarError) as exc:
        raise ValueError(f"Incomplete release notice material: {exc}") from exc
