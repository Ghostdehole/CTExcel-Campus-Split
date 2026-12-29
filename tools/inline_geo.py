"""Build opt-in, inline Mihomo providers from the published GeoData SRS archive."""
from collections import defaultdict
from ipaddress import ip_network
from pathlib import Path
import re

from . import geodata, release_rules
from .fetch_release import _json
from .project import HOST, convert_name, values
from .release_rules import require


ARCHIVE = "geodata-srs.tar.gz"
ESCAPE = str.maketrans({"_": "_us_", "@": "_at_", "!": "_not_"})


def _archive(raw):
    # Reuse the bounded, flat, checksum-checked in-memory archive reader.
    manifest = _json(raw["router-manifest.json"])
    native = manifest["native"]
    tag = manifest["canonical_tag"]
    files = geodata._unpack(raw[ARCHIVE], native["archive"]["srs"], tag, ARCHIVE)
    index = _json(files.pop("index.json"))
    files.pop("NOTICES.txt")
    records = index["labels"]
    require(index["canonical_tag"] == tag and index["enabled"] is False
            and isinstance(records, dict) and len(records) == native["srs"] > 0
            and {key + ".srs" for key in records} == files.keys(),
            "Mismatched GeoData label inventory")
    for label, record in records.items():
        require(geodata.LABEL.fullmatch(label) and len(label) <= 122
                and label != "geoip-cn-without-bgp" and files[label + ".srs"].startswith(b"SRS")
                and isinstance(record["providers"], dict) and type(record["members"]) is int,
                "Invalid GeoData label or rule set")
    return files, records


def _split(label, rows):
    """Only deduplicate inside one provider. Distinct labels stay independently selectable."""
    ip = label.startswith("geoip-")
    parts = defaultdict(set)
    require(isinstance(rows, list) and rows, "Empty geographic rule set: " + label)
    for rule in rows:
        require(isinstance(rule, dict) and len(rule) == 1, "Unsupported GeoData rule: " + label)
        kind, data = next(iter(rule.items()))
        require((kind == "ip_cidr") if ip else kind in (
            "domain", "domain_suffix", "domain_regex", "domain_keyword"),
                "Unexpected GeoData matcher in " + label)
        entries = values(data)
        require(entries and all(isinstance(value, str) and value for value in entries),
                "Invalid GeoData entry: " + label)
        for value in entries:
            if ip:
                parts["ipcidr"].add(str(ip_network(value)))
            elif kind == "domain_keyword":
                # This optional catalog shares the route/DNS regex evaluator. A
                # keyword is a literal substring, not an apex, suffix or pattern.
                require(len(value) <= 253 and HOST.fullmatch(value) and re.search(r"[a-z0-9]", value),
                        "Unsafe GeoSite keyword in " + label)
                behavior, entry = convert_name("domain_regex", value.replace(".", r"\."))
                parts[behavior].add(entry)
            else:
                behavior, entry = convert_name(kind, value)
                parts[behavior].add(entry)
    return parts


def to_inline(raw: dict[str, bytes], core: Path) -> tuple[dict, dict]:
    """Convert every published selector, without attaching a route or enabling any of them."""
    try:
        files, records = _archive(raw)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("Malformed GeoData manifest or archive") from exc
    decoded = release_rules.decode(core, files, order=None)
    require(decoded.keys() == files.keys(), "Incomplete GeoData decode")
    groups, labels = {}, {}
    for key in sorted(records):
        parts = _split(key, decoded[key + ".srs"])
        expected = {"classical" if kind == "residual" else kind for kind in records[key]["providers"]}
        require(parts.keys() == expected, "Changed GeoData provider types: " + key)
        require(sum(map(len, parts.values())) == records[key]["members"],
                "Changed GeoData member count: " + key)
        labels[key] = []
        for behavior in ("domain", "ipcidr", "classical"):
            if behavior not in parts:
                continue
            # Escaping underscores too keeps literal '_at_' distinct from '@'.
            name = f"geo-{key.translate(ESCAPE)}-{behavior}"
            require(re.fullmatch("[a-z0-9_-]+", name) and name not in groups,
                    "Unsafe or duplicate GeoData provider: " + name)
            groups[name] = {"behavior": behavior, "payload": sorted(parts[behavior])}
            labels[key].append(name)
    return groups, labels
