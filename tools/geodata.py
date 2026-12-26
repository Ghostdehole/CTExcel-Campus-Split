"""Check both GeoData projections and index the original opt-in Mihomo providers."""
import gzip
from hashlib import sha256
from io import BytesIO
import json
import re
import tarfile
import zlib

from .fetch_release import MIB, SHA, _json


ASSETS = {"geodata-mrs.tar.gz", "geodata-srs.tar.gz", "native-coverage.json",
          "router-manifest.json", "feed-NOTICES.txt"}
LABEL = re.compile(r"geo(?:site|ip)-[a-z0-9!_-]+(?:@[a-z0-9!_-]+)?")
RESIDUAL = re.compile(r"DOMAIN(?:-REGEX|-KEYWORD|-SUFFIX)?,[^,\x00\r\n]+")
MAX_TAR = 96 * MIB


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def _unpack(blob, entry, tag, name):
    """Read only flat, regular files. Bound tar metadata before parsing it."""
    require(entry["asset"] == name and entry["canonical_tag"] == tag and len(blob) <= 32 * MIB
            and type(entry["files"]) is int and type(entry["bytes"]) is int
            and entry["bytes"] == len(blob) and entry["sha256"] == digest(blob),
            "Wrong GeoData archive binding")
    with gzip.GzipFile(fileobj=BytesIO(blob)) as source:
        raw = source.read(MAX_TAR + 1)
    require(len(raw) <= MAX_TAR and len(raw) % 512 == 0, "Oversize or truncated GeoData archive")
    files = {}
    with tarfile.open(fileobj=BytesIO(raw), mode="r:") as bundle:
        for item in bundle:
            # The publisher can use a PAX path when a label exceeds the USTAR field.
            require(item.type == tarfile.REGTYPE and item.sparse is None and 0 < item.size <= 8 * MIB
                    and (not item.pax_headers or item.pax_headers == {"path": item.name})
                    and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9@!_.-]{0,159}", item.name)
                    and ".." not in item.name and item.name not in files and len(files) < 10000,
                    "Unsafe or duplicate GeoData member")
            data = bundle.extractfile(item).read()
            require(len(data) == item.size, "Truncated GeoData member")
            files[item.name] = data
        require(len(raw) - bundle.offset >= 1024 and not any(raw[bundle.offset:]),
                "Truncated or concatenated GeoData tar")
    require(len(files) == entry["files"], "Incorrect GeoData member count")
    sums = files.pop("SHA256SUMS")
    expected = "".join(f"{digest(files[n])}  {n}\n" for n in sorted(files))
    require(sums == expected.encode("ascii"), "Invalid GeoData member checksums")
    return files


def _provider(key, mode, spec, data):
    text = mode == "residual"
    name = f"{key}.{mode}" + (".list" if text else ".mrs")
    require(spec["file"] == name and spec["sha256"] == digest(data), "Wrong provider path or digest")
    lines = 0
    if text:
        # Match the producer's domain-only classical syntax. Never add policy actions.
        rules = data.decode("utf-8").splitlines()
        require(rules and all(RESIDUAL.fullmatch(line) for line in rules), "Invalid residual rule")
        lines = len(rules)
    else:
        require(data.startswith(b"\x28\xb5\x2f\xfd") and len(data) > 4, "Invalid MRS frame")
    return ({"file": name, "sha256": spec["sha256"], "bytes": len(data),
             "behavior": "classical" if text else mode, "format": "text" if text else "mrs"}, lines)


def _providers(labels, mrs, srs):
    expected = _json(mrs.pop("rule-providers.yaml"))
    configs, files, groups, providers = {}, {}, {}, {}
    residual_rules = 0
    for key, record in sorted(labels.items()):
        modes = record["providers"]
        ip = key.startswith("geoip-")
        require(LABEL.fullmatch(key) and len(key) <= 122 and key != "geoip-cn-without-bgp"
                and type(record["members"]) is int and record["members"] > 0
                and SHA.fullmatch(record["source_sha256"]) and isinstance(modes, dict) and modes,
                "Invalid GeoData label")
        require((set(modes) == {"ipcidr"} and "@" not in key) if ip
                else set(modes) <= {"domain", "residual"}, "Incompatible provider behavior")
        binary = srs.pop(key + ".srs")
        require(binary.startswith(b"SRS") and 8 <= len(binary) <= 4 * MIB and digest(binary) == record["srs"],
                "Missing or invalid SRS counterpart")
        ids = []
        for mode, spec in sorted(modes.items()):
            provider = key + "." + mode
            raw = mrs.pop(spec["file"])
            detail, lines = _provider(key, mode, spec, raw)
            residual_rules += lines
            files[detail["file"]] = raw
            providers[provider] = detail
            configs[provider] = {"type": "file", "path": "./" + detail["file"],
                                 "format": detail["format"], "behavior": detail["behavior"]}
            ids.append(provider)
        groups[key] = {"members": record["members"], "source_sha256": record["source_sha256"],
                       "srs_sha256": record["srs"], "providers": ids}
    require(not mrs and not srs and expected == {"rule-providers": configs},
            "Unlisted GeoData member or mismatched provider configuration")
    return files, groups, providers, residual_rules


def _inventory(raw):
    require(all(isinstance(raw[name], bytes) and 0 < len(raw[name]) <=
                (32 * MIB if name.endswith(".tar.gz") else 4 * MIB)
                for name in ASSETS | {"release.json"}), "Missing or oversize GeoData input")
    receipt = _json(raw["release.json"])
    router = _json(raw["router-manifest.json"])
    coverage = _json(raw["native-coverage.json"])
    tag, hashes = receipt["refs"]["canonical"], receipt["sha256"]
    require(receipt["schema"] == 1 and re.fullmatch(r"rules-[0-9]{12}-[0-9a-f]{12}", tag)
            and SHA.fullmatch(hashes["SHA256SUMS"]) and hashes["SHA256SUMS"][:12] == tag[-12:]
            and router["schema"] == 2 and router["canonical_tag"] == tag and router["native"] == coverage,
            "Inconsistent GeoData release metadata")
    for name in ASSETS:
        require(hashes[name] == digest(raw[name])
                and receipt["files"]["feed"][name.removeprefix("feed-")] == name,
                "Wrong GeoData feed binding")
    dat = {name: hashes[name] for name in ("geosite.dat", "geoip.dat")}
    require(coverage["dat_sha256"] == dat and all(
        SHA.fullmatch(h) and router["passwall"][n]["sha256"] == h and (n not in raw or digest(raw[n]) == h)
        for n, h in dat.items()),
        "Mismatched GeoData DAT source")
    archives = coverage["archive"]
    require(isinstance(archives, dict) and set(archives) == {"mrs", "srs"}, "Invalid GeoData formats")
    mrs, srs = (_unpack(raw[name], archives[kind], tag, name)
                for kind, name in (("mrs", "geodata-mrs.tar.gz"), ("srs", "geodata-srs.tar.gz")))
    require(mrs.pop("NOTICES.txt") == srs.pop("NOTICES.txt") == raw["feed-NOTICES.txt"],
            "Mismatched GeoData attribution")
    index_raw = mrs.pop("index.json")
    require(index_raw == srs.pop("index.json"), "Disagreeing GeoData indexes")
    index = _json(index_raw)
    labels = index["labels"]
    require(index["canonical_tag"] == tag and index["schema"] == 1 and index["sources"] == dat
            and index["enabled"] is False and index["compilers"] == router["compilers"]
            and isinstance(index["compilers"], dict) and {"mihomo", "sing-box"} <= index["compilers"].keys()
            and all(isinstance(v, str) and v for v in index["compilers"].values())
            and isinstance(labels, dict) and labels, "Invalid GeoData index")
    files, groups, providers, residual_rules = _providers(labels, mrs, srs)
    selectors = index["passwall2"]
    require(isinstance(selectors, list) and selectors and selectors == sorted(set(selectors))
            and set(selectors) <= labels.keys(), "Unknown or duplicate GeoData selector")
    bindings = {key: labels[key]["srs"] for key in selectors}
    require(len(bindings) == coverage["selectors"]
            and len(set(bindings.values())) == coverage["distinct_selectors"]
            and digest(json.dumps(bindings, sort_keys=True, separators=(",", ":")).encode())
            == coverage["selectors_sha256"], "Invalid GeoData selector bindings")
    only = sorted(k for k, v in labels.items() if set(v["providers"]) == {"residual"})
    counts = {
        "geosite": sum(k.startswith("geosite-") and "@" not in k for k in labels),
        "attributes": sum("@" in k for k in labels),
        "geoip": sum(k.startswith("geoip-") for k in labels),
        "srs": len(labels),
        "mrs": sum(p["format"] == "mrs" for p in providers.values()),
        "classical": sum(p["format"] == "text" for p in providers.values()),
    }
    require(all(type(coverage[k]) is int and coverage[k] == v for k, v in counts.items())
            and sorted(coverage["only_classical"]) == only, "Incorrect GeoData coverage")
    counts.update(labels=len(labels), providers=len(providers), residual_rules=residual_rules,
                  mixed=sum(len(v["providers"]) == 2 for v in labels.values()),
                  only_classical=len(only), selectors=len(selectors),
                  domain=sum(p["behavior"] == "domain" for p in providers.values()),
                  ipcidr=sum(p["behavior"] == "ipcidr" for p in providers.values()))
    report = {
        "schema": 1, "tag": tag, "enabled": False, "labels": groups, "providers": providers,
        "counts": counts, "only_classical": only, "compilers": index["compilers"],
        "dat_sha256": dat, "archives": archives,
        "notices": {"file": "feed-NOTICES.txt", "sha256": hashes["feed-NOTICES.txt"]},
    }
    return files, report


def inventory(raw: dict[str, bytes]) -> tuple[dict[str, bytes], dict]:
    """Read verified release assets and return native files plus a disabled group index.

    Select every provider listed for a chosen label, including any classical
    companion. SRS files are checked for parity and never copied to Mihomo.
    """
    try:
        return _inventory(raw)
    except (KeyError, TypeError, AttributeError, IndexError, OSError, EOFError,
            zlib.error, tarfile.TarError, RecursionError) as exc:
        raise ValueError("Malformed GeoData package") from exc
