"""Offline fixtures for the two GeoData archives in the public rules release."""
from hashlib import sha256
from io import BytesIO
import json
import tarfile
from unittest import TestCase
from unittest.mock import patch

from tools import geodata


TAG = "rules-202612252203-" + "a" * 12
NOTICES = b"Data attribution\n"
MRS = b"\x28\xb5\x2f\xfd"
REGEX = b"DOMAIN-REGEX,^ads[0-9]+\\.example$\n"


def digest(data):
    return sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def pack(files, fault):
    checks = "".join(f"{digest(v)}  {k}\n" for k, v in sorted(files.items())).encode()
    entries = [("SHA256SUMS", checks * (2 if fault == "sums" else 1)), *files.items()]
    if fault == "duplicate":
        entries.append(entries[-1])
    buf = BytesIO()
    with tarfile.open(mode="w:gz", fileobj=buf) as bundle:
        for name, data in entries:
            member = tarfile.TarInfo(name)
            if fault == "pax" and name == "NOTICES.txt":
                member.pax_headers = {"comment": "extra metadata"}
            if fault == "link" and name == "NOTICES.txt":
                member.type, member.linkname = tarfile.SYMTYPE, "../other"
            else:
                member.size = len(data)
            bundle.addfile(member, BytesIO(data))
    return buf.getvalue(), len(entries)


def snapshot(fault=None):
    """Reseal outer layers after each fault so inner checks are exercised."""
    dat = {"geoip.dat": "b" * 64, "geosite.dat": "c" * 64}
    compilers = {"mihomo": "1.19.35", "sing-box": "1.14.9"}
    mrs, srs = {"NOTICES.txt": NOTICES}, {"NOTICES.txt": NOTICES}
    labels, providers = {}, {}
    layout = {"geoip-cn": ["ipcidr"], "geosite-cn": ["domain", "residual"],
              "geosite-cn@ads": ["residual"], "geosite-!cn": ["domain"]}
    if fault == "mode":
        layout["geoip-cn"] = ["domain"]
    if fault == "forbidden":
        layout["geoip-cn-without-bgp"] = layout.pop("geoip-cn")
    for key, modes in layout.items():
        binary = b"SRS\x03" + key.encode()
        srs[key + ".srs"] = binary
        record = {"srs": digest(binary), "members": len(modes), "source_sha256": digest(key.encode()),
                  "providers": {}}
        labels[key] = record
        for mode in modes:
            name = f"{key}.{mode}"
            text = mode == "residual"
            filename = name + (".list" if text else ".mrs")
            data = REGEX if text else MRS + key.encode()
            if text and fault == "action":
                data = b"DOMAIN,example.org,DIRECT\n"
            if text and fault == "policy":
                data = b"MATCH,Proxy\n"
            if not text and fault == "frame":
                data = b"invalid"
            mrs[filename] = data
            record["providers"][mode] = {"file": filename, "sha256": digest(data)}
            providers[name] = {"type": "file", "path": "./" + filename,
                               "behavior": "classical" if text else mode,
                               "format": "text" if text else "mrs"}
    selectors = sorted(layout)[:2]
    mapping = {key: labels[key]["srs"] for key in selectors}
    index = {"schema": 1, "canonical_tag": TAG, "labels": labels, "sources": dat,
             "enabled": fault == "enabled", "passwall2": selectors, "compilers": compilers}
    if fault == "compilers":
        index["compilers"] = {"mihomo": "old"}
    if fault == "selectors":
        index["passwall2"] = selectors * 2
    if fault == "selector-sha":
        mapping[selectors[0]] = "d" * 64
    if fault == "http":
        providers["geosite-cn.domain"]["type"] = "http"
    if fault == "behavior":
        providers["geosite-cn.domain"]["behavior"] = "ipcidr"
    if fault == "path":
        providers["geosite-cn.domain"]["path"] = "../geosite-cn.domain.mrs"
    if fault == "filename":
        labels["geosite-cn"]["providers"]["domain"]["file"] = "other.mrs"
        mrs["other.mrs"] = mrs.pop("geosite-cn.domain.mrs")
    mrs["rule-providers.yaml"] = encode({"rule-providers": providers})
    mrs["index.json"] = srs["index.json"] = encode(index)
    if fault == "index":
        srs["index.json"] = b"{}"
    if fault == "notices":
        mrs["NOTICES.txt"] = b"changed"
    if fault == "missing":
        del mrs["geosite-cn.residual.list"]
    if fault == "missing-srs":
        del srs["geosite-cn.srs"]
    if fault == "provider-sha":
        mrs["geosite-cn.domain.mrs"] += b"changed"
    if fault == "srs-sha":
        srs["geosite-cn.srs"] += b"changed"
    if fault in ("extra", "../escape", "path\\file", "non-ascii-\u00e9"):
        mrs[fault] = b"unlisted"
    archives, blobs = {}, {"feed-NOTICES.txt": NOTICES}
    for mode, files in (("mrs", mrs), ("srs", srs)):
        name = "geodata-" + mode + ".tar.gz"
        blob, count = pack(files, fault if mode == "mrs" else None)
        if fault == "truncated":
            blob = blob[:-12]
        blobs[name] = blob
        archives[mode] = {"asset": name, "bytes": len(blob), "files": count,
                          "canonical_tag": TAG, "sha256": digest(blob)}
    if fault == "archive":
        archives["mrs"]["canonical_tag"] = "old"
    coverage = {"geosite": 2, "attributes": 1, "geoip": 1, "srs": 4, "mrs": 3, "classical": 2,
                "only_classical": ["geosite-cn@ads"], "selectors": 2, "distinct_selectors": 2,
                "selectors_sha256": digest(encode(mapping)), "dat_sha256": dat, "archive": archives}
    if fault == "counts":
        coverage["mrs"] = 4
    if fault == "only":
        coverage["only_classical"] = []
    router = {"canonical_tag": TAG, "schema": 2, "native": coverage, "compilers": compilers,
              "passwall": {n: {"sha256": d} for n, d in dat.items()}}
    blobs["native-coverage.json"] = encode(coverage)
    blobs["router-manifest.json"] = encode(router)
    feed = {n.removeprefix("feed-"): n for n in blobs}
    hashes = {**dat, "SHA256SUMS": "a" * 64, **{n: digest(v) for n, v in blobs.items()}}
    if fault == "dat":
        hashes["geosite.dat"] = "f" * 64
    if fault == "binding":
        feed["NOTICES.txt"] = "NOTICES.txt"
    if fault == "tag":
        hashes["SHA256SUMS"] = "0" * 64
    blobs["release.json"] = encode({"schema": 1, "refs": {"canonical": TAG},
                                    "files": {"feed": feed}, "sha256": hashes})
    return blobs


class GeoDataTests(TestCase):
    def test_complete_groups_are_inert_and_byte_preserving(self):
        raw = snapshot()
        self.assertEqual(raw.keys(), geodata.ASSETS | {"release.json"})
        files, report = geodata.inventory(raw)
        self.assertEqual((files, report), geodata.inventory(raw))
        self.assertEqual(json.loads(encode(report)), report)
        self.assertEqual(report["tag"], TAG)
        self.assertIs(report["enabled"], False)
        self.assertNotIn("rules", report)
        self.assertEqual(report["counts"], {"geosite": 2, "geoip": 1, "attributes": 1,
                         "srs": 4, "mrs": 3, "labels": 4, "providers": 5, "selectors": 2,
                         "classical": 2, "residual_rules": 2, "domain": 2, "ipcidr": 1,
                         "mixed": 1, "only_classical": 1})
        self.assertEqual(report["only_classical"], ["geosite-cn@ads"])
        self.assertEqual(report["labels"]["geosite-cn"]["providers"],
                         ["geosite-cn.domain", "geosite-cn.residual"])
        self.assertEqual(report["labels"]["geosite-cn@ads"]["providers"], ["geosite-cn@ads.residual"])
        self.assertEqual(report["providers"]["geosite-cn.residual"]["behavior"], "classical")
        self.assertEqual(report["providers"]["geoip-cn.ipcidr"]["format"], "mrs")
        self.assertEqual(files, {"geoip-cn.ipcidr.mrs": MRS + b"geoip-cn",
                                 "geosite-!cn.domain.mrs": MRS + b"geosite-!cn",
                                 "geosite-cn.domain.mrs": MRS + b"geosite-cn",
                                 "geosite-cn.residual.list": REGEX, "geosite-cn@ads.residual.list": REGEX})
        for provider in report["providers"].values():
            data = files[provider["file"]]
            self.assertEqual(provider["sha256"], digest(data))
            self.assertEqual(provider["bytes"], len(data))

    def test_missing_or_corrupt_release_inputs(self):
        raw = snapshot()
        with self.assertRaisesRegex(ValueError, "DAT source"):
            geodata.inventory({**raw, "geosite.dat": b"another snapshot"})
        for key in raw:
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    geodata.inventory({k: v for k, v in raw.items() if k != key})
                with self.assertRaises(ValueError):
                    geodata.inventory({**raw, key: raw[key] + b"!"})

    def check_faults(self, *faults):
        for fault in faults:
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                geodata.inventory(snapshot(fault))

    def test_archive_boundaries(self):
        self.check_faults("duplicate", "../escape", "path\\file", "non-ascii-\u00e9",
                          "sums", "extra", "link", "pax", "truncated")
        with patch.object(geodata, "MAX_TAR", 100), self.assertRaisesRegex(ValueError, "Oversize"):
            geodata.inventory(snapshot())

    def test_pax_long_label_keeps_its_original_flat_path(self):
        name = "geosite-" + "x" * 100 + ".domain.mrs"
        files = {name: MRS + b"test"}
        blob, count = pack(files, None)
        entry = {"asset": "test", "canonical_tag": TAG, "bytes": len(blob),
                 "sha256": digest(blob), "files": count}
        self.assertEqual(geodata._unpack(blob, entry, TAG, "test"), files)

    def test_mixed_release_or_incomplete_coverage(self):
        self.check_faults("tag", "dat", "binding", "archive", "counts", "only", "notices",
                          "selectors", "selector-sha", "index", "compilers", "missing-srs", "srs-sha")

    def test_mutated_providers_and_unsafe_configuration(self):
        self.check_faults("enabled", "mode", "forbidden", "missing", "provider-sha", "filename",
                          "http", "behavior", "path", "policy", "action", "frame")
