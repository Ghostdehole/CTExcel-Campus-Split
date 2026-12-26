"""Offline extension fixtures. No upstream download or running proxy is required."""
import gzip
from io import BytesIO
import json
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from tools import extensions as ext


def encode(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def sums(files):
    return "".join(f"{ext.digest(v)}  {k}\n" for k, v in sorted(files.items())).encode()


def archive(files, fault=None):
    buf = BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, blob in {**files, "SHA256SUMS": sums(files)}.items():
            item = tarfile.TarInfo(name)
            item.size = len(blob)
            tar.addfile(item, BytesIO(blob))
        if fault in ("duplicate", "traversal", "symlink"):
            item = tarfile.TarInfo("../bad" if fault == "traversal" else "NOTICES.txt")
            if fault == "symlink":
                item.name, item.type, item.linkname = "link", tarfile.SYMTYPE, "NOTICES.txt"
            tar.addfile(item)
    return buf.getvalue()


def fixture(fault=None):
    """Reseal the outer receipt even for inconsistent inner metadata."""
    clients, binary, guards, groups, providers, order = {"NOTICES.txt": b"license"}, {}, {}, {}, {}, []

    def record(store, path, blob):
        store[path] = blob
        return {"path": path, "sha256": ext.digest(blob), "bytes": len(blob)}

    def shard(sid, *, guard=False, network=False):
        behavior = "ipcidr" if network else "domain"
        files = {}
        if not (fault == "yaml-only" and network):
            path = f"mrs/{sid}.{behavior}.mrs"
            files["mrs"] = record(binary, path, b"\x28\xb5\x2f\xfd" + sid.encode())
            providers[sid] = dict(type="file", behavior=behavior, format="mrs", path="./" + path)
        obj = {"id": sid, "part": "ranges" if network else "names", "count": 1, "files": files}
        if guard:
            kind = "domain_suffix" if fault == "wildcard" else "domain"
            doc = {"version": 3, "rules": [{kind: [sid + ".example"]}]}
            files["sing-box"] = record(guards, f"sing-box/{sid}.json", encode(doc))
        else:
            rule = "IP-CIDR,192.0.2.0/24" if network else f"DOMAIN-SUFFIX,{sid}.example"
            if sid == "global-pro-001":
                rule = f"DOMAIN,{sid}.example"
            text = "DOMAIN,wrong.example" if fault == "different-list" else rule
            obj["archive"] = {
                "classical": record(clients, f"classical/{sid}.list", (text + "\n").encode()),
                "classical-yaml": record(clients, f"classical-yaml/{sid}.yaml",
                                         f'payload:\n  - "{rule}"\n'.encode())}
        return obj

    for key in [*ext.AD_GROUPS, "network"]:
        parts = [shard(key + "-001", network=key == "network")]
        if key == "global-pro":
            parts.append(shard(key + "-002"))
        row = dict(id=key, part=parts[0]["part"], choices=["reject"], enabled=False,
                   shards=[s["id"] for s in parts], before="PfAdsSafe")
        order.append(row)
        groups[key] = {**row, "policy": "reject", "family": "filter", "count": len(parts), "shards": parts}
    combined = groups["balanced-combined"]
    combined.update(ad_guard_for=list(ext.AD_GROUPS), ad_guards=[shard(k, guard=True) for k in ext.GUARDS])
    window = dict(source_utc="2026-01-01T00:00:00Z", refresh_utc="2026-01-01T08:00:00Z",
                  expires_utc="2026-01-02T00:00:00Z", on_expiry=["global-pro", "cn-app-lite"])
    combined["validity"] = window
    sel = dict(schema=1, enabled=False, aliases={}, presets={"balanced": ["balanced-combined"]},
               exclusive=[["global-pro", "global-pro-plus"]], platform_before_region={})
    if fault == "bad-path":
        combined["shards"][0]["files"]["mrs"]["path"] = "mrs/../../bad.mrs"
    elif fault == "count":
        combined["count"] += 1
    elif fault == "orphan":
        clients["classical-yaml/extra.yaml"] = b"unknown"
    elif fault == "missing":
        clients.pop("classical-yaml/network-001.yaml")
    elif fault == "selection":
        order.pop()
    elif fault == "provider":
        providers.pop("network-001")
    elif fault == "clock":
        window["expires_utc"] = window["source_utc"]
    clients["validity.json"] = encode({} if fault == "validity" else {"balanced-combined": window})
    clients["selections.json"] = encode({**sel, "order": order})
    clients["mrs-providers.yaml"] = encode({"rule-providers": providers})
    core = {k: k for k in ("manifest.json", "policy.json", "catalog.json", "geosite.dat", "geoip.dat",
                           "NOTICES.txt", "SHA256SUMS")}
    feed = {k: "feed-" + k if k in ("NOTICES.txt", "SHA256SUMS") else k
            for k in ("coverage.json", "router.tar.gz", "router-manifest.json", "NOTICES.txt", "SHA256SUMS")}
    hashes = {name: ext.digest(name.encode()) for name in [*core.values(), *feed.values(), "subscriptions.html"]}
    tag = "rules-202612252203-" + hashes["SHA256SUMS"][:12]
    feed_tag = "feeds-" + tag[6:] + "-" + ext.digest(("a"*64 + hashes["feed-SHA256SUMS"]).encode())[:16]
    source = {"CORE-INDEX.json": b"stale" if fault == "feed" else b"core", "NOTICES.txt": b"license"}
    side = {"clients.tar.gz": archive(clients, fault), "source.tar.gz": archive(source)}
    if fault == "truncated":
        side["clients.tar.gz"] = side["clients.tar.gz"][:-4]
    elif fault == "appended":
        side["clients.tar.gz"] += gzip.compress(b"unlisted bytes")
    doc = dict(**sel, archive="clients.tar.gz", source="source.tar.gz", scope="sidecar",
               groups=groups, source_commit="b"*40, archives_sha256={k: ext.digest(v) for k, v in side.items()},
               core=dict(canonical_tag=tag, feed_tag=feed_tag, client_checksums_sha256="a"*64,
                         data_checksums_sha256=hashes["feed-SHA256SUMS"], policy_sha256="c"*64))
    stamp = "extensions-" + tag[6:] + "-" + ext.digest(encode(doc))[:16]
    pinned = f"https://raw.githubusercontent.com/{ext.REPO}/{stamp}/"
    doc.update(tag=stamp, pinned="https://example.invalid/" if fault == "url" else pinned)
    side.update({"index.json": encode(doc), "NOTICES.txt": b"license"})
    side["SHA256SUMS"] = sums(side)
    mapping = {k: k if k.endswith(".gz") else "extensions-" + k for k in side}
    raw = {mapping[k]: v for k, v in side.items()}
    hashes.update({k: ext.digest(v) for k, v in raw.items()})
    refs = dict(canonical=tag, commit="b"*40, feed=feed_tag, extensions=stamp,
                feed_index_sha256=ext.digest(b"core"), extensions_index_sha256=hashes["extensions-index.json"])
    raw["release.json"] = encode(dict(schema=1, refs=refs, sha256=hashes,
                                      files=dict(core=core, feed=feed, extensions=mapping)))
    return raw, guards, binary


class ExtensionTests(TestCase):
    def test_catalog_and_inline_are_inactive(self):
        raw, guards, _ = fixture()
        files, report = ext.inventory({**raw, **guards})
        self.assertEqual(len(files), 8)
        self.assertTrue(all(k.endswith(".yaml") for k in files))
        self.assertFalse(report["enabled"])
        self.assertEqual(report["counts"]["validity"], 1)
        self.assertEqual(report["guards"]["ad-guard-cn"]["source"]["sha256"],
                         ext.digest(guards["sing-box/ad-guard-cn.json"]))
        self.assertEqual(report["groups"]["balanced-combined"]["validity"]["on_expiry"],
                         ["global-pro", "cn-app-lite"])
        self.assertEqual(report["groups"]["global-pro"]["ad_guards"], list(ext.GUARDS))
        self.assertEqual(report["groups"]["network"]["ad_guards"], [])
        self.assertEqual(report["order"], [*ext.AD_GROUPS, "network"])
        json.dumps(report)
        groups, labels = ext.to_inline({**raw, **guards})
        self.assertEqual(labels["global-pro"], ["ext-global-pro-001", "ext-global-pro-002"])
        self.assertEqual(groups["ext-global-pro-001"]["payload"], ["global-pro-001.example"])
        self.assertEqual(groups["ext-global-pro-002"]["payload"], ["+.global-pro-002.example"])
        self.assertEqual(groups["ext-ad-guard-cn"]["payload"], ["ad-guard-cn.example"])
        self.assertNotIn("ad-guard-cn", labels)
        self.assertEqual(groups["ext-network-001"], dict(behavior="ipcidr", payload=["192.0.2.0/24"]))

    def test_binary_and_yaml_fallback(self):
        raw, _, binary = fixture()
        self.assertEqual(ext.inventory({**raw, **binary})[0], binary)
        raw, _, binary = fixture("yaml-only")
        files, report = ext.inventory({**raw, **binary})
        self.assertEqual(files.keys()-binary.keys(), {"classical-yaml/network-001.yaml"})
        self.assertEqual(report["groups"]["network"]["shards"][0]["format"], "yaml")

    def test_unavailable_or_partial_ad_exceptions(self):
        raw, guards, binary = fixture()
        files, report = ext.inventory(raw)
        self.assertEqual(len(files), 6)
        self.assertTrue(all(not g["included"] for g in report["guards"].values()))
        with self.assertRaises(ValueError):
            ext.to_inline(raw)
        with self.assertRaisesRegex(ValueError, "Incomplete ad guard"):
            ext.inventory({**raw, "sing-box/ad-guard-cn.json": guards["sing-box/ad-guard-cn.json"]})
        with self.assertRaises(ValueError):
            ext.inventory({**raw, **binary, **guards, "sing-box/ad-guard-cn.json": b"bad"})

    def test_archive_expansion_budget(self):
        with self.assertRaisesRegex(ValueError, "Invalid extension archive entry"):
            ext._archive(archive({"payload": bytes(ext.MIB)}), {"payload"}, ext.MIB)
        with self.assertRaisesRegex(ValueError, "Oversize extension archive"):
            ext._archive(archive({}) + gzip.compress(bytes(ext.MIB)), set(), ext.MIB)

    def test_corrupt_archives_and_catalog(self):
        for fault in ("count", "orphan", "missing", "provider", "selection", "feed", "clock",
                      "validity", "url", "bad-path", "traversal", "duplicate", "symlink",
                      "appended", "truncated"):
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                ext.inventory(fixture(fault)[0])
        for fault in ("wildcard", "different-list"):
            raw, guards, _ = fixture(fault)
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                ext.to_inline({**raw, **guards})

    def test_missing_or_modified_bytes(self):
        raw, guards, binary = fixture()
        for name in (*raw.keys(), *guards.keys(), *binary.keys()):
            if name == "release.json":
                continue
            data = {**raw, **(binary if name in binary else guards), name: b"tampered"}
            with self.subTest(name=name), self.assertRaises(ValueError):
                ext.inventory(data)
        binary.pop(next(iter(binary)))
        with self.assertRaisesRegex(ValueError, "Incomplete MRS"):
            ext.inventory({**raw, **binary})

    def test_cache_is_verified_and_never_downloads_other_formats(self):
        raw, guards, binary = fixture()
        files = {**guards, **binary}

        def get(url, limit, *, size):
            self.assertTrue(url.startswith(json.loads(raw["extensions-index.json"])["pinned"]))
            blob = files["/".join(url.split("/")[-2:])]
            self.assertEqual((limit, size), (len(blob), len(blob)))
            return blob

        with TemporaryDirectory() as cache, patch.object(ext, "_get", side_effect=get) as request:
            self.assertEqual(ext.fetch_guards(raw, Path(cache)), guards)
            self.assertEqual(request.call_count, 2)
            self.assertEqual(ext.fetch_guards(raw, Path(cache)), guards)
            self.assertEqual(request.call_count, 2)
            path = Path(cache, next(iter(guards)))
            path.write_bytes(b"x" * path.stat().st_size)
            self.assertEqual(ext.fetch_guards(raw, Path(cache)), guards)
            self.assertEqual(request.call_count, 3)
            self.assertEqual(ext.fetch_mrs(raw), binary)
        with patch.object(ext, "_get", return_value=b"bad"), self.assertRaises(ValueError):
            ext.fetch_guards(raw)
