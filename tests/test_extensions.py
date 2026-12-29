"""Offline extension fixtures. No upstream download or running proxy is required."""
import gzip
from io import BytesIO
import json
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from tools import extensions as ext
from tools.audit_bundle import _regression
from tools.publish import INPUTS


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


def fixture(fault=None, *, source_extra=None):
    """Reseal the outer receipt even for inconsistent inner metadata."""
    clients, binary, guards, groups, providers, order = {"NOTICES.txt": b"license"}, {}, {}, {}, {}, []
    typed = (fault or "").startswith("shared-exact")
    edited = typed or fault in ("shared-edited", "shared-wrong-edit", "shared-wrong-shard", "shared-wrong-child")
    edited_sid = "global-pro-plus-001" if typed else "global-pro-002"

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
            host = f"docs.{edited_sid}.example" if edited and sid == "ad-guard-world" else sid + ".example"
            doc = {"version": 3, "rules": [{kind: [host]}]}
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
    selection = {**sel, "order": order}
    if fault == "legacy-dangling":
        selection["snippets"] = {"global-pro": ["RULE-SET,shared/classical/global-pro-001.list,REJECT"]}
    elif fault == "legacy-alias":
        refs = combined["shards"][0]["archive"]
        refs["mihomo"] = {**refs["classical"], "sha256": "f" * 64}
    if fault and fault.startswith("shared-"):
        selection.update(positive_ad_files={}, snippets={"network": ["RULE-SET,classical/network-001.list,REJECT"]})
        report = dict(scope="advertising only", hosts=2,
                      profiles={key: dict(removed=[], suffix_losses=0) for key in ext.AD_GROUPS})
        for key in ext.AD_GROUPS:
            rules = []
            for part in groups[key]["shards"]:
                sid, refs = part["id"], part["archive"]
                refs["mihomo"] = refs["classical"]
                for fmt, suffix in (("egern", "yaml"), ("quantumult-x", "list"), ("v2ray-routing", "json")):
                    refs[fmt] = record(clients, f"{fmt}/{sid}.{suffix}", (fmt + sid).encode())
                if sid == "global-pro-001":
                    if fault == "shared-alias":
                        refs["egern"] = refs["classical"]
                    elif fault == "shared-unknown":
                        refs["other"] = record(clients, "extra.bin", b"other")
                    elif fault == "shared-format":
                        refs.pop("mihomo")
                    elif fault == "shared-ref":
                        refs["egern"]["sha256"] = "f" * 64
                    elif fault == "shared-size":
                        refs["egern"]["bytes"] += 1
                paths = {fmt: "shared/" + ref["path"] for fmt, ref in refs.items()}
                selection["positive_ad_files"][sid] = paths
                rules.append("RULE-SET," + paths["classical"] + ",REJECT")
                for path in paths.values():
                    clients[path] = clients[path.removeprefix("shared/")]
            selection["snippets"][key] = rules
            clients[f"examples/{key}.conf"] = ("# Opt-in only\n" + "\n".join(rules) + "\n").encode()
        if fault == "shared-hosts":
            report["hosts"] += 1
        elif fault == "shared-profile":
            report["profiles"].pop("cn-app-lite")
        elif fault == "shared-loss":
            report["profiles"]["cn-app-lite"]["suffix_losses"] = 1
        elif edited:
            sid, host = edited_sid, edited_sid + ".example"
            child = "ads." + host
            row = dict(shard=sid, kind="domain_suffix", value=host, includes_children=True,
                       apex_retained=True, preserved_children=[child])
            report["profiles"][sid.rsplit("-", 1)[0]] = dict(removed=[row], suffix_losses=1)
            for path in set(selection["positive_ad_files"][sid].values()):
                clients[path] = clients[path].replace(sid.encode(), child.encode())
            rules = [f"DOMAIN,{host}", f"DOMAIN-SUFFIX,{child}"]
            if typed:
                exact = "pixel.other.example" if fault == "shared-exact-outside" else "pixel." + host
                row["preserved_exact_children"] = [exact]
                if fault == "shared-exact-duplicate":
                    row["preserved_exact_children"].append(exact)
                elif fault == "shared-exact-type":
                    row["preserved_exact_children"] = exact
                if fault != "shared-exact-dropped":
                    kind = "DOMAIN-SUFFIX" if fault == "shared-exact-expanded" else "DOMAIN"
                    rules.append(f"{kind},{exact}")
            clients[f"shared/classical/{sid}.list"] = ("\n".join(sorted(rules)) + "\n").encode()
            clients[f"shared/classical-yaml/{sid}.yaml"] = (
                "payload:\n" + "".join(f'  - "{r}"\n' for r in sorted(rules))).encode()
            if fault == "shared-wrong-edit":
                clients[f"shared/classical/{sid}.list"] = b"DOMAIN,other.example\n"
            elif fault == "shared-wrong-shard":
                row["shard"] = "cn-app-lite-001"
            elif fault == "shared-wrong-child":
                row["preserved_children"] = ["ads.other.example"]
        clients["ad-exceptions.json"] = encode(report)
        if fault == "shared-orphan":
            clients["shared/classical/extra.list"] = b"extra"
        elif fault == "shared-missing":
            clients.pop("shared/classical/global-pro-002.list")
        elif fault == "shared-legacy":
            selection.pop("positive_ad_files")
        elif fault == "shared-scope":
            selection["positive_ad_files"].pop("global-pro-002")
        elif fault == "shared-no-report":
            clients.pop("ad-exceptions.json")
        elif fault == "shared-raw":
            selection["snippets"]["global-pro"][0] = "RULE-SET,classical/global-pro-001.list,REJECT"
        elif fault == "shared-example":
            clients["examples/global-pro.conf"] = b"RULE-SET,classical/global-pro-001.list,REJECT\n"
        elif fault == "shared-empty":
            clients["shared/classical/global-pro-001.list"] = b""
        elif fault == "shared-changed":
            clients["shared/classical/global-pro-001.list"] = b"DOMAIN,wrong.example\n"
        elif fault == "shared-report":
            clients["ad-exceptions.json"] = b"{}"
        elif fault == "shared-case":
            clients["SHARED/classical/global-pro-001.list"] = b"other"
    clients["selections.json"] = encode(selection)
    clients["mrs-providers.yaml"] = encode({"rule-providers": providers})
    core = {k: k for k in ("manifest.json", "policy.json", "catalog.json", "geosite.dat", "geoip.dat",
                           "tag-index.json", "cn-bgp-provenance.json", "native-coverage.json",
                           "geodata-mrs.tar.gz", "geodata-srs.tar.gz", "platform-coverage.json",
                           "NOTICES.txt", "SHA256SUMS")}
    feed = {k: "feed-" + k if k in ("NOTICES.txt", "SHA256SUMS") else k
            for k in ("coverage.json", "router.tar.gz", "router-manifest.json", "NOTICES.txt", "SHA256SUMS")}
    hashes = {name: ext.digest(name.encode()) for name in [*core.values(), *feed.values(), "subscriptions.html"]}
    tag = "rules-202612252203-" + hashes["SHA256SUMS"][:12]
    feed_tag = "feeds-" + tag[6:] + "-" + ext.digest(("a"*64 + hashes["feed-SHA256SUMS"]).encode())[:16]
    source = {"CORE-INDEX.json": b"stale" if fault == "feed" else b"core", "NOTICES.txt": b"license",
              "build/routing_rules/__init__.py": b"raise RuntimeError('never execute archive code')"}
    if fault != "missing-services":
        source["build/policies/public-services.json"] = encode(
            dict(schema=1, scope="offline-service-regression-only", cases=[]))
    if fault == "endpoints":
        proof = "https://docs.example.test/app"
        source[ext.SERVICE_PATH] = encode(dict(schema=1, scope="offline-service-regression-only", cases=[
            dict(host="future.test", scope="endpoint", expect="proxy", evidence=proof)]))
        source[ext.ENDPOINTS_PATH] = encode(dict(schema=1, scope="route-and-dns-only", reviewed="2026-12-29",
            services=[dict(key="future", default="PfFuture", exact=["future.test"], source=proof)]))
    source.update(source_extra or {})
    side = {"clients.tar.gz": archive(clients, fault), "source.tar.gz": archive(source)}
    if fault == "truncated":
        side["clients.tar.gz"] = side["clients.tar.gz"][:-4]
    elif fault == "appended":
        side["clients.tar.gz"] += gzip.compress(b"unlisted bytes")
    doc = dict(**sel, archive="clients.tar.gz", source="source.tar.gz", scope="sidecar",
               groups=groups, source_commit="b"*40, archives_sha256={k: ext.digest(v) for k, v in side.items()},
               core=dict(canonical_tag=tag, feed_tag=feed_tag, client_checksums_sha256="a"*64,
                         data_checksums_sha256=hashes["feed-SHA256SUMS"], policy_sha256="c"*64))
    if fault == "archive-refs":
        doc["archives_sha256"]["clients.tar.gz"] = "0" * 64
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


def archived(raw):
    refs = json.loads(raw["release.json"])["refs"]
    assets = {k: raw.get(k, k.encode()) for k in INPUTS}
    pin = dict(tag=refs["canonical"], commit=refs["commit"], feed=refs["feed"], extensions=refs["extensions"],
               sha256={k: ext.digest(v) for k, v in assets.items()}, bytes={k: len(v) for k, v in assets.items()})
    source = Mock()
    source.read.side_effect = lambda name: raw[name.removeprefix("source/upstream/")]
    return source, pin


class ExtensionTests(TestCase):
    def test_audit_reloads_same_edition_and_compares_the_full_replay(self):
        raw, _, _ = fixture()
        source, pin = archived(raw)
        actual = {"services": {"hosts": 1, "fallback": ["one.test"]}}
        with patch("tools.audit_bundle.verify", return_value=actual) as replay:
            _regression(source, pin, "template", {}, [], actual)
            replay.assert_called_once_with("template", {}, [], ext.inventory(raw)[1]["public_services"], None)
            with self.assertRaisesRegex(ValueError, "first-hit regression"):
                _regression(source, pin, "template", {}, [], {"services": {"hosts": 1, "fallback": ["two.test"]}})
            with self.assertRaisesRegex(ValueError, "identify this release"):
                _regression(source, dict(pin, commit="0" * 40), "template", {}, [], actual)
            raw["source.tar.gz"] += b"!"
            with self.assertRaisesRegex(ValueError, "source.tar.gz"):
                _regression(source, pin, "template", {}, [], actual)
            self.assertEqual(replay.call_count, 2)

    def test_audit_checks_each_pin_and_internal_archive_reference(self):
        source, pin = archived(fixture()[0])
        for key in ("feed", "extensions"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "identity mismatch"):
                _regression(source, {**pin, key: pin[key][:-1] + "x"}, "", {}, [], {})
        for name in INPUTS:
            pin_bad = dict(pin, sha256={**pin["sha256"], name: "0" * 64})
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "receipt mismatch|release.json"):
                _regression(source, pin_bad, "", {}, [], {})
        with self.assertRaisesRegex(ValueError, "Extension index belongs"):
            _regression(*archived(fixture("archive-refs")[0]), "", {}, [], {})

    def test_endpoint_declaration_forwarded_to_archive_replay(self):
        raw, _, _ = fixture("endpoints")
        doc = ext.inventory(raw)[1]
        self.assertEqual(json.loads(doc["app_endpoints"])["scope"], "route-and-dns-only")
        with patch("tools.audit_bundle.verify", return_value={}) as replay:
            _regression(*archived(raw), "template", {}, [], {})
            replay.assert_called_once_with("template", {}, [], doc["public_services"], doc["app_endpoints"])

    def test_resealed_source_cannot_drop_current_app_declarations(self):
        proof = "https://docs.example.test/app"
        for host in ("signalcaptchas.org", "copilot-reports.github.com", "ntfy.sh"):
            case = dict(host=host, scope="endpoint", expect="proxy", evidence=proof)
            services = encode(dict(schema=1, scope="offline-service-regression-only", cases=[case]))
            for edition, reason in ((None, "Missing app endpoint declaration"),
                                    ("endpoints", "Missing reviewed app endpoints")):
                raw = fixture(edition, source_extra={ext.SERVICE_PATH: services})[0]
                with self.subTest(host=host, edition=edition), self.assertRaisesRegex(ValueError, reason):
                    ext.inventory(raw)
                with patch("tools.audit_bundle.verify") as replay, self.assertRaisesRegex(ValueError, reason):
                    _regression(*archived(raw), "template", {}, [], {})
                replay.assert_not_called()

    def test_old_origin_is_compatible_but_future_hosts_need_matching_evidence(self):
        case = dict(host="ntfy.sh", scope="origin", expect="proxy", evidence="https://ntfy.sh/")
        services = encode(dict(schema=1, scope="offline-service-regression-only", cases=[case]))
        raw = fixture(source_extra={ext.SERVICE_PATH: services})[0]
        self.assertIsNone(ext.inventory(raw)[1]["app_endpoints"])
        raw = fixture("endpoints", source_extra={ext.SERVICE_PATH: services})[0]
        with self.assertRaisesRegex(ValueError, "future.test"):
            ext.inventory(raw)

    def test_relocated_or_shadow_policy_is_not_an_older_release(self):
        for path in ("app-endpoints.json", "policies/app-endpoints.json", "v2/build/policies/app-endpoints.json",
                     "build/policies/APP-ENDPOINTS.json", "public-services.json",
                     "v2/build/policies/PUBLIC-SERVICES.json"):
            for edition in (None, "endpoints"):
                duplicate = edition and path.lower() == ext.ENDPOINTS_PATH
                reason = "Invalid extension archive entry" if duplicate else "Noncanonical"
                with self.subTest(path=path, edition=edition), self.assertRaisesRegex(ValueError, reason):
                    ext.inventory(fixture(edition, source_extra={path: b"{}"})[0])
        extra = {"licenses/NOTICE": b"terms", "inputs/dlc/data/app-endpoints": b"docs",
                 "build/policies/another.json": b"{}", "core/legacy/public-services.json.txt": b"text"}
        for edition in (None, "endpoints"):
            raw = fixture(edition, source_extra=extra)[0]
            self.assertEqual(ext.inventory(raw)[1]["app_endpoints"] is not None, edition is not None)

    def test_positive_files_preserve_exact_guards_and_shard_selection(self):
        def inventory(fault):
            raw, guards, _ = fixture(fault)
            return ext.inventory({**raw, **guards})

        regular, old = inventory(None)
        new, report = inventory("shared-good")
        self.assertEqual(new, regular)
        self.assertEqual(report["guards"], old["guards"])
        for case in ("orphan", "missing", "legacy", "scope", "no-report", "raw"):
            with self.subTest(case=case), self.assertRaises(ValueError):
                inventory("shared-" + case)

    def test_resealed_shared_metadata_and_assets(self):
        for case in ("alias", "unknown", "format", "ref", "size", "example", "empty", "changed",
                     "report", "hosts", "profile", "loss", "case", "wrong-edit", "wrong-shard", "wrong-child"):
            with self.subTest(case=case), self.assertRaises(ValueError):
                ext.inventory(fixture("shared-" + case)[0])
        for case in ("legacy-dangling", "legacy-alias"):
            with self.subTest(case=case), self.assertRaises(ValueError):
                ext.inventory(fixture(case)[0])

    def test_positive_suffix_loss_keeps_original_ct_rule_and_exact_guard(self):
        raw, guards, _ = fixture("shared-edited")
        providers, _ = ext.to_inline({**raw, **guards})
        self.assertEqual(providers["ext-global-pro-002"]["payload"], ["+.global-pro-002.example"])
        self.assertEqual(providers["ext-ad-guard-world"]["payload"], ["docs.global-pro-002.example"])

    def test_preserved_exact_children_stay_exact_in_shared_lists(self):
        raw, guards, _ = fixture("shared-exact")
        providers, _ = ext.to_inline({**raw, **guards})
        self.assertEqual(providers["ext-global-pro-plus-001"]["payload"], ["+.global-pro-plus-001.example"])
        for case in ("expanded", "dropped", "outside", "duplicate", "type"):
            with self.subTest(case=case), self.assertRaises(ValueError):
                ext.inventory(fixture("shared-exact-" + case)[0])

    def test_exact_removal_cannot_authorize_any_descendant(self):
        group = {"shards": [{"id": "one"}]}
        base = {"shard": "one", "kind": "domain", "value": "origin.example",
                "includes_children": False, "apex_retained": False, "preserved_children": []}
        profile = {"suffix_losses": 0, "removed": [base]}
        self.assertEqual(ext._ad_changes(group, profile)["one"][("domain", "origin.example")], base)
        for key in ("preserved_children", "preserved_exact_children"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "Invalid ad exception detail"):
                ext._ad_changes(group, {**profile, "removed": [{**base, key: ["child.origin.example"]}]})

    def test_noncanonical_and_duplicate_archive_paths(self):
        for path in ("/absolute", "C:/absolute", r"dir\file", "dir/../file", "dir//file", "dir/file.",
                     "SHARED/extra", "shared", "AD-EXCEPTIONS.JSON", "ad-exceptions.json/extra", "dir/FILE"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                ext._archive(archive({"dir/file": b"a", path: b"b"}), set(), ext.MIB, shared_budget=ext.MIB)

    def test_shared_budget_cannot_fund_an_unrelated_member_or_padding(self):
        payload = bytes(ext.MIB)
        extra = 2 * ext.MIB
        ext._archive(archive({"shared/extra": payload}), set(), ext.MIB, shared_budget=extra)
        for blob in (archive({"ordinary": payload}), archive({"shared/extra": bytes(extra)}),
                     archive({"shared/extra": b"x"}) + gzip.compress(payload)):
            with self.assertRaises(ValueError):
                ext._archive(blob, set(), ext.MIB, shared_budget=extra)

    def test_catalog_and_inline_are_inactive(self):
        raw, guards, _ = fixture()
        files, report = ext.inventory({**raw, **guards})
        self.assertEqual(len(files), 8)
        self.assertTrue(all(k.endswith(".yaml") for k in files))
        self.assertFalse(report["enabled"])
        self.assertEqual(json.loads(report["public_services"]),
                         dict(schema=1, scope="offline-service-regression-only", cases=[]))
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
        for fault in ("count", "orphan", "missing", "provider", "selection", "feed", "missing-services", "clock",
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
