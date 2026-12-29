"""Exercise opt-in changes, preserving the two-link program and its protections."""
from copy import deepcopy
import json
from unittest import TestCase

from tools.selection_order import align_options


def fixture():
    groups = {}
    plan = []
    options = []

    def register(key, *items, kind="domain", active=False):
        groups[key] = dict(behavior=kind, payload=list(items))
        if active:
            plan.append(dict(provider=key, lookup=kind == "ipcidr"))
        return key

    def choice(key, *parts, anchor=""):
        options.append(dict(id=key, parts=list(parts), anchor=anchor))

    register("campus", "+.edu.cn", active=True)
    register("wechat", "+.weixin.qq.com", active=True)
    register("ads", "ads.service.example", active=True)
    register("pfsteamdownloadcn", "steam.example", active=True)
    register("subservice", "login.service.example", active=True)
    register("service", "+.service.example", active=True)
    register("pattern", r"DOMAIN-REGEX,^media[0-9]\.example$", kind="classical", active=True)
    register("end", "+.cn", active=True)
    register("private", "192.0.2.0/25", kind="ipcidr", active=True)
    register("service4", "192.0.2.0/24", kind="ipcidr", active=True)
    register("service6", "2001:db8::/32", kind="ipcidr", active=True)
    register("ip-end", "198.51.100.0/24", kind="ipcidr", active=True)
    choice("PfService", "service", "pattern")
    choice("PfSub", "subservice")
    choice("PfNetwork", "service4", "service6")
    for key in ["geosite-one", "geosite-two", "ext:declared"]:
        choice(key, register(key+"-domain", "+.service.example"),
               register(key+"-pattern", *groups["pattern"]["payload"], kind="classical"), anchor="end")
    choice("geosite-part", register("one", "a.service.example"), anchor="end")
    choice("geosite-earlier", register("two", "login.service.example", "a.service.example"), anchor="end")
    choice("geosite-not-covered", register("three", "a.service.example", "other.example"), anchor="end")
    choice("geosite-campus", register("four", "a.edu.cn", "weixin.qq.com"), anchor="end")
    choice("geoip-test", register("five", "192.0.2.0/24", "2001:db8::/32", kind="ipcidr"), anchor="ip-end")
    return groups, {"options": options, "plan": plan, "aliases": [["PfService", "ext:declared"]]}


def service_fixture(platform="PfSignal", site="geosite-signal", extra="ext:im-signal"):
    owner = platform.lower()
    common = ["+.service.test", "legacy.other.test"]
    exact = ["first.service.test", "second.other.test"]
    groups = {
        "pfsteamdownloadcn": dict(behavior="domain", payload=["steam.test"]),
        owner: dict(behavior="domain", payload=common + exact),
        "end": dict(behavior="domain", payload=["+.cn"]),
        "raw": dict(behavior="domain", payload=common),
        "pack": dict(behavior="domain", payload=[*common, *exact]),
    }
    options = [dict(id=platform, parts=[owner], anchor=""),
               dict(id=site, parts=["raw"], anchor="end"),
               dict(id=extra, parts=["pack"], anchor=owner)]
    plan = [dict(provider=k, lookup=False) for k in ("pfsteamdownloadcn", owner, "end")]
    row = dict(key="test-service", default=platform, source="https://service.test/", exact=exact)
    if platform == "PfSignal":
        row.update(default="PfDomainsWorld", selector=platform)
    declaration = dict(schema=1, scope="route-and-dns-only", reviewed="2026-12-29", services=[row])
    return groups, dict(plan=plan, options=options, aliases=[[platform, extra]]), declaration


class SelectionOrder(TestCase):
    def test_last_covering_service_not_first_or_all(self):
        groups, obj = fixture()
        saved = deepcopy(obj["plan"])
        report = align_options(groups, obj)
        rows = {o["id"]: o for o in obj["options"]}
        self.assertEqual(saved, obj["plan"])
        self.assertEqual(rows["geosite-earlier"]["anchor"], "service")
        self.assertEqual(rows["geosite-earlier"]["witness"], "a.service.example")
        self.assertEqual(rows["geosite-part"]["anchor"], "service")
        self.assertNotIn("geosite-part", report["equivalent"])
        self.assertEqual(rows["geosite-not-covered"]["anchor"], "end")
        self.assertEqual(rows["geosite-campus"]["covered_by"], ["campus", "wechat"])
        self.assertNotIn("witness", rows["geosite-campus"])
        self.assertEqual(report["before"], len(report["moved"]) + len(report["covered"]))

    def test_every_equivalent_pair_is_checked(self):
        groups, obj = fixture()
        report = align_options(groups, obj)
        self.assertEqual(report["equivalent"]["geosite-two"], "PfService")
        pairs = {frozenset(row) for row in obj["aliases"]}
        self.assertIn(frozenset(("geosite-two", "geosite-one")), pairs)
        self.assertIn(frozenset(("ext:declared", "geosite-one")), pairs)
        self.assertFalse(any("geosite-part" in pair for pair in pairs))

    @staticmethod
    def oss_fixture(left=(), right=(), *, raw_left=(), raw_right=()):
        # Aliyun is the earlier child. Alibaba retains a separate native
        # witness so coverage can still move the parent's GeoSite correctly.
        groups = {k: dict(behavior="domain", payload=[k + ".test"]) for k in ("pfsteamdownloadcn", "end")}
        exact = ["endpoint.oss.test"]
        platform, selector = "PfAlibabaIntl", "PfAliyunIntl"
        options = []
        for key, owner, extra, raw in (("alibaba", platform, left, raw_left), ("aliyun", selector, right, raw_right)):
            common = [key + ".test", "+.oss-cn-hongkong.aliyuncs.com"]
            groups[owner.lower()] = dict(behavior="domain", payload=common + exact + list(extra))
            groups[key] = dict(behavior="domain", payload=common + list(raw))
            options.extend([dict(id=owner, parts=[owner.lower()], anchor=""),
                            dict(id="geosite-" + key + "@!cn", parts=[key], anchor="end")])
        plan = [dict(provider=k, lookup=False) for k in ("pfsteamdownloadcn", selector.lower(), platform.lower(), "end")]
        doc = dict(schema=1, scope="route-and-dns-only", reviewed="2026-12-29", services=[
            dict(key="service", default=platform, selector=selector, exact=exact, source="https://oss.test/")])
        return groups, dict(plan=plan, options=options, aliases=[]), json.dumps(doc)

    def test_oss_recovery_keeps_legacy_and_independent_geosite_adoption(self):
        regions = ["+.cn-hongkong.oss.aliyuncs.com", "+.eu-central-1.oss.aliyuncs.com"]
        owners = {"geosite-alibaba@!cn": "PfAlibabaIntl", "geosite-aliyun@!cn": "PfAliyunIntl"}
        for left, right, geo_left, geo_right in (
            ([], [], [], []),
            (regions, regions, [], []), (regions, regions, regions[:1], regions[1:]),
            (regions, regions, regions, []), (regions, regions, regions, regions),
            (regions, regions, regions + ["endpoint.oss.test"], regions),
            (regions, regions, regions + ["endpoint.oss.test"], regions + ["endpoint.oss.test"]),
        ):
            with self.subTest(left=left, right=right, geo_left=geo_left, geo_right=geo_right):
                groups, selection, doc = self.oss_fixture(left, right, raw_left=geo_left, raw_right=geo_right)
                original = deepcopy((groups, selection["plan"]))
                result = align_options(groups, selection, app_endpoints=doc)
                self.assertEqual((groups, selection["plan"]), original)
                self.assertEqual(set(result["same_service_review"]) & owners.keys(), set())
                self.assertEqual({tuple(pair) for pair in selection["aliases"]}, {(p, s) for s, p in owners.items()})
                for site, owner in owners.items():
                    geo = groups["alibaba" if owner == "PfAlibabaIntl" else "aliyun"]["payload"]
                    expected = "equivalent" if "endpoint.oss.test" in geo else "same_service"
                    self.assertEqual(result[expected].get(site), owner)
                    self.assertNotIn(site, result["same_service" if expected == "equivalent" else "equivalent"])

    def test_oss_rejects_partial_copies_and_unreviewed_scope(self):
        regions = ["+.cn-hongkong.oss.aliyuncs.com", "+.eu-central-1.oss.aliyuncs.com"]
        for left, right in ((regions, []), ([], regions), (regions[:1], regions[:1]),
                            (regions[:1], regions[1:]), (regions, regions[:1]), (regions, regions * 2)):
            with self.subTest(left=left, right=right), self.assertRaisesRegex(ValueError, "regional OSS"):
                groups, selection, doc = self.oss_fixture(left, right)
                align_options(groups, selection, app_endpoints=doc)
        for value in ("+.oss.aliyuncs.com", "+.aliyuncs.com", "+.us-west-1.oss.aliyuncs.com",
                      "cn-hongkong.oss.aliyuncs.com", "+.bucket.cn-hongkong.oss.aliyuncs.com"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "regional OSS"):
                groups, selection, doc = self.oss_fixture(regions + [value], regions)
                align_options(groups, selection, app_endpoints=doc)
        # Native adoption cannot hide a missing peer, even if both sites
        # already qualify for the ordinary content-equivalence fast path.
        for adopted in (regions[:1], regions):
            groups, selection, doc = self.oss_fixture(adopted, [], raw_left=adopted + ["endpoint.oss.test"],
                                                       raw_right=["endpoint.oss.test"])
            with self.assertRaisesRegex(ValueError, "regional OSS"):
                align_options(groups, selection, app_endpoints=doc)
        groups, selection, doc = self.oss_fixture(["+.oss.aliyuncs.com"], ["+.oss.aliyuncs.com"])
        result = align_options(groups, selection, app_endpoints=doc)
        self.assertTrue({"geosite-aliyun@!cn", "geosite-alibaba@!cn"} <= result["same_service_review"].keys())
        self.assertEqual(selection["aliases"], [])
        groups, selection, doc = service_fixture()
        groups["pfsignal"]["payload"].extend(regions)
        result = align_options(groups, selection, app_endpoints=json.dumps(doc))
        self.assertIn("geosite-signal", result["same_service_review"])
        self.assertNotIn("geosite-signal", result["same_service"])

    def test_same_service_conflicts_include_the_independent_extension_without_equating_payloads(self):
        for platform, site, extra in (("PfSignal", "geosite-signal", "ext:im-signal"),
                                      ("PfGithubCopilot", "geosite-github-copilot", "ext:ai-copilot")):
            groups, selection, declaration = service_fixture(platform, site, extra)
            if platform == "PfGithubCopilot":
                groups["pack"]["payload"].remove("legacy.other.test")
            original = deepcopy((groups, selection["plan"]))
            result = align_options(groups, selection, app_endpoints=json.dumps(declaration))
            self.assertEqual(result["same_service"], {site: platform})
            self.assertNotIn(site, result["same_service_review"])
            self.assertNotIn(site, result["equivalent"])
            self.assertEqual((groups, selection["plan"]), original)
            self.assertEqual(selection["options"][1]["anchor"], platform.lower())
            self.assertEqual(len(selection["aliases"]), 3)
            self.assertEqual({frozenset(pair) for pair in selection["aliases"]},
                             {frozenset((platform, site)), frozenset((platform, extra)), frozenset((site, extra))})

    def test_daily_updates_and_partial_geosite_adoption_preserve_the_conflict(self):
        for adopted in range(3):
            groups, selection, declaration = service_fixture()
            for name in ("pfsignal", "raw"):
                groups[name]["payload"].remove("legacy.other.test")
                groups[name]["payload"].append("daily.other.test")
            groups["raw"]["payload"].extend(declaration["services"][0]["exact"][:adopted])
            result = align_options(groups, selection, app_endpoints=json.dumps(declaration))
            self.assertIn(["PfSignal", "geosite-signal"], selection["aliases"])
            self.assertNotIn("geosite-signal", result["same_service_review"])
            self.assertEqual(result["same_service"], {} if adopted == 2 else {"geosite-signal": "PfSignal"})
            self.assertEqual(result["equivalent"], {"geosite-signal": "PfSignal"} if adopted == 2 else {})

    def test_unrelated_or_unreviewed_overlap_does_not_impose_a_conflict(self):
        for platform, site in (("PfGithub", "geosite-github"), ("PfSignal", "geosite-signal@cn"),
                               ("PfGithub", "geosite-github-copilot")):
            groups, selection, declaration = service_fixture(platform, site)
            result = align_options(groups, selection, app_endpoints=json.dumps(declaration))
            self.assertEqual(result["same_service"], {})
            self.assertFalse(any(site in pair for pair in selection["aliases"]))
        groups, selection, _ = service_fixture()
        result = align_options(groups, selection)
        self.assertNotIn("same_service", result)
        self.assertEqual(selection["aliases"], [["PfSignal", "ext:im-signal"]])

    def test_same_service_scope_drift_is_reported_and_does_not_claim_equivalence(self):
        for mutate, reason in (
            (lambda g, d: g["pfsignal"]["payload"].append("+.other.test"), "declared exact"),
            (lambda g, d: g["pfsignal"]["payload"].append("unreviewed.test"), "declared exact"),
            (lambda g, d: g["pfsignal"]["payload"].append("first.service.test"), "Duplicate"),
            (lambda g, d: g["raw"]["payload"].remove("legacy.other.test"), "declared exact"),
            (lambda g, d: g["raw"]["payload"].append("narrower.service.test"), "strict subset"),
            (lambda g, d: g["raw"]["payload"].append("elsewhere.test"), "verified insertion"),
            (lambda g, d: d["services"][0].update(selector="PfOther"), "declared exact"),
            (lambda g, d: d["services"][0]["exact"].append("missing.test"), "declared exact"),
        ):
            groups, selection, declaration = service_fixture()
            mutate(groups, declaration)
            result = align_options(groups, selection, app_endpoints=json.dumps(declaration))
            self.assertIn(reason, result["same_service_review"]["geosite-signal"])
            self.assertNotIn("geosite-signal", result["same_service"])
            self.assertNotIn("geosite-signal", result["equivalent"])
            self.assertEqual(selection["aliases"], [["PfSignal", "ext:im-signal"]])

    def test_ip_pairs_do_not_cross_private_addresses_or_bind_unrelated_domains(self):
        groups, obj = fixture()
        align_options(groups, obj)
        geo = obj["options"][-1]
        self.assertEqual(geo["anchor"], "service4")
        self.assertEqual(geo["witness"], "192.0.2.128")
        groups, obj = fixture()
        obj["options"][0]["parts"].append("service4")
        obj["options"][2]["parts"].remove("service4")
        self.assertNotIn("geosite-one", align_options(groups, obj)["equivalent"])

    def test_unrelated_regex_may_hide_every_sample(self):
        groups, obj = fixture()
        groups["ads"].update(behavior="classical", payload=[r"DOMAIN-REGEX,^a\.service\.example$"])
        with self.assertRaisesRegex(ValueError, "No first-match sample"):
            align_options(groups, obj)

    def test_matching_packs_add_conflicts_after_insertion_without_changing_order(self):
        for owner, pack, source in (
            ("PfCursor", "ai-cursor", dict(community=["cursor"])),
            ("PfOnedrive", "brand-onedrive", dict(core=["PfOnedrive"])),
            ("PfTailscale", "mesh-tailscale", dict(family="mesh", probe="controlplane.tailscale.com",
                                                   source="https://tailscale.com/kb/1082/firewall-ports")),
        ):
            site, extra = "geosite-" + owner[2:].lower(), "ext:" + pack
            groups, selection, _ = service_fixture(owner, site, extra)
            selection["aliases"] = []
            direct = owner == "PfTailscale"
            selection["options"][2].update(current="off", via=["campus" if direct else "hotspot"])
            groups["raw"]["payload"] = list(reversed(groups["pack"]["payload"]))
            record = dict(part="names", policy="direct" if direct else "proxy", enabled=False, community=[], core=[])
            record.update(source)
            baseline = deepcopy(selection)
            align_options(groups, baseline)
            result = align_options(groups, selection, extension_groups={pack: record})
            self.assertEqual(result["same_packs"], {extra: owner})
            self.assertNotIn(extra, result["same_packs_review"])
            self.assertEqual(selection["plan"], baseline["plan"])
            self.assertEqual(selection["options"], baseline["options"])
            self.assertEqual({frozenset(p) for p in selection["aliases"]},
                             {frozenset((owner, site)), frozenset((owner, extra)), frozenset((site, extra))})

    def test_pack_identity_requires_reviewed_source_and_complete_typed_equality(self):
        for change in ("unreviewed", "another-source", "shared-source", "different-policy", "wrong-via",
                       "partial", "duplicate", "geo-diverged", "additional-range"):
            pack = "unrelated" if change == "unreviewed" else "ai-cursor"
            groups, selection, _ = service_fixture("PfCursor", "geosite-cursor", "ext:" + pack)
            selection["aliases"] = []
            selection["options"][2].update(current="off", via=["hotspot"])
            groups["raw"]["payload"] = groups["pack"]["payload"].copy()
            record = dict(part="names", policy="proxy", enabled=False, community=["cursor"], core=[])
            if change == "another-source":
                record["community"] = ["other"]
            elif change == "shared-source":
                record["core"] = ["PfOther"]
            elif change == "different-policy":
                record["policy"] = "direct"
            elif change == "wrong-via":
                selection["options"][2]["via"] = ["campus"]
            elif change == "partial":
                groups["pack"]["payload"].pop()
            elif change == "duplicate":
                groups["pack"]["payload"].append("legacy.other.test")
            elif change == "geo-diverged":
                groups["raw"]["payload"].pop()
            elif change == "additional-range":
                groups["range"] = dict(behavior="ipcidr", payload=["192.0.2.0/24"])
                selection["options"][0]["parts"].append("range")
            with self.subTest(change=change):
                result = align_options(groups, selection, extension_groups={pack: record})
                self.assertEqual(result["same_packs"], {})
                self.assertFalse(any("ext:" + pack in p for p in selection["aliases"]))
                if change != "unreviewed":
                    self.assertIn("ext:" + pack, result["same_packs_review"])
