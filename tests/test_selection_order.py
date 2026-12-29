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
