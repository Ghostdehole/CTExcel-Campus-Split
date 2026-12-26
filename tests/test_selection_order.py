"""Exercise opt-in changes, preserving the two-link program and its protections."""
from copy import deepcopy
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
