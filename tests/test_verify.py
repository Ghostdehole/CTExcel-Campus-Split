"""Mutation tests for the source-template replay. No machine profiles involved."""
from copy import deepcopy
import json
from unittest import TestCase

from tools.render import render
from tools.verify import CRITICAL, TESTS, _lookup, _parse, _regional, _replay


class ReplayTests(TestCase):
    def setUp(self):
        self.groups = {}
        self.slots = [{"ports": [853], "route": "CTExcel热点"}]

        def add(name, target, row, behavior="domain", real=False, lookup=False):
            self.groups[name] = {"behavior": behavior, "payload": [row]}
            self.slots.append(dict(provider=name, route=target, lookup=lookup, real=real))

        add("early-v4", "CTExcel热点", "192.0.2.1/32", "ipcidr")
        add("safety", "REJECT", "+.unsafe.test", real=True)
        add("inside", "校园网内网", "+.lan.test", real=True)
        add("pfgithub", "CTExcel热点", "code.test", real=True)
        add("ads", "REJECT", "ad.test", real=True)
        add("child", "校园网", "shop.service.test")
        add("pattern", "校园网", r"DOMAIN-REGEX,^item[0-9]+\.test$", "classical")
        add("parent", "CTExcel热点", "+.service.test")
        add("region-v6", "校园网", "2001:db8::/32", "ipcidr", lookup=True)
        self.template = render("fixture", self.groups, self.slots)
        self.program, self.report = _parse(self.template, self.groups, self.slots)

    def test_exact_exception_suffix_boundaries_and_anchors(self):
        for name, host, route, dns, fake in [
            ("child", "shop.service.test", "campus", "campus_public", "fake-ip"),
            ("parent", "more.shop.service.test", "roaming", "roaming", "fake-ip"),
            ("parent", "service.test", "roaming", "roaming", "fake-ip"),
            (None, "otherservice.test", "roaming", "bootstrap", "fake-ip"),
            ("pattern", "item43.test", "campus", "campus_public", "fake-ip"),
            ("pfgithub", "code.test", "roaming", "roaming", "real-ip"),
            ("inside", "printer.lan.test", "campus", "campus_internal", "real-ip"),
            ("safety", "x.unsafe.test", "reject", "blocked", "real-ip"),
        ]:
            with self.subTest(host=host):
                self.assertEqual(_lookup(self.program, host), (name, route, dns, fake))
        self.assertEqual(self.report, dict(providers=9, active_providers=9, matchers=9, active_matchers=9,
                                           rules=12, dns_rules=7, fake_rules=8))

    def test_first_fake_hit_shields_payment_from_later_real_ip_ad_rule(self):
        groups = deepcopy(self.groups)
        groups["child"]["payload"] = ["+.alipay.com"]
        groups["ads"]["payload"] = ["collect.alipay.com"]
        slots = [row for row in self.slots if row.get("provider") != "ads"]
        slots.append(next(row for row in self.slots if row.get("provider") == "ads"))
        text = render("fixture", groups, slots)
        program, _ = _parse(text, groups, slots)
        self.assertEqual(_lookup(program, "collect.alipay.com"),
                         ("child", "campus", "campus_public", "fake-ip"))
        with self.assertRaisesRegex(ValueError, "fake-IP"):
            _parse(text.replace("    - 'RULE-SET,child,fake-ip'\n", ""), groups, slots)

    def test_inactive_provider_must_be_present_but_never_owns_traffic(self):
        groups = dict(self.groups, optional={"behavior": "domain", "payload": ["+.other.test"]})
        text = render("fixture", groups, self.slots)
        program, report = _parse(text, groups, self.slots)
        self.assertEqual(report["providers"], report["active_providers"] + 1)
        self.assertEqual(_lookup(program, "other.test"), (None, "roaming", "bootstrap", "fake-ip"))
        with self.assertRaisesRegex(ValueError, "route"):
            _parse(text.replace("RULE-SET,parent,CTExcel热点", "RULE-SET,optional,CTExcel热点"),
                   groups, self.slots)

    def test_all_regional_boundaries(self):
        sample = _regional(json.loads((TESTS / "regional.json").read_bytes()))
        self.assertEqual(len(sample), 929)
        self.assertEqual(sample["drivers.amd.com"][0], "campus")
        self.assertEqual(sample["regional-test.drivers.amd.com"][0], "roaming")

    def test_critical_hosts_have_public_witnesses_and_reject_fallback(self):
        cases = json.loads((TESTS / "cases.json").read_bytes())
        services = json.loads((TESTS / "services.json").read_bytes())
        roaming = {r["host"] for r in cases if r["route"] == "roaming" and r["dns"] == "roaming"}
        self.assertEqual(len(CRITICAL), 28)
        self.assertFalse(CRITICAL - roaming - set(services["proxy"]))
        self.assertIn("www.perplexity.ai", CRITICAL)
        self.assertIn("account.apple.com", CRITICAL)
        with self.assertRaisesRegex(ValueError, "www.perplexity.ai"):
            _replay(self.program, {h: ("roaming", "roaming") for h in CRITICAL}, explicit=True)

    def test_fallback_is_visible_and_observe_cannot_be_rejected(self):
        sample = {"other.test": ("roaming", "roaming"), "item43.test": ("observe", None)}
        result = _replay(self.program, sample)
        self.assertEqual(result["fallback"], ["other.test"])
        self.assertEqual(result["explicit"], 1)
        self.assertEqual(result["dns"], {"bootstrap": 1, "campus_public": 1})
        json.dumps(result)
        with self.assertRaisesRegex(ValueError, "other.test"):
            _replay(self.program, sample, explicit=True)
        for host, target in [("ad.test", ("observe", None)), ("other.test", ("campus", None)),
                             ("shop.service.test", ("campus", "campus_internal"))]:
            with self.subTest(host=host), self.assertRaisesRegex(ValueError, host):
                _replay(self.program, {host: target})

    def test_malformed_template_is_not_replayed_from_the_input_instructions(self):
        for old, new in [
            ("mode: rule", "mode: global"),
            ("dns:\n", "dns:\ndns:\n"),
            ("fake-ip-filter-mode: rule", "fake-ip-filter-mode: blacklist"),
            ("# @bootstrap@", "# @campus_public@"),
            ("# @campus_internal@", "# @roaming@"),
            ("*blocked", "*campus_public"),
            ("'rcode://name_error'", "'rcode://success'"),
            ("'rule-set:parent'", "'rule-set:child'"),
            ("RULE-SET,pfgithub,real-ip", "RULE-SET,child,real-ip"),
            ("MATCH,fake-ip", "MATCH,real-ip"),
            ("DST-PORT,853", "DST-PORT,5353"),
            (",no-resolve", ""),
            ("# @unsupported@", "  - RULE-SET,early-v4,CTExcel热点\n# @unsupported@"),
            ("  - RULE-SET,region-v6,校园网\n", ""),
            ("MATCH,CTExcel热点", "MATCH,校园网"),
            ("RULE-SET,parent,CTExcel热点", "RULE-SET,unknown,CTExcel热点"),
            ("  parent:\n", "  child:\n"),
            ("'shop.service.test'", "'+.shop.service.test'"),
            ("behavior: classical", "behavior: domain"),
        ]:
            with self.subTest(old=old):
                self.assertIn(old, self.template)
                with self.assertRaises(ValueError):
                    _parse(self.template.replace(old, new, 1), self.groups, self.slots)

    def test_dangling_definitions_and_wrong_real_ip_projection(self):
        extra = dict(self.groups, orphan=self.groups["parent"])
        with self.assertRaisesRegex(ValueError, "Missing provider"):
            _parse(self.template, extra, self.slots)
        slots = deepcopy(self.slots)
        next(row for row in slots if row.get("provider") == "pfgithub")["real"] = False
        with self.assertRaisesRegex(ValueError, "fake-IP"):
            _parse(self.template, self.groups, slots)
