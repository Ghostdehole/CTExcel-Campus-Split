"""Offline first-hit tests. A later provider may select the same interface."""
import json
from unittest import TestCase

from tools.check_addresses import check_addresses
from tools.render import render


LOCAL, CN, WORLD = "校园网内网", "校园网", "CTExcel热点"


def fixture():
    groups, steps = {}, []

    def addresses(name, route, cidrs):
        groups[name] = {"behavior": "ipcidr", "payload": cidrs.split()}
        steps.append({"provider": name, "route": route, "lookup": not name.startswith("dns-"),
                      "real": False})

    # Small inline sets exercise the real renderer, with intentional overlaps.
    addresses("campus-private-ip", LOCAL,
              "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 127.0.0.0/8 "
              "169.254.0.0/16 ::1/128 fc00::/7 fe80::/10")
    addresses("pfwechat-v4", CN, "119.28.28.98/32 119.29.29.98/31")
    addresses("pfeducationbistu-v4", CN, "211.82.96.101/32")
    addresses("education-direct-v4", CN, "166.111.0.0/16")
    addresses("education-direct-v6", CN, "2402:f000::/32")
    addresses("dns-roaming-v4", WORLD, "8.8.8.8/32 1.1.1.1/32")
    addresses("dns-roaming-v6", WORLD, "2001:4860:4860::8888/128 2606:4700:4700::1111/128")
    addresses("dns-cn-v4", CN, "223.5.5.5/32 119.29.29.29/32 114.114.114.114/32")
    addresses("dns-cn-v6", CN, "2400:3200::1/128 2402:4e00::/128")
    steps.extend([{"ports": [853], "route": WORLD},
                  {"ports": [3478, 5349, 19302, 19305], "route": WORLD}])
    for name, route in (("internal", LOCAL), ("cn", CN), ("world", WORLD), ("ads", "REJECT")):
        groups[name] = {"behavior": "domain", "payload": [name + ".invalid"]}
        steps.append({"provider": name, "route": route, "lookup": False, "real": True})
    addresses("pftelegram-v4", WORLD, "149.154.160.0/20")
    addresses("pftelegram-v6", WORLD, "2001:b28:f23c::/47")
    addresses("cn-ip-v4", CN, "223.5.5.0/24 119.29.29.0/24")
    addresses("cn-ip-v6", CN, "2400:3200::/32")
    addresses("hong-kong-v4", WORLD, "113.252.0.0/14")
    addresses("hong-kong-v6", WORLD, "2400:c800::/29")
    addresses("macao-v4", WORLD, "161.64.0.0/16")
    addresses("macao-v6", WORLD, "2001:f90::/32")
    addresses("taiwan-v4", WORLD, "120.96.0.0/11")
    addresses("taiwan-v6", WORLD, "2001:b000::/21")
    addresses("non-mainland-v4", WORLD, "1.1.1.0/24 149.154.160.0/20 161.64.0.0/16")
    addresses("non-mainland-v6", WORLD, "2606:4700::/32 2001:b28:f23c::/47 2001:f90::/32")
    return groups, steps


class AddressTests(TestCase):
    def setUp(self):
        self.groups, self.steps = fixture()

    def template(self):
        return render("test", self.groups, self.steps)

    def check(self):
        return check_addresses(self.template(), self.groups, self.steps)

    def position(self, name):
        return next(i for i, step in enumerate(self.steps) if step.get("provider") == name)

    def test_both_families_and_both_passes(self):
        result = self.check()
        self.assertEqual(json.loads(json.dumps(result)), result)
        for left, right in (("raw", "resolved"), ("ipv4", "ipv6")):
            self.assertGreater(result[left], 0)
            self.assertGreater(result[right], 0)
            self.assertEqual(result["tested"], result[left] + result[right])
        self.assertEqual(result["tested"], sum(result["first_hits"].values()))
        self.assertEqual(result["ports"], [853, 3478, 5349, 19302, 19305])
        for key in ("MATCH", "DST-PORT", "campus-private-ip", "pfwechat-v4", "pftelegram-v6",
                    "dns-cn-v6", "dns-roaming-v4", "taiwan-v4", "macao-v6", "hong-kong-v6"):
            self.assertGreater(result["first_hits"][key], 0)

    def test_template_drift_is_not_hidden_by_correct_input(self):
        original = self.template()
        for fragment, replacement in (
            ("RULE-SET,dns-cn-v4,校园网,no-resolve", "RULE-SET,dns-cn-v4,校园网"),
            ("DST-PORT,853,CTExcel热点", "DST-PORT,853,校园网"),
            ("223.5.5.5/32", "223.5.5.0/24"),
            ("MATCH,CTExcel热点", "MATCH,校园网"),
            ("# @local@", "  - IP-CIDR,0.0.0.0/0,校园网"),
        ):
            with self.subTest(fragment=fragment), self.assertRaises(ValueError):
                check_addresses(original.replace(fragment, replacement), self.groups, self.steps)

    def test_idle_geo_provider_does_not_join_either_address_pass(self):
        original, expected = self.template(), self.check()
        name = "geo-geoip-demo-ipcidr"
        self.groups[name] = {"behavior": "ipcidr", "payload": ["223.5.5.0/24", "2400:3200::/32"]}
        extra = (f"  {name}:\n    type: inline\n    behavior: ipcidr\n    payload:\n"
                 "      - '223.5.5.0/24'\n      - '2400:3200::/32'\n")
        self.assertEqual(check_addresses(original + extra, self.groups, self.steps), expected)
        with self.assertRaises(ValueError):
            changed = original.replace("  pfwechat-v4:", "  missing-v4:")
            check_addresses(changed + extra, self.groups, self.steps)

    def test_same_route_wrong_first_hit(self):
        for key, before in (("pftelegram-v4", "non-mainland-v4"), ("macao-v6", "non-mainland-v6")):
            self.groups, self.steps = fixture()
            self.steps.insert(self.position(key), self.steps.pop(self.position(before)))
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key + ".*" + before):
                self.check()

    def test_port_cannot_preempt_known_resolver_on_same_uplink(self):
        resolver = self.steps.pop(self.position("dns-roaming-v4"))
        dot = next(i for i, step in enumerate(self.steps) if step.get("ports") == [853])
        self.steps.insert(dot + 1, resolver)
        with self.assertRaisesRegex(ValueError, "dns-roaming-v4.*DST-PORT"):
            self.check()

    def test_missing_repeat_changes_only_the_resolved_pass(self):
        self.steps[self.position("pftelegram-v6")]["lookup"] = False
        with self.assertRaisesRegex(ValueError, "resolved.*pftelegram-v6.*non-mainland-v6"):
            self.check()

    def test_address_boundaries_and_family(self):
        for name, old, new in (
            ("campus-private-ip", "100.64.0.0/10", "100.64.0.0/11"),
            ("campus-private-ip", "100.64.0.0/10", "100.0.0.0/9"),
            ("pfwechat-v4", "119.28.28.98/32", "119.28.28.98/31"),
            ("dns-cn-v6", "2400:3200::1/128", "2400:3200::/112"),
            ("pftelegram-v6", "2001:b28:f23c::/47", "149.154.160.0/20"),
            ("non-mainland-v4", "1.1.1.0/24", "0.0.0.0/0"),
        ):
            self.groups, self.steps = fixture()
            payload = self.groups[name]["payload"]
            payload[payload.index(old)] = new
            with self.subTest(name=name, replacement=new), self.assertRaises(ValueError):
                self.check()

    def test_missing_or_misdirected_transport(self):
        stun = next(step for step in self.steps if 3478 in step.get("ports", ()))
        stun["route"] = CN
        with self.assertRaisesRegex(ValueError, "DST-PORT"):
            self.check()
        stun["route"] = WORLD
        stun["ports"].remove(19302)
        with self.assertRaisesRegex(ValueError, "transport port"):
            self.check()
