"""Every disabled provider needs an actual selector or a proven equivalent."""
from copy import deepcopy
from unittest import TestCase

from tools.catalog import audit_availability


DOMAIN = "reserve-geo-" + "a" * 64
REGEX = DOMAIN + "-classical"
IP = "reserve-geo-" + "b" * 64
IP4, IP6 = IP + "-v4", IP + "-v6"
SITE, PATTERN = "geo-geosite-news-domain", "geo-geosite-news-classical"
NET = "geo-geoip-xy-ipcidr"
GUARDS = ["ext-ad-guard-cn", "ext-ad-guard-world"]


def fixture():
    domains = ["news.example", "+.media.example"]
    patterns = [r"DOMAIN-REGEX,^news[0-9]+\.example$"]
    v4, v6 = ["192.0.2.0/24", "198.51.100.0/24"], ["2001:db8::/32"]
    groups = {
        "local-net": dict(behavior="domain", payload=["+.lan"]),
        "news": dict(behavior="domain", payload=domains.copy()),
        SITE: dict(behavior="domain", payload=domains[::-1]),
        PATTERN: dict(behavior="classical", payload=patterns.copy()),
        NET: dict(behavior="ipcidr", payload=v6 + v4[::-1]),
        DOMAIN: dict(behavior="domain", payload=domains),
        REGEX: dict(behavior="classical", payload=patterns),
        IP4: dict(behavior="ipcidr", payload=v4),
        IP6: dict(behavior="ipcidr", payload=v6),
        GUARDS[1]: dict(behavior="domain", payload=["help.example"]),
        GUARDS[0]: dict(behavior="domain", payload=["login.example"]),
    }
    # A configurable active platform must not count twice. A port is not a provider.
    selection = dict(plan=[{"provider": "local-net"}, {"ports": [853]}, {"provider": "news"}],
                     options=[{"parts": ["news"]}, {"parts": [SITE, PATTERN]}, {"parts": [NET]}])
    return groups, selection


class AvailabilityTests(TestCase):
    def test_partition_and_exact_reuse_do_not_mutate_inputs(self):
        groups, selection = fixture()
        initial = deepcopy((groups, selection))
        self.assertEqual(audit_availability(groups, selection), {
            "active": 2, "optional": 3, "guards": GUARDS,
            "equivalents": {DOMAIN: SITE, REGEX: PATTERN, IP4: NET, IP6: NET}})
        self.assertEqual((groups, selection), initial)

    def test_single_family_must_still_cover_the_entire_selected_group(self):
        for keep, remove in ((IP4, IP6), (IP6, IP4)):
            groups, selection = fixture()
            del groups[remove]
            with self.subTest(keep=keep), self.assertRaises(ValueError):
                audit_availability(groups, selection)
            groups[NET]["payload"] = groups[keep]["payload"][::-1]
            report = audit_availability(groups, selection)
            self.assertEqual(report["equivalents"][keep], NET)
            self.assertNotIn(remove, report["equivalents"])

    def test_ip_halves_cannot_be_joined_across_sources_or_relabelled(self):
        for fault in ("different-hash", "wrong-family", "wrong-behavior", "missing-range"):
            groups, selection = fixture()
            if fault == "different-hash":
                groups["reserve-geo-" + "c" * 64 + "-v6"] = groups.pop(IP6)
            elif fault == "wrong-family":
                groups[IP4], groups[IP6] = groups[IP6], groups[IP4]
            elif fault == "wrong-behavior":
                groups[IP4]["behavior"] = "domain"
            else:
                groups[IP4]["payload"].pop()
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                audit_availability(groups, selection)

    def test_two_different_geoip_options_cannot_witness_one_split_source(self):
        groups, selection = fixture()
        other = "geo-geoip-other-ipcidr"
        groups[NET] = deepcopy(groups[IP4])
        groups[other] = deepcopy(groups[IP6])
        selection["options"].append({"parts": [other]})
        with self.assertRaises(ValueError):
            audit_availability(groups, selection)

    def test_equal_behavior_and_complete_sorted_payload_are_required(self):
        for fault in ("subset", "extra", "duplicate", "matcher", "behavior", "pattern"):
            groups, selection = fixture()
            if fault == "subset":
                groups[DOMAIN]["payload"].pop()
            elif fault == "extra":
                groups[DOMAIN]["payload"].append("other.example")
            elif fault == "duplicate":
                groups[DOMAIN]["payload"].append("news.example")
            elif fault == "matcher":
                groups[DOMAIN]["payload"][0] = "+.news.example"
            elif fault == "behavior":
                groups[DOMAIN]["behavior"] = "classical"
            else:
                groups[REGEX]["payload"][0] = r"DOMAIN-REGEX,^news.*\.example$"
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                audit_availability(groups, selection)

    def test_only_optional_geodata_can_supply_an_equivalent(self):
        for fault in ("active", "ordinary-option", "wrong-family", "target-behavior"):
            groups, selection = fixture()
            if fault == "active":
                selection["plan"].append({"provider": SITE})
            elif fault == "target-behavior":
                groups[SITE]["behavior"] = "classical"
            else:
                replacement = "ext-news-001" if fault == "ordinary-option" else "geo-geoip-xy-domain"
                groups[replacement] = groups.pop(SITE)
                selection["options"][1]["parts"][0] = replacement
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                audit_availability(groups, selection)

    def test_equivalent_name_is_stable_across_provider_order(self):
        groups, selection = fixture()
        alias = "geo-geosite-alias-domain"
        groups[alias] = deepcopy(groups[SITE])
        selection["options"].append({"parts": [alias]})
        for _ in range(2):
            report = audit_availability(groups, selection)
            self.assertEqual(report["equivalents"][DOMAIN], alias)
            self.assertEqual(report["optional"], 4)
            groups = dict(reversed(groups.items()))
            selection["options"].reverse()

    def test_guards_are_never_routes(self):
        for fault in ("active", "selectable", "non-domain"):
            groups, selection = fixture()
            if fault == "active":
                selection["plan"].append({"provider": GUARDS[0]})
            elif fault == "selectable":
                selection["options"].append({"parts": [GUARDS[1]]})
            else:
                groups[GUARDS[0]]["behavior"] = "classical"
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                audit_availability(groups, selection)

    def test_unknown_even_if_payload_matches_and_dangling_references_fail(self):
        for name in ("hidden", "ext-ad-guard-extra", DOMAIN[:-1], DOMAIN + "0", DOMAIN[:-1] + "x",
                     DOMAIN + "-domain", DOMAIN + "-unknown"):
            groups, selection = fixture()
            groups[name] = deepcopy(groups[DOMAIN])
            with self.subTest(name=name), self.assertRaises(ValueError):
                audit_availability(groups, selection)
        for missing in ("local-net", PATTERN, NET):
            groups, selection = fixture()
            del groups[missing]
            with self.subTest(missing=missing), self.assertRaises(ValueError):
                audit_availability(groups, selection)

    def test_malformed_selection_cannot_hide_an_unavailable_provider(self):
        for invalid in (None, {}, {"parts": []}, {"parts": SITE}, {"parts": [SITE, None]}):
            groups, selection = fixture()
            selection["options"].append(invalid)
            with self.subTest(row=invalid), self.assertRaises(ValueError):
                audit_availability(groups, selection)
        for name in ("news", SITE, NET, GUARDS[0], DOMAIN):
            groups, selection = fixture()
            groups[name] = None
            with self.subTest(provider=name), self.assertRaises(ValueError):
                audit_availability(groups, selection)
