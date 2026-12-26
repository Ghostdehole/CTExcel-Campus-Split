"""Offline tests for strict GeoIP coverage before each option's insertion point."""
from copy import deepcopy
from unittest import TestCase

from tools.precedence_ip import covered_ip_options


def networks(*values):
    return {"behavior": "ipcidr", "payload": list(values)}


def slot(name, lookup=True):
    return {"provider": name, "lookup": lookup, "route": "campus"}


def option(key="geoip-example", parts=("candidate",), anchor="anchor"):
    return {"id": key, "anchor": anchor, "parts": list(parts)}


def analyze(groups, plan, *options):
    groups = {**groups, "anchor": networks("192.0.2.0/24")}
    selection = {"plan": [*plan, slot("anchor")], "options": options or [option()],
                 "ip": [name for name, group in groups.items() if group["behavior"] == "ipcidr"]}
    original = deepcopy((groups, selection))
    result = covered_ip_options(groups, selection)
    assert original == (groups, selection), "The analyzer must not change routing"
    return result


class PrecedenceIPTests(TestCase):
    def test_adjacent_ranges_cover_in_plan_order_without_shadowed_owners(self):
        groups = {"candidate": networks("192.0.2.0/24"),
                  "upper": networks("192.0.2.128/25", "192.0.2.192/26"),
                  "lower": networks("192.0.2.0/26", "192.0.2.64/26"),
                  "hidden": networks("192.0.2.0/24")}
        self.assertEqual(analyze(groups, [slot("upper"), slot("lower"), slot("hidden")]),
                         {"geoip-example": ["upper", "lower"]})

    def test_one_address_gap_defeats_coverage(self):
        groups = {"candidate": networks("192.0.2.0/30"),
                  "almost": networks("192.0.2.0/31", "192.0.2.3/32")}
        self.assertEqual(analyze(groups, [slot("almost")]), {})
        groups["fill"] = networks("192.0.2.2/32")
        self.assertEqual(analyze(groups, [slot("almost"), slot("fill")]),
                         {"geoip-example": ["almost", "fill"]})

    def test_ipv4_and_ipv6_are_distinct_even_at_the_same_integer(self):
        groups = {"v4": networks("0.0.0.1/32"), "v6": networks("::1/128"),
                  "candidate": networks("0.0.0.1/32", "::1/128")}
        self.assertEqual(analyze(groups, [slot("v4")]), {})
        self.assertEqual(analyze(groups, [slot("v6")]), {})
        self.assertEqual(analyze(groups, [slot("v6"), slot("v4")]),
                         {"geoip-example": ["v6", "v4"]})

    def test_ipv6_last_address_is_included_across_multiple_parts(self):
        groups = {"candidate": networks("203.0.113.12/32"),
                  "six": networks("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127"),
                  "first": networks("203.0.113.0/24", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/128"),
                  "last": networks("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")}
        both = option(parts=("six", "candidate"))
        self.assertEqual(analyze(groups, [slot("first")], both), {})
        self.assertEqual(analyze(groups, [slot("first"), slot("last")], both),
                         {"geoip-example": ["first", "last"]})

    def test_no_resolve_hit_is_not_proof_for_a_resolved_address(self):
        groups = {"candidate": networks("192.0.2.0/24"),
                  "literal-only": networks("192.0.2.0/24"),
                  "service": networks("192.0.2.0/25"),
                  "tail": networks("192.0.2.128/25")}
        plan = [slot("literal-only", False), slot("service")]
        self.assertEqual(analyze(groups, plan), {})
        # The entire raw pass belongs to literal-only. The two lookup
        # providers each become first owners on half of the resolved range.
        self.assertEqual(analyze(groups, [*plan, slot("tail")]),
                         {"geoip-example": ["literal-only", "service", "tail"]})

    def test_cover_must_precede_each_anchor_in_both_passes(self):
        groups = {"candidate": networks("192.0.2.1/32"),
                  "dns": networks("192.0.2.1/32"), "service": networks("192.0.2.0/24")}
        plan = [slot("dns", False), slot("service")]
        options = [option("geoip-before", anchor="service"), option("geoip-after"),
                   option("geoip-unbound", anchor=""), option("geoip-missing", anchor="elsewhere"),
                   option("geosite-example"), option("ext:example")]
        self.assertEqual(analyze(groups, plan, *options), {"geoip-after": ["dns", "service"]})

    def test_port_domain_and_other_inactive_options_are_not_ip_proofs(self):
        groups = {"candidate": networks("192.0.2.0/24"), "other": networks("192.0.2.0/24"),
                  "domain": {"behavior": "domain", "payload": ["+.example.org"]}}
        plan = [{"ports": [443]}, slot("domain")]
        self.assertEqual(analyze(groups, plan, option(), option("geoip-other", ("other",))), {})

    def test_empty_or_non_address_part_never_makes_a_proof(self):
        groups = {"owner": networks("192.0.2.0/24"), "empty": networks(),
                  "domain": {"behavior": "domain", "payload": ["example.org"]}}
        self.assertEqual(analyze(groups, [slot("owner")], option("geoip-empty", ()),
                                 option("geoip-list", ("empty",)),
                                 option("geoip-mixed", ("owner", "domain"))), {})
