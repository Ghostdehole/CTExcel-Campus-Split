"""Only report an option when every condition has an earlier, complete witness."""
from copy import deepcopy
from unittest import TestCase

from tools.precedence import covered_options


PATTERN = r"DOMAIN-REGEX,^cdn[0-9]+\.example$"


def domain(*payload):
    return {"behavior": "domain", "payload": list(payload)}


def classical(*payload):
    return {"behavior": "classical", "payload": list(payload)}


def option(key, *parts, anchor="pivot"):
    return {"id": key, "parts": list(parts), "anchor": anchor}


def fixture():
    # Intentionally disagree with alphabetical order and dictionary insertion order.
    groups = {
        "tail": domain("after.example"),
        "pivot": domain("at.example"),
        "regex": classical(PATTERN),
        "specific": domain("shop.example.net", "+.media.example.net", "+.branch.test"),
        "a-suffix": domain("+.example.net", "+.service.example"),
        "z-first": domain("root.example.net", "only.example", "service.example"),
        "addresses": {"behavior": "ipcidr", "payload": ["192.0.2.0/24"]},
    }
    plan = [{"provider": key} for key in ("z-first", "a-suffix", "addresses", "specific",
                                         "regex", "pivot", "tail")]
    plan.insert(1, {"ports": [853]})
    return groups, {"plan": plan, "options": []}


class PrecedenceTests(TestCase):
    def test_use_first_complete_cover_per_condition_and_return_unique_plan_order(self):
        groups, selection = fixture()
        groups.update({
            "names": domain("x.branch.test", "shop.example.net", "root.example.net",
                            "+.media.example.net", "only.example"),
            "pattern": classical(PATTERN),
            "tree": domain("+.service.example"),
        })
        selection["options"] = [option("ext:multi", "pattern", "names"), option("geosite-tree", "tree")]
        initial = deepcopy((groups, selection))
        self.assertEqual(covered_options(groups, selection), {
            "ext:multi": ["z-first", "a-suffix", "specific", "regex"],
            # The first provider owns the apex but cannot prove the entire suffix.
            "geosite-tree": ["a-suffix"]})
        self.assertEqual((groups, selection), initial)

    def test_anchor_position_is_exclusive_and_other_options_do_not_preempt(self):
        groups, selection = fixture()
        groups.update({"at": domain("at.example"), "after": domain("after.example"),
                       "first": domain("only.example"), "never": domain("new.example")})
        selection["options"] = [
            option("insert-first", "first", anchor="z-first"),
            option("at-anchor", "at"), option("after-anchor", "after"),
            option("later-insertion", "at", anchor="tail"),
            option("no-anchor", "first", anchor=""),
            option("other-option", "never", anchor="z-first"),
            option("option-only", "never", anchor="tail"),
        ]
        self.assertEqual(covered_options(groups, selection), {"later-insertion": ["pivot"]})

    def test_reused_part_must_be_rechecked_at_each_anchor(self):
        groups, selection = fixture()
        groups["shared"] = domain("only.example", "at.example")
        selection["options"] = [option("late", "shared", anchor="tail"),
                                option("early", "shared", anchor="specific")]
        for _ in range(2):
            self.assertEqual(covered_options(groups, selection), {"late": ["z-first", "pivot"]})
            selection["options"].reverse()

    def test_suffix_direction_apex_and_dns_label_boundaries(self):
        groups, selection = fixture()
        cases = {
            "apex": "example.net", "same": "+.example.net", "deep": "+.x.y.example.net",
            "child": "deep.nested.example.net", "partial-label": "notexample.net",
            "wrong-end": "example.net.invalid", "parent": "+.test", "exact-only": "+.only.example",
            "descendant": "child.only.example", "longer-label": "aonly.example",
        }
        for key, entry in cases.items():
            groups[key] = domain(entry)
            selection["options"].append(option(key, key))
        self.assertEqual(covered_options(groups, selection),
                         {key: ["a-suffix"] for key in ("apex", "same", "deep", "child")})

    def test_formally_different_regexes_and_sampled_hosts_are_not_proofs(self):
        groups, selection = fixture()
        groups.update({
            "same": classical(PATTERN),
            "similar": classical(r"DOMAIN-REGEX,^cdn\d+\.example$"),
            "sample": domain("cdn42.example"),
            "under-suffix": classical(r"DOMAIN-REGEX,^sub\.example\.net$"),
            "mixed-patterns": classical(PATTERN, r"DOMAIN-REGEX,^unknown\.example$"),
        })
        selection["options"] = [option(k, k) for k in
                                ("same", "similar", "sample", "under-suffix", "mixed-patterns")]
        self.assertEqual(covered_options(groups, selection), {"same": ["regex"]})

    def test_any_unmatched_condition_or_ip_part_excludes_the_entire_option(self):
        groups, selection = fixture()
        groups.update({"hit": domain("only.example"), "miss": domain("unseen.example"),
                       "partial": domain("root.example.net", "unseen.example"),
                       "net": deepcopy(groups["addresses"])})
        selection["options"] = [
            option("partial-part", "partial"), option("later-part", "hit", "miss"),
            option("earlier-part", "miss", "hit"), option("ip-only", "net"),
            option("mixed-first", "net", "hit"), option("mixed-last", "hit", "net"),
        ]
        self.assertEqual(covered_options(groups, selection), {})

    def test_broken_references_and_unusable_domain_rules_fail_closed(self):
        for fault in ("unknown-anchor", "unused-anchor", "unknown-provider", "unknown-part",
                      "empty-parts", "empty-group", "behavior", "duplicate"):
            groups, selection = fixture()
            groups["hit"] = domain("only.example")
            row = option("candidate", "hit")
            selection["options"].append(row)
            if fault == "unknown-anchor":
                row["anchor"] = "missing"
            elif fault == "unused-anchor":
                row["anchor"] = "hit"
            elif fault == "unknown-provider":
                selection["plan"].append({"provider": "missing"})
            elif fault == "unknown-part":
                row["parts"].append("missing")
            elif fault == "empty-parts":
                row["parts"].clear()
            elif fault == "empty-group":
                groups["hit"] = domain()
            elif fault == "behavior":
                groups["hit"]["behavior"] = "unknown"
            else:
                selection["options"].append(deepcopy(row))
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                covered_options(groups, selection)

    def test_bad_default_program_or_unsupported_matcher_fails(self):
        for fault in ("duplicate-provider", "ambiguous-slot", "bad-name", "classical-type", "empty-regex"):
            groups, selection = fixture()
            if fault == "duplicate-provider":
                selection["plan"].append({"provider": "pivot"})
            elif fault == "ambiguous-slot":
                selection["plan"][0]["ports"] = [853]
            elif fault == "bad-name":
                groups["specific"] = domain("*.example.net")
            elif fault == "classical-type":
                groups["regex"] = classical("DOMAIN-KEYWORD,example")
            else:
                groups["regex"] = classical("DOMAIN-REGEX,")
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                covered_options(groups, selection)
