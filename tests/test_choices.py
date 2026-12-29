"""Check first-hit advertisement exceptions and the offline option catalog."""
from copy import deepcopy
import csv
from io import StringIO
import re
from unittest import TestCase

from tools.choices import as_csv, choices, protect_exceptions


ADS = ["balanced-combined", "cn-app-lite", "global-pro", "global-pro-plus"]
SAFETY = ["phishing-active", "threat-mini", "threat-medium", "gateway-threat-ipv4"]
EXEMPT = {"login.ads.example", "deep.login.ads.example", "except.example", "exact.example"}


def fixture():
    groups, labels, records = {}, {}, {}

    def add(name, *payload, kind="domain"):
        groups[name] = {"behavior": kind, "payload": list(payload)}
        return name

    for key in [*ADS, *SAFETY, "doh-ip", "media-hk", "new-platform"]:
        name = "ext-" + key
        policy = "proxy" if key in ("new-platform", "media-hk") else "reject"
        targets = ["hy2", "default", "direct"] if policy == "proxy" else ["reject"]
        records[key] = dict(family="filter", policy=policy, choices=targets)
        if key in ADS:
            labels[key] = [add(name + "-001", "exact.example", "+.ads.example", "other.example"),
                           add(name + "-002", "+.except.example", "+.login.ads.example", "more.example")]
        elif key in ("gateway-threat-ipv4", "doh-ip"):
            labels[key] = [add(name + "-001", "192.0.2.0/24", kind="ipcidr")]
        elif key == "threat-mini":
            labels[key] = [add(name + "-001", "+.threat.example"),
                           add(name + "-002", "child.login.ads.example")]
        else:
            # Independent feeds may still reject an otherwise protected host.
            labels[key] = [add(name + "-001", "login.ads.example", "+.except.example")]
    add("ext-ad-guard-cn", "login.ads.example", "exact.example")
    add("ext-ad-guard-world", "deep.login.ads.example", "except.example")
    records["balanced-combined"].update(
        ad_guard_for=ADS.copy(), ad_guards=[dict(id="ad-guard-" + key, count=2) for key in ("cn", "world")])
    for key in [*SAFETY, "balanced-combined"]:
        records[key]["validity"] = dict(source_utc="2031-03-03T01:02:03Z", expires_utc="2031-03-04T01:02:03Z",
                                        on_expiry=["global-pro", "cn-app-lite"] if key == "balanced-combined" else [])
    index = dict(groups=records, aliases={}, platform_before_region={"PfTvb": "media-hk"},
                 exclusive=[["threat-mini", "threat-medium"],
                                            ["balanced-combined", "threat-mini"]])
    return groups, labels, index


def matches(groups, parts, host):
    for name in parts:
        for rule in groups[name]["payload"]:
            if rule.startswith("DOMAIN-REGEX,"):
                if re.search(rule.split(",", 1)[1], host):
                    return True
            elif rule.startswith("+."):
                if host == rule[2:] or host.endswith(rule[1:]):
                    return True
            elif host == rule:
                return True
    return False


class ExceptionTests(TestCase):
    def test_remove_only_exact_hosts_across_overlapping_suffixes(self):
        groups, labels, index = fixture()
        before, original = deepcopy(groups), deepcopy(labels)
        report = protect_exceptions(groups, labels, index)
        self.assertEqual(set(report), set(ADS))
        probes = EXEMPT | {"ads.example", "unlisted.ads.example", "other.example", "more.example",
                           "lookalikeads.example", "ads.example.invalid", "loginXads.example",
                           "login.ads.example.invalid", "x.login.ads.example", "foo.example"}
        probes |= {prefix + h for prefix in ("child.", "a.b.", "a.b.c.d.") for h in EXEMPT}
        for key in ADS:
            self.assertEqual(report[key]["hosts"], sorted(EXEMPT))
            self.assertEqual(report[key]["suffix_patterns"], 3)
            for host in probes:
                with self.subTest(key=key, host=host):
                    expected = host not in EXEMPT and matches(before, original[key], host)
                    self.assertEqual(matches(groups, labels[key], host), expected)
        for key in set(labels) - set(ADS):
            self.assertEqual(labels[key], original[key])
            for part in labels[key]:
                self.assertEqual(groups[part], before[part])
        for key in ("threat-medium", "phishing-active"):
            self.assertTrue(matches(groups, labels[key], "login.ads.example"))
        self.assertTrue(matches(groups, labels["threat-mini"], "child.login.ads.example"))

    def test_upstream_tif_changes_stop_before_carving_exceptions(self):
        for entry in ("exact.example", "+.except.example", "+.ads.example", "+.example"):
            groups, labels, index = fixture()
            groups[labels["threat-mini"][-1]]["payload"].append(entry)
            before = deepcopy((groups, labels))
            with self.subTest(entry=entry), self.assertRaisesRegex(ValueError, "threat-mini"):
                protect_exceptions(groups, labels, index)
            self.assertEqual((groups, labels), before)

    def test_changed_feed_without_a_current_hit_keeps_original_shards(self):
        groups, labels, index = fixture()
        for part in labels["cn-app-lite"]:
            groups[part]["payload"] = ["+.new.example", "child.exact.example"]
        previous = deepcopy({part: groups[part] for part in labels["cn-app-lite"]})
        report = protect_exceptions(groups, labels, index)
        self.assertEqual(report["cn-app-lite"], {"hosts": [], "suffix_patterns": 0})
        self.assertEqual(labels["cn-app-lite"], list(previous))
        self.assertEqual({part: groups[part] for part in labels["cn-app-lite"]}, previous)

    def test_changed_guard_scope_and_unrepresentable_lists_fail(self):
        for fault in ("scope", "wildcard", "guard-count", "empty", "invalid-type", "missing-mini"):
            groups, labels, index = fixture()
            if fault == "scope":
                index["groups"]["balanced-combined"]["ad_guard_for"].append("phishing-active")
            elif fault == "wildcard":
                groups["ext-ad-guard-cn"]["payload"][0] = "+.ads.example"
            elif fault == "guard-count":
                groups["ext-ad-guard-cn"]["payload"].pop()
            elif fault == "empty":
                groups[labels["global-pro"][0]]["payload"] = ["exact.example"]
            elif fault == "invalid-type":
                groups[labels["threat-mini"][0]]["behavior"] = "classical"
            else:
                labels.pop("threat-mini")
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                protect_exceptions(groups, labels, index)


class ChoiceTests(TestCase):
    def setUp(self):
        self.groups, self.extensions, self.index = fixture()
        protect_exceptions(self.groups, self.extensions, self.index)
        self.geo = {"geoip-test": ["geo-ip"], "geosite-example@!cn": ["geo-name"]}
        self.core = {
            "labels": {"PfWechat": ("fixed", "WeChat"), "PfNews": ("news", "Example, Inc."),
                       "PfOptExtra": ("filters", "Optional")},
            "audit": [dict(id="PfNews", part="names", route="校园网", emitted=["news"]),
                      dict(id="PfNews", part="ranges", route="校园网", emitted=["news-v4"])],
            "links": {"sing-box/" + k + ".srs": ["news"] for k in (
                "academic-license", "cn-bgp-agreement", "dynamic-dns", "mesh-vpn", "pcdn-cn",
                "pt-trackers", "public-trackers", "rtc-world-reject", "ads")},
        }
        self.core["links"]["sing-box/PfOptExtra.srs"] = ["extra-filter"]
        for name in ("pftaboola", "pfbilibiliintl", "pfdomainscn", "dns-roaming", "news",
                     "cn-ip-v4", "news-v4", "geo-ip", "geo-name", "extra-filter"):
            kind = "ipcidr" if name in ("cn-ip-v4", "news-v4", "geo-ip") else "domain"
            self.groups[name] = dict(behavior=kind, payload=["example.org"])

    def catalog(self):
        slots = {k: {"before": "PfAdsSafe" if v["policy"] == "reject" else "PfBilibiliIntl"}
                 for k, v in self.index["groups"].items()}
        return choices(self.core, self.groups, self.geo, self.extensions, self.index, slots)

    def test_copilot_manual_pair_preserves_independent_github(self):
        self.core["labels"]["PfGithubCopilot"] = ("Code", "GitHub Copilot")
        self.core["audit"].append(dict(id="PfGithubCopilot", part="names",
                                       route="CTExcel热点", emitted=["copilot"]))
        self.groups["copilot"] = dict(behavior="domain", payload=["ai.example", "usage.example"])
        self.assertNotIn(["PfGithubCopilot", "ext:ai-copilot"], self.catalog()["aliases"])
        for key, name in (("ai-copilot", "ai.example"), ("dev-github", "code.example")):
            self.index["groups"][key] = dict(family="dev", policy="proxy", choices=["default"])
            self.groups[key] = dict(behavior="domain", payload=[name])
            self.extensions[key] = [key]
        result = self.catalog()
        self.assertEqual([pair for pair in result["aliases"] if "PfGithubCopilot" in pair],
                         [["PfGithubCopilot", "ext:ai-copilot"]])
        rows = {r["id"]: r for r in result["options"]}
        self.assertEqual(rows["PfGithubCopilot"]["current"], "hotspot")
        self.assertEqual(rows["ext:ai-copilot"]["current"], "off")
        self.assertEqual(rows["ext:dev-github"]["current"], "off")

    def test_apple_intelligence_does_not_restrict_the_whole_apple_platform(self):
        for key in ("PfApple", "PfAppleIntelligence"):
            self.core["labels"][key] = ("Apple", key)
            self.core["audit"].append(dict(id=key, part="names", route="CTExcel热点", emitted=[key.lower()]))
            self.groups[key.lower()] = dict(behavior="domain", payload=["cp4.cloudflare.com", key.lower()+".test"])
        key = "apple-intelligence"
        self.index["groups"][key] = dict(family="apple", policy="proxy", choices=["default", "hy2"])
        self.groups[key] = dict(behavior="domain", payload=["cp4.cloudflare.com"])
        self.extensions[key] = [key]
        catalog = self.catalog()
        self.assertEqual([p for p in catalog["aliases"] if "ext:apple-intelligence" in p],
                         [["PfAppleIntelligence", "ext:apple-intelligence"]])
        self.assertEqual(next(r for r in catalog["options"] if r["id"] == "ext:apple-intelligence")["current"], "off")

    def test_off_defaults_safety_order_and_expiry(self):
        result = self.catalog()
        rows = {row["id"]: row for row in result["options"]}
        self.assertEqual(set(list(rows)[:4]), {"ext:" + k for k in SAFETY})
        for key in ADS + SAFETY:
            row = rows["ext:" + key]
            self.assertEqual((row["current"], row["via"]), ("off", ["reject"]))
            self.assertEqual(row["parts"], self.extensions[key])
        balanced = rows["ext:balanced-combined"]
        for key in [*SAFETY, "balanced-combined"]:
            self.assertEqual(rows["ext:" + key]["source_utc"], "2031-03-03T01:02:03Z")
        self.assertNotIn("source_utc", rows["ext:global-pro"])
        self.assertEqual(balanced["expires"], "2031-03-04T01:02:03Z")
        self.assertEqual(balanced["fallback"], ["ext:global-pro", "ext:cn-app-lite"])
        self.assertEqual(result["exclusive"], [["ext:threat-mini", "ext:threat-medium"],
                                                ["ext:balanced-combined", "ext:threat-mini"]])
        self.assertFalse(any("ad-guard" in rule for row in rows.values() for rule in row["parts"]))
        self.assertFalse(any(key.startswith("extra:") for key in rows))
        self.assertNotIn("PfWechat", rows)
        self.assertEqual(rows["PfOptExtra"]["current"], "off")
        self.assertEqual(rows["PfOptExtra"]["via"], ["reject"])
        self.assertEqual(rows["PfNews"]["current"], "campus")
        self.assertEqual(rows["PfNews"]["parts"], ["news", "news-v4"])
        self.assertEqual(rows["ext:doh-ip"]["anchor"], "dns-roaming")
        self.assertEqual(rows["ext:media-hk"]["anchor"], "pfdomainscn")
        self.assertEqual(rows["geoip-test"]["anchor"], "cn-ip-v4")
        self.assertEqual(set(result["ip"]), {k for k, g in self.groups.items() if g["behavior"] == "ipcidr"})

    def test_live_options_and_csv_follow_metadata(self):
        self.index["groups"]["balanced-combined"]["validity"]["expires_utc"] = "2042-01-01T00:00:00Z"
        selection = self.catalog()
        output = as_csv(selection)
        self.assertTrue(output.startswith(b"\xef\xbb\xbf"))
        header, *data = csv.reader(StringIO(output.decode("utf-8-sig")))
        self.assertTrue(all(len(row) == len(header) for row in data))
        entries = {row[0]: row for row in data}
        self.assertEqual(len(entries), len(selection["options"]))
        self.assertEqual(entries["ext:new-platform"][2:4], ["off", "hotspot / campus"])
        self.assertEqual(entries["ext:balanced-combined"][-1], "2042-01-01T00:00:00Z")
        self.assertEqual(entries["ext:balanced-combined"][-2], "2031-03-03T01:02:03Z")
        self.assertIn("Example, Inc.", entries["PfNews"][1])

    def test_unreviewed_windows_and_fallbacks_cannot_silently_enable_feeds(self):
        safety = self.index["groups"]["threat-mini"]
        window = safety.pop("validity")
        with self.assertRaisesRegex(ValueError, "window"):
            self.catalog()
        safety["validity"] = dict(window, on_expiry=["global-pro"])
        with self.assertRaisesRegex(ValueError, "window"):
            self.catalog()
        safety["validity"] = window
        window.pop("source_utc")
        with self.assertRaisesRegex(ValueError, "window"):
            self.catalog()

    def test_conflicting_or_unsafe_updates_fail(self):
        with self.assertRaisesRegex(ValueError, "conflicting"):
            self.core["audit"][1]["route"] = "REJECT"
            self.catalog()
        self.core["audit"][1]["route"] = "校园网"
        self.geo["PFNEWS"] = ["geo-name"]
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            self.catalog()
        self.geo.pop("PFNEWS")
        self.index["groups"]["new-platform"]["family"] = "=formula"
        with self.assertRaisesRegex(ValueError, "Unsafe"):
            self.catalog()
