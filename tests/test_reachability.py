"""First-hit regressions using small offline slices of routing-rules release #88.

Keep the actual desktop expansion, campus supplements and renderer in the loop.
Unrelated catalog records only supply IDs for the full-plan integrity checks.
"""
import json
from unittest import TestCase

from tools.catalog import LOCKED, full_plan
from tools.project import ROOT, project, standalone
from tools.reachability import reachability
from tools.render import render
from tools.verify import _lookup, _parse


FIREBASE = ("crashlyticsreports-pa.googleapis.com", "firebase-settings.crashlytics.com",
            "update.crashlytics.com")
STEAM_CN = "alibaba.cdn.steampipe.steamcontent.com"
EPIC_CN = "epicgames-download1-1251447533.file.myqcloud.com"
GITHUB_IMAGE = "github-production-repository-image-32fea6.s3.amazonaws.com"
GITHUB_TELEMETRY = "copilot-telemetry.githubusercontent.com"

# Retain the order of these name slots in the released policy. The five
# regional groups, service anchors and the domestic ad slot are expanded by
# the same code as the builder. No external files or host lookups are needed.
BASE = """
PfWechat dns-public-world dns-public-cn local-net PfLocalDirect PfEducationBistu
PfEducationChaoxing education-direct payment-cn PfAdsSafe PfSteamDownloadCn
PfSteamDownloadWorld PfSteamStore PfSteamCommunity PfBilibiliIntl PfAlibabaIntl
PfBytedanceIntl PfOverseasRegion microsoft-download-cn apple-cn game-launch-cn
hong-kong mirrors-cn reviewed-world-specific reviewed-cn-specific reviewed-world
shopping-cn PfDomesticRegion PfFigma PfGithubCopilot PfEpicgames PfXbox PfIcloud
PfSteam PfGithub PfGoogle PfApple PfMicrosoft shopping-global reviewed-world-late
PfDomainsCn PfDomainsWorld
""".split()
DIRECT = LOCKED | {"local-net", "education-direct", "payment-cn", "PfSteamDownloadCn",
                   "microsoft-download-cn", "apple-cn", "game-launch-cn", "mirrors-cn",
                   "reviewed-cn-specific", "shopping-cn", "PfDomesticRegion", "PfDomainsCn"}
BLOCK = {"PfAdsSafe", "dns-public-world", "dns-public-cn"}
NAMES = {
    "PfWechat": ["+.weixin.qq.com", "mmsns.qpic.cn"],
    "PfEducationBistu": ["+.bistu.edu.cn"],
    "PfEducationChaoxing": ["+.chaoxing.com"],
    "education-direct": ["+.bistu.edu.cn", "+.chaoxing.com", "shanghai.nyu.edu"],
    "payment-cn": ["+.alipay.com", "pay.weixin.qq.com"],
    "PfAdsSafe": ["+.collect.alipay.com", "+." + GITHUB_TELEMETRY],
    "ads-cn-extra": ["cm.bilibili.com"],
    "PfSteamDownloadCn": [STEAM_CN, "+.client-update.queniuqe.com"],
    "PfSteamDownloadWorld": ["+.steamcontent.com"],
    "PfSteamStore": ["store.steampowered.com"],
    "PfSteamCommunity": ["+.steamcommunity.com"],
    "microsoft-download-cn": ["+.windowsupdate.com", "dl.delivery.mp.microsoft.com",
                               "download.microsoft.com", "officecdn.microsoft.com"],
    "apple-cn": ["+.icloud.com.cn", "appldnld.apple.com", "updates.cdn-apple.com",
                 "iosapps.itunes.apple.com", "itunes.apple.com", "apps.apple.com"],
    "game-launch-cn": ["+.xboxlive.cn", STEAM_CN, EPIC_CN, "tlu.dl.delivery.mp.microsoft.com"],
    "mirrors-cn": ["mirrors.aliyun.com", "mirrors.cloud.tencent.com"],
    "PfDomesticRegion": ["+.paypal.com.cn", "+.yahoo.com.cn", *FIREBASE, "dl.google.com"],
    "PfEpicgames": ["+.epicgames.com"],
    "PfXbox": ["+.xboxlive.cn", "+.xboxlive.com"],
    "PfIcloud": ["+.icloud.com.cn", "+.icloud.com"],
    "PfSteam": [STEAM_CN, "+.steamcontent.com", "+.client-update.queniuqe.com",
                "+.steamcommunity.com", "+.steampowered.com"],
    "PfGithub": ["+.github.com", "+.githubassets.com", "+.githubusercontent.com", GITHUB_IMAGE,
                 "github-production-user-asset-6210df.s3.amazonaws.com"],
    "PfGithubCopilot": ["+.githubcopilot.com", GITHUB_TELEMETRY],
    "PfGoogle": ["+.google.com", "dl.google.com", *FIREBASE],
    "PfApple": ["+.apple.com", "+.icloud.com", "+.icloud.com.cn"],
    "PfMicrosoft": ["+.microsoft.com", "+.windowsupdate.com", "+.github.com"],
    "PfDomainsCn": ["+.cn"],
    "PfPaypal": ["+.paypal.com.cn", "+.paypal.com"],
    "PfYahoo": ["+.yahoo.com.cn"],
    "PfFirebase": ["+.crashlytics.com", *FIREBASE],
    "PfItunes": ["+.itunes.apple.com"],
    "PfGithubTelemetry": [GITHUB_TELEMETRY, "+.collector.github.com"],
}


def fixture():
    order = [standalone(key, "direct" if key in DIRECT else "reject" if key in BLOCK else "default")
             for key in BASE]
    for offset, key in enumerate(("dot-doq", "stun-turn-ports"), start=3):
        order.insert(offset, dict(id=key, part="transport", outbound="default", file="network/" + key + ".srs"))
    main = [dict(id=r["id"], rank=i, outbound=r["outbound"], locked=r["id"] in LOCKED)
            for i, r in enumerate(order, 1) if r["id"].startswith("Pf")]
    families = json.loads((ROOT / "policy/families.json").read_bytes())
    ids = sorted({key for family in families.values() for key in family} - set(BASE))
    catalog = [dict(id=key, rank=i, outbound="inherit", position="before_proxyfront", ips=[])
               for i, key in enumerate(ids, len(order) + 1)]
    optional = [dict(id="PfPaypal", part="names", before="PfOverseasRegion")]
    plan, _, _ = full_plan(order, optional, main, catalog)
    # Keep real test payloads and let the projector add local and resolver data.
    keep = NAMES.keys() | {"local-net", "dns-public-world", "dns-public-cn"}
    plan = [row for row in plan if row["id"] in keep or row["part"] == "transport"]
    decoded = {}
    for row in plan:
        if row["part"] == "transport":
            ports = [853] if row["id"] == "dot-doq" else [3478, 5349, *range(19302, 19310)]
            decoded[row["file"]] = [{"network": ["tcp", "udp"], "port": ports}]
            continue
        hosts = NAMES.get(row["id"], [])
        decoded[row["file"]] = [{"domain_suffix": h[2:]} if h.startswith("+.") else {"domain": h}
                                for h in hosts]
    for key in ("dns-public-world", "dns-public-cn", "PfDomesticRegion", "cn-ip"):
        path = "split/" + key + ".ranges.srs"
        decoded[path] = [{"ip_cidr": ["192.0.2.0/24", "2001:db8::/32"]}] if key == "cn-ip" else []
        plan.append(dict(id=key, part="ranges", outbound="default" if key == "dns-public-world" else "direct",
                         file=path))
    # Documentation address stands in for the campus IPv4 rule.
    ip_file = "split/PfEducationBistu.ranges.srs"
    decoded[ip_file] = [{"ip_cidr": "192.0.2.7/32"}]
    plan.insert(1, dict(id="PfEducationBistu", part="ranges", outbound="direct", file=ip_file))
    groups, slots, _ = project(order, decoded, plan=plan)
    return groups, slots


class TrafficPriorityTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.groups, cls.slots = fixture()
        cls.template = render("offline", cls.groups, cls.slots)
        cls.program, _ = _parse(cls.template, cls.groups, cls.slots)
        cls.report = reachability(cls.groups, cls.slots)

    def assert_hosts(self, group, hosts, route="campus", dns="campus_public", fake="fake-ip"):
        for host in hosts:
            with self.subTest(host=host):
                self.assertEqual(_lookup(self.program, host), (group, route, dns, fake))

    def test_witnesses_replay_against_rendered_priority(self):
        self.assertEqual(self.report, json.loads(json.dumps(self.report)))
        self.assertFalse(self.report["unproven_providers"])
        self.assertEqual(self.report["shadowed_platforms"], ["pfeducationbistu"])
        for name, host in self.report["witnesses"].items():
            with self.subTest(name=name):
                self.assertEqual(_lookup(self.program, host)[0], name)

    def test_campus_names_precede_ports_and_retain_dedicated_dns(self):
        self.assert_hosts("local-net", ["vpn.bistu.edu.cn", "mirrors.tuna.tsinghua.edu.cn",
                                        "oasisauth.h3c.com"], dns="campus_internal", fake="real-ip")
        shadow = self.report["shadowed_providers"]["pfeducationbistu"]
        self.assertEqual(shadow["covered_by"], {"local-net": 1})
        routes = self.template.split("\nrules:\n")[1].split("\nrule-providers:")[0]
        for port in (853, 3478, 5349, 19302):
            for key in ("local-net", "local-net-pattern", "pfeducationbistu-v4"):
                self.assertLess(routes.index("RULE-SET," + key + ","), routes.index(f"DST-PORT,{port},"))
        self.assert_hosts("pfeducationchaoxing", ["passport2.chaoxing.com"])
        self.assert_hosts("education-direct", ["shanghai.nyu.edu"])
        self.assertIsNone(_lookup(self.program, "www.nyu.edu")[0])
        self.assert_hosts("mirrors-cn", ["mirrors.aliyun.com", "mirrors.cloud.tencent.com"])
        self.assert_hosts("pfwechat", ["mmsns.qpic.cn", "pay.weixin.qq.com", "stun.weixin.qq.com"])

    def test_mainland_downloads_before_worldwide_brands(self):
        self.assert_hosts("pfsteamdownloadcn", [STEAM_CN, "client-update.queniuqe.com"])
        self.assert_hosts("game-launch-cn", [EPIC_CN, "assets1.xboxlive.cn"])
        self.assert_hosts("microsoft-download-cn", ["download.windowsupdate.com", "dl.delivery.mp.microsoft.com",
                                                    "tlu.dl.delivery.mp.microsoft.com", "fe3.delivery.mp.microsoft.com",
                                                    "array101-prod.do.dsp.mp.microsoft.com", "sls.update.microsoft.com",
                                                    "download.microsoft.com", "officecdn.microsoft.com"])
        self.assert_hosts("apple-cn", ["updates.cdn-apple.com", "iosapps.itunes.apple.com",
                                      "appldnld.apple.com", "www.icloud.com.cn", "apps.apple.com"])
        self.assert_hosts("pfdomesticregion", ["dl.google.com"])
        for group, host in [("pfxbox", "assets1.xboxlive.com"), ("pfepicgames", "download.epicgames.com"),
                            ("pfsteamdownloadworld", "cache1-lax1.steamcontent.com"),
                            ("pfsteamstore", "store.steampowered.com"), ("pfsteam", "login.steampowered.com"),
                            ("pfapple", "account.apple.com"), ("pfitunes", "buy.itunes.apple.com"),
                            ("pficloud", "www.icloud.com"), ("pfmicrosoft", "edge.microsoft.com")]:
            self.assert_hosts(group, [host], "roaming", "roaming")

    def test_upstream_desktop_overrides_five_regional_entries(self):
        self.assert_hosts("pfpaypal", ["paypal.com.cn", "www.paypal.com.cn"], "roaming", "roaming")
        self.assert_hosts("pfyahoo", ["yahoo.com.cn", "www.yahoo.com.cn"], "roaming", "roaming")
        self.assert_hosts("pffirebase", FIREBASE, "roaming", "roaming")
        counts = {p["first"]: p["count"] for p in self.report["cross_route"]
                  if p["later"] == "pfdomesticregion"}
        for name, minimum in (("pfpaypal", 1), ("pfyahoo", 1), ("pffirebase", len(FIREBASE))):
            self.assertGreaterEqual(counts[name], minimum)

    def test_github_images_are_real_without_whitelisting_telemetry_or_shared_storage(self):
        hosts = [f"{name}.githubusercontent.com" for name in (
            "avatars", "avatars0", "camo", "user-images", "private-user-images", "repository-images",
            "raw", "media", "objects", "objects-origin", "release-assets")]
        hosts += ["github.githubassets.com", "opengraph.githubassets.com", GITHUB_IMAGE,
                  "github-production-user-asset-6210df.s3.amazonaws.com"]
        self.assert_hosts("pfgithub", hosts, "roaming", "roaming", "real-ip")
        self.assert_hosts("pfadssafe", [GITHUB_TELEMETRY], "reject", "blocked", "real-ip")
        self.assertNotEqual(_lookup(self.program, "other.s3.amazonaws.com")[0], "pfgithub")
        self.assert_hosts("payment-cn", ["collect.alipay.com"])

    def test_moving_global_steam_first_reports_a_new_wrong_direction(self):
        broad = next(s for s in self.slots if s.get("provider") == "pfsteamdownloadworld")
        changed = [broad] + [s for s in self.slots if s is not broad]
        report = reachability(self.groups, changed)
        self.assertIn("pfsteamdownloadcn", report["witnesses"])  # Still wins another condition.
        self.assertTrue(any(row["first"] == "pfsteamdownloadworld" and row["later"] == "pfsteamdownloadcn"
                            and row["sample"] == STEAM_CN for row in report["cross_route"]))
        program, _ = _parse(render("swapped", self.groups, changed), self.groups, changed)
        self.assertEqual(_lookup(program, STEAM_CN), ("pfsteamdownloadworld", "roaming", "roaming", "fake-ip"))


class CoverageProofTests(TestCase):
    def test_exact_apex_does_not_cover_children_and_inactive_groups_are_ignored(self):
        groups = {
            "reserve-all": {"behavior": "domain", "payload": ["+.test"]},
            "brand": {"behavior": "domain", "payload": ["+.service.test"]},
            "local": {"behavior": "domain", "payload": ["service.test"]},
            "brand-pattern": {"behavior": "classical", "payload": [r"DOMAIN-REGEX,^p\d+\.service\.test$"]},
        }
        slots = [{"provider": name, "route": via} for name, via in (
            ("local", "校园网"), ("brand", "CTExcel热点"), ("brand-pattern", "CTExcel热点"))]
        report = reachability(groups, slots)
        self.assertEqual(report["domain_providers"], 3)
        self.assertTrue(report["witnesses"]["brand"].endswith(".service.test"))
        self.assertEqual(report["shadowed_providers"]["brand-pattern"]["covered_by"], {"brand": 1})
        self.assertEqual(report["reachable_services"], 2)
        self.assertFalse(report["shadowed_services"])

    def test_no_shadow_claim_from_finite_regex_probes(self):
        # Four bounded probes cover a through d, but other letters can still win.
        groups = {
            "early": {"behavior": "domain", "payload": [f"{ch}.test" for ch in "abcd"]},
            "late": {"behavior": "classical", "payload": [r"DOMAIN-REGEX,^[a-z]\.test$"]},
            "copy": {"behavior": "classical", "payload": [r"DOMAIN-REGEX,^[a-z]\.test$"]},
        }
        slots = [{"provider": name, "route": "校园网"} for name in groups]
        report = reachability(groups, slots)
        self.assertNotIn("late", report["shadowed_providers"])
        self.assertIn("late", report["unproven_providers"] + list(report["witnesses"]))
        self.assertEqual(report["shadowed_providers"]["copy"]["covered_by"], {"late": 1})

    def test_alternation_does_not_prove_a_common_suffix(self):
        groups = {"first": {"behavior": "domain", "payload": ["+.test"]},
                  "second": {"behavior": "classical", "payload": [r"DOMAIN-REGEX,^campus$|^img\.test$"]}}
        report = reachability(groups, [{"provider": k, "route": "校园网"} for k in groups])
        self.assertEqual(report["witnesses"]["second"], "campus")
