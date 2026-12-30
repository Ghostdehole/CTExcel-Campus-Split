"""Mutation tests for the source-template replay. No machine profiles involved."""
from copy import deepcopy
from hashlib import sha256
import json
from unittest import TestCase

from tools.render import render
from tools.verify import (ALTIUM_UPDATES, BOX_SHORT_LINKS, CRITICAL, LIGHT_INK, NETWORK_ENTRIES, NI_HOSTS,
                          PLATFORM_REGIONS, REGION_PUBLIC, REVIEWED_APPS, REVIEWED_FALLBACK, TESTS,
                          WORLD_OWNERS, _lookup, _network_domestic, _parse, _regional, _regional_hotspots,
                          _replay, _service_cases, _world_hotspots, verify)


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
        self.assertEqual(result["routes"], {"fallback": 1, "campus": 1})
        self.assertEqual(result["dns"], {"bootstrap": 1, "campus_public": 1})
        json.dumps(result)
        with self.assertRaisesRegex(ValueError, "other.test"):
            _replay(self.program, sample, explicit=True)
        for host, target in [("ad.test", ("observe", None)), ("other.test", ("campus", None)),
                             ("shop.service.test", ("campus", "campus_internal"))]:
            with self.subTest(host=host), self.assertRaisesRegex(ValueError, host):
                _replay(self.program, {host: target})

    def test_explicit_roaming_cannot_use_a_campus_resolver(self):
        matchers, routes, resolvers, filters, default = self.program
        for wrong in ("campus_internal", "campus_public", "bootstrap"):
            changed = [(k, wrong if k == "pfgithub" else dns) for k, dns in resolvers]
            with self.subTest(dns=wrong), self.assertRaisesRegex(ValueError, "first DNS group"):
                _replay((matchers, routes, changed, filters, default), {"code.test": ("roaming", "roaming")})

    def regional_program(self, *, remove=(), extra=(), earlier=(), real=False):
        groups = deepcopy(self.groups)
        groups["parent"]["payload"].extend(earlier)
        names = (REGION_PUBLIC | ALTIUM_UPDATES).difference(remove).union(extra)
        groups["pfoverseasregion"] = dict(behavior="domain", payload=sorted(names))
        slots = self.slots + [dict(provider="pfoverseasregion", route="CTExcel热点", real=real, lookup=False)]
        return _parse(render("fixture", groups, slots), groups, slots)[0]

    def test_reviewed_regional_samples_and_separate_altium_updates(self):
        # Independently fingerprint the reviewed lists, sorted and LF-joined, without a trailing LF.
        for names, count, expected in [
            (REGION_PUBLIC, 52, "be435a81f082bb0fb4201a33b45160e186364e9236fd433a2c254ee44f0380fa"),
            (ALTIUM_UPDATES, 3, "44660e362cb1c3bdf6edf5c01ac385cf78f4dc0d203d6b000efa60a0adc9c0f1"),
            (REVIEWED_FALLBACK, 9, "45aca6336810a73ea4ba70ca4be83b8889ed1bb011da16935d3a9940489670e2"),
        ]:
            self.assertEqual(len(names), count)
            self.assertEqual(sha256("\n".join(sorted(names)).encode()).hexdigest(), expected)
        services = dict.fromkeys(REGION_PUBLIC | REVIEWED_FALLBACK, "proxy")
        program = self.regional_program(earlier=["assets.altium.com", "+.altium365.com.cn"])
        stats = _regional_hotspots(program, services, REVIEWED_FALLBACK)
        self.assertEqual(stats, dict(hosts=55, explicit=55, exact=55, public=52, additional=3,
                                     fallback_count=0, fallback=[], routes={"roaming": 55},
                                     dns={"roaming": 55}, fake={"fake-ip": 55}))
        for host in ("installation.altium.com", "prd-v3.altium.com", "vaultinstall.altium.com"):
            for wrong in (None, "observe", "direct"):
                with self.subTest(host=host, expect=wrong), self.assertRaisesRegex(ValueError, host):
                    _regional_hotspots(program, {**services, host: wrong}, ())

    def test_regional_exact_first_hit_cannot_be_replaced_by_the_same_exit(self):
        services = dict.fromkeys(REGION_PUBLIC | REVIEWED_FALLBACK, "proxy")
        for host in sorted(REGION_PUBLIC | ALTIUM_UPDATES):
            with self.subTest(host=host):
                unmatched = self.regional_program(remove=[host])
                self.assertEqual(_lookup(unmatched, host), (None, "roaming", "bootstrap", "fake-ip"))
                with self.assertRaisesRegex(ValueError, host):
                    _regional_hotspots(unmatched, services, ())
                suffix = self.regional_program(remove=[host], extra=["+." + host])
                self.assertEqual(_lookup(suffix, host), ("pfoverseasregion", "roaming", "roaming", "fake-ip"))
                with self.assertRaisesRegex(ValueError, host):
                    _regional_hotspots(suffix, services, ())
                with self.assertRaisesRegex(ValueError, "expected first owner pfoverseasregion"):
                    _regional_hotspots(self.regional_program(earlier=[host]), services, ())
        with self.assertRaisesRegex(ValueError, "expected fake-ip"):
            _regional_hotspots(self.regional_program(real=True), services, ())
        groups, routes, resolvers, filters, default = self.regional_program()
        changed = [(k, "bootstrap" if k == "pfoverseasregion" else dns) for k, dns in resolvers]
        with self.assertRaisesRegex(ValueError, "first DNS group"):
            _regional_hotspots((groups, routes, changed, filters, default), services, ())

    def test_network_edition_requires_both_regions_and_their_public_witnesses(self):
        prior = dict.fromkeys(REGION_PUBLIC | REVIEWED_FALLBACK | REVIEWED_APPS, "proxy")
        self.assertIsNone(_network_domestic(self.regional_program(), prior))
        # Independently pin the 28 reviewed literals, not the rolling service count.
        names = NETWORK_ENTRIES | LIGHT_INK
        self.assertEqual(sha256("\n".join(sorted(names)).encode()).hexdigest(),
                         "b0a61b29f49cca175ea595eb302edf63f0ae282e3e6251de5fc9005140cef1cb")
        cases = prior | dict.fromkeys(NETWORK_ENTRIES | BOX_SHORT_LINKS, "proxy") | dict.fromkeys(LIGHT_INK, "direct")
        self.groups["pfdomesticregion"] = dict(behavior="domain", payload=sorted(LIGHT_INK))
        self.slots.append(dict(provider="pfdomesticregion", route="校园网", real=False, lookup=False))
        full = self.regional_program(extra=NETWORK_ENTRIES)
        result = _network_domestic(full, cases)
        self.assertEqual((result["routes"], result["dns"], result["fake"], result["exact"]),
                         ({"campus": 2}, {"campus_public": 2}, {"fake-ip": 2}, 2))
        self.assertEqual(_regional_hotspots(full, cases, (), network=True)["exact"], 81)
        for host in names | BOX_SHORT_LINKS:
            partial = cases.copy()
            del partial[host]
            for wrong in (partial, {**cases, host: "observe"}):
                with self.subTest(host=host), self.assertRaisesRegex(ValueError, host):
                    _network_domestic(full, wrong)
        for program, data in [(full, prior), (self.program, cases), (self.program, {**prior, "shadowlaunch.com": "proxy"})]:
            with self.assertRaises(ValueError):
                _network_domestic(program, data)
        for extra in ("+.boxcloud.com", "+.box.com", "+.moonlight-stream.org", "sub.cdn01.boxcdn.net"):
            with self.assertRaisesRegex(ValueError, "Unexpected regional"):
                _regional_hotspots(self.regional_program(extra=NETWORK_ENTRIES | {extra}), cases, (), network=True)
        for host in NETWORK_ENTRIES:
            with self.subTest(host=host), self.assertRaisesRegex(ValueError, host):
                _regional_hotspots(self.regional_program(extra=NETWORK_ENTRIES - {host}), cases, (), network=True)
        for payload in (["+.lightink.zhendong.ltd"], [*LIGHT_INK, "+.zhendong.ltd"],
                        [*LIGHT_INK, "test.lightink.zhendong.ltd"]):
            self.groups["pfdomesticregion"]["payload"] = payload
            with self.assertRaisesRegex(ValueError, "domestic"):
                _network_domestic(self.regional_program(extra=NETWORK_ENTRIES), cases)
        for index, wrong in [(1, "CTExcel热点"), (2, "campus_internal"), (3, "real-ip")]:
            damaged = list(full)
            damaged[index] = [(k, wrong if k == "pfdomesticregion" else v) for k, v in full[index]]
            with self.assertRaises(ValueError):
                _network_domestic(damaged, cases)

    def test_regional_boundary_and_exact_review_waivers(self):
        services = dict.fromkeys(REGION_PUBLIC | REVIEWED_FALLBACK, "proxy")
        for extra in ("+.altium.com", "+.www.7-zip.org", "+.ether.fi", "assets.altium.com",
                      "auth.altium365.com.cn", "api.t-mobile.com", "sub.live.altium.com", "app.ether.fi"):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "Unexpected regional"):
                _regional_hotspots(self.regional_program(extra=[extra]), services, ())
        program = self.regional_program(extra=["+.voovmeeting.com"])
        services["observe.test"] = "observe"
        cases = {h: ("roaming", "roaming") for h in REVIEWED_FALLBACK}
        cases["observe.test"] = ("observe", None)
        missing = _replay(program, cases)["fallback"]
        self.assertEqual(set(missing), REVIEWED_FALLBACK | {"observe.test"})
        _regional_hotspots(program, services, missing)
        for host in ("other.test", "sub.app.ether.fi", "ether.fi", "www.realtek.com.example"):
            for direction in ("proxy", "direct"):
                with self.subTest(host=host, direction=direction), self.assertRaisesRegex(ValueError, host):
                    _regional_hotspots(program, {**services, host: direction}, missing + [host])

    def world_program(self, *, remove=(), extra=(), backup_first=False, real=None):
        groups = deepcopy(self.groups)
        names = set(WORLD_OWNERS).difference(remove).union(extra)
        rows = [("pfspeedtest", ["+.speedtest.net"]), ("pfamplitude", ["+.amplitude.com"]),
                ("pfgoogleregistrytld", ["+.app"])]
        rows.insert(0 if backup_first else len(rows), ("pfdomainsworld", sorted(names)))
        slots = list(self.slots)
        for name, payload in rows:
            groups[name] = dict(behavior="domain", payload=payload)
            slots.append(dict(provider=name, route="CTExcel热点", real=name == real, lookup=False))
        return _parse(render("fixture", groups, slots), groups, slots)[0]

    def test_world_copies_are_literal_but_specialized_owners_keep_the_first_hit(self):
        services = dict.fromkeys(WORLD_OWNERS, "proxy")
        services["api.chatboxai.app"] = "observe"
        self.assertEqual(sha256("\n".join(sorted(WORLD_OWNERS)).encode()).hexdigest(),
                         "dee98cbd3befec4fd8dcbef84f9c8df7b7f4a620ff6feb32bbf4f0b21f7c4b0e")
        report = _world_hotspots(self.world_program(), services)
        self.assertEqual(report, dict(hosts=9, explicit=9, backup_provider="pfdomainsworld", backup_exact=9,
                                      fallback_count=0, fallback=[], routes={"roaming": 9}, dns={"roaming": 9},
                                      fake={"fake-ip": 9}, owners={"pfspeedtest": 1, "pfamplitude": 1,
                                                                "pfgoogleregistrytld": 7}))
        for host, owner in WORLD_OWNERS.items():
            with self.subTest(host=host):
                # The specialized suffix masks deletion or widening of a backup.
                changed = self.world_program(remove=[host], extra=["+." + host])
                self.assertEqual(_lookup(changed, host), (owner, "roaming", "roaming", "fake-ip"))
                with self.assertRaisesRegex(ValueError, host):
                    _world_hotspots(changed, services)
                with self.assertRaisesRegex(ValueError, host):
                    _world_hotspots(self.world_program(), {**services, host: "observe"})
        for suffix in ("+.app", "+.chatboxai.app", "+.speedtest.net", "+.amplitude.com"):
            with self.subTest(suffix=suffix), self.assertRaisesRegex(ValueError, "Broad PfDomainsWorld"):
                _world_hotspots(self.world_program(extra=[suffix]), services)

    def test_world_backup_cannot_preempt_specialized_groups_or_hide_bad_dns(self):
        services = dict.fromkeys(WORLD_OWNERS, "proxy")
        with self.assertRaisesRegex(ValueError, "expected first owner .* got pfdomainsworld"):
            _world_hotspots(self.world_program(backup_first=True), services)
        groups, routes, resolvers, filters, default = self.world_program()
        for name in ("pfspeedtest", "pfamplitude", "pfgoogleregistrytld", "pfdomainsworld"):
            changed = [(k, "campus_public" if k == name else dns) for k, dns in resolvers]
            with self.subTest(dns=name), self.assertRaisesRegex(ValueError, "DNS"):
                _world_hotspots((groups, routes, changed, filters, default), services)
            with self.subTest(real=name), self.assertRaisesRegex(ValueError, "fake-ip"):
                _world_hotspots(self.world_program(real=name), services)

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


class PublishedServices(TestCase):
    """Exercise the full template replay with small synthetic exact-host providers."""

    def setUp(self):
        base = json.loads((TESTS / "services.json").read_bytes())
        self.fixed = {host: key for key in ("direct", "proxy", "observe") for host in base[key]}
        self.extra = {"cn.test": "direct", "world.test": "proxy", "neutral.test": "observe",
                      "unresolved.test": "observe", "lookup.test": "proxy"}
        self.doc = dict(schema=1, scope="offline-service-regression-only", cases=[
            dict(host=h, expect=d, scope="origin", evidence=f"https://{h}/")
            for h, d in sorted({**self.fixed, **self.extra}.items())])
        self.targets = {h: "campus" if d == "direct" else "roaming" for h, d in self.fixed.items()}
        self.targets.update({h: v[0] for h, v in _regional(json.loads((TESTS / "regional.json").read_bytes())).items()})
        self.targets.update({r["host"]: r.get("dns", "reject") for r in json.loads((TESTS / "cases.json").read_bytes())})
        self.targets.update(dict.fromkeys(("printer.lan", "login.example.edu.cn", "localhost", "campus-intranet"),
                                         "internal"))
        self.targets.update({"cn.test": "campus", "world.test": "roaming", "neutral.test": "campus"})
        for host in NI_HOSTS:
            self.targets.pop(host, None)

    def publish_apps(self, entries):
        for row in entries:
            for host in row["exact"]:
                self.doc["cases"].append(dict(host=host, expect="proxy", scope="endpoint", evidence=row["source"]))
        self.doc["cases"].sort(key=lambda case: case["host"])

    def replay(self, endpoints=None, platforms=(), *, real=(), ni=NI_HOSTS, inactive=()):
        groups, slots = {}, []
        for key, target in (("internal", "校园网内网"), ("campus", "校园网"),
                            ("roaming", "CTExcel热点"), ("reject", "REJECT")):
            name = "local-net" if key == "internal" else key
            groups[name] = dict(behavior="domain", payload=sorted(h for h, d in self.targets.items() if d == key))
            slots.append(dict(provider=name, route=target, real=True, lookup=False))
        if ni:
            platforms = [*platforms, ("pfoverseasregion", "CTExcel热点", sorted(ni))]
        for name, target, payload in platforms:
            groups[name] = dict(behavior="domain", payload=payload)
            slots.append(dict(provider=name, route=target, real=name in real, lookup=False))
        for name, payload in inactive:
            groups[name] = dict(behavior="domain", payload=payload)
        groups["network"] = dict(behavior="ipcidr", payload=["192.0.2.0/24"])
        slots.extend([dict(ports=[853], route="CTExcel热点"),
                      dict(provider="network", route="校园网", real=False, lookup=True)])
        return verify(render("test", groups, slots), groups, slots, json.dumps(self.doc), endpoints)

    def test_regional_platforms_arrive_together_and_keep_independent_first_hits(self):
        domestic, abroad = PLATFORM_REGIONS["pfroborock"]
        self.assertEqual(set(domestic), {"roborock.cn", "rockrobo.cn", "roborock.com", "rockrobo.com"})
        local = ("reviewed-cn", "校园网", ["+." + d for d in domestic])
        robot = ("pfroborock", "CTExcel热点", ["+." + d for d in domestic + abroad])
        suno = ("pfsuno", "CTExcel热点", ["+.suno.ai", "+.suno.com"])
        sites = [("geo-geosite-roborock-domain", robot[2]), ("geo-geosite-suno-domain", suno[2])]
        self.assertNotIn("platform_regions", self.replay())
        # No version cutoff. A remaining platform, GeoSite or mainland suffix
        # must expose an incomplete batch even when a whole pair disappears.
        for rows, optional, missing in [
            ([suno], sites[1:], "pfroborock"), ([local, robot], sites[:1], "pfsuno"),
            ([local], [], "pfroborock"), ([], sites[1:], "pfroborock"),
            ([local, robot, suno], sites[:1], "geo-geosite-suno-domain"),
        ]:
            with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, missing):
                self.replay(platforms=rows, inactive=optional)
        report = self.replay(platforms=[local, robot, suno], inactive=sites)["platform_regions"]
        self.assertEqual(report["owners"], {"reviewed-cn": 8, "pfroborock": 14, "pfsuno": 4})
        self.assertEqual(report["routes"], {"campus": 8, "roaming": 18})
        self.assertEqual(report["dns"], {"campus_public": 8, "roaming": 18})
        self.assertEqual(report["fake"], {"fake-ip": 26})

        # Swapping the two slots or moving the entire service breaks the split.
        for rows, reason in [
            ([robot, local, suno], "expected first owner reviewed-cn"),
            ([local, (robot[0], "校园网", robot[2]), suno], "roborock.com.ru"),
            ([local, (*robot[:2], robot[2][1:]), suno], "Missing active suffix roborock.cn in pfroborock"),
            ([(*local[:2], ["roborock.cn", *local[2][1:]]), robot, suno], "Missing active suffix roborock.cn"),
            ([local, robot, ("ai-global", "CTExcel热点", ["suno.ai"]), suno], "expected first owner pfsuno"),
        ]:
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                self.replay(platforms=rows, inactive=sites)
        with self.assertRaisesRegex(ValueError, "expected fake-ip"):
            self.replay(platforms=[local, robot, suno], real={"reviewed-cn"}, inactive=sites)

    def test_ni_web_and_update_hosts_need_explicit_region_ownership(self):
        # https://www.ni.com/en/support/downloads/software-products/download.package-manager.html
        # https://www.ni.com/en/support/security/configuring-software-and-hardware-firewalls-to-support-national-.html
        self.assertEqual(NI_HOSTS, {"ni.com", "www.ni.com", "conduit-locator.ni.com", "conduit.ni.com",
                                    "delta.ni.com", "download.ni.com", "ftp.ni.com"})
        report = self.replay()
        self.assertEqual(report["ni"], dict(hosts=7, explicit=7, exact=7, fallback_count=0, fallback=[],
                                             routes={"roaming": 7}, dns={"roaming": 7}, fake={"fake-ip": 7}))
        for host in sorted(NI_HOSTS):
            with self.subTest(host=host):
                # Missing names can still reach the hotspot through address fallback.
                with self.assertRaisesRegex(ValueError, host):
                    self.replay(ni=NI_HOSTS - {host})
                with self.assertRaisesRegex(ValueError, host):
                    self.replay(ni=(NI_HOSTS - {host}) | {"+.ni.com"})
                with self.assertRaisesRegex(ValueError, "expected first owner pfoverseasregion"):
                    self.replay(platforms=[("other-hotspot", "CTExcel热点", [host])])
        with self.assertRaisesRegex(ValueError, "missing exact hotspot entry"):
            self.replay(ni=())
        with self.assertRaisesRegex(ValueError, "Unexpected NI suffix"):
            self.replay(ni=NI_HOSTS | {"+.ni.com"})
        with self.assertRaisesRegex(ValueError, "expected fake-ip"):
            self.replay(real={"pfoverseasregion"})
        with self.assertRaisesRegex(ValueError, "conduit.ni.com"):
            self.replay(platforms=[("earlier", "校园网", ["conduit.ni.com"])])

    def test_ni_regional_boundary_is_exact_and_scoped_to_its_provider(self):
        for extra in ("other.ni.com", "sub.download.ni.com"):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "Unexpected NI host"):
                self.replay(ni=NI_HOSTS | {extra})
        for extra in ("+.license.ni.com", "+.download.ni.com", "+.com"):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "Unexpected NI suffix"):
                self.replay(ni=NI_HOSTS | {extra})
        # Similar labels and separately owned campus services are not part of this regional rule.
        report = self.replay(ni=NI_HOSTS | {"notni.com", "ni.com.example", "+.voovmeeting.com"},
                             platforms=[("other-service", "校园网", ["other.ni.com", "+.license.ni.com"])])
        self.assertEqual(report["ni"], self.replay()["ni"])

    def test_all_added_hosts_checked_without_claiming_an_address_based_exit(self):
        report = self.replay()
        self.assertNotIn("app_endpoints", report)
        self.assertNotIn("regional_hotspots", report)
        self.assertNotIn("world_hotspots", report)
        services = report["services"]
        self.assertEqual(services["hosts"], len(self.fixed) + len(self.extra))
        self.assertEqual(services["baseline"], len(self.fixed))
        self.assertEqual(services["added"], self.extra)
        self.assertEqual(services["sha256"], sha256(json.dumps(self.doc).encode()).hexdigest())
        self.assertEqual(services["fallback"], ["lookup.test", "unresolved.test"])
        self.assertEqual(services["routes"]["fallback"], 2)
        self.assertEqual(report["critical"]["explicit"], 28)
        self.doc["cases"] = [r for r in self.doc["cases"] if r["host"] in self.fixed]
        self.assertEqual(self.replay()["services"]["added"], {})

    def test_added_cases_and_critical_hosts_cannot_be_skipped(self):
        for host, target in (("cn.test", "roaming"), ("cn.test", "internal"), ("world.test", "campus"),
                             ("world.test", "internal"), ("neutral.test", "reject"),
                             ("cn.test", None), ("www.perplexity.ai", None)):
            with self.subTest(host=host, target=target):
                previous = self.targets[host]
                self.targets[host] = target
                with self.assertRaisesRegex(ValueError, host):
                    self.replay()
                self.targets[host] = previous

    def test_added_direct_hosts_follow_campus_dns_boundaries(self):
        # The USTC mirror already has a focused case but is outside the fixed public list.
        internal = {"mirrors.ustc.edu.cn", "mirror.lab.edu.cn", "edu.cn", "router.asus.com"}
        public = {"notedu.cn", "edu.cn.example.test", "child.router.asus.com"}
        self.assertEqual(self.targets["mirrors.ustc.edu.cn"], "internal")
        for host in internal | public:
            self.doc["cases"].append(dict(host=host, expect="direct", scope="origin", evidence=f"https://{host}/"))
            self.targets[host] = "internal" if host in internal else "campus"
        self.doc["cases"].sort(key=lambda row: row["host"])
        result = self.replay()["services"]
        self.assertTrue(internal | public <= result["added"].keys())
        for host in sorted(internal | public):
            with self.subTest(host=host):
                self.targets[host] = "campus" if host in internal else "internal"
                with self.assertRaisesRegex(ValueError, host):
                    self.replay()
                self.targets[host] = "internal" if host in internal else "campus"

    def test_literal_addresses_and_invalid_host_labels_are_not_public_services(self):
        for host in ("127.0.0.1", "2001:db8::1", "example.123", "test.--", "example.-tld",
                     "example.tld-", "foo..test", "-bad.example", "bad-.example"):
            row = dict(host=host, expect="proxy", scope="origin", evidence=f"https://{host}/")
            with self.subTest(host=host), self.assertRaisesRegex(ValueError, "Invalid public service:"):
                _service_cases(json.dumps(dict(self.doc, cases=[row])))

    def test_declared_app_hosts_must_be_explicit_and_suffixes_are_forbidden(self):
        entry = dict(key="international", default="PfAlibabaIntl", selector="PfAliyunIntl",
                     exact=["one.test", "two.test"], source="https://docs.example.test/app")
        doc = dict(schema=1, scope="route-and-dns-only", reviewed="2026-12-29", services=[entry])
        self.publish_apps([entry])
        text = json.dumps(doc)
        platforms = [(p, "CTExcel热点", entry["exact"]) for p in ("pfaliyunintl", "pfalibabaintl")]
        stats = self.replay(text, platforms)["app_endpoints"]
        self.assertEqual((stats["hosts"], stats["exact"], stats["explicit"], stats["fallback_count"]), (2, 2, 2, 0))
        self.assertEqual(stats["dns"], {"roaming": 2})
        self.assertEqual(stats["sha256"], sha256(text.encode()).hexdigest())
        for host in entry["exact"]:
            for wrong in ("roaming", "campus", "reject"):
                self.targets[host] = wrong
                with self.subTest(host=host, target=wrong), self.assertRaisesRegex(ValueError, host):
                    self.replay(text, platforms)
            del self.targets[host]
        for change in (dict(suffix=[]), dict(suffix=["us-east-1.maas.aliyuncs.com"]), dict(exact=["1.2.3.4"]),
                       dict(exact=["*.test"]), dict(exact=["one.test", "one.test"]), dict(exact=[]),
                       dict(selector="PfAlibabaIntl"), dict(extra="unsupported")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.replay(json.dumps(dict(doc, services=[{**entry, **change}])), platforms)
        for malformed in ("", "null", "{}", json.dumps(dict(doc, scope="routing")), json.dumps(dict(doc, services=[])),
                          json.dumps(dict(doc, extra=True)), json.dumps(dict(doc, services=[entry, dict(entry, key="duplicate")]))):
            with self.subTest(text=malformed), self.assertRaises(ValueError):
                self.replay(malformed, platforms)

    def test_app_address_modes_reject_a_consistently_wrong_plan_and_template(self):
        source = "https://docs.example.test/apps"
        entries = [
            dict(key="github", default="PfGithub", exact=["git.test"], source=source),
            dict(key="copilot", default="PfGithub", selector="PfGithubCopilot",
                 exact=["code.test"], source=source),
            dict(key="other", default="PfAzure", exact=["cloud.test"], source=source),
        ]
        self.publish_apps(entries)
        text = json.dumps(dict(schema=1, scope="route-and-dns-only", reviewed="2026-12-29", services=entries))
        accounts = [f"productionresultssa{i}.blob.core.windows.net" for i in range(20)]
        platforms = [("pfgithubcopilot", "CTExcel热点", ["code.test"]),
                     ("pfgithub", "CTExcel热点", ["code.test", "git.test", *accounts]),
                     ("pfazure", "CTExcel热点", ["cloud.test"])]
        github = {"pfgithub", "pfgithubcopilot"}
        report = self.replay(text, platforms, real=github)
        self.assertEqual(report["app_endpoints"]["fake"], {"real-ip": 2, "fake-ip": 1})
        # replay renders both the plan and the actual filters from the mutated
        # set. Even a swap preserving both totals must fail for the exact host.
        for real, expected in [(set(), "code.test expected real-ip"),
                               ({"pfgithubcopilot"}, "git.test expected real-ip"),
                               (github | {"pfazure"}, "cloud.test expected fake-ip"),
                               ({"pfgithub", "pfazure"}, "cloud.test expected fake-ip")]:
            with self.subTest(real=real), self.assertRaisesRegex(ValueError, expected):
                self.replay(text, platforms, real=real)

    def test_selector_wins_and_both_platforms_keep_exact_hosts(self):
        host = "service.example"
        entry = dict(key="selected", default="PfApple", selector="PfAppleIntelligence",
                     exact=[host], source="https://docs.example.test/app")
        doc = dict(schema=1, scope="route-and-dns-only", reviewed="2026-12-29", services=[entry])
        self.publish_apps([entry])
        text = json.dumps(doc)
        child = ("pfappleintelligence", "CTExcel热点", [host])
        parent = ("pfapple", "CTExcel热点", [host])
        self.replay(text, (child, parent))
        for parts in ((), (parent,), (child,), (parent, child),
                      ((child[0], child[1], ["+.example"]), parent),
                      (child, (parent[0], parent[1], ["+.example"])),
                      (child, (parent[0], "校园网", [host]))):
            with self.subTest(parts=parts), self.assertRaisesRegex(ValueError, host):
                self.replay(text, parts)
        entry.pop("selector")
        self.replay(json.dumps(doc), (parent,))
        with self.assertRaisesRegex(ValueError, "expected first owner pfapple"):
            self.replay(json.dumps(doc), (child, parent))

    def test_current_app_witnesses_require_original_declarations_and_owners(self):
        self.assertEqual(len(REVIEWED_APPS), 30)
        self.assertIn("signalcaptchas.org", REVIEWED_APPS)
        self.assertIn("copilot-reports.github.com", REVIEWED_APPS)
        entry = dict(key="unrelated", default="PfGeneric", source="https://docs.example.test/app",
                     exact=sorted(REVIEWED_APPS))
        doc = dict(schema=1, scope="route-and-dns-only", reviewed="2026-12-29", services=[entry])
        self.doc["cases"] = [c for c in self.doc["cases"] if c["host"] != "ntfy.sh"]
        self.publish_apps([entry])
        with self.assertRaisesRegex(ValueError, "Missing app endpoint declaration"):
            self.replay()
        with self.assertRaisesRegex(ValueError, "selector identity"):
            self.replay(json.dumps(doc))
        for host in sorted(REVIEWED_APPS):
            entry["exact"] = sorted(REVIEWED_APPS - {host})
            with self.subTest(host=host), self.assertRaisesRegex(ValueError, host):
                self.replay(json.dumps(doc))

    def test_new_declarations_cannot_bypass_the_public_witness(self):
        entry = dict(key="future", default="PfFuture", exact=["future.test"], source="https://docs.example.test/app")
        text = json.dumps(dict(schema=1, scope="route-and-dns-only", reviewed="2026-12-29", services=[entry]))
        platforms = [("pffuture", "CTExcel热点", entry["exact"])]
        with self.assertRaisesRegex(ValueError, "future.test"):
            self.replay(text, platforms)
        self.publish_apps([entry])
        self.assertEqual(self.replay(text, platforms)["app_endpoints"]["exact"], 1)
        row = next(c for c in self.doc["cases"] if c["host"] == "future.test")
        for key, wrong in (("scope", "origin"), ("expect", "observe"), ("evidence", "https://future.test/")):
            previous = row.copy()
            row[key] = wrong
            if key == "scope":
                row["evidence"] = "https://future.test/"
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "public app witness: future.test"):
                self.replay(text, platforms)
            row.update(previous)

    def test_optional_annotations_cannot_waive_a_default_rejection(self):
        witness = next(r for r in self.doc["cases"] if r["host"] == "metrics.icloud.com")
        witness.update(scope="endpoint", evidence="https://docs.example.test/service?id=1",
                       overlay="apple-metrics", strict_filter="native-apple")
        repo = "https://github.com/v2fly/domain-list-community/blob/"
        other = next(r for r in self.doc["cases"] if r["host"] == "neutral.test")
        other.update(scope="neutral.test", evidence=repo + "a" * 40 + "/data/test#L1")
        self.replay()
        self.targets["metrics.icloud.com"] = "reject"
        with self.assertRaisesRegex(ValueError, "metrics.icloud.com"):
            self.replay()
        other["scope"] = "unrelated.test"
        with self.assertRaisesRegex(ValueError, "service scope"):
            _service_cases(json.dumps(self.doc))

    def test_short_links_are_metadata_only_for_two_box_hosts(self):
        self.assertEqual(BOX_SHORT_LINKS, {"app.box.com", "upload.app.box.com"})
        for host in BOX_SHORT_LINKS:
            row = dict(host=host, expect="proxy", scope="origin" if host == "app.box.com" else "endpoint",
                       evidence=f"https://{host}/", strict_filter="short-links")
            self.doc["cases"].append(row)
            self.doc["cases"].sort(key=lambda r: r["host"])
            self.assertEqual(_service_cases(json.dumps(self.doc))[0][host], "proxy")
            for change in (dict(expect="observe"), dict(strict_filter="native-apple"), dict(overlay="foreign-stun"),
                           dict(host="sub." + host), dict(host="api.box.com"), dict(host="other.test")):
                with self.subTest(change=change), self.assertRaisesRegex(ValueError, "Box|optional|network"):
                    _service_cases(json.dumps(dict(self.doc, cases=[{**row, **change}])))
            self.targets[host] = "reject"
            with self.assertRaisesRegex(ValueError, host):
                self.replay()
            self.targets.pop(host)

    def test_missing_or_redirected_baseline_detected_even_with_a_larger_inventory(self):
        row = next(r for r in self.doc["cases"] if r["host"] == "analytics.zoho.com")
        row["expect"] = "observe"
        with self.assertRaisesRegex(ValueError, row["host"]):
            _service_cases(json.dumps(self.doc))
        self.doc["cases"].remove(row)
        with self.assertRaisesRegex(ValueError, row["host"]):
            _service_cases(json.dumps(self.doc))

    def test_unknown_schema_scope_direction_or_ambiguous_data_rejected(self):
        rows = self.doc["cases"]
        for change in (dict(schema=True), dict(scope="routing"), dict(unexpected=[]), dict(cases=rows + rows[:1]),
                       dict(cases=rows[::-1]), dict(cases=[{}]), dict(cases=None)):
            with self.assertRaises(ValueError):
                _service_cases(json.dumps({**self.doc, **change}))
        for field, value in (("host", "*.test"), ("expect", "Final"), ("scope", "unknown"),
                             ("overlay", "new"), ("strict_filter", "unknown"), ("allow", True),
                             ("evidence", "http://cn.test/"), ("evidence", "https://other.test/")):
            row = next(r for r in rows if r["host"] == "cn.test")
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                _service_cases(json.dumps(self.doc).replace(json.dumps(row), json.dumps({**row, field: value})))
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            _service_cases('{"schema":1,' + json.dumps(self.doc)[1:])
