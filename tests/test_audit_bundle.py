"""Check the archive as a user will receive it. No release API or disk extraction."""
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile, ZipInfo

from tools.audit_bundle import (POLICY, _copilot_choices, _coverage, _decoded_core, _developer_shards,
                                _inventory, _policies, _providers, _restore_template, _runtime, _service_choices,
                                _windows)
from tools.build import coverage
from tools.bundle import dumps
from tools.choices import as_csv
from tools.render import render
from tools.selection_order import matching_packs


def package(entries, mode=0o100644):
    buf = BytesIO()
    with ZipFile(buf, "w") as z:
        for filename, data in entries.items():
            row = ZipInfo(filename)
            row.external_attr = mode << 16
            z.writestr(row, data)
    return ZipFile(buf, "r")


def copilot_choices():
    core = dict(id="PfGithubCopilot", parts=["pfgithubcopilot"], anchor="", current="hotspot",
                via=["campus", "hotspot", "reject"])
    extra = dict(id="ext:ai-copilot", anchor="pfgithubcopilot", current="off", via=["hotspot"],
                 parts=["ext-ai-copilot-001", "ext-ai-copilot-002"])
    broad = dict(id="ext:dev-github", anchor="pfgithub", current="off", via=["hotspot"],
                 parts=["ext-dev-github-001"])
    return dict(options=[core, extra, broad], aliases=[[core["id"], extra["id"]]],
                plan=[{"provider": "pfgithubcopilot"}, {"provider": "pfgithub"}])


class ArchiveChecks(TestCase):
    def test_explicit_copilot_conflict_and_github_order_in_zip(self):
        choices = copilot_choices()
        core, extra, broad = choices["options"]
        pair = choices["aliases"][0]
        _copilot_choices(choices)
        for edit in (dict(aliases=[]), dict(aliases=[pair, pair]),
                     dict(aliases=[pair, [core["id"], broad["id"]]]),
                     dict(options=[core, extra, dict(broad, anchor="pfgithubcopilot")]),
                     dict(options=[core, extra, dict(broad, current="hotspot")]),
                     dict(options=[core, dict(extra, anchor="pfgithub"), broad]),
                     dict(options=[dict(core, via="campus,hotspot,reject"), extra, broad]),
                     dict(options=[dict(core, current="campus"), extra, broad]),
                     dict(options=[core, extra, broad, dict(core, id=core["id"].lower())]),
                     dict(options=[core, broad]), dict(options=[core, extra, broad, broad])):
            with self.subTest(edit=edit), self.assertRaisesRegex(ValueError, "Copilot"):
                _copilot_choices({**choices, **edit})

    def test_copilot_pairs_are_two_distinct_known_ids_before_set_comparison(self):
        choices = copilot_choices()
        pair = choices["aliases"][0]
        _copilot_choices(dict(choices, aliases=[pair[::-1]]))
        for aliases in (None, pair, [pair, pair[::-1]], [[pair[0], *pair]], [dict.fromkeys(pair)],
                        [pair, [pair[0]]], [pair, [pair[0], pair[0]]], [pair, [pair[0], "unknown"]],
                        [pair, [pair[0], []]]):
            with self.subTest(aliases=aliases), self.assertRaisesRegex(ValueError, "Copilot"):
                _copilot_choices(dict(choices, aliases=aliases))

    def test_copilot_options_must_own_their_ordered_inactive_shards(self):
        choices = copilot_choices()
        for row in choices["options"][1:]:
            parts = row["parts"]
            for changed in (None, [], parts[0], [parts[0], parts[0]], ["ext-im-signal-001"],
                            [*parts, None], [*parts, "ext-ai-copilot-004"]):
                with self.subTest(changed=changed), patch.dict(row, parts=changed), self.assertRaises(ValueError):
                    _copilot_choices(choices)
            active = [{"provider": parts[0]}, *choices["plan"]]
            with self.assertRaises(ValueError):
                _copilot_choices(dict(choices, plan=active))
            shared = [*choices["options"], dict(row, id="ext:unrelated")]
            with self.assertRaises(ValueError):
                _copilot_choices(dict(choices, options=shared))

    def test_copilot_shards_match_the_index_and_the_archived_classical_bytes(self):
        choices = copilot_choices()
        groups, shards = {}, []
        for key, name in zip(choices["options"][1]["parts"], ["api.example", "+.code.example"]):
            groups[key] = dict(behavior="domain", payload=[name])
            body = ("DOMAIN-SUFFIX,code.example\n" if name.startswith("+.") else "DOMAIN,api.example\n").encode()
            ref = dict(path=f"classical/{key[4:]}.list", bytes=len(body), sha256=sha256(body).hexdigest())
            shards.append(dict(id=key[4:], part="names", count=1, archive={"classical": ref}))
        entry = dict(enabled=False, policy="proxy", part="names", count=len(shards), shards=shards)
        index = {"groups": {"ai-copilot": entry}}
        _developer_shards(groups, choices, index, "ai-copilot")
        first = choices["options"][1]["parts"][0]
        for change in (lambda g, s, e: s["options"][1]["parts"].pop(),
                       lambda g, s, e: s["options"][1]["parts"].reverse(),
                       lambda g, s, e: s["options"].append(s["options"][1]),
                       lambda g, s, e: e.update(shards=[]),
                       lambda g, s, e: e["shards"].reverse(),
                       lambda g, s, e: e["shards"][1].update(id=e["shards"][0]["id"]),
                       lambda g, s, e: e["shards"][0].update(count=True),
                       lambda g, s, e: e["shards"][0].update(part="ranges"),
                       lambda g, s, e: e.update(count=1),
                       lambda g, s, e: g.pop(first),
                       lambda g, s, e: g.update({"ext-ai-copilot-003": g[first]}),
                       lambda g, s, e: g[first].update(behavior="classical"),
                       lambda g, s, e: g[first].update(payload=["new.example"])):
            providers, selection, group = deepcopy((groups, choices, entry))
            change(providers, selection, group)
            with self.subTest(change=change), self.assertRaises(ValueError):
                _developer_shards(providers, selection, {"groups": {"ai-copilot": group}}, "ai-copilot")

    def test_archive_checks_every_family_pair_and_the_direct_mesh_overlay(self):
        groups, records = {}, {}
        selection = dict(options=[], aliases=[], plan=[dict(provider="early")])
        for owner, site, name in (("PfGithubCopilot", "github-copilot", "ai-copilot"),
                                  ("PfSignal", "signal", "im-signal"),
                                  ("PfTailscale", "tailscale", "mesh-tailscale"),
                                  ("PfAppleIntelligence", "apple-intelligence", "apple-intelligence")):
            key, label, pack = owner.lower(), "geosite-" + site, "ext:" + name
            raw, part = "geo-" + label + "-domain", name + "-001"
            names = ["cp4.cloudflare.com"] if name == "apple-intelligence" else [site + ".test"]
            for provider in (key, raw, "ext-" + part):
                groups[provider] = dict(behavior="domain", payload=names.copy())
            body = ("DOMAIN," + names[0] + "\n").encode()
            ref = dict(path="classical/" + part + ".list", sha256=sha256(body).hexdigest(), bytes=len(body))
            shard = dict(id=part, count=1, part="names", archive={"classical": ref})
            direct = name == "mesh-tailscale"
            records[name] = dict(part="names", count=1, enabled=False, policy="direct" if direct else "proxy",
                                 shards=[shard])
            if direct:
                records[name].update(core=[], community=[], family="mesh", probe="controlplane.tailscale.com",
                                     source="https://tailscale.com/kb/1082/firewall-ports")
            selection["plan"].append(dict(provider=key))
            selection["options"].extend([
                dict(id=owner, parts=[key], anchor="", current="hotspot"),
                dict(id=label, parts=[raw], anchor=key, current="off"),
                dict(id=pack, parts=["ext-" + part], anchor="early", current="off",
                     via=["campus" if direct else "hotspot"])])
            selection["aliases"].extend([[owner, label], [owner, pack], [label, pack]])
        linked, review = matching_packs(groups, selection["options"], records)
        self.assertEqual(linked, {"ext:mesh-tailscale": "PfTailscale"})
        priority = dict(same_packs=linked, same_packs_review=review)

        def audit():
            _service_choices(groups, selection, {"groups": records}, priority)

        audit()
        pairs = selection["aliases"]
        for i in range(len(pairs)):
            with self.subTest(pair=pairs[i]), patch.dict(selection, aliases=pairs[:i]+pairs[i+1:]), \
                    self.assertRaisesRegex(ValueError, "Missing service conflict"):
                audit()
        with patch.dict(selection, aliases=pairs + [["PfApple", "ext:apple-intelligence"]]), \
                self.assertRaisesRegex(ValueError, "Unrelated Apple"):
            audit()
        with patch.dict(selection["options"][-1], current="hotspot"), self.assertRaises(ValueError):
            audit()
        with patch.dict(records["mesh-tailscale"], policy="proxy"), self.assertRaises(ValueError):
            audit()
        with patch.dict(groups["geo-geosite-apple-intelligence-domain"], payload=["other.test"]), \
                self.assertRaisesRegex(ValueError, "Changed service scope"):
            audit()

    def test_policy_copies_are_byte_identical_to_the_router_archive(self):
        blobs = {name + ".json": dumps({"policy": name}) for name in POLICY}
        native = dict(selectors=1, selectors_sha256="a" * 64, srs=1)
        files = {"source/upstream/router-manifest.json": dumps(dict(native=native, router={})),
                 "source/upstream/router.tar.gz": b"same-edition",
                 **{"source/policy/" + name: body for name, body in blobs.items()}}
        index = {"core": {"policy_sha256": "b" * 64}}
        # The bounded tar reader has its own archive mutation suite.
        with patch("tools.audit_bundle.unpack", return_value=blobs) as unpack:
            with package(files) as source:
                self.assertEqual(_policies(source, "test", index), (blobs, 1))
            unpack.assert_called_once_with(b"same-edition", "test", {
                "_selectors": 1, "_selectors_sha256": "a" * 64, "_policy_sha256": "b" * 64})
            for name in blobs:
                changed = {**files, "source/policy/" + name: b"{}\n"}
                with self.subTest(name=name), package(changed) as source, self.assertRaisesRegex(ValueError, name):
                    _policies(source, "test", index)

    def test_decoded_alias_cannot_drift_even_if_the_renderer_reuses_the_original(self):
        blobs = {"main.srs": b"same", "alias.srs": b"same", "policy.json": b"{}"}
        rule = [{"domain": "example.test"}]
        decoded = {"main.srs": rule, "alias.srs": rule}
        name = "source/decoded/core.json"
        with package({name: dumps(decoded)}) as source:
            self.assertEqual(_decoded_core(source, blobs), decoded)
        for changed in ({"main.srs": rule}, {**decoded, "alias.srs": [{"domain": "changed.test"}]}):
            with package({name: dumps(changed)}) as source, self.assertRaisesRegex(ValueError, "core"):
                _decoded_core(source, blobs)

    def test_replay_rejects_repacked_payloads_reordering_and_plan_drift(self):
        routes = ["校园网内网", "校园网", "CTExcel热点", "REJECT"]
        core = {f"site{i}": dict(behavior="domain", payload=[f"{i}.test"]) for i in range(4)}
        plan = [dict(provider=k, route=v, real=True, lookup=False) for k, v in zip(core, routes)]
        core["network"] = dict(behavior="ipcidr", payload=["192.0.2.0/24"])
        plan.append(dict(provider="network", route="校园网", lookup=True, real=False))
        geo = {"geo-x-domain": dict(behavior="domain", payload=["+.geo.test"]),
               "geo-y-domain": dict(behavior="domain", payload=["+.two.test"])}
        ext = {"ext-a": dict(behavior="domain", payload=["+.ads.test"])}
        template = render("test", {**core, **geo, **ext}, plan).encode()
        meta = dict(upstream=dict(tag="test"), selection=dict(plan=plan, ip=["network"]),
                    template=dict(bytes=len(template), sha256=sha256(template).hexdigest()))
        counts = dict(providers=8, active_providers=5, matchers=8, active_matchers=5,
                      rules=7, dns_rules=4, fake_rules=5)
        files = {"source/decoded/geodata.json": dumps(geo), "source/decoded/extensions.json": dumps(ext)}

        def replay(items=files, groups=core, stats=counts, instructions=plan):
            with package(items) as source:
                return _restore_template(source, meta, dict(groups), instructions, stats)[1]

        self.assertEqual(replay(), counts)
        for key, payload in files.items():
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "reproduce"):
                replay({**files, key: payload.replace(b".test", b".fake")})
        with self.assertRaisesRegex(ValueError, "reproduce"):
            replay({**files, "source/decoded/geodata.json": dumps(dict(reversed(list(geo.items()))))})
        with self.assertRaisesRegex(ValueError, "reproduce"):
            replay(groups={**core, "site0": dict(behavior="domain", payload=["a.test"])})
        with self.assertRaisesRegex(ValueError, "plan"):
            replay(instructions=[{**plan[0], "route": "REJECT"}, *plan[1:]])
        for key in counts:
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "counts"):
                replay(stats={**counts, key: counts[key] + 1})
        with self.assertRaisesRegex(ValueError, "Overlapping"):
            replay({**files, "source/decoded/extensions.json": dumps(geo)})

    def test_coverage_requires_the_whole_generated_report_even_with_the_right_tag(self):
        fields = ("srs", "services", "protected", "controls", "geo_labels", "extension_groups",
                  "providers", "active_providers", "matchers", "active_matchers")
        meta = dict(release="split-test-r1", counts=dict.fromkeys(fields, 1),
                    upstream=dict(tag="rules-test", commit="abc", feed="feed", extensions="ext"))
        sample = dict(hosts=1, explicit=1, fallback_count=0)
        checks = dict(regression=dict(rules=2, dns_rules=1, cases=sample, services=sample, regional=sample),
                      availability=dict(optional=0, equivalents={}, guards=[]), addresses=dict(tested=10),
                      choice_priority=dict(before=0, moved={}, covered={}))
        body = coverage(meta, checks).encode()
        current = {**checks, "regression": {**checks["regression"], "critical": sample}}
        self.assertIn("其中必须显式命中热点", coverage(meta, current))
        expanded = dict(sample, hosts=2, explicit=2, baseline=1, added={"host.test": "direct"})
        self.assertIn("1 个固定样本和当批基线外的 1 个主机",
                      coverage(meta, dict(current, regression=dict(current["regression"], services=expanded))))
        with package({"data/coverage.md": body}) as app:
            with self.assertRaisesRegex(ValueError, "Coverage"):
                _coverage(app, meta, current)
        with package({"data/coverage.md": body}) as app:
            _coverage(app, meta, checks)
            with self.assertRaisesRegex(ValueError, "Coverage"):
                _coverage(app, meta, {**checks, "addresses": {"tested": 11}})
        with package({"data/coverage.md": body + b"unverified\n"}) as app:
            with self.assertRaisesRegex(ValueError, "Coverage"):
                _coverage(app, meta, checks)

    def test_selection_time_limits_must_match_the_archived_source(self):
        start, end = "2031-01-01T00:00:00Z", "2031-01-02T00:00:00Z"
        groups, options = {}, []
        for name in ("phishing-active", "gateway-threat-ipv4", "threat-medium", "threat-mini", "balanced-combined"):
            fallback = ["global-pro", "cn-app-lite"] if name == "balanced-combined" else []
            groups[name] = dict(choices=["reject"], validity=dict(source_utc=start, expires_utc=end, on_expiry=fallback))
            options.append(dict(id="ext:" + name, source_utc=start, expires=end,
                                fallback=["ext:" + key for key in fallback]))
        index = dict(groups=groups)
        _windows(dict(options=options), index)
        for field, value in (("source_utc", end), ("expires", start), ("fallback", [])):
            changed = [*options[:-1], {**options[-1], field: value}]
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "protection windows"):
                _windows(dict(options=changed), index)
        for changed in (options[:-1], options + options[:1], options + [dict(id="extra", expires=end)]):
            with self.assertRaisesRegex(ValueError, "protection windows"):
                _windows(dict(options=changed), index)

    def test_allowlist_and_regular_files(self):
        good = {"Generate.ps1": b"content", "data/rules.template": b"payload"}
        with package(good) as z:
            _inventory(z, good)
        for other in ({"Choices.txt": b"personal"}, {"data/rules.template": b""},
                      {"../outside": b"bad"}, {"Generate.PS1": b"alias"}):
            with self.subTest(other=other), package({**good, **other}) as z, self.assertRaises(ValueError):
                _inventory(z, good)
        with package(good, 0o120777) as z, self.assertRaises(ValueError):
            _inventory(z, good)

    def test_windows_script_and_bom(self):
        source = {"file.ps1": b"\xef\xbb\xbf# test\n"}
        with package({"file.ps1": b"\xef\xbb\xbf# test\r\n"}) as z:
            _runtime(z, source)
        for data in (b"# test\r\n", b"\xef\xbb\xbf# test\n", b"\xef\xbb\xbf# changed\r\n"):
            with package({"file.ps1": data}) as z, self.assertRaises(ValueError):
                _runtime(z, source)

    def test_provider_metadata_references_and_csv(self):
        body = b"#" * 1_000_000 + b"\nrule-providers:\n  alpha:\n    type: inline\n"
        selection = dict(ip=[], plan=[{"provider": "alpha"}], options=[
            dict(id="A", title="Alpha", current="campus", via=["campus"], anchor="", parts=["alpha"])])
        meta = dict(selection=selection, template=dict(bytes=len(body), sha256=sha256(body).hexdigest()),
                    counts=dict(providers=1, active_providers=1))
        files = {"data/rules.template": body, "data/catalog.csv": as_csv(selection)}
        with package(files) as z:
            _providers(z, meta)
            selection["ip"] = ["missing"]
            with self.assertRaisesRegex(ValueError, "inventory"):
                _providers(z, meta)
            selection["ip"] = []
            selection["options"][0]["anchor"] = "disabled"
            with self.assertRaisesRegex(ValueError, "anchor"):
                _providers(z, meta)
            selection["options"][0]["anchor"] = ""
        with package({**files, "data/catalog.csv": b"missing"}) as z, self.assertRaisesRegex(ValueError, "Catalog"):
            _providers(z, meta)
        with package({**files, "data/rules.template": body.replace(b"alpha", b"omega")}) as z:
            with self.assertRaisesRegex(ValueError, "metadata"):
                _providers(z, meta)
