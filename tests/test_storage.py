"""Offline GitHub Actions storage cases from https://api.github.com/meta, domains.actions.

RR flattens its legacy tag or numeric expression into reviewed exact names.
The raw optional GeoSite may still contain the expression. No upstream imports.
"""
from copy import deepcopy
from unittest import TestCase
from unittest.mock import patch

from tools.audit_bundle import _developer_shards, _restore_template
from tools.bundle import dumps
from tools.catalog import audit_availability
from tools.extensions import _inline
from tools.inline_geo import _split
from tools.release_rules import digest
from tools.render import render
from tools.selection_order import align_options
from tools.storage import project_storage
from tools.verify import _lookup, _parse, _replay, _storage_hits

if __package__:
    from . import test_reachability as priority
    from .test_audit_bundle import package
else:
    import test_reachability as priority
    from test_audit_bundle import package


def account(number):
    return f"productionresultssa{number}.blob.core.windows.net"


OLD = {account(n) for n in range(20)}
ADDED = {account(n) for n in (*range(30, 50), *range(100, 200))}
REVIEWED = OLD | ADDED
NEIGHBORS = {account(n) for n in (*range(20, 30), *range(50, 100), 200, 201, 999, "00", "01", "030", "x")}
NEIGHBORS.update("probe." + host for host in REVIEWED)
NEIGHBORS.update(("blob.core.windows.net", "other.blob.core.windows.net"))
EXPRESSION = r"^productionresultssa\d+\.blob\.core\.windows\.net$"
DEV = "ext-dev-github-001"
SITE = "geo-geosite-github-domain"
PATTERN = "geo-geosite-github-classical"
ATTACHMENTS = "copilotprodattachments.blob.core.windows.net"


def fixture(approved):
    names = {"PfGithub": [*priority.NAMES["PfGithub"], ATTACHMENTS, *sorted(approved)],
             "PfGithubCopilot": [*priority.NAMES["PfGithubCopilot"], ATTACHMENTS],
             "PfMicrosoft": [*priority.NAMES["PfMicrosoft"], "+.windows.net"]}
    with patch.dict(priority.NAMES, names):
        groups, plan = priority.fixture()
    # Preserve the independent extension and raw GeoSite as inactive providers.
    rules = ["DOMAIN-SUFFIX,github.com", "DOMAIN-SUFFIX,githubusercontent.com",
             *("DOMAIN," + host for host in sorted(approved))]
    plain = ("\n".join(rules) + "\n").encode()
    ref = dict(path="classical/dev-github-001.list", sha256=digest(plain), bytes=len(plain))
    part = dict(id="dev-github-001", part="names", count=len(rules), archive={"classical": ref})
    groups[DEV] = _inline(part, ("payload:\n" + "".join(f'  - "{r}"\n' for r in rules)).encode())
    raw = _split("geosite-github", [{"domain_regex": EXPRESSION}])
    groups[PATTERN] = dict(behavior="classical", payload=sorted(raw["classical"]))
    return groups, plan


def selection_fixture(approved, folded):
    groups, plan = fixture(approved)
    names = [*priority.NAMES["PfGithub"], ATTACHMENTS]
    if not folded:
        del groups[PATTERN]
        names.extend(sorted(OLD))
    groups[SITE] = dict(behavior="domain", payload=names)
    parts = [SITE, PATTERN] if folded else [SITE]
    # The real platform also controls IP ranges. The domain label is never its alias.
    core = ["pfgithub"]
    for version, cidr in (("v4", "192.0.2.0/24"), ("v6", "2001:db8::/32")):
        key = "pfgithub-" + version
        core.append(key)
        groups[key] = dict(behavior="ipcidr", payload=[cidr])
        plan.append(dict(provider=key, route="CTExcel热点", real=False, lookup=True))
    options = [dict(id="PfGithub", parts=core, anchor="", current="hotspot"),
               dict(id="ext:dev-github", parts=[DEV], anchor="pfsteamdownloadcn", current="off", via=["hotspot"]),
               dict(id="geosite-github", parts=parts, anchor="pfdomainscn", current="off")]
    return groups, dict(options=options, plan=plan, aliases=[])


def program(groups, plan):
    return _parse(render("storage", groups, plan), groups, plan)[0]


class StorageAccounts(TestCase):
    def assert_matrix(self, compiled, approved, owner, route="roaming", dns="roaming"):
        for host in approved | {"github.com", "api.github.com", "raw.githubusercontent.com"}:
            self.assertEqual(_lookup(compiled, host), (owner, route, dns, "real-ip"), host)
        for host in NEIGHBORS | (REVIEWED - approved):
            self.assertEqual(_lookup(compiled, host), ("pfmicrosoft", "roaming", "roaming", "fake-ip"), host)
        self.assertEqual(_lookup(compiled, priority.GITHUB_TELEMETRY),
                         ("pfadssafe", "reject", "blocked", "real-ip"))
        self.assertEqual(_lookup(compiled, ATTACHMENTS),
                         ("pfgithubcopilot", "roaming", "roaming", "real-ip"))

    def test_default_replay_checks_every_account_including_nonpublic_names(self):
        for approved in (OLD, REVIEWED):
            groups, plan = fixture(approved)
            services = {} if approved == OLD else dict.fromkeys(
                (account(n) for n in (0, 19, 30, 49, 100, 199)), "proxy")
            compiled = program(groups, plan)
            with patch("tools.verify._lookup", wraps=_lookup) as lookup:
                _storage_hits(compiled, groups, services)
                self.assertCountEqual([c.args[1] for c in lookup.call_args_list], approved)
            self.assert_matrix(compiled, approved, "pfgithub")
            shadow = dict(provider="other", route="CTExcel热点", real=True, lookup=False)
            for host in (account(9), account(117)) if approved == REVIEWED else (account(9),):
                groups["other"] = dict(behavior="domain", payload=[host])
                wrong = program(groups, [shadow, *plan])
                self.assertEqual(_lookup(wrong, host), ("other", "roaming", "roaming", "real-ip"))
                with self.subTest(host=host), self.assertRaisesRegex(ValueError, host):
                    _storage_hits(wrong, groups, services)

    def test_default_replay_rejects_consistent_fake_ip_or_wrong_exit(self):
        for approved in (OLD, REVIEWED):
            groups, plan = fixture(approved)
            for change in ({"real": False}, {"route": "校园网"}):
                slots = [dict(row, **change) if row.get("provider") == "pfgithub" else row for row in plan]
                with self.subTest(change=change), self.assertRaisesRegex(ValueError, "requires pfgithub"):
                    _storage_hits(program(groups, slots), groups, {})

    def test_default_replay_only_applies_to_the_reviewed_github_provider(self):
        groups, plan = fixture(OLD)
        compiled = program(groups, plan)
        _storage_hits(compiled, {}, dict.fromkeys(NEIGHBORS, "proxy"))
        _storage_hits(compiled, groups, dict.fromkeys(NEIGHBORS, "proxy"))
        with self.assertRaisesRegex(ValueError, "Missing GitHub storage provider"):
            _storage_hits(compiled, {}, {account(0): "proxy"})
        with self.assertRaisesRegex(ValueError, "public witnesses"):
            _storage_hits(compiled, groups, {account(100): "proxy"})
        groups["pfgithub"]["payload"].remove(account(19))
        groups["pfgithub"]["payload"].append(account(20))
        with self.assertRaisesRegex(ValueError, "Review GitHub storage accounts"):
            _storage_hits(program(groups, plan), groups, {})

    def test_one_public_witness_cannot_mask_an_incomplete_or_redirected_set(self):
        groups, plan = fixture(REVIEWED)
        compiled = program(groups, plan)
        samples = dict.fromkeys((account(n) for n in (0, 19, 30, 49, 100, 199)), "proxy")
        for host in samples:
            for direction in (None, "direct", "observe"):
                bad = samples.copy()
                if direction is None:
                    del bad[host]
                else:
                    bad[host] = direction
                with self.subTest(host=host, direction=direction), self.assertRaisesRegex(ValueError, "public witnesses"):
                    _storage_hits(compiled, groups, bad)

    def test_legacy_and_expanded_inventory_keep_unrelated_bindings(self):
        self.assertEqual((len(OLD), len(ADDED), len(REVIEWED)), (20, 120, 140))
        previous, before = fixture(OLD)
        groups, plan = fixture(REVIEWED)
        self.assertEqual(before, plan)
        self.assertEqual(previous.keys(), groups.keys())
        for key, group in groups.items():
            old = set(previous[key]["payload"])
            self.assertEqual(set(group["payload"]), old | ADDED if key in ("pfgithub", DEV) else old, key)
        for approved, providers in ((OLD, previous), (REVIEWED, groups)):
            compiled = program(providers, plan)
            self.assertNotIn(DEV, compiled[0])
            self.assertNotIn(PATTERN, compiled[0])
            self.assertEqual(compiled[0]["pfgithub"][0] & REVIEWED, approved)
            self.assert_matrix(compiled, approved, "pfgithub")
            self.assertEqual(_lookup(compiled, priority.GITHUB_IMAGE),
                             ("pfgithub", "roaming", "roaming", "real-ip"))

    def test_switch_in_place_and_independent_developer_pack(self):
        groups, plan = fixture(REVIEWED)
        selected = [dict(row, route="校园网") if row.get("provider") == "pfgithub" else row for row in plan]
        self.assert_matrix(program(groups, selected), REVIEWED, "pfgithub", "campus", "campus_public")
        pos = next(i for i, row in enumerate(plan) if row.get("provider") == "pfgithub")
        slot = dict(provider=DEV, route="CTExcel热点", real=True, lookup=False)
        self.assert_matrix(program(groups, plan[:pos] + [slot] + plan[pos:]), REVIEWED, DEV)

    def test_same_exit_does_not_excuse_a_missing_account_or_numeric_wildcard(self):
        groups, plan = fixture(REVIEWED)
        host, neighbor = account(148), account("030")
        groups["pfgithub"]["payload"].remove(host)
        lost = program(groups, plan)
        self.assertEqual(_lookup(lost, host), ("pfmicrosoft", "roaming", "roaming", "fake-ip"))
        with self.assertRaisesRegex(ValueError, "expected first owner"):
            _replay(lost, {host: ("roaming", "roaming")}, explicit=True, owners={host: "pfgithub"})
        wildcard = dict(provider=PATTERN, route="CTExcel热点", real=True, lookup=False)
        widened = program(groups, [wildcard, *plan])
        with self.assertRaisesRegex(ValueError, "expected first owner"):
            _replay(widened, {neighbor: ("roaming", "roaming")}, owners={neighbor: "pfmicrosoft"})
        text = render("storage", groups, plan)
        with self.assertRaisesRegex(ValueError, "fake-IP"):
            _parse(text.replace("RULE-SET,pfgithub,real-ip", "RULE-SET,pfgithub,fake-ip"), groups, plan)

    def test_optional_geo_preserves_archive_defaults_and_actual_first_match(self):
        for approved, folded in ((OLD, False), (REVIEWED, False), (REVIEWED, True)):
            with self.subTest(count=len(approved), folded=folded):
                decoded, selection = selection_fixture(approved, folded)
                original, before = deepcopy(decoded), deepcopy(selection)
                groups = dict(decoded)
                project_storage(groups, selection)
                self.assertEqual((decoded, selection), (original, before))
                expected = dict(original)
                if folded:
                    expected[PATTERN] = dict(behavior="domain", payload=sorted(REVIEWED))
                self.assertEqual(groups, expected)
                plan = selection["plan"]
                self.assert_matrix(program(groups, plan), approved, "pfgithub")
                self.assertEqual(audit_availability(groups, selection)["optional"], 2 + folded)
                report = align_options(groups, selection)
                self.assertEqual(report["moved"], {"geosite-github": ["pfdomainscn", "pfgithub"]})
                self.assertFalse(selection["aliases"])
                self.assertEqual(plan, before["plan"])
                geo = selection["options"][-1]
                index = next(i for i, s in enumerate(plan) if s.get("provider") == geo["anchor"])
                for target, route, dns in (("校园网", "campus", "campus_public"),
                                           ("CTExcel热点", "roaming", "roaming"), ("REJECT", "reject", "blocked")):
                    slots = [dict(provider=k, route=target, real=True, lookup=False) for k in geo["parts"]]
                    compiled = program(groups, plan[:index] + slots + plan[index:])
                    for host in ("github.com", "raw.githubusercontent.com", "api.github.com"):
                        self.assertEqual(_lookup(compiled, host), (SITE, route, dns, "real-ip"))
                    self.assertEqual(_lookup(compiled, ATTACHMENTS),
                                     ("pfgithubcopilot", "roaming", "roaming", "real-ip"))
                    for host in approved:
                        match = (PATTERN if folded else SITE, route, dns, "real-ip")
                        if not folded and host not in OLD:
                            match = ("pfgithub", "roaming", "roaming", "real-ip")
                        self.assertEqual(_lookup(compiled, host), match, host)
                    for host in NEIGHBORS | (REVIEWED - approved):
                        self.assertEqual(_lookup(compiled, host),
                                         ("pfmicrosoft", "roaming", "roaming", "fake-ip"), host)
                    self.assertEqual(_lookup(compiled, priority.GITHUB_TELEMETRY),
                                     ("pfadssafe", "reject", "blocked", "real-ip"))

    def test_archive_rebuild_uses_the_original_geo_expression_and_current_core(self):
        core, selection = selection_fixture(REVIEWED, True)
        plan = selection["plan"]
        geo = {key: core.pop(key) for key in (SITE, PATTERN)}
        ext = {DEV: core.pop(DEV)}
        groups = {**core, **geo, **ext}
        selection["ip"] = [k for k, group in core.items() if group["behavior"] == "ipcidr"]
        project_storage(groups, selection)
        align_options(groups, selection)
        text = render("test", groups, plan)
        totals = _parse(text, groups, plan)[1]
        meta = dict(upstream=dict(tag="test"), selection=selection,
                    template=dict(bytes=len(text.encode()), sha256=digest(text.encode())))
        files = {"source/decoded/extensions.json": dumps(ext), "source/decoded/geodata.json": dumps(geo)}
        with package(files) as source:
            self.assertEqual(_restore_template(source, meta, dict(core), plan, totals), (text, totals))
            changed = deepcopy(ext)
            changed[DEV]["payload"].remove(account(102))
            with package({**files, "source/decoded/extensions.json": dumps(changed)}) as altered, \
                    self.assertRaisesRegex(ValueError, "GitHub storage"):
                _restore_template(altered, meta, dict(core), plan, totals)
            core["pfgithub"]["payload"].remove(account(102))
            with self.assertRaisesRegex(ValueError, "GitHub storage"):
                _restore_template(source, meta, dict(core), plan, totals)

    def test_developer_accounts_must_match_the_edition_without_repair(self):
        for approved, folded in ((OLD, False), (REVIEWED, False), (REVIEWED, True)):
            base, selection = selection_fixture(approved, folded)
            other = OLD if approved == REVIEWED else REVIEWED
            swapped = fixture(other)[0][DEV]
            with self.subTest(folded=folded, count=len(approved)), self.assertRaisesRegex(ValueError, "GitHub"):
                project_storage({**base, DEV: swapped}, selection)
            for replacement in (None, account(2), account(20), account("01"), "+." + account(1),
                                "probe." + account(1), "+.blob.core.windows.net", "+.windows.net"):
                with self.subTest(count=len(approved), folded=folded, replacement=replacement):
                    groups = deepcopy(base)
                    values = groups[DEV]["payload"]
                    values.remove(account(1))
                    if replacement:
                        values.append(replacement)
                    before = deepcopy(groups)
                    with self.assertRaisesRegex(ValueError, "GitHub"):
                        project_storage(groups, selection)
                    self.assertEqual(groups, before)

    def test_matching_core_cannot_authorize_another_azure_tenant(self):
        for approved, folded in ((OLD, False), (REVIEWED, False), (REVIEWED, True)):
            base, selection = selection_fixture(approved, folded)
            for host in ("synthetictenant.blob.core.windows.net", "child." + ATTACHMENTS,
                         "copilotprodattachments2.blob.core.windows.net"):
                with self.subTest(count=len(approved), folded=folded, host=host):
                    groups = deepcopy(base)
                    for name in ("pfgithub", SITE, DEV):
                        groups[name]["payload"].append(host)
                    before = deepcopy(groups)
                    with self.assertRaisesRegex(ValueError, "GitHub blob tenant"):
                        project_storage(groups, selection)
                    self.assertEqual(groups, before)
                    with self.assertRaisesRegex(ValueError, "GitHub blob tenant"):
                        _storage_hits(program(groups, selection["plan"]), groups, {})
            # The reviewed attachment is a separate Copilot binding, not a dev shard.
            for name in ("pfgithub", SITE, DEV):
                groups = deepcopy(base)
                groups[name]["payload"].append(ATTACHMENTS)
                with self.assertRaisesRegex(ValueError, "GitHub blob tenant"):
                    project_storage(groups, selection)

    def test_site_suffixes_cannot_be_dropped_or_narrowed_to_literals(self):
        for approved, folded in ((OLD, False), (REVIEWED, False), (REVIEWED, True)):
            base, selection = selection_fixture(approved, folded)
            for suffix in ("+.github.com", "+.githubusercontent.com"):
                for name in (SITE, DEV):
                    with self.subTest(count=len(approved), folded=folded, name=name, suffix=suffix):
                        groups = deepcopy(base)
                        groups[name]["payload"].remove(suffix)
                        with self.assertRaisesRegex(ValueError, "GitHub"):
                            project_storage(groups, selection)
                        # A literal can satisfy the subset check without matching api. or raw.
                        for key in ("pfgithub", name):
                            groups[key]["payload"].append(suffix[2:])
                        with self.assertRaisesRegex(ValueError, "GitHub"):
                            project_storage(groups, selection)

    def test_developer_shards_are_complete_optional_and_exclusive(self):
        groups, selection = selection_fixture(REVIEWED, True)
        key = "ext-dev-github-002"
        values = groups[DEV]["payload"]
        groups[key] = dict(behavior="domain", payload=values[20:])
        del values[20:]
        # Required suffixes can be on different shards.
        values.remove("+.githubusercontent.com")
        groups[key]["payload"].append("+.githubusercontent.com")
        selection["options"][1]["parts"].append(key)
        project_storage(deepcopy(groups), selection)
        for mutate in (lambda g, s: g.pop(key), lambda g, s: s["options"].pop(1),
                       lambda g, s: s["options"][1]["parts"].pop(),
                       lambda g, s: s["options"][1]["parts"].reverse(),
                       lambda g, s: s["options"][0]["parts"].append(key),
                       lambda g, s: s["options"][1].update(via=["campus"]),
                       lambda g, s: s["options"][1].update(current="hotspot"),
                       lambda g, s: s["options"][1].update(anchor="pfdomainscn"),
                       lambda g, s: s["plan"].append(dict(provider=key)),
                       lambda g, s: g[key].update(behavior="classical", payload=["DOMAIN-REGEX," + EXPRESSION]),
                       lambda g, s: g[key]["payload"].append(account(0)),
                       lambda g, s: g[key]["payload"].append("+.other.blob.core.windows.net"),
                       lambda g, s: g[key]["payload"].append("unrelated.example")):
            case, options = deepcopy(groups), deepcopy(selection)
            mutate(case, options)
            with self.assertRaisesRegex(ValueError, "GitHub"):
                project_storage(case, options)

    def test_archive_binds_the_developer_payload_to_the_pinned_index(self):
        for approved in (OLD, REVIEWED):
            groups, selection = selection_fixture(approved, False)
            project_storage(groups, selection)
            rules = ["DOMAIN-SUFFIX,github.com", "DOMAIN-SUFFIX,githubusercontent.com",
                     *("DOMAIN," + host for host in sorted(approved))]
            plain = ("\n".join(rules) + "\n").encode()
            ref = dict(path="classical/dev-github-001.list", sha256=digest(plain), bytes=len(plain))
            part = dict(id="dev-github-001", part="names", count=len(rules), archive={"classical": ref})
            entry = dict(enabled=False, policy="proxy", part="names", count=len(rules), shards=[part])
            index = {"groups": {"dev-github": entry}}
            _developer_shards(groups, selection, index)
            for mutate in (lambda: entry.update(count=0), lambda: part.update(id="dev-github-002"),
                           lambda: ref.update(bytes=len(plain) + 1), lambda: ref.update(sha256="0" * 64),
                           lambda: groups[DEV]["payload"].reverse()):
                with patch.dict(entry), patch.dict(part), patch.dict(ref):
                    mutate()
                    with self.assertRaises(ValueError):
                        _developer_shards(groups, selection, index)

    def test_storage_scope_drift_stops_before_rebinding(self):
        base, selection = selection_fixture(REVIEWED, True)
        for provider, replacement in (
            ("pfgithub", None), ("pfgithub", account(33)), ("pfgithub", account(20)),
            ("pfgithub", account("032")), ("pfgithub", "+." + account(32)),
            ("pfgithub", "+.blob.core.windows.net"), ("pfgithub", "+.net"),
            ("pfgithub", "blob.core.windows.net"), ("pfgithub", "*.windows.net"),
            (SITE, "+.windows.net"), (SITE, "+.core.windows.net"), (SITE, account(32)),
            (SITE, "unknown.example"), (PATTERN, "DOMAIN-REGEX,.*"),
            (PATTERN, "DOMAIN-REGEX," + EXPRESSION.replace(r"\d+", "[0-9]*")),
        ):
            with self.subTest(provider=provider, replacement=replacement):
                groups = deepcopy(base)
                values = groups[provider]["payload"]
                if provider == "pfgithub":
                    values.remove(account(32))
                if provider == PATTERN:
                    values.clear()
                if replacement:
                    values.append(replacement)
                original = deepcopy(groups)
                with self.assertRaisesRegex(ValueError, "GitHub"):
                    project_storage(groups, selection)
                self.assertEqual(groups, original)

    def test_unreviewed_inputs_and_unrelated_selectors(self):
        for approved, folded in ((OLD, True), (REVIEWED | {account(200)}, False)):
            groups, selection = selection_fixture(approved, folded)
            with self.assertRaisesRegex(ValueError, "GitHub"):
                project_storage(groups, selection)
        for mutate in (lambda g, s: g.pop("pfgithub"), lambda g, s: g.pop(SITE),
                       lambda g, s: g.pop(PATTERN), lambda g, s: g.update({"pfgithub-pattern": g[PATTERN]}),
                       lambda g, s: s["plan"].append(dict(provider=PATTERN)),
                       lambda g, s: s["options"][-1].update(current="campus"),
                       lambda g, s: s["options"][-1].update(parts=[SITE]),
                       lambda g, s: s["options"][1]["parts"].append(PATTERN)):
            groups, selection = selection_fixture(REVIEWED, True)
            mutate(groups, selection)
            with self.assertRaisesRegex(ValueError, "GitHub"):
                project_storage(groups, selection)
        other = {"geo-geosite-other-classical": groups[PATTERN]}
        saved = deepcopy(other)
        project_storage(other, {"options": [], "plan": []})
        self.assertEqual(other, saved)
