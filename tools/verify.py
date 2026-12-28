"""Offline first-hit checks against the emitted inline Mihomo template.

Parse only the generator's line grammar. Never load a personal YAML, resolve a
host or infer the outcome of an address lookup from a test hostname.
"""
from collections import Counter
import ipaddress
from itertools import zip_longest
import json
from pathlib import Path
import re

from .release_rules import require


TESTS = Path(__file__).resolve().parents[1] / "tests"
ROUTE = {"校园网": "campus", "校园网内网": "campus", "CTExcel热点": "roaming", "REJECT": "reject"}
DNS = {"校园网": "campus_public", "校园网内网": "campus_internal",
       "CTExcel热点": "roaming", "REJECT": "blocked"}
DIRECTIONS = {"direct": "campus", "proxy": "roaming", "observe": "observe"}
# routing_rules/checks/route_dns_consistency.py::CRITICAL at the revision pinned
# in tests/services.json. A fallback through the same interface is insufficient.
CRITICAL = frozenset("""
    connectivitycheck.gstatic.com connectivitycheck.android.com mtalk.google.com
    chatgpt.com api.openai.com claude.ai gemini.google.com www.perplexity.ai grok.com
    api.githubcopilot.com github.com www.youtube.com www.netflix.com www.tiktok.com
    api.telegram.org gateway.discord.gg web.whatsapp.com chat.signal.org line.me
    account.apple.com idmsa.apple.com iforgot.apple.com setup.icloud.com accounts.google.com
    login.microsoftonline.com auth.openai.com api.github.com challenges.cloudflare.com
""".split())
HOST = re.compile(r"[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63})*")


def _split(text, marker):
    require(text.count(marker) == 1, "Missing or repeated template marker " + repr(marker))
    return text.split(marker, 1)


def _providers(body, groups, active):
    """Validate every payload, but only index groups referenced by routing."""
    lines = body.splitlines()
    pos, matchers, names = 0, {}, set()
    while pos < len(lines):
        header = re.fullmatch(r"  ([a-z0-9_-]+):", lines[pos])
        require(header, "Invalid provider header near line " + str(pos + 1))
        name = header[1]
        require(name in groups and name not in names, "Unknown or duplicate provider " + name)
        names.add(name)
        behavior = groups[name]["behavior"]
        require(behavior in ("ipcidr", "domain", "classical") and lines[pos+1:pos+4] == [
            "    type: inline", "    behavior: " + behavior, "    payload:"], "Invalid provider " + name)
        pos += 4
        payload = []
        while pos < len(lines) and lines[pos].startswith("      - '"):
            line = lines[pos]
            require(line.endswith("'") and "'" not in line[9:-1].replace("''", ""),
                    "Broken payload quoting in " + name)
            payload.append(line[9:-1].replace("''", "'"))
            pos += 1
        require(payload and payload == groups[name]["payload"] and len(set(payload)) == len(payload),
                "Missing, duplicate or changed payload in " + name)
        if behavior == "ipcidr":
            require(all(ipaddress.ip_network(v).prefixlen for v in payload), "Catch-all CIDR in " + name)
            continue
        exact, suffix, patterns = set(), set(), []
        for row in payload:
            if behavior == "classical":
                kind, sep, pattern = row.partition(",")
                require(kind == "DOMAIN-REGEX" and sep and pattern, "Non-domain rule in " + name)
                try:
                    patterns.append(re.compile(pattern, re.ASCII))
                except re.error as error:
                    raise ValueError("Unsupported replay pattern in " + name) from error
            else:
                host = row.removeprefix("+.")
                require(HOST.fullmatch(host) and len(host) <= 253, "Malformed domain in " + name)
                (exact if row == host else suffix).add(host)
        if name in active:
            matchers[name] = exact, suffix, patterns
    require(names == set(groups), "Missing provider definitions")
    return matchers


def _resolvers(text):
    policies, anchors = [], set()
    lines = iter(text.splitlines())
    for line in lines:
        entry = re.fullmatch(r"    'rule-set:([a-z0-9_-]+)': ([&*])([a-z_]+)", line)
        require(entry, "Malformed DNS policy " + line)
        name, mode, target = entry.groups()
        if mode == "&":
            require(target not in anchors, "Duplicate DNS anchor " + target)
            anchors.add(target)
            resolver = "      - 'rcode://name_error'" if target == "blocked" else "# @" + target + "@"
            require(next(lines, None) == resolver, "Incorrect resolver for " + target)
        else:
            require(target in anchors, "Dangling DNS alias " + target)
        policies.append((name, target))
    require(anchors == set(DNS.values()), "Incomplete DNS anchors")
    return policies


def _rules(text):
    rows = []
    for line in text.splitlines():
        if line.startswith("  # "):
            continue
        require(line.startswith("  - "), "Malformed routing rule " + line)
        rows.append(tuple(line[4:].split(",")))
    return rows


def _same(actual, expected, section):
    for number, (row, wanted) in enumerate(zip_longest(actual, expected), start=1):
        if row != wanted:
            raise ValueError(f"{section} rule {number}: expected {wanted}, got {row}")


def _parse(template, groups, instructions):
    header, body = _split(template, "\nrule-providers:\n")
    top = re.findall(r"(?m)^([a-z-]+):", header)
    for key in ("mode", "dns", "sniffer", "rules"):
        require(top.count(key) == 1, "Missing or repeated section " + key)
    prefix, rules = _split(header, "\nrules:\n# @local@\n")
    main, tail = _split(rules, "\n# @unsupported@\n")
    settings, dns_block = _split(prefix, "\ndns:\n")
    dns_block, _ = _split(dns_block, "\n\nsniffer:\n")
    dns_keys = re.findall(r"(?m)^  ([a-z0-9-]+):", dns_block)
    require(len(set(dns_keys)) == len(dns_keys), "Repeated DNS key")
    options, filters = _split(dns_block, "  fake-ip-filter:\n")
    filters, default = _split(filters, "    - MATCH,fake-ip\n")
    default, policies = _split(default, "  nameserver-policy:\n")
    require(re.findall(r"(?m)^mode: .*", settings) == ["mode: rule"] and
            re.findall(r"(?m)^  (?:enable|enhanced-mode|fake-ip-filter-mode): .*", options)
            == ["  enable: true", "  enhanced-mode: fake-ip", "  fake-ip-filter-mode: rule"] and
            [v for v in default.splitlines() if not v.startswith("  # ")]
            == ["  nameserver: &bootstrap", "# @bootstrap@"], "Incorrect routing or default DNS mode")

    active = [slot["provider"] for slot in instructions if "provider" in slot]
    require(len(set(active)) == len(active) and set(active) <= groups.keys(),
            "Duplicate or unbound active provider")
    matchers = _providers(body, groups, set(active))
    resolvers, addresses = _resolvers(policies), []
    for line in filters.splitlines():
        item = re.fullmatch(r"    - 'RULE-SET,([a-z0-9_-]+),(real-ip|fake-ip)'", line)
        require(item, "Malformed fake-IP filter " + line)
        addresses.append(item.groups())
    initial, resolved = _rules(main), _rules(tail)
    expected, late, dns, expected_filters = [], [], [], []
    for slot in instructions:
        target = slot["route"]
        require(target in ROUTE, "Unknown route " + target)
        if "ports" in slot:
            require(443 not in slot["ports"], "Port rule shadows hostname replay on port 443")
            expected.extend(("DST-PORT", str(port), target) for port in slot["ports"])
            continue
        name = slot["provider"]
        base = ("RULE-SET", name, target)
        if name not in matchers:
            expected.append((*base, "no-resolve"))
            if slot["lookup"]:
                late.append(base)
        else:
            expected.append(base)
            dns.append((name, DNS[target]))
            expected_filters.append((name, "real-ip" if slot["real"] else "fake-ip"))
    require(late, "Missing address fallback")
    _same(initial, expected, "First-pass route")
    _same(resolved, late + [("MATCH", "CTExcel热点")], "Address fallback")
    _same(resolvers, dns, "DNS policy")
    _same(addresses, expected_filters, "First-hit fake-IP")
    domain_routes = [(row[1], row[2]) for row in initial if row[0] == "RULE-SET" and row[1] in matchers]
    counts = dict(providers=len(groups), active_providers=len(active),
                  matchers=sum(len(g["payload"]) for g in groups.values()),
                  active_matchers=sum(len(groups[n]["payload"]) for n in active),
                  rules=len(initial) + len(resolved), dns_rules=len(resolvers), fake_rules=len(addresses) + 1)
    return (matchers, domain_routes, resolvers, addresses, resolved[-1][1]), counts


def _lookup(program, host):
    matchers, routes, resolvers, addresses, default = program
    labels = host.split(".")
    parents = {".".join(labels[i:]) for i in range(len(labels))}
    hits = {key for key, (exact, suffix, patterns) in matchers.items()
            if host in exact or not suffix.isdisjoint(parents) or any(p.search(host) for p in patterns)}
    owner, route = next((row for row in routes if row[0] in hits), (None, default))
    resolver, dns = next((row for row in resolvers if row[0] in hits), (None, "bootstrap"))
    addr_owner, mode = next((row for row in addresses if row[0] in hits), (None, "fake-ip"))
    require(owner == resolver and (dns == DNS[route] if owner else dns == "bootstrap"),
            f"{host} first DNS group {resolver} and route {owner} disagree")
    require(addr_owner == owner, f"{host} first address group {addr_owner} and route {owner} disagree")
    return owner, ROUTE[route], dns, mode


def _replay(program, cases, *, explicit=False):
    routes, dns, fake, missing, failures = Counter(), Counter(), Counter(), [], []
    for host, (want, resolver) in cases.items():
        require(HOST.fullmatch(host) and len(host) <= 253, "Invalid test host " + host)
        owner, route, server, address = _lookup(program, host)
        if not owner:
            missing.append(host)
        # With no domain hit this is the last MATCH if no resolved IP rule
        # applies. Report these hosts separately, even for observe samples.
        if ((explicit and not owner) or (route == "reject" if want == "observe" else want != route)
                or (resolver and resolver != ("roaming" if server == "bootstrap" else server))):
            failures.append(f"{host} expected {want}/{resolver}, got {route}/{server} via {owner or 'MATCH'}")
        routes[route] += 1
        dns[server] += 1
        fake[address] += 1
    require(not failures, "First-hit failures:\n" + "\n".join(failures))
    return dict(hosts=len(cases), routes=dict(routes), dns=dict(dns), fake=dict(fake),
                explicit=len(cases) - len(missing), fallback_count=len(missing), fallback=sorted(missing))


def _regional(data):
    decisions, boundaries = data["decisions"], data["boundaries"]
    rows = decisions + boundaries
    require(len(decisions) == 519 and len(boundaries) == 7 and
            len({(k, v) for k, v, _ in rows}) == len(rows) and
            all(k in ("exact", "suffix") and d in ("direct", "proxy") for k, _, d in rows),
            "Incomplete or duplicate regional cases")
    # The apex belongs to an exact rule when a suffix for the same name
    # exists. Every suffix is also checked with an independent child.
    targets = {v: (DIRECTIONS[d], None) for k, v, d in rows if k == "suffix"}
    targets.update({v: (DIRECTIONS[d], None) for k, v, d in rows if k == "exact"})
    targets.update({"regional-test." + v: (DIRECTIONS[d], None) for k, v, d in rows if k == "suffix"})
    require(len(targets) == 929, "Unexpected regional host count")
    return targets


def verify(template: str, groups: dict, instructions: list) -> dict:
    program, report = _parse(template, groups, instructions)
    # DNS does not know the application's destination port. A campus name must
    # therefore win before either port rule, even for DoT or conference clients.
    positions = {row["provider"]: i for i, row in enumerate(instructions) if "provider" in row}
    first_port = min(i for i, row in enumerate(instructions) if "ports" in row)
    for host in ("printer.lan", "login.example.edu.cn", "localhost", "campus-intranet"):
        owner, route, server, mode = _lookup(program, host)
        require(owner in ("local-net", "local-net-pattern") and positions[owner] < first_port
                and (route, server, mode) == ("campus", "campus_internal", "real-ip"),
                "Campus hostname shadowed by a port policy: " + host)
    data = json.loads((TESTS / "regional.json").read_bytes())
    report["regional"] = dict(_replay(program, _regional(data), explicit=True),
                              decisions=len(data["decisions"]), boundaries=len(data["boundaries"]))
    services = json.loads((TESTS / "services.json").read_bytes())
    sample = {host: (target, None) for key, target in DIRECTIONS.items() for host in services[key]}
    require(len(sample) == sum(len(services[k]) for k in DIRECTIONS) >= 682,
            "Incomplete or duplicated service cases")
    report["services"] = _replay(program, sample)
    rows = json.loads((TESTS / "cases.json").read_bytes())
    resolvers = {"campus": "campus_public", "internal": "campus_internal", "roaming": "roaming"}
    cases = {r["host"]: (r["route"], "blocked" if r["route"] == "reject" else resolvers[r["dns"]])
             for r in rows}
    require(len(cases) == len(rows) >= 137, "Incomplete or duplicated focused cases")
    report["cases"] = _replay(program, cases)
    require(len(CRITICAL) == 28 and CRITICAL <= cases.keys() | sample.keys(),
            "Missing critical public service fixture")
    report["critical"] = _replay(program, {host: ("roaming", "roaming") for host in sorted(CRITICAL)},
                                 explicit=True)
    return report
