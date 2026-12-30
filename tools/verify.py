"""Offline first-hit checks against the emitted inline Mihomo template.

Parse only the generator's line grammar. Never load a personal YAML, resolve a
host or infer the outcome of an address lookup from a test hostname.
"""
from collections import Counter
from datetime import date
import ipaddress
from itertools import zip_longest
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

from . import storage
from .fetch_release import _json
from .release_rules import digest, require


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
PUBLIC_HOST = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                         r"(?=[a-z0-9-]*[a-z])[a-z0-9][a-z0-9-]{0,61}[a-z0-9]")
SUFFIX_SOURCE = re.compile(r"https://github\.com/v2fly/domain-list-community/blob/[0-9a-f]{40}/data/[^/?#\s]+#L[1-9][0-9]*")

# Reviewed subset of routing-rules policies/app-endpoints.json (2026-12-29).
# Pin only the original identities. Additions are checked against their public
# evidence and the rendered template without resizing or rebuilding this pin.
REVIEWED_APPS = frozenset("""
    api.aadrm.de clientconfig.microsoftonline-p.net cn-hongkong.dashscope.aliyuncs.com
    coding-intl.dashscope.aliyuncs.com copilot-reports.github.com cp4.cloudflare.com
    dashscope-intl.aliyuncs.com dashscope-us.aliyuncs.com gitforwindows.org
    login.minecrafteduservices.com login.windows-ppe.net ntfy.sh omniapi.hk.chinamobile.com
    open.tapapis.com origin-tracker.githubusercontent.com partnerservices.getmicrosoftkey.com
    prod-global-autodetect.acompli.net production-copilot-host-austriaeast.webpubsub.azure.com
    production-copilot-host-centralus-02.webpubsub.azure.com
    production-copilot-host-centralus.webpubsub.azure.com
    production-copilot-host-eastasia.webpubsub.azure.com
    production-copilot-host-westus3.webpubsub.azure.com
    production-copilot-host.webpubsub.azure.com protocol.verification.hk.chinamobile.com
    signalcaptchas.org token-plan.ap-southeast-1.maas.aliyuncs.com
    trial.ap-southeast-1.maas.aliyuncs.com trial.cn-hongkong.maas.aliyuncs.com
    www.cmi.chinamobile.com www.hk.chinamobile.com
""".split())
APP_BINDINGS_SHA256 = "333b59479a698e6abcb1723f11853e8fdd5e452291b41a98bb5c7bda231b981f"
STORAGE_WITNESSES = frozenset(f"productionresultssa{n}.blob.core.windows.net"
                              for n in (0, 19, 30, 49, 100, 199))
# Independent template witnesses for ni-web and ni-software-update in the
# reviewed RR precedence policy. These names never enter a generated provider.
NI_HOSTS = frozenset(("ni.com", "www.ni.com", "conduit-locator.ni.com", "conduit.ni.com",
                      "delta.ni.com", "download.ni.com", "ftp.ni.com"))
# Reviewed PfOverseasRegion literals (2026-12-29). Only the first set is
# required in public-services.json. These pins never supply template rules.
REGION_PUBLIC = frozenset("""
    7-zip.org account.t-mobile.com appregistry.api.altium.com auth.altium.com backpack.exchange
    bank.za.group bitsum.com dito.ph gomoney.global gpac.io idnow.io install.altium.com
    installation.altium.com live.altium.com localsend.org mobile.lebara.com moonlight-stream.org
    mox.com neverless.com one.nz postident.deutschepost.de prd-v3.altium.com saily.com sybogames.com
    vaultinstall.altium.com vaultinstallation.api.altium.com www.7-zip.org www.altium.com
    www.altium365.com www.awesun.com www.bluetoothgoodies.com www.ctm.net www.deutschepost.de
    www.dito.ph www.elebank.com www.gl-inet.com www.hangseng.com www.hibitsoft.ir www.identity.tm
    www.lebara.com www.metatrader5.com www.ocbc.com www.opendesign.com www.rarlab.com www.realvnc.com
    www.redteago.com www.t-mobile.com www.tronlink.org www.voidtools.com www.webid-solutions.de
    www.welab.bank www.win-rar.com
""".split())
# https://www.altium.com/documentation/knowledge-base/altium-designer/network-requirements-for-altium-designer-installation-and-update
ALTIUM_UPDATES = frozenset(("actionwait.altium.com", "appregistry.live.altium.com",
                            "vaultinstallation.live.altium.com"))
# RR policies/precedence.json entry-box-* and entry-moonlight-ios-test, plus
# policies/mainland-services.json lightink-* (2026-12-30). Replay only.
NETWORK_ENTRIES = frozenset((
    "account.box.com", "api.box.com", "upload.box.com", "dl.boxcloud.com", "public.boxcloud.com",
    *(f"dl{i}.boxcloud.com" for i in range(2, 21)), "cdn01.boxcdn.net", "ios.conntest.moonlight-stream.org",
))
LIGHT_INK = frozenset(("lightink.zhendong.ltd", "api.lightink.zhendong.ltd"))
BOX_SHORT_LINKS = frozenset(("app.box.com", "upload.app.box.com"))
# These baseline proxy cases may still depend on the address lookup. No
# inferred hotspot claim and no waiver for their parents or children.
REVIEWED_FALLBACK = frozenset("""
    app.ether.fi doc.juancloud.com www.adspower.com www.adspower.net www.cathaypacific.com
    www.daysmatter.com www.dolby.com www.ether.fi www.realtek.com
""".split())
# The reviewed public proxies below already have more specific CT owners.
# PfDomainsWorld carries separate literal copies for plans without those groups.
WORLD_OWNERS = {
    "www.speedtest.net": "pfspeedtest",
    "gethelp.amplitude.com": "pfamplitude",
    **dict.fromkeys(("api.day.app", "backpack.app", "chatboxai.app", "docs.picsew.app",
                     "download.chatboxai.app", "scriptable.app", "web.chatboxai.app"),
                    "pfgoogleregistrytld"),
}
# Independent suffix witnesses from the first candidate containing these GeoSites.
# https://github.com/Ghostdehole/routing-rules/actions/runs/52668167897
# Only the four mainland suffixes belong to the earlier reviewed-cn rule.
PLATFORM_REGIONS = {
    "pfroborock": (("roborock.cn", "roborock.com", "rockrobo.cn", "rockrobo.com"),
                   ("roborock.com.ru", "roborock.com.tw", "roborock.com.ua", "roborock.jp",
                    "roborock.sg", "roborock.tw", "rockrobo.net")),
    "pfsuno": ((), ("suno.ai", "suno.com")),
}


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


def _replay(program, cases, *, explicit=False, owners=None):
    routes, dns, fake, missing, failures = Counter(), Counter(), Counter(), [], []
    for host, (want, resolver) in cases.items():
        require(HOST.fullmatch(host) and len(host) <= 253, "Invalid test host " + host)
        owner, route, server, address = _lookup(program, host)
        if not owner:
            missing.append(host)
        if owners is not None and owner != owners[host]:
            failures.append(f"{host} expected first owner {owners[host]}, got {owner or 'MATCH'}")
        # With no domain hit this is the last MATCH if no resolved IP rule
        # applies. Report these hosts separately, even for observe samples.
        if ((explicit and not owner) or (route == "reject" if want == "observe" else want != route)
                or (resolver and resolver != ("roaming" if server == "bootstrap" else server))):
            failures.append(f"{host} expected {want}/{resolver}, got {route}/{server} via {owner or 'MATCH'}")
        # The last MATCH is conditional on a later address lookup. It does not
        # demonstrate that the application will actually use the hotspot.
        routes[route if owner else "fallback"] += 1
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


def _service_cases(source):
    """Read only regression data. Optional RR profiles never authorize a CT exception."""
    doc = _json(source)
    require(doc.keys() == {"schema", "scope", "cases"} and type(doc["schema"]) is int
            and doc["schema"] == 1 and doc["scope"] == "offline-service-regression-only"
            and isinstance(doc["cases"], list), "Invalid public service inventory")
    required = {"host", "expect", "evidence", "scope"}
    services = {}
    for row in doc["cases"]:
        require(isinstance(row, dict) and required <= row.keys() <= required | {"overlay", "strict_filter"}
                and all(isinstance(v, str) and v for v in row.values()), "Invalid public service fields")
        host, want, link, scope = (row[k] for k in ("host", "expect", "evidence", "scope"))
        require(PUBLIC_HOST.fullmatch(host) and want in DIRECTIONS, "Invalid public service: " + host)
        if host in BOX_SHORT_LINKS:
            # This describes an optional RR filter. It never enables an opt-in on campus.
            require(row.get("strict_filter") == "short-links" and "overlay" not in row and want == "proxy"
                    and scope == ("origin" if host == "app.box.com" else "endpoint"),
                    "Invalid optional Box witness: " + host)
        elif host in NETWORK_ENTRIES or host in LIGHT_INK:
            require(scope == "endpoint" and row.keys() == required, "Invalid network endpoint: " + host)
        else:
            require(row.get("overlay") in (None, "mesh-tailscale", "apple-metrics", "foreign-stun")
                    and row.get("strict_filter") in (None, "dynamic-hosts", "bypass-strict", "native-apple",
                                                    "native-xiaomi", "native-huawei", "native-tiktok-extended"),
                    "Unknown optional service profile: " + host)
        url = urlsplit(link)
        require(url.scheme == "https" and url.hostname and url.netloc == url.hostname
                and not any(c.isspace() for c in link), "Invalid public service evidence: " + host)
        if scope in ("endpoint", "origin"):
            require(not url.fragment and (scope == "endpoint" or link == f"https://{host}/"),
                    "Invalid public service origin: " + host)
        else:
            require(SUFFIX_SOURCE.fullmatch(link) and PUBLIC_HOST.fullmatch(scope)
                    and scope not in {"gov.cn", "edu.cn", "com.cn", "com.hk", "co.uk", "github.io", "firebaseapp.com"}
                    and (scope == host or host.endswith("." + scope)), "Invalid service scope: " + host)
        services[host] = want
    require(len(services) == len(doc["cases"]) and list(services) == sorted(services),
            "Duplicate or unsorted public services")
    baseline = _json((TESTS / "services.json").read_bytes())
    fixed = {host: key for key in DIRECTIONS for host in baseline[key]}
    require(len(fixed) == sum(len(baseline[k]) for k in DIRECTIONS) >= 685,
            "Incomplete or duplicated service cases")
    changed = sorted(host for host, want in fixed.items() if services.get(host) != want)
    require(not changed, "Missing or redirected baseline services: " + ", ".join(changed))
    return services, fixed


def _endpoint_hosts(text):
    """Only individual hosts are reviewed. Shared cloud suffixes can also serve private networks."""
    doc = _json(text)
    require(doc.keys() == {"schema", "scope", "reviewed", "services"} and type(doc["schema"]) is int
            and doc["schema"] == 1 and doc["scope"] == "route-and-dns-only"
            and isinstance(doc["reviewed"], str) and date.fromisoformat(doc["reviewed"]).isoformat() == doc["reviewed"]
            and isinstance(doc["services"], list) and doc["services"], "Invalid app endpoint inventory")
    required = {"key", "default", "source", "exact"}
    keys, exact = set(), {}
    for row in doc["services"]:
        require(isinstance(row, dict) and required <= row.keys() <= required | {"selector"}
                and isinstance(row["key"], str) and re.fullmatch(r"[a-z0-9][a-z0-9-]*", row["key"])
                and row["key"] not in keys and isinstance(row["source"], str)
                and re.fullmatch(r"https://[a-z0-9.-]+/\S*", row["source"])
                and all(isinstance(row[k], str) and re.fullmatch(r"Pf[A-Za-z0-9]+", row[k])
                        for k in ("default", "selector") if k in row), "Invalid app endpoint declaration")
        keys.add(row["key"])
        require("selector" not in row or row["selector"].lower() != row["default"].lower(),
                "App selector repeats the default platform")
        require(isinstance(row["exact"], list) and row["exact"], "Missing app endpoint hosts")
        for host in row["exact"]:
            require(isinstance(host, str) and PUBLIC_HOST.fullmatch(host) and host not in exact,
                    "Invalid or duplicate app endpoint")
            exact[host] = row
    return exact


def app_bindings(service_source, declaration):
    """Bind the public cases and app declarations before either is used for replay."""
    public = _json(service_source)
    cases = public.get("cases")
    require(type(public.get("schema")) is int and public["schema"] == 1
            and public.get("scope") == "offline-service-regression-only" and isinstance(cases, list),
            "Invalid public service inventory")
    by_host = {}
    for case in cases:
        require(isinstance(case, dict) and isinstance(case.get("host"), str) and case["host"] not in by_host,
                "Invalid or duplicated public service witness")
        by_host[case["host"]] = case
    exact = _endpoint_hosts(declaration) if declaration is not None else {}
    # The previous 685-host release has ntfy.sh as an origin only. A modern
    # release cannot drop both copies of a binding and masquerade as that one.
    markers = REVIEWED_APPS.intersection(by_host)
    if by_host.get("ntfy.sh", {}).get("scope") == "origin":
        markers = markers - {"ntfy.sh"}
    if (markers or REVIEWED_APPS.intersection(exact) or STORAGE_WITNESSES.intersection(by_host)
            or {"chatbox.run", "download-cdn.chatbox.run", "www.gzcbn.com"}.intersection(by_host)):
        require(declaration is not None, "Missing app endpoint declaration for published service witnesses")
        missing = REVIEWED_APPS - exact.keys()
        require(not missing, "Missing reviewed app endpoints: " + ", ".join(sorted(missing)))
        # Sorted by hostname, TAB between fields, LF between records, no final LF.
        rows = ["\t".join((host, exact[host]["key"], exact[host]["default"], exact[host].get("selector", "")))
                for host in sorted(REVIEWED_APPS)]
        require(digest("\n".join(rows).encode()) == APP_BINDINGS_SHA256, "Reviewed app selector identity changed")
    for host, row in exact.items():
        case = by_host.get(host, {})
        require(case.get("scope") == "endpoint" and case.get("expect") == "proxy"
                and case.get("evidence") == row["source"], "Missing or inconsistent public app witness: " + host)
    return exact


def _exact_hotspots(program, exact):
    """Only witness explicit overseas routing. No upstream selector can edit CT policy."""
    matchers, routes = program[:2]
    actions = dict(routes)
    addresses = dict(program[3])
    owners = {}
    for host, row in sorted(exact.items()):
        # project.project maps Pf identifiers to lowercase domain providers.
        # Both must keep the literal even when one is shadowed by the other.
        for field in ("default", "selector"):
            if field in row:
                name = row[field].lower()
                require(name in matchers and host in matchers[name][0] and actions.get(name) == "CTExcel热点",
                        f"{host} missing exact hotspot entry in {row[field]}")
        owner = owners[host] = row.get("selector", row["default"]).lower()
        # A wrong plan can render a perfectly consistent header. Check the
        # declared first owner independently, without constraining other cases.
        expected = "real-ip" if owner in ("pfgithub", "pfgithubcopilot") else "fake-ip"
        require(addresses.get(owner) == expected,
                f"{host} expected {expected} for {owner}, got {addresses.get(owner)}")
    cases = dict.fromkeys(owners, ("roaming", "roaming"))
    return dict(_replay(program, cases, explicit=True, owners=owners), exact=len(cases))


def _app_endpoints(program, text, exact):
    return dict(_exact_hotspots(program, exact), sha256=digest(text.encode()))


def _ni_hotspots(program):
    """Limit the regional hotspot rule to the reviewed NI names, independent of other providers."""
    region = {"default": "PfOverseasRegion"}
    report = _exact_hotspots(program, dict.fromkeys(NI_HOSTS, region))
    exact, suffix, _ = program[0]["pfoverseasregion"]

    def ni_name(host):
        return host == "ni.com" or host.endswith(".ni.com")

    names = {h for h in exact if ni_name(h)}
    require(names == NI_HOSTS, "Unexpected NI host in PfOverseasRegion: " + ", ".join(sorted(names - NI_HOSTS)))
    # A suffix can capture a parent of ni.com or a different subtree below it.
    broad = sorted(s for s in suffix if ni_name(s) or "ni.com".endswith("." + s))
    require(not broad, "Unexpected NI suffix in PfOverseasRegion: " + ", ".join(broad))
    return report


def _network_domestic(program, services):
    """Recognize the paired edition from either its public cases or its rendered providers."""
    matchers = program[0]
    abroad, local = "pfoverseasregion", "pfdomesticregion"
    required = NETWORK_ENTRIES | LIGHT_INK | BOX_SHORT_LINKS
    if (required | {"shadowlaunch.com", "stun.moonlight-stream.org"}).isdisjoint(services) and all(
            hosts.isdisjoint(terms) for name, hosts in ((abroad, NETWORK_ENTRIES), (local, LIGHT_INK))
            for terms in matchers.get(name, ())[:2]):
        return
    changed = sorted(h for h in required if services.get(h) != ("direct" if h in LIGHT_INK else "proxy"))
    require(not changed, "Missing or redirected network witnesses: " + ", ".join(changed))
    require(REVIEWED_APPS <= services.keys(), "Missing reviewed app inventory in network edition")
    require(local in matchers and dict(program[3]).get(local) == "fake-ip", "Expected fake-ip for " + local)
    exact, suffix, _ = matchers[local]
    missing = sorted(LIGHT_INK - exact)
    require(not missing, "Missing exact domestic entries: " + ", ".join(missing))
    children = tuple("." + h for h in LIGHT_INK)
    require(not any(h.endswith(children) for h in exact - LIGHT_INK)
            and not any(s.endswith(children) or any(h == s or h.endswith("." + s) for h in LIGHT_INK)
                        for s in suffix), "Unexpected Light Ink domestic coverage")
    cases = dict.fromkeys(LIGHT_INK, ("campus", "campus_public"))
    return dict(_replay(program, cases, explicit=True, owners=dict.fromkeys(cases, local)), exact=len(cases))


def _regional_hotspots(program, services, fallback, *, network=False):
    """Check the reviewed recovery independently of the template's final MATCH."""
    public = REGION_PUBLIC | NETWORK_ENTRIES if network else REGION_PUBLIC
    changed = sorted(h for h in public | REVIEWED_FALLBACK if services.get(h) != "proxy")
    require(not changed, "Missing or redirected regional witnesses: " + ", ".join(changed))
    approved = public | ALTIUM_UPDATES
    report = _exact_hotspots(program, dict.fromkeys(approved, {"default": "PfOverseasRegion"}))
    exact, suffix, _ = program[0]["pfoverseasregion"]
    # A literal can coexist with a broader suffix. Limit this boundary to the
    # regional provider, leaving unrelated owners of nearby services alone.
    adjacent = {"api.t-mobile.com", "assets.altium.com", "hk.altium.com", "altium365.com.cn",
                "auth.altium365.com.cn", "www.altium.com.cn", "foo.ether.fi"}
    protected = approved | REVIEWED_FALLBACK | {"ntfy.sh"}
    children = tuple("." + h for h in protected)
    unexpected = sorted(h for h in exact - approved if h in adjacent or h in REVIEWED_FALLBACK
                        or h.endswith(children))
    require(not unexpected, "Unexpected regional host in PfOverseasRegion: " + ", ".join(unexpected))
    broad = sorted(s for s in suffix if s.endswith(children)
                   or any(h == s or h.endswith("." + s) for h in protected | adjacent))
    require(not broad, "Unexpected regional suffix in PfOverseasRegion: " + ", ".join(broad))
    missing = sorted(h for h in fallback if services[h] != "observe" and h not in REVIEWED_FALLBACK)
    require(not missing, "Unreviewed public service address fallback: " + ", ".join(missing))
    return dict(report, public=len(public), additional=len(ALTIUM_UPDATES))


def _world_hotspots(program, services):
    """Require the backup literals without displacing any specialized first hit."""
    backup = "pfdomainsworld"
    matchers, routes, resolvers, addresses, _ = program
    changed = sorted(h for h in WORLD_OWNERS if services.get(h) != "proxy")
    require(not changed, "Missing or redirected world witnesses: " + ", ".join(changed))
    require(backup in matchers and dict(routes).get(backup) == "CTExcel热点"
            and dict(resolvers).get(backup) == "roaming", "Missing PfDomainsWorld hotspot route or DNS")
    exact, suffix, _ = matchers[backup]
    missing = sorted(WORLD_OWNERS.keys() - exact)
    require(not missing, "Missing exact PfDomainsWorld backup: " + ", ".join(missing))
    for host in WORLD_OWNERS:
        labels = host.split(".")
        require(suffix.isdisjoint(".".join(labels[i:]) for i in range(len(labels))),
                "Broad PfDomainsWorld backup for " + host)
    modes = dict(addresses)
    for name in sorted(set(WORLD_OWNERS.values()) | {backup}):
        require(modes.get(name) == "fake-ip", "Expected fake-ip for " + name)
    # Specialized groups can match by suffix. Check their actual route, DNS
    # and order independently of the presence of the lower-priority copy.
    cases = dict.fromkeys(WORLD_OWNERS, ("roaming", "roaming"))
    return dict(_replay(program, cases, explicit=True, owners=WORLD_OWNERS),
                backup_provider=backup, backup_exact=len(cases), owners=dict(Counter(WORLD_OWNERS.values())))


def _platform_regions(program, groups):
    """The two platforms and GeoSites arrived together. Detect the batch by content."""
    matchers, modes = program[0], dict(program[3])
    sites = {key: "geo-geosite-" + key[2:] + "-domain" for key in PLATFORM_REGIONS}
    reviewed = groups.get("reviewed-cn", {}).get("payload", ())
    if ((set(sites) | set(sites.values())).isdisjoint(groups)
            and not any(d in reviewed or "+." + d in reviewed for d in PLATFORM_REGIONS["pfroborock"][0])):
        return
    cases, owners = {}, {}
    for platform, (domestic, abroad) in PLATFORM_REGIONS.items():
        require(platform in matchers, "Missing active platform " + platform)
        for domain in domestic + abroad:
            owner = "reviewed-cn" if domain in domestic else platform
            # The complete service remains selectable behind the regional rule.
            for key in {platform, owner}:
                require(key in matchers and domain in matchers[key][1],
                        f"Missing active suffix {domain} in {key}")
            require(modes.get(owner) == "fake-ip", f"{domain} expected fake-ip for {owner}")
            for host in (domain, "regional-test." + domain):
                owners[host] = owner
                cases[host] = ("campus", "campus_public") if domain in domestic else ("roaming", "roaming")
        site = sites[platform]
        require(site not in matchers and groups.get(site) == groups[platform],
                "Missing or changed optional GeoSite " + site)
    return dict(_replay(program, cases, explicit=True, owners=owners), owners=dict(Counter(owners.values())))


def _storage_hits(program, groups, services):
    """Check all reviewed accounts on the rendered default plan, not just public samples."""
    samples = STORAGE_WITNESSES.intersection(services)
    current = bool(samples) or REVIEWED_APPS <= services.keys()
    if "pfgithub" not in groups:
        require(not current, "Missing GitHub storage provider")
        return
    # Reuse the same pinned literal inventories as the optional GeoSite projection.
    # These are independent of the plan, which can still shadow a subset of names.
    _, accounts, fingerprint = storage._split(groups, "pfgithub")
    require(fingerprint in (storage._LEGACY, storage._EXPANDED), "Review GitHub storage accounts")
    if current:
        require(fingerprint == storage._EXPANDED and samples == STORAGE_WITNESSES
                and all(services[host] == "proxy" for host in samples),
                "GitHub storage inventory differs from the public witnesses")
    for host in accounts:
        actual = _lookup(program, host)
        require(actual == ("pfgithub", "roaming", "roaming", "real-ip"),
                f"{host} requires pfgithub, roaming route and DNS, real-ip. Got {actual}")


def _service_targets(services, rows):
    """Derive expected DNS from local policy independently of the emitted route."""
    policy = _json((TESTS.parent / "policy/campus.json").read_bytes())["internal"]
    internal = {r["host"] for r in rows if r["route"] == "campus" and r.get("dns") == "internal"}
    internal.update(policy["domain"])
    internal.update(policy["domain_suffix"])
    suffixes = tuple("." + s for s in policy["domain_suffix"])
    patterns = [re.compile(p, re.ASCII) for p in policy["domain_regex"]]
    defaults = {"direct": "campus_public", "proxy": "roaming", "observe": None}
    sample = {}
    for host, want in services.items():
        resolver = defaults[want]
        if want == "direct" and (host in internal or host.endswith(suffixes)
                                 or any(pattern.search(host) for pattern in patterns)):
            resolver = "campus_internal"
        sample[host] = DIRECTIONS[want], resolver
    return sample


def verify(template: str, groups: dict, instructions: list, service_source: str, app_endpoints=None) -> dict:
    services, fixed = _service_cases(service_source)
    exact = app_bindings(service_source, app_endpoints)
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
    platforms = _platform_regions(program, groups)
    if platforms:
        report["platform_regions"] = platforms
    rows = json.loads((TESTS / "cases.json").read_bytes())
    sample = _service_targets(services, rows)
    report["services"] = dict(_replay(program, sample), baseline=len(fixed),
                              added={h: want for h, want in services.items() if h not in fixed},
                              expected=dict(Counter(services.values())), sha256=digest(service_source.encode()))
    if app_endpoints is not None:
        report["app_endpoints"] = _app_endpoints(program, app_endpoints, exact)
    # Only three of the seven NI hosts occur in the older public baseline.
    # All seven require literal, first-hit routing before the IP lookup.
    report["ni"] = _ni_hotspots(program)
    domestic = _network_domestic(program, services)
    if domestic:
        report["network_domestic"] = domestic
    # app_bindings has already checked the complete modern declaration. The
    # older public release and small standalone fixtures lack those markers.
    if REVIEWED_APPS <= services.keys():
        report["regional_hotspots"] = _regional_hotspots(program, services, report["services"]["fallback"],
                                                        network=bool(domestic))
        report["world_hotspots"] = _world_hotspots(program, services)
    _storage_hits(program, groups, services)
    resolvers = {"campus": "campus_public", "internal": "campus_internal", "roaming": "roaming"}
    cases = {r["host"]: (r["route"], "blocked" if r["route"] == "reject" else resolvers[r["dns"]])
             for r in rows}
    require(len(cases) == len(rows) >= 137, "Incomplete or duplicated focused cases")
    report["cases"] = _replay(program, cases)
    witnesses = {h for h, v in cases.items() if v == ("roaming", "roaming")}
    witnesses.update(h for h, want in fixed.items() if want == "proxy")
    require(len(CRITICAL) == 28 and CRITICAL <= witnesses,
            "Missing critical public service fixture")
    report["critical"] = _replay(program, {host: ("roaming", "roaming") for host in sorted(CRITICAL)},
                                 explicit=True)
    return report
