"""Project the published first-hit policy onto campus and roaming interfaces.

Providers and resolver rules are emitted from the *same* ordered records.
Keep IP tests that must not initiate a lookup distinct from address fallback.
"""
import collections
import ipaddress
import json
from pathlib import Path
import re

from .mihomo_regex import mihomo_regex
from .release_rules import require

ROOT = Path(__file__).resolve().parents[1]
ROUTES = {"direct": "校园网", "default": "CTExcel热点", "hy2": "CTExcel热点", "reject": "REJECT"}
DNS = {"校园网": "campus_public", "CTExcel热点": "roaming", "REJECT": "blocked", "校园网内网": "campus_internal"}
DNS_OVERRIDES = {"dns-public-cn": "direct", "dns-public-world": "default", "dot-doq": "default"}
DNS_NAMES = {"dns-public-cn": "dns-cn", "dns-public-world": "dns-roaming"}
HOST = re.compile(r"[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63})*")


def values(item):
    return item if isinstance(item, list) else [item]


def standalone(key, action):
    return {"id": key, "outbound": action, "part": "names", "file": "sing-box/" + key + ".srs"}


def desktop_plan(order):
    """Keep the two public uplinks. No router nodes, selectors or account details."""
    plan = [dict(row) for row in order]
    for row in plan:
        if row["id"] in DNS_OVERRIDES:
            row["outbound"] = DNS_OVERRIDES[row["id"]]

    def index(name):
        hits = [i for i, r in enumerate(plan) if r["id"] == name and r["part"] == "names"]
        require(len(hits) == 1, "Missing or ambiguous anchor: " + name)
        return hits[0]

    ids = {r["id"] for r in plan}
    require(not ids.intersection({"PfTaboola", "ads-cn-extra", "reviewed-cn"}),
            "An optional group has become active. Review its placement.")
    # Match the reviewed desktop exceptions, before international parent brands.
    specific = plan.pop(index("reviewed-world-specific"))
    anchor = index("PfSteamCommunity") + 1
    plan[anchor:anchor] = [specific, standalone("reviewed-cn", "direct")]
    slot = index("PfAdsSafe")
    plan[slot:slot] = [standalone("PfTaboola", "reject"), standalone("ads-cn-extra", "reject")]
    # Campus-only names must not leak onto the hotspot when a client
    # addresses a local service by name on a port also used by DoT or STUN.
    private = plan.pop(index("local-net"))
    plan.insert(next(i for i, row in enumerate(plan) if row["part"] == "transport"), private)
    require(index("PfWechat") < index("PfEducationBistu") < index("ads-cn-extra")
            < index("PfAdsSafe") < index("PfSteamDownloadCn") < index("PfSteamDownloadWorld")
            < index("PfSteamCommunity") < index("reviewed-cn") < index("reviewed-cn-specific")
            < index("reviewed-world") < index("reviewed-world-late") < index("PfDomainsCn"),
            "Unexpected critical priority change")
    return plan


def dns_supplement():
    catalog = json.loads((ROOT / "policy/resolvers.json").read_bytes())["resolverCatalog"]
    entries = {key: {"domain": [], "domain_suffix": [], "ip_cidr": []} for key in DNS_NAMES}
    for row in catalog:
        k = {"cn": "dns-public-cn", "foreign": "dns-public-world"}[row["side"]]
        target = entries[k]
        target["domain"].extend(row["domains"])
        target["domain_suffix"].extend(row["suffixes"])
        target["ip_cidr"].extend(str(ipaddress.ip_network(x)) for x in row["ips"])
    return entries


def convert_name(kind, value):
    if kind == "domain_regex":
        require(isinstance(value, str) and value.isascii() and value.isprintable() and len(value) <= 1024,
                "Unsafe regular expression")
        result = mihomo_regex(value)
        require(result and "," not in result and "'" not in result, "Unrepresentable regex: " + value)
        return "classical", "DOMAIN-REGEX," + result
    require(kind in ("domain", "domain_suffix") and isinstance(value, str)
            and len(value) <= 253 and HOST.fullmatch(value), "Invalid domain or unsupported matcher")
    return "domain", ("+." if kind == "domain_suffix" else "") + value


def project(order, decoded, *, plan=None):
    # No rule is silently dropped for a new field or a changed network constraint.
    groups, instructions, audit = {}, [], []
    seen = {"domain": set(), "classical": set(), "ipcidr": set()}
    supplement = dns_supplement()
    campus_policy = json.loads((ROOT / "policy/campus.json").read_bytes())
    campus = campus_policy["internal"]
    fallback = False

    def add(name, behavior, entries, route, *, lookup=False, real=False):
        require(re.fullmatch("[a-z0-9_-]+", name) and name not in groups, "Duplicate provider: " + name)
        # Remove duplicate atoms inside a provider. Independent services must
        # retain their complete payload even when another service ranks higher.
        unique = set(entries)
        if not unique:
            return
        seen[behavior].update(unique)
        groups[name] = {"behavior": behavior, "payload": sorted(unique)}
        instructions.append({"provider": name, "route": route, "lookup": lookup, "real": real})

    def names(name, rules, route, real):
        split = collections.defaultdict(list)
        for rule in rules:
            require(isinstance(rule, dict) and len(rule) == 1, "Unexpected logical name rule in " + name)
            kind, raw = next(iter(rule.items()))
            for value in values(raw):
                behavior, entry = convert_name(kind, value)
                split[behavior].append(entry)
        for behavior, vals in split.items():
            add(name + ("-pattern" if behavior == "classical" else ""), behavior, vals, route, real=real)

    def networks(name, rules, route, early):
        addresses = set()
        for rule in rules:
            require(set(rule) == {"ip_cidr"}, "Unexpected IP conditions for " + name)
            for cidr in values(rule["ip_cidr"]):
                network = ipaddress.ip_network(cidr)
                require(network.prefixlen > 0, "Unexpected catch-all network")
                addresses.add(network)
        if name == "local-net":
            add("campus-private-ip", "ipcidr", map(str, addresses), "校园网内网", lookup=True)
            return
        for version in (4, 6):
            merged = ipaddress.collapse_addresses(a for a in addresses if a.version == version)
            add(name + "-v" + str(version), "ipcidr", map(str, merged), route, lookup=not early)

    for row in (desktop_plan(order) if plan is None else plan):
        key, part, route = row["id"], row["part"], ROUTES[row["outbound"]]
        name = DNS_NAMES.get(key, key.lower())
        rules = list(decoded[row["file"]]) if "file" in row else []
        before, count = len(instructions), sum(len(s) for s in seen.values())
        if key in supplement:
            rules.extend({field: data} for field, data in supplement[key].items()
                         if (field == "ip_cidr") == (part == "ranges"))
        if part == "names":
            require(not fallback, "A domain is below the IP fallback")
            if key == "local-net":
                rules.extend({k: v} for k, v in campus.items())
                route = "校园网内网"
            if key == "microsoft-download-cn":
                # Windows Update payloads must precede the Microsoft account/store
                # brand. Keep them on the campus uplink without changing login.
                downloads = campus_policy["windows_downloads"]
                require(route == "校园网" and downloads["source"].startswith("https://learn.microsoft.com/"),
                        "Review Windows download policy")
                rules.extend({kind: downloads[kind]} for kind in ("domain", "domain_suffix"))
            names(name, rules, route, key in ("local-net", "PfGithub", "PfGithubCopilot")
                  or route == "REJECT")
        elif part == "ranges":
            if key == "PfDomesticRegion":
                fallback = True
            # Repeat all service ranges in the resolving tail. An earlier
            # no-resolve match may have been skipped while DstIP was absent.
            networks(name, rules, route, key in DNS_NAMES)
        elif part == "transport":
            require(len(rules) == 1 and set(rules[0]) == {"network", "port"}
                    and set(values(rules[0]["network"])) == {"tcp", "udp"},
                    "Transport no longer applies to both TCP and UDP")
            ports = sorted(set(values(rules[0]["port"])))
            require(route == "CTExcel热点" and key in ("dot-doq", "stun-turn-ports")
                    and ports and all(type(port) is int and 0 < port < 65536 for port in ports),
                    "Unreviewed transport rule")
            require(ports == [853] if key == "dot-doq" else {3478, 5349, 19302} <= set(ports),
                    "Transport anchors missing")
            instructions.append({"ports": ports, "route": route})
        else:
            require(part == "protocol" and key == "stun-protocol" and route == "CTExcel热点",
                    "Unsupported transport action")
        emitted = instructions[before:]
        audit.append({"id": key, "part": part, "source": row.get("file"), "route": route,
                      "emitted": [s.get("provider", s.get("ports")) for s in emitted],
                      "matchers": sum(len(groups[s["provider"]]["payload"]) for s in emitted if "provider" in s),
                      "distinct_added": sum(len(s) for s in seen.values()) - count})
    require(fallback and {"dns-cn-v4", "dns-cn-v6", "dns-roaming-v4", "dns-roaming-v6",
                          "pfwechat", "pfadssafe", "ads-cn-extra", "local-net",
                          "pfgithub", "cn-ip-v4", "cn-ip-v6"} <= groups.keys(), "Incomplete projection")
    return groups, instructions, audit
