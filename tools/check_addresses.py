"""Replay literal destinations against the emitted Mihomo rules, without DNS or sockets.

Also cover the IP fallback for an unmatched name on port 443. The address is
supplied by the fixture only when a resolving rule is reached. This operates on
the public template, before any machine-specific exclusions or TUN interception.
"""
from collections import Counter
import ipaddress
import re

from .release_rules import require


INTERNAL, CAMPUS, ROAMING = "校园网内网", "校园网", "CTExcel热点"


def _networks(body, groups, active):
    """Index only active CIDRs. An opt-in provider has no first-hit position."""
    index = {}
    headers = list(re.finditer(r"^  ([a-z0-9_-]+):\n", body, re.MULTILINE))
    used = [m[1] for m in headers if m[1] in active]
    require(len(used) == len(active) and set(used) == active and active <= groups.keys(),
            "Missing or duplicate active rule provider")
    for i, match in enumerate(headers):
        name = match[1]
        if name not in active:
            continue
        group = groups[name]
        if group["behavior"] != "ipcidr":
            continue
        end = headers[i+1].start() if i+1 < len(headers) else len(body)
        lines = body[match.end():end].splitlines()
        require(lines[:3] == ["    type: inline", "    behavior: ipcidr", "    payload:"]
                and lines[3:] == ["      - '" + s + "'" for s in group["payload"]]
                and group["payload"], "Changed or empty address provider: " + name)
        families = index[name] = {4: {}, 6: {}}
        for text in group["payload"]:
            network = ipaddress.ip_network(text)
            require(network.prefixlen and (name == "campus-private-ip"
                    or name.endswith("-v" + str(network.version))), "Wrong family or catch-all: " + name)
            shift = network.max_prefixlen - network.prefixlen
            buckets = families[network.version]
            buckets.setdefault(shift, set()).add(int(network.network_address) >> shift)
    return index


def _rules(section, index, instructions):
    """Check both address passes against the plan, then replay the actual emitted order."""
    actual = []
    for line in section.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        require(line.startswith("  - "), "Unexpected Mihomo rule syntax")
        actual.append(tuple(line[4:].split(",")))

    early, tail, ports = [], [], []
    for slot in instructions:
        route = slot["route"]
        if "ports" in slot:
            for port in slot["ports"]:
                ports.append(port)
                early.append(("DST-PORT", str(port), route))
            continue
        name = slot["provider"]
        row = ("RULE-SET", name, route)
        if name in index:
            early.append(row + ("no-resolve",))
            if slot["lookup"]:
                tail.append(row)
        else:
            early.append(row)
    require(len(ports) == len(set(ports)) and {853, 3478, 5349, 19302} <= set(ports),
            "Missing or duplicate transport port")
    used = [row[1] for row in early if row[0] == "RULE-SET" and row[1] in index]
    require(len(used) == len(index) and set(used) == set(index), "Duplicate or unused IP provider")
    expected = early + tail + [("MATCH", ROAMING)]
    require(len(actual) == len(expected), "Missing or extra route in rendered template")
    for pos, (got, want) in enumerate(zip(actual, expected), 1):
        require(got == want, f"Rendered rule {pos}: expected {want}, got {got}")
    # A raw destination or unmatched name cannot hit a domain provider.
    return [r for r in actual if r[0] != "RULE-SET" or r[1] in index], ports


def _first(rules, index, address, port, available):
    number = int(address)
    for rule in rules:
        if rule[0] == "MATCH":
            return "MATCH", rule[1]
        if rule[0] == "DST-PORT":
            if rule[1] == str(port):
                return "DST-PORT", rule[2]
            continue
        if not available and len(rule) == 4:  # no-resolve
            continue
        available = True
        prefixes = index[rule[1]][address.version]
        if any(number >> shift in starts for shift, starts in prefixes.items()):
            return rule[1], rule[2]
    raise ValueError("Missing destination fallback")


def check_addresses(template: str, groups: dict, instructions: list) -> dict:
    """Reject a changed first hit even when the new rule uses the same uplink."""
    require(template.count("\nrules:\n") == template.count("\nrule-providers:\n") == 1,
            "Expected one rules section and one provider section")
    section, marker, body = template.split("\nrules:\n")[1].partition("\nrule-providers:\n")
    require(marker, "Rule providers must follow rules")
    active = {row["provider"] for row in instructions if "provider" in row}
    index = _networks(body, groups, active)
    rules, ports = _rules(section, index, instructions)
    totals, hits = Counter(), Counter()

    def probe(host, port, owner, route, *, raw=True):
        addr = ipaddress.ip_address(host)
        actual = _first(rules, index, addr, port, raw)
        mode = "raw" if raw else "resolved"
        require(actual == (owner, route),
                f"{mode} [{addr}]:{port} expected {owner}/{route}, got {actual[0]}/{actual[1]}")
        totals[mode] += 1
        totals[f"ipv{addr.version}"] += 1
        hits[owner] += 1

    # Literal checks from routing-rules' public replay, network and WeChat
    # policies. Include both ends of shared space and both IP families.
    priority = {
        "campus-private-ip": (INTERNAL, (
            "10.23.45.67", "172.16.0.1", "172.31.255.254", "192.168.42.1",
            "100.64.0.0", "100.127.255.255", "127.0.0.1", "169.254.1.2",
            "::1", "fc00::1", "fdff::1", "fe80::1")),
        "pfwechat-v4": (CAMPUS, ("119.28.28.98", "119.29.29.98", "119.29.29.99")),
        "pfeducationbistu-v4": (CAMPUS, ("211.82.96.101",)),
        "education-direct-v4": (CAMPUS, ("166.111.1.1",)),
        "education-direct-v6": (CAMPUS, ("2402:f000::1",)),
        "dns-cn-v4": (CAMPUS, ("223.5.5.5", "119.29.29.29", "114.114.114.114")),
        "dns-cn-v6": (CAMPUS, ("2400:3200::1", "2402:4e00::")),
        "dns-roaming-v4": (ROAMING, ("8.8.8.8", "1.1.1.1")),
        "dns-roaming-v6": (ROAMING, ("2001:4860:4860::8888", "2606:4700:4700::1111")),
    }
    for name, (route, hosts) in priority.items():
        for host in hosts:
            for port in (443, 853, 3478, 5349):
                probe(host, port, name, route)
            if not name.startswith("dns-"):
                probe(host, 443, name, route, raw=False)

    # A service on an unknown address must hit the port rule before
    # geography. Adjacent addresses catch over-broad DNS/WeChat exceptions.
    for host in ("100.63.255.255", "100.128.0.0", "119.28.28.99",
                 "223.5.5.6", "2400:3200::2", "8.8.4.123", "2001:4860:4860::8889"):
        for port in ports:
            probe(host, port, "DST-PORT", ROAMING)

    # Telegram and geographic routes may share an outbound. Check the
    # winning provider as well as the result, in both address passes.
    for name, route, host in (
        ("pftelegram-v4", ROAMING, "149.154.167.51"),
        ("pftelegram-v6", ROAMING, "2001:b28:f23d::1"),
        ("cn-ip-v4", CAMPUS, "223.5.5.6"),
        ("cn-ip-v6", CAMPUS, "2400:3200::2"),
        ("non-mainland-v4", ROAMING, "1.1.1.12"),
        ("non-mainland-v6", ROAMING, "2606:4700::1"),
        ("MATCH", ROAMING, "198.51.100.1"),
        ("MATCH", ROAMING, "2001:db8::1"),
    ):
        probe(host, 443, name, route)
        probe(host, 443, name, route, raw=False)
        probe(host, 853, "DST-PORT", ROAMING)
        probe(host, 19302, "DST-PORT", ROAMING)

    # Regional allocations change between releases. Use a point inside
    # each release's largest range, without pinning the allocation itself.
    for area in ("hong-kong", "macao", "taiwan"):
        for family in (4, 6):
            name = f"{area}-v{family}"
            require(name in index, "Missing regional IP provider: " + name)
            block = max(map(ipaddress.ip_network, groups[name]["payload"]),
                        key=lambda net: net.num_addresses)
            host = block[block.num_addresses // 2]
            probe(host, 443, name, ROAMING)
            probe(host, 443, name, ROAMING, raw=False)
    return {"tested": sum(hits.values()), **totals, "providers": len(index),
            "ports": sorted(ports), "first_hits": dict(sorted(hits.items()))}
