"""Prove GeoIP option coverage in both passes of the existing Mihomo plan."""
from bisect import bisect_right
from heapq import heappop, heappush
from ipaddress import IPv4Address, IPv6Address, ip_network


def _interval(value):
    network = ip_network(value)
    start = int(network.network_address)
    return network.version, start, start + network.num_addresses


def _first_hits(ranges):
    """Index disjoint half-open spans by the first matching plan position."""
    events = {}
    for start, end, position in ranges:
        events.setdefault(start, []).append((position, end))
        events.setdefault(end, [])
    pending, starts, owners = [], [], []
    for point in sorted(events):
        for entry in events[point]:
            heappush(pending, entry)
        while pending and pending[0][1] <= point:
            heappop(pending)
        owner = pending[0][0] if pending else None
        if not owners or owner != owners[-1]:
            starts.append(point)
            owners.append(owner)
    return starts, owners


def _covered(index, start, end, anchor, hits):
    starts, owners = index
    i = bisect_right(starts, start) - 1
    if i < 0:
        return False
    while i < len(starts) and starts[i] < end:
        # The first owner at or after the insertion point cannot hide an option.
        if owners[i] is None or owners[i] >= anchor:
            return False
        hits.add(owners[i])
        i += 1
    return True


def address_witnesses(groups, plan, candidates):
    """Find a first matching address for each promoted IP option, without DNS."""
    if not candidates:
        return {}
    positions = {r["provider"]: i for i, r in enumerate(plan) if "provider" in r}
    ranges = {4: [], 6: []}
    for name, position in positions.items():
        if groups[name]["behavior"] == "ipcidr":
            for cidr in groups[name]["payload"]:
                version, start, end = _interval(cidr)
                ranges[version].append((start, end, position))
    indexes = {k: _first_hits(v) for k, v in ranges.items()}

    def first_free(row):
        anchor = positions[row["anchor"]]
        for part in row["parts"]:
            for cidr in groups[part]["payload"]:
                ver, start, end = _interval(cidr)
                points, owners = indexes[ver]
                i = bisect_right(points, start) - 1
                while start < end:
                    if i < 0 or owners[i] is None or owners[i] >= anchor:
                        return str((IPv4Address if ver == 4 else IPv6Address)(start))
                    i += 1
                    if i == len(points):
                        break
                    start = points[i]
        return None

    return {row["id"]: first_free(row) for row in candidates}


def covered_ip_options(groups, selection) -> dict[str, list[str]]:
    """Return only options fully hidden by earlier address rules in both passes.

    Every address provider can match a literal IP. Only lookup slots reappear
    after domain processing. Domain and port matches cannot prove IP coverage.
    Earlier optional selections are never assumed to be enabled.
    """
    plan = selection["plan"]
    positions = {}
    for i, slot in enumerate(plan):
        if "provider" in slot:
            positions.setdefault(slot["provider"], i)
    candidates = [o for o in selection["options"] if o["id"].startswith("geoip-")
                  and o.get("anchor") and o["anchor"] in positions and o.get("parts")]
    if not candidates:
        return {}
    ip = set(selection.get("ip", groups))

    def is_address(name):
        group = groups.get(name, {})
        return name in ip and group.get("behavior") == "ipcidr" and bool(group.get("payload"))

    # A first hit before an anchor is unchanged by later rules. Share the
    # indexes among all anchors, stopping before the last possible insertion.
    ranges = {(version, late): [] for version in (4, 6) for late in (False, True)}
    limit = max(positions[o["anchor"]] for o in candidates)
    for i, slot in enumerate(plan[:limit]):
        name = slot.get("provider")
        if not is_address(name):
            continue
        for value in groups[name]["payload"]:
            version, start, end = _interval(value)
            ranges[version, False].append((start, end, i))
            if slot.get("lookup") is True:
                ranges[version, True].append((start, end, i))
    indexes = {key: _first_hits(rows) for key, rows in ranges.items()}

    def covered_part(name, anchor, hits):
        if not is_address(name):
            return False
        for value in groups[name]["payload"]:
            version, start, end = _interval(value)
            for late in (False, True):
                if not _covered(indexes[version, late], start, end, anchor, hits):
                    return False
        return True

    result = {}
    for option in candidates:
        anchor = positions[option["anchor"]]
        hits = set()
        if all(covered_part(name, anchor, hits) for name in option["parts"]):
            result[option["id"]] = list(dict.fromkeys(plan[i]["provider"] for i in sorted(hits)))
    return result
