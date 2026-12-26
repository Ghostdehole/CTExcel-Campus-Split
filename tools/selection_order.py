"""Resolve opt-in choices against the actual first-hit program, not display order."""
from collections import defaultdict
from itertools import combinations

from .precedence import covered_options
from .precedence_ip import address_witnesses, covered_ip_options
from .reachability import _Earlier
from .release_rules import require


def _signature(row, groups):
    # Compare the complete typed multiset. A domain-only label is not an
    # alias for a platform that also controls IPv4 or IPv6.
    return tuple(sorted((groups[p]["behavior"], v) for p in row["parts"] for v in groups[p]["payload"]))


def _add_aliases(selection, equivalents):
    # Two equivalent labels may both be selected without writing the parent
    # ID. Check every pair, including aliases declared by the publisher.
    pairs = selection["aliases"]
    known = {frozenset(pair) for pair in pairs}
    related = defaultdict(set)
    for first, second in pairs:
        related[first].add(second)
    for key, parent in equivalents.items():
        related[parent].add(key)
    for parent in sorted(set(equivalents.values())):
        for first, second in combinations([parent, *sorted(related[parent])], 2):
            if frozenset((first, second)) not in known:
                pairs.append([first, second])
                known.add(frozenset((first, second)))


def _prove_moves(groups, selection, moved):
    """Replay one opt-in at a time, with all earlier protections intact."""
    domains, ips = defaultdict(list), []
    for row in selection["options"]:
        if row["id"] in moved:
            if row["id"].startswith("geoip-"):
                ips.append(row)
            else:
                domains[row["anchor"]].append(row)
    index = _Earlier()
    witnesses = address_witnesses(groups, selection["plan"], ips)
    for i, slot in enumerate(selection["plan"]):
        name = slot.get("provider")
        if not name:
            continue
        for row in domains.get(name, ()):
            witnesses[row["id"]] = next((result[0] for p in row["parts"] for item in groups[p]["payload"]
                if (result := index.probe(groups[p]["behavior"], item))[0]), None)
        if groups[name]["behavior"] != "ipcidr":
            index.add(i, groups[name]["behavior"], groups[name]["payload"])
    for row in selection["options"]:
        if row["id"] in moved:
            witness = witnesses.get(row["id"])
            require(witness, "No first-match sample for adjusted option " + row["id"])
            row["witness"] = witness


def align_options(groups, selection):
    """Move only proven no-op options. Never change an unselected profile.

    Insert just before the LAST covering platform, keeping earlier specific
    services and campus protections. Do not move a general category ahead
    of a non-editable policy, nor attach a subset to an entire platform.
    """
    plan, options = selection["plan"], selection["options"]
    positions = {r["provider"]: i for i, r in enumerate(plan) if "provider" in r}
    boundary = positions["pfsteamdownloadcn"]
    platforms = {p: r for r in options if not r["anchor"] and r["id"].startswith("Pf") for p in r["parts"]}
    declared = {key: parent for parent, key in selection["aliases"]}
    before = covered_options(groups, selection) | covered_ip_options(groups, selection)
    moved, equivalents = {}, {}
    for row in options:
        key = row["id"]
        if key not in before:
            continue
        owner = before[key][-1]
        platform = platforms.get(owner)
        if not platform or positions[owner] <= boundary:
            continue
        size = sum(len(groups[p]["payload"]) for p in row["parts"])
        same = (size == sum(len(groups[p]["payload"]) for p in platform["parts"])
                and _signature(row, groups) == _signature(platform, groups))
        if not key.startswith(("geosite-", "geoip-")):
            # Respect upstream extension precedence unless its declared
            # alias matches the whole platform, e.g. Apple Update.
            if not same or declared.get(key) != platform["id"]:
                continue
        pos = positions[owner]
        is_ip = groups[owner]["behavior"] == "ipcidr"
        # Preserve v4/v6 and domain/regex siblings, without crossing an
        # unrelated provider, a protocol check or a different address pass.
        while pos > boundary + 1:
            sibling = plan[pos - 1].get("provider")
            if (platforms.get(sibling) is not platform
                    or (groups[sibling]["behavior"] == "ipcidr") != is_ip):
                break
            pos -= 1
        anchor = plan[pos]["provider"]
        require(boundary < pos < positions[row["anchor"]], "Unsafe priority adjustment " + key)
        moved[key] = [row["anchor"], anchor]
        row["anchor"] = anchor
        if same:
            equivalents[key] = platform["id"]
    _add_aliases(selection, equivalents)
    after = covered_options(groups, selection) | covered_ip_options(groups, selection)
    require(after.keys() == before.keys() - moved.keys(), "Selection priority did not improve")
    _prove_moves(groups, selection, moved)
    for row in options:
        key = row["id"]
        if key in after:
            row["covered_by"] = list(dict.fromkeys(platforms[p]["id"] if p in platforms else p
                                                    for p in after[key]))
    return {"before": len(before), "moved": moved, "equivalent": equivalents, "covered": after}
