"""Resolve opt-in choices against the actual first-hit program, not display order."""
from collections import defaultdict
from itertools import combinations

from .precedence import covered_options
from .precedence_ip import address_witnesses, covered_ip_options
from .reachability import _Earlier
from .release_rules import require
from .verify import _endpoint_hosts


# Same-service pairs in split-202612290344-793bd214f2b6-r16. Only these
# reviewed links can survive divergence caused by declared app endpoints.
_SERVICE_SITES = {
    "geosite-alibaba@!cn": "PfAlibabaIntl",
    "geosite-aliyun@!cn": "PfAliyunIntl",
    "geosite-apple": "PfApple",
    "geosite-apple-intelligence": "PfAppleIntelligence",
    "geosite-azure": "PfAzure",
    "geosite-chinamobile@!cn": "PfChinamobileIntl",
    "geosite-github-copilot": "PfGithubCopilot",
    "geosite-microsoft": "PfMicrosoft",
    "geosite-mojang": "PfMojang",
    "geosite-signal": "PfSignal",
    "geosite-xbox": "PfXbox",
}


def _signature(row, groups):
    # Compare the complete typed multiset. A domain-only label is not an
    # alias for a platform that also controls IPv4 or IPv6.
    return tuple(sorted((groups[p]["behavior"], v) for p in row["parts"] for v in groups[p]["payload"]))


def _same_service(groups, options, moved, equivalents, app_endpoints):
    """Preserve the manual conflict check independently of content equivalence."""
    rows = {r["id"]: r for r in options}
    declared = defaultdict(set)
    for host, entry in _endpoint_hosts(app_endpoints).items():
        for field in ("default", "selector"):
            if field in entry:
                declared[entry[field]].add(("domain", host))
    linked, review = {}, {}
    for site, owner in _SERVICE_SITES.items():
        if equivalents.get(site) == owner:
            continue
        if site not in rows or owner not in rows:
            review[site] = "Missing GeoSite or platform " + owner
            continue
        if site not in moved or rows[site]["anchor"] not in rows[owner]["parts"]:
            review[site] = "No verified insertion before " + owner
            continue
        local, platform = (_signature(rows[k], groups) for k in (site, owner))
        subset, full = set(local), set(platform)
        # Compare both current inventories. Shared additions and removals can
        # evolve daily, and GeoSite may already have acquired some literals.
        if len(subset) != len(local) or len(full) != len(platform):
            review[site] = "Duplicate conditions in GeoSite or " + owner
        elif not subset or not subset < full:
            review[site] = "GeoSite is no longer a strict subset of " + owner
        elif not full - subset <= declared[owner] <= full:
            review[site] = "Difference is not confined to declared exact hosts for " + owner
        else:
            linked[site] = owner
    return linked, review


def _add_aliases(selection, links):
    # Two labels can be selected without also selecting the parent. Check
    # every pair, including the publisher's extension, without merging groups.
    pairs = selection["aliases"]
    known = {frozenset(pair) for pair in pairs}
    related = defaultdict(set)
    for first, second in pairs:
        related[first].add(second)
    for key, parent in links.items():
        related[parent].add(key)
    for parent in sorted(set(links.values())):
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


def align_options(groups, selection, *, app_endpoints=None):
    """Move only proven no-op options. Never change an unselected profile.

    Insert just before the LAST covering platform, keeping earlier specific
    services and campus protections. Do not move a general category ahead
    of a non-editable policy or treat a subset as a full equivalent.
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
    report = {"before": len(before), "moved": moved, "equivalent": equivalents}
    linked = {}
    if app_endpoints is not None:
        linked, review = _same_service(groups, options, moved, equivalents, app_endpoints)
        report.update(same_service=linked, same_service_review=review)
    _add_aliases(selection, {**equivalents, **linked})
    after = covered_options(groups, selection) | covered_ip_options(groups, selection)
    require(after.keys() == before.keys() - moved.keys(), "Selection priority did not improve")
    _prove_moves(groups, selection, moved)
    for row in options:
        key = row["id"]
        if key in after:
            row["covered_by"] = list(dict.fromkeys(platforms[p]["id"] if p in platforms else p
                                                    for p in after[key]))
    return dict(report, covered=after)
