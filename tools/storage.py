"""Keep GitHub storage names exact across the platform and its independent opt-ins."""
from .project import HOST
from .release_rules import digest, require


_SITE = "geo-geosite-github-domain"
_PATTERN = "geo-geosite-github-classical"
_DEV = "ext-dev-github-"
_EXPRESSION = r"DOMAIN-REGEX,^productionresultssa\d+\.blob\.core\.windows\.net$"
_ZONE = "blob.core.windows.net"
_ATTACHMENT = "copilotprodattachments." + _ZONE
_SITES = frozenset(("+.github.com", "+.githubusercontent.com"))
# SHA-256 of sorted, LF-joined literal names, no trailing LF. These identify the two
# reviewed inventories without supplying names to the selector or importing RR code.
_LEGACY = (20, "50690955c9abf25750b69779ff96993b5a27aa156564487cfcc93c500a741c01")
_EXPANDED = (140, "caba83fde8cdfe4eec79c9cf288684cfee30621643ee1e6fb1f1cb395465d103")


def _split(groups, name):
    group = groups.get(name)
    require(isinstance(group, dict) and group.get("behavior") == "domain", "Missing GitHub domains " + name)
    values = group.get("payload")
    require(isinstance(values, list) and values, "Missing GitHub names " + name)
    accounts, ordinary = [], set()
    for value in values:
        host = value.removeprefix("+.") if isinstance(value, str) else ""
        require(len(host) <= 253 and HOST.fullmatch(host), "Invalid GitHub name")
        require(host != _ZONE and not _ZONE.endswith("." + host)
                and not (host != value and host.endswith("." + _ZONE)), "Shared GitHub storage suffix")
        if "productionresultssa" in host:
            accounts.append(value)
        else:
            # The platform and GeoSite carry one separate Copilot attachment
            # account. A matching core entry alone cannot authorize a new tenant.
            if host.endswith("." + _ZONE):
                require(name in ("pfgithub", _SITE) and value == _ATTACHMENT and value not in ordinary,
                        "Review GitHub blob tenant in " + name)
            ordinary.add(value)
    accounts.sort()
    return ordinary, accounts, (len(accounts), digest("\n".join(accounts).encode()))


def _check_developer(groups, selection, core, accounts):
    """Check the published extension as received. Never fill in a missing account."""
    parts = {key for key in groups if key.startswith(_DEV)}
    users = [row for row in selection["options"] if row["id"] == "ext:dev-github"
             or not parts.isdisjoint(row["parts"])]
    require(parts and len(users) == 1 and users[0]["id"] == "ext:dev-github",
            "Missing or shared GitHub developer extension")
    row = users[0]
    plan = [slot.get("provider") for slot in selection["plan"]]
    expected = [f"{_DEV}{i:03d}" for i in range(1, len(parts) + 1)]
    require(row["parts"] == expected and parts == set(expected) and parts.isdisjoint(plan)
            and row.get("current") == "off" and row.get("via") == ["hotspot"]
            and row.get("anchor") and row["anchor"] in plan
            and plan.index(row["anchor"]) <= plan.index("pfgithub"), "Review GitHub developer selector")
    found, domains = [], set()
    for name in expected:
        ordinary, explicit, _ = _split(groups, name)
        require(ordinary <= core, "Review GitHub developer domains")
        domains.update(ordinary)
        found.extend(explicit)
    require(_SITES <= domains, "Missing GitHub developer site suffixes")
    require(sorted(found) == accounts, "GitHub storage accounts differ in the developer extension")


def project_storage(groups, selection):
    """Rebind only the optional expression. Keep decoded GeoData and the active plan intact."""
    if not {"pfgithub", _SITE, _PATTERN}.intersection(groups) and not any(
            key.startswith(_DEV) for key in groups) and not any(
            row.get("id") in ("PfGithub", "geosite-github", "ext:dev-github")
            for row in selection.get("options", [])):
        return
    parts = [_SITE, _PATTERN] if _PATTERN in groups else [_SITE]
    part_names = set(parts)
    users = [row for row in selection["options"] if row["id"] == "geosite-github"
             or not part_names.isdisjoint(row["parts"])]
    require(len(users) == 1 and users[0]["id"] == "geosite-github" and users[0]["parts"] == parts
            and users[0].get("current") == "off" and users[0].get("anchor") in ("pfdomainscn", "pfgithub"),
            "Review GitHub GeoSite selector")
    active = {row.get("provider") for row in selection["plan"]}
    require("pfgithub" in active and active.isdisjoint(parts) and "pfgithub-pattern" not in groups,
            "Review GitHub storage providers")
    core, accounts, fingerprint = _split(groups, "pfgithub")
    _check_developer(groups, selection, core, accounts)
    original, explicit, old = _split(groups, _SITE)
    require(_SITES <= original <= core, "Review GitHub GeoSite domains")
    if _PATTERN not in groups:
        require(old == _LEGACY and fingerprint in (_LEGACY, _EXPANDED),
                "Review GitHub storage accounts")
        return
    require(not explicit and groups[_PATTERN] == {"behavior": "classical", "payload": [_EXPRESSION]}
            and fingerprint == _EXPANDED, "Review GitHub storage expression or accounts")
    # The key identifies the original part. Its rendered behavior is literal domain
    # matching so normal coverage, first-hit and alias checks see the actual names.
    groups[_PATTERN] = {"behavior": "domain", "payload": accounts}
