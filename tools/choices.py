"""Map original release IDs to available destinations, independently of display order."""
import csv
import io
import re
from collections import defaultdict

from .catalog import LOCKED
from .project import HOST
from .release_rules import require

VIA = {"direct": "campus", "default": "hotspot", "hy2": "hotspot", "reject": "reject"}
INTERFACES = {"校园网": "campus", "CTExcel热点": "hotspot", "REJECT": "reject", "校园网内网": "campus"}
TIMED = {"balanced-combined", "phishing-active", "gateway-threat-ipv4", "threat-mini", "threat-medium"}


def validity_fields(key, record):
    """Only the reviewed, reject-only feeds can expire or activate fallback groups."""
    window = record.get("validity")
    require(bool(window) == (key in TIMED), "Review changed protection window for " + key)
    if not window:
        return {}
    fallback = ["global-pro", "cn-app-lite"] if key == "balanced-combined" else []
    require(record["choices"] == ["reject"] and window.get("on_expiry") == fallback
            and window.get("source_utc") and window.get("expires_utc"),
            "Missing or unsupported protection window for " + key)
    return {"source_utc": window["source_utc"], "expires": window["expires_utc"],
            "fallback": ["ext:" + name for name in fallback]}


def protect_exceptions(groups, labels, index):
    """Carve out the reviewed *exact* hosts only in the four ad lists.

    A separate DIRECT exception would move users to the wrong network and bypass
    threat filters. Mihomo uses regexp2 for DOMAIN-REGEX. Match all other children
    of the original suffix and allow the exempt hosts to continue normal routing.
    """
    row = index["groups"]["balanced-combined"]
    consumers = row["ad_guard_for"]
    require(set(consumers) == {"balanced-combined", "cn-app-lite", "global-pro", "global-pro-plus"},
            "Ad guard coverage changed")
    protected = set()
    for record in row["ad_guards"]:
        items = groups["ext-" + record["id"]]["payload"]
        require(record["count"] == len(items) and all(HOST.fullmatch(v) for v in items),
                "An ad guard must be an exact host")
        protected.update(items)
    exclusions = defaultdict(list)
    for host in sorted(protected):
        parts = host.split(".")
        for n in range(len(parts)):
            exclusions["+." + ".".join(parts[n:])].append(host)
    # The combined list includes threat-mini and cannot be selected alongside
    # it. A newly listed threat must never disappear with an ad exception.
    require(labels.get("threat-mini"), "Missing threat-mini shards")
    for name in labels["threat-mini"]:
        threat = groups[name]
        require(threat["behavior"] == "domain" and threat["payload"], "Invalid threat-mini shard")
        conflict = next((v for v in threat["payload"] if v in protected or v in exclusions), None)
        require(conflict is None, "Ad guard overlaps threat-mini rule " + str(conflict))
    report = {}
    for key in consumers:
        residuals, changed = set(), set()
        for name in labels[key]:
            source = groups[name]
            require(source["behavior"] == "domain", "Ad guard expects a domain set")
            rows = []
            for entry in source["payload"]:
                if entry in protected:
                    changed.add(entry)
                elif entry in exclusions:
                    skip = exclusions[entry]
                    changed.update(skip)
                    pattern = (r"^(?!(?:" + "|".join(map(re.escape, skip)) + r")$)"
                               + r"(?:[^.]+\.)*" + re.escape(entry[2:]) + "$")
                    require(len(pattern) <= 4096 and not any(re.search(pattern, v) for v in skip)
                            and re.search(pattern, "test-unlisted-child." + entry[2:]),
                            "Unrepresentable suffix guard " + entry)
                    residuals.add("DOMAIN-REGEX," + pattern)
                else:
                    rows.append(entry)
            require(rows, "Guard removed an entire shard " + name)
            source["payload"] = rows
        if residuals:
            residual = "ext-" + key + "-except"
            require(residual not in groups, "Duplicate residual")
            groups[residual] = {"behavior": "classical", "payload": sorted(residuals)}
            labels[key].append(residual)
        report[key] = {"hosts": sorted(changed), "suffix_patterns": len(residuals)}
    return report


def choices(core, groups, geo, extensions, index, slots):
    """All labels remain distinct. Never allow an advertisement guard as an independent route."""
    options, defaults = [], {}
    rules = defaultdict(list)
    for row in core["audit"]:
        if row["part"] not in ("names", "ranges"):
            continue
        key = row["id"]
        rules[key].extend(row["emitted"])
        via = INTERFACES[row["route"]]
        require(defaults.setdefault(key, via) == via, "One service has conflicting directions " + key)

    def add(key, title, parts, allowed, anchor="", **extra):
        require(re.fullmatch(r"[a-zA-Z0-9._!@:-]+", key) and parts and
                all(name in groups and re.fullmatch("[a-z0-9_-]+", name) for name in parts),
                "Invalid selector " + key)
        require(not anchor or anchor in groups, "Missing anchor " + anchor)
        require(title and title.isprintable() and title[0] not in "@-+=", "Unsafe display name")
        options.append(dict(id=key, title=title, parts=parts, via=allowed, anchor=anchor,
                            current=defaults.get(key, "off"), **extra))

    # Order controls by their published rank. Put safety checks before all ordinary options.
    for key in ["phishing-active", "gateway-threat-ipv4", "threat-mini", "threat-medium"]:
        require(key in extensions, "Missing protected option " + key)
    require(list(slots) == list(extensions), "Extension slots do not match the published order")
    ordered = sorted(slots, key=lambda k: 0 if k in {
        "phishing-active", "gateway-threat-ipv4", "threat-mini", "threat-medium"} else 1)
    for key in ordered:
        record = index["groups"][key]
        via = list(dict.fromkeys(VIA[item] for item in record["choices"]))
        # Use selections.json rather than inferring position from action or
        # family. In particular, Steam CN must still precede the global CDN.
        anchor = slots[key]["before"].lower()
        if anchor == "pfadssafe" or key == "gateway-threat-ipv4":
            anchor = "pftaboola"
        if key in {"doh-names", "doh-ip", "bypass-strict"}:
            anchor = "dns-roaming"
        if key in index["platform_before_region"].values():
            anchor = "pfdomainscn"
        add("ext:" + key, record["family"] + " · " + key, extensions[key], via, anchor,
            **validity_fields(key, record))
    for key, (family, title) in core["labels"].items():
        if key in LOCKED:
            continue
        if key.startswith("PfOpt"):
            add(key, family + " · " + title, core["links"]["sing-box/" + key + ".srs"], ["reject"], "pftaboola")
        else:
            add(key, family + " · " + title, rules[key], ["campus", "hotspot", "reject"])
    for key, names in geo.items():
        anchor = "cn-ip-v4" if key.startswith("geoip-") else "pfdomainscn"
        if key == "geosite-win-update":
            anchor = "microsoft-download-cn"
        elif key == "geosite-apple-update":
            anchor = "pfappleupdate"
        elif key == "geosite-category-game-platforms-download@cn":
            anchor = "pfsteamdownloadcn"
        add(key, key, names, ["campus", "hotspot", "reject"], anchor)
    for key, via, anchor in [
            ("academic-license", ["campus", "hotspot"], "pfbilibiliintl"),
            ("cn-bgp-agreement", ["campus"], "cn-ip-v4"),
            ("dynamic-dns", ["campus", "hotspot"], "pfbilibiliintl"),
            ("mesh-vpn", ["campus", "hotspot"], "pfbilibiliintl"),
            ("pcdn-cn", ["campus", "reject"], "pfbilibiliintl"),
            ("pt-trackers", ["campus", "hotspot", "reject"], "pfbilibiliintl"),
            ("public-trackers", ["campus", "hotspot", "reject"], "pfbilibiliintl"),
            ("rtc-world-reject", ["reject"], "rtc-world"),
            ("ads", ["reject"], "pftaboola")]:
        names = core["links"]["sing-box/" + key + ".srs"]
        # An identical content address can already have an active service.
        if not any(name in {s for keys in rules.values() for s in keys} for name in names):
            add("extra:" + key, key, names, via, anchor)
    require(len({r["id"].lower() for r in options}) == len(options), "Duplicate selector")
    # Only simultaneous manual picks must agree. This is not a claim of
    # identical payloads. Copilot and Apple Intelligence each have a narrower
    # add-on. Their broader GitHub and Apple platforms remain independent.
    aliases = {**index["aliases"], "PfGithubCopilot": "ai-copilot",
               "PfAppleIntelligence": "apple-intelligence",
               "PfSteamDownloadCn": "games-steam-download-cn",
               "PfSteamDownloadWorld": "games-steam-download"}
    ids = {row["id"] for row in options}
    pairs = [[name, "ext:" + key] for name, key in aliases.items() if name in ids and "ext:" + key in ids]
    return dict(options=options, aliases=pairs,
                ip=[name for name, group in groups.items() if group["behavior"] == "ipcidr"],
                exclusive=[["ext:" + key for key in row] for row in index["exclusive"]])


def as_csv(selection):
    result = io.StringIO()
    writer = csv.writer(result)
    writer.writerow(["规则 ID", "名称", "默认", "可选", "内联规则集", "生效时间 UTC", "到期时间 UTC"])
    for row in selection["options"]:
        writer.writerow([row["id"], row["title"], row["current"], " / ".join(row["via"]),
                         " ".join(row["parts"]), row.get("source_utc", ""), row.get("expires", "")])
    return result.getvalue().encode("utf-8-sig")
