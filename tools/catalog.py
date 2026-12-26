"""Compile all published services; never infer a route from a translated title."""
from collections import Counter, defaultdict
from hashlib import sha256
from ipaddress import ip_network
import json
from pathlib import Path
import re

from .project import ROOT, convert_name, desktop_plan, project, standalone, values
from .release_rules import require

LOCKED = {"PfLocalDirect", "PfWechat", "PfEducationBistu", "PfEducationChaoxing"}
LABEL = re.compile(r"Pf[A-Za-z0-9]{1,80}")


def full_plan(order, optional, main, catalog):
    platforms = main + catalog
    ids = [r["id"] for r in platforms]
    require(len(ids) == len({key.lower() for key in ids}) and all(LABEL.fullmatch(k) for k in ids),
            "Duplicate or invalid service identity")
    ranks = [r["rank"] for r in platforms]
    require(len(set(ranks)) == len(ids) and all(type(n) is int and n > 0 for n in ranks)
            and catalog == sorted(catalog, key=lambda r: r["rank"]), "Ambiguous upstream ranking")
    require({r["id"] for r in main if r.get("locked")} == LOCKED, "Protected platforms changed")
    require(all(r["outbound"] == "direct" for r in main if r["id"] in LOCKED),
            "Incorrect protection direction")
    base = desktop_plan(order)
    names = {row["id"]: row for row in base if row["part"] == "names"}
    require(all(names[r["id"]]["outbound"] == r["outbound"] for r in main), "Mixed core platform policy")
    optional_names = {r["id"]: r["before"] for r in optional if r["part"] == "names"}
    before = json.loads((ROOT / "policy/precedence.json").read_bytes())
    moved = {item: anchor for anchor, keys in before["before"].items() for item in keys}
    require(len(moved) == sum(map(len, before["before"].values())) and
            before["rejectByDefault"] == ["PfTaboola"] and moved["PfTaboola"] == "PfAdsSafe"
            and moved.keys() <= {r["id"] for r in catalog}, "Unknown platform priorities")
    place, special, independent = defaultdict(list), set(), {}
    for row in catalog:
        key = row["id"]
        require(row["outbound"] == "inherit" and not row["ips"], "Review changed catalog type " + key)
        if key.startswith("PfOpt"):
            require(optional_names.get(key) == "PfAdsSafe", "Unknown protection slot " + key)
            special.add(key)
            continue
        if key in names:
            require(names[key]["file"] == "sing-box/" + key + ".srs", "Bad promoted rule " + key)
            continue
        if key in moved:
            independent[key] = standalone(key, "default")
            continue
        require(row["position"] in {"before_world", "before_proxyfront"}, "Unknown platform position " + key)
        anchor = optional_names.get(key, "PfOverseasRegion" if row["position"] == "before_world" else "hong-kong")
        require(anchor in ("hong-kong", "PfOverseasRegion"), "Unexpected service anchor " + key)
        place[anchor].append(standalone(key, "default"))
    anchored, result = [], []
    for row in base:
        if row["part"] == "names":
            anchored.extend(place.pop(row["id"], []))
        anchored.append(row)
    for row in anchored:
        if row["part"] == "names":
            for key in before["before"].get(row["id"], []):
                if key != "PfTaboola":
                    result.append(independent.pop(key))
        result.append(row)
    require(not place and not independent, "Lost priority slots")
    actual = Counter(r["id"] for r in result if r["id"].startswith("Pf") and r["part"] == "names")
    require(actual == Counter(set(ids) - special), "A platform was skipped or bound twice")
    labels = {}
    for family, data in json.loads((ROOT / "policy/families.json").read_bytes()).items():
        for key, title in data.items():
            require(key not in labels and key in actual and key not in LOCKED, "Missing or repeated service " + key)
            labels[key] = (family, title)
    for row in platforms:
        key = row["id"]
        if key not in labels and key not in LOCKED and key not in special:
            # Accommodate new independent geosites without ever promoting a new control by accident.
            require(row["domains"] == ["geosite:" + row["label"]] and row["outbound"] == "inherit"
                    and row["position"] == "before_proxyfront", "Review new service " + key)
            labels[key] = ("其他平台", row["label"])
    require(labels.keys() == set(actual) - LOCKED, "Incomplete service directory")
    return result, labels, special


def _atoms(rules):
    return {(kind, item) for rule in rules for kind, data in rule.items() for item in values(data)}


def _reserve(groups, key, rules):
    """Preserve optional and split rows as independently addressable inline sets."""
    parts = defaultdict(set)
    for rule in rules:
        require(len(rule) == 1, "Unsupported optional logic in " + key)
        kind, entries = next(iter(rule.items()))
        for item in values(entries):
            if kind == "ip_cidr":
                ip = ip_network(item)
                require(ip.prefixlen > 0, "Unexpected default network in " + key)
                parts["v" + str(ip.version)].add(str(ip))
            else:
                part, text = convert_name(kind, item)
                parts[part].add(text)
    names = []
    for part, entries in parts.items():
        name = key if part == "domain" else key + "-" + part
        require(re.fullmatch("[a-z0-9_-]+", name) and name not in groups, "Repeated reserve " + name)
        groups[name] = {"behavior": "ipcidr" if part in {"v4", "v6"} else part, "payload": sorted(entries)}
        names.append(name)
    require(names, "Empty reserve " + key)
    return names


def complete_core(raw, blobs, order, decoded):
    main, catalog = (json.loads(raw[p]) for p in ("policy.json", "catalog.json"))
    optional = json.loads(blobs["policy.json"])["optional_slots"]
    plan, labels, controls = full_plan(order, optional, main, catalog)
    groups, instructions, audit = project(order, decoded, plan=plan)
    links, by_hash = {}, {}
    srs = {k for k in blobs if k.endswith(".srs")}
    require(srs == decoded.keys(), "Decode every SRS in the archive")
    for row in audit:
        if row["part"] not in ("names", "ranges"):
            continue
        require(row["emitted"] and row["source"] not in links, "Missing active source " + row["id"])
        links[row["source"]] = row["emitted"]
        by_hash[sha256(blobs[row["source"]]).digest()] = row["emitted"]
    # Combined SRS files and the separately ordered domain/range parts represent
    # the same conditions. Prove equality before sharing their provider references.
    aliases, ports = [], {}
    for path in sorted(srs - links.keys()):
        name = Path(path).stem
        if path.startswith("network/"):
            ports[path] = decoded[path]
            continue
        pieces = ["split/" + name + "." + part + ".srs" for part in ("names", "ranges")]
        key = sha256(blobs[path]).digest()
        if path.startswith("sing-box/") and all(p in links for p in pieces):
            require(_atoms(decoded[path]) == set().union(*(_atoms(decoded[p]) for p in pieces)),
                    "Mixed SRS does not match its split rules " + name)
            links[path] = [item for p in pieces for item in links[p]]
            aliases.append(path)
        elif key in by_hash and not name.startswith("PfOpt"):
            links[path] = by_hash[key]
            aliases.append(path)
        else:
            prefix = "reserve-" + name.lower().replace(".", "-")
            links[path] = _reserve(groups, prefix, decoded[path])
        by_hash[key] = links[path]
    require(ports.get("network/udp-443.srs") == [{"network": "udp", "port": 443}]
            and set(ports) == {"network/udp-443.srs", "network/dot-doq.srs", "network/stun-turn-ports.srs"},
            "Unexpected transport set")
    require(links.keys() | ports.keys() == srs and
            {provider for keys in links.values() for provider in keys} == groups.keys(), "Incomplete core binding")
    mapping = {row["id"]: row["label"] for row in main + catalog}
    for key in sorted(LOCKED):
        labels[key] = ("固定保护", mapping[key])
    for key in sorted(controls):
        labels[key] = ("可选防护", mapping[key])
    report = dict(srs=len(srs), objects=len(by_hash) + len(ports), services=len(labels) - len(controls) - len(LOCKED),
                  platforms=len(labels), controls=len(controls), protected=len(LOCKED),
                  links=links, aliases=aliases, transports=ports, labels=labels, audit=audit)
    return groups, instructions, report
