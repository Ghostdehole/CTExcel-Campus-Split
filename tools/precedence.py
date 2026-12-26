"""Prove domain options are already covered before their default insertion point."""
from .project import HOST
from .release_rules import require


def _conditions(group):
    regex = group["behavior"] == "classical"
    for value in group["payload"]:
        require(isinstance(value, str) and value, "Invalid domain condition")
        if regex:
            require(value.startswith("DOMAIN-REGEX,") and len(value) > len("DOMAIN-REGEX,"),
                    "Unsupported classical condition")
            yield "regex", value
        else:
            host = value.removeprefix("+.")
            require(len(host) <= 253 and HOST.fullmatch(host), "Invalid provider domain")
            yield ("exact" if host == value else "suffix"), host


def _cover(group, index, missing):
    """Find the first complete proof for each condition, independent of anchor."""
    owners = set()
    for kind, value in _conditions(group):
        if kind == "regex":
            # Neither examples nor a similar expression prove regex containment.
            first = index["regex"].get(value, missing)
        else:
            # An exact record covers only its own apex, never a whole suffix.
            first = index["exact"].get(value, missing) if kind == "exact" else missing
            while value:
                pos = index["suffix"].get(value, missing)
                if pos < first:
                    first = pos
                value = value.partition(".")[2]
        if first == missing:
            return None
        owners.add(first)
    return owners


def covered_options(groups, selection) -> dict[str, list[str]]:
    """Map fully covered, anchored domain selections to witnesses in plan order."""
    require(isinstance(groups, dict) and isinstance(selection, dict)
            and isinstance(selection.get("plan"), list) and isinstance(selection.get("options"), list),
            "Invalid selection program")

    def provider(name):
        group = groups.get(name) if isinstance(name, str) else None
        require(isinstance(group, dict) and group.get("behavior") in ("domain", "classical", "ipcidr")
                and isinstance(group.get("payload"), list) and group["payload"],
                "Missing or invalid selection provider")
        return group

    positions, names = {}, []
    index = {"exact": {}, "suffix": {}, "regex": {}}
    for slot in selection["plan"]:
        require(isinstance(slot, dict) and ("ports" in slot) != ("provider" in slot), "Invalid route slot")
        if "ports" in slot:
            continue
        name = slot["provider"]
        group = provider(name)
        require(name not in positions, "Repeated active provider " + name)
        positions[name] = len(names)
        names.append(name)
        if group["behavior"] != "ipcidr":
            for kind, value in _conditions(group):
                index[kind].setdefault(value, positions[name])

    results, cache, seen = {}, {}, set()
    for option in selection["options"]:
        require(isinstance(option, dict), "Invalid option")
        anchor = option.get("anchor")
        if anchor in (None, ""):
            continue
        key, parts = option.get("id"), option.get("parts")
        require(isinstance(key, str) and key and key not in seen and isinstance(parts, list) and parts
                and isinstance(anchor, str) and anchor in positions, "Invalid anchored selection")
        seen.add(key)
        providers = [provider(name) for name in parts]
        if any(group["behavior"] == "ipcidr" for group in providers):
            continue
        owners = set()
        for name, group in zip(parts, providers):
            if name not in cache:
                cache[name] = _cover(group, index, len(names))
            proof = cache[name]
            # Choices.ps1 inserts before the named slot. The anchor itself and
            # all later providers are ineligible, including for reused parts.
            if not proof or max(proof) >= positions[anchor]:
                break
            owners.update(proof)
        else:
            results[key] = [names[i] for i in sorted(owners)]
    return results
