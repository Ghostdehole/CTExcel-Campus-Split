"""Offline domain reachability in first-hit order, independent of provider order.

A witness is a syntactically valid name matched by this provider and no earlier
one. A shadow needs proof for every condition. A failed bounded probe alone
never proves that a suffix or regular expression is unreachable.
"""
from collections import Counter, defaultdict
import re

from .project import HOST
from .release_rules import require


_GROUP = re.compile(r"\((?:\?:)?([^()]*)\)([?*+]?)")
_TOKEN = re.compile(r"(\\.|\[[^]]+\]|.)(?:([?*+])|\{([0-9]+)\})?")
_TAIL = re.compile(r"((?:\\\.[a-z0-9_-]+)+)\$$")


def _required_suffix(pattern):
    """Prove a mandatory final dot and literal labels in simple regexes only."""
    match = _TAIL.search(pattern)
    if not match:
        return None
    prefix = pattern[:match.start()]
    # Restrict the grammar before reducing groups. In particular, a top-level
    # alternative such as ^one$|^two\.example$ need not end in .example.
    prefix = re.sub(r"\\[.dwS]|\[[a-z0-9-]+\]", "x", prefix)
    if not re.fullmatch(r"[a-z0-9_.^$*+?|(){}:-]*", prefix) or re.search(r"\(\?(?!:)", prefix):
        return None
    while "(" in prefix:
        new = _GROUP.sub("x", prefix)
        if prefix == new:
            return None
        prefix = new
    if "|" in prefix or ")" in prefix:
        return None
    return match[1].replace(r"\.", ".")[1:]


def _examples(regex):
    """Generate a few candidates from common upstream expressions.

    This is a probe generator only. Validate the whole candidate using the
    original expression, including after collapsing alternatives and repeats.
    """
    for seed in range(4):
        def choice(match):
            if not seed and match[2] in ("?", "*"):
                return ""
            parts = match[1].split("|")
            return parts[seed % len(parts)]

        # The extra group lets the same rule choose top-level alternatives.
        text = "(?:" + regex.pattern + ")"
        while "(" in text:
            new = _GROUP.sub(choice, text)
            if new == text:
                break
            text = new
        pieces = []
        for atom, quantifier, size in _TOKEN.findall(text):
            if atom in ("^", "$") or (not seed and quantifier in ("?", "*")):
                continue
            if atom.startswith("["):
                try:
                    options = [c for c in "abcdefghijklmnopqrstuvwxyz0123456789-" if re.fullmatch(atom, c)]
                except re.error:
                    break
                if not options:
                    break
                char = options[seed % len(options)]
            elif atom == "." or atom in (r"\w", r"\S"):
                char = "abcd"[seed]
            elif atom == r"\d":
                char = str(seed)
            else:
                char = atom.removeprefix("\\")
            if size and (len(size) > 3 or int(size) > 253):
                break
            pieces.append(char * (int(size) if size else 1))
        else:
            name = "".join(pieces).strip(".")
            if len(name) <= 253 and HOST.fullmatch(name) and regex.search(name):
                yield name


class _Earlier:
    """Only previously processed providers can block the current provider."""

    def __init__(self):
        self.exact = {}
        self.suffix = {}
        self.patterns = {}

    def hit(self, host):
        # Cover is a proof for every possible descendant, even when an
        # earlier exact or regex condition takes precedence at the apex.
        cover = None
        parent = host
        while parent:
            i = self.suffix.get(parent)
            if i is not None and (cover is None or i < cover):
                cover = i
            parent = parent.partition(".")[2]
        first = self.exact.get(host)
        if cover is not None and (first is None or cover < first):
            first = cover
        for i, regex in self.patterns.values():
            if first is not None and i >= first:
                break
            if regex.search(host):
                return i, cover
        return first, cover

    def probe(self, behavior, value):
        """Return witness, covering priority, first sampled owner, sampled name."""
        if behavior == "domain":
            root = value.removeprefix("+.")
            require(len(root) <= 253 and HOST.fullmatch(root), "Malformed domain " + value)
            first, covering = self.hit(root)
            if first is None:
                return root, None, None, root
            if value == root or len(root) > 251:
                return None, first, first, root
            if covering is None:
                for prefix in ("reach-test", "www", "a", "b", "x", "0", "1"):
                    child = prefix + "." + root
                    if len(child) <= 253 and self.hit(child)[0] is None:
                        return child, None, first, root
            return None, covering, first, root

        kind, _, pattern = value.partition(",")
        require(kind == "DOMAIN-REGEX" and pattern, "Unsupported domain expression")
        covering, regex = self.patterns.get(value, (None, None))
        if regex is None:
            regex = re.compile(pattern, re.ASCII)
            required = _required_suffix(pattern)
            if required:
                covering = self.hit(required)[1]
        first = sample = None
        for name in _examples(regex):
            owner, _ = self.hit(name)
            if owner is None:
                return name, None, first, sample
            if first is None:
                first, sample = owner, name
            if covering is not None:
                break
        return None, covering, first, sample

    def add(self, priority, behavior, payload):
        for row in payload:
            if behavior == "classical":
                if row not in self.patterns:
                    self.patterns[row] = priority, re.compile(row.partition(",")[2], re.ASCII)
            elif row.startswith("+."):
                self.suffix.setdefault(row[2:], priority)
            else:
                self.exact.setdefault(row, priority)


def reachability(groups: dict, instructions: list) -> dict:
    """Report domain reachability for the selected program, without network I/O.

    Positions are one-based instruction ordinals including IP and port slots.
    Cross-route counts compare the first sampled name per overlapping atom.
    These may be intentional exceptions or safety rules, not classification
    errors. Inactive groups and address-only traffic are outside this report.
    """
    index = _Earlier()
    witnesses, shadows, unknown, overlaps = {}, {}, [], {}
    members, names, targets = defaultdict(list), {}, {}
    for position, slot in enumerate(instructions, 1):
        if "ports" in slot:
            continue
        key = slot["provider"]
        require(key in groups, "Unknown provider " + key)
        group = groups[key]
        behavior, payload = group["behavior"], group["payload"]
        if behavior == "ipcidr":
            continue
        require(behavior in ("domain", "classical") and payload, "Unexpected domain provider " + key)
        require(key not in targets, "Repeated domain provider " + key)
        names[position], targets[key] = key, slot["route"]
        service = key.removesuffix("-pattern") if behavior == "classical" else key
        members[service].append(key)
        blockers, unresolved = Counter(), 0
        for value in payload:
            witness, covering, first, sample = index.probe(behavior, value)
            if witness is not None:
                witnesses.setdefault(key, witness)
            elif covering is not None:
                blockers[names[covering]] += 1
            else:
                unresolved += 1
            if first is not None and targets[names[first]] != targets[key]:
                earlier = names[first]
                pair = (earlier, key)
                if pair not in overlaps:
                    overlaps[pair] = dict(first=earlier, first_position=first, first_route=targets[earlier],
                                          later=key, later_position=position, later_route=targets[key],
                                          count=0, sample=sample)
                overlaps[pair]["count"] += 1
        if key not in witnesses:
            if unresolved:
                unknown.append(key)
            else:
                require(sum(blockers.values()) == len(payload), "Missing shadow proof for " + key)
                shadows[key] = dict(position=position, route=targets[key], conditions=len(payload),
                                    covered_by=dict(blockers.most_common()))
        index.add(position, behavior, payload)

    reached = {key for key, parts in members.items() if any(p in witnesses for p in parts)}
    covered = {key for key, parts in members.items() if all(p in shadows for p in parts)}
    platforms = {key for key in members if re.fullmatch(r"pf[a-z0-9]+", key)}
    unresolved = members.keys() - reached - covered
    return dict(domain_providers=len(targets), reachable_providers=len(witnesses),
                shadowed_providers=shadows, unproven_providers=sorted(unknown),
                domain_services=len(members), reachable_services=len(reached),
                shadowed_services=sorted(covered), unproven_services=sorted(unresolved),
                platforms=len(platforms), reachable_platforms=len(platforms & reached),
                shadowed_platforms=sorted(platforms & covered), unproven_platforms=sorted(platforms & unresolved),
                witnesses=witnesses, cross_route=list(overlaps.values()))
