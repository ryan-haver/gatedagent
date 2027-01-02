"""Aggregate an invented list/detail exercise. No provider schemas or authorization."""
from collections import Counter
from typing import Literal, TypedDict

from .unifi_plan import Hold, fields, require
from .unifi_replay import _decode

CONTRACT = "synthetic-list-detail-advisory-1"
_METHODS = ("network_list", "network_detail", "zone_list", "pair_list", "policy_list", "policy_detail")
_ABSENT = ("UNAVAILABLE", "UNKNOWN", "MISSING")
_FAMILIES = ("IPV4", "IPV6", "BOTH", "UNKNOWN")
_WIDTHS = {"IPV4": 32, "IPV6": 128}


class Advisory(TypedDict):
    mode: Literal["advisory_only"]
    status: Literal["HOLD"]
    grantable: Literal[False]
    address_occupancy: Literal["UNKNOWN"]
    capabilities: list[str]
    evidence: dict[str, str]
    coverage: dict[str, int]
    pairs: dict[str, dict[str, int]]
    networks: dict[str, int]
    policies: dict[str, int]
    selector_occurrences: dict[str, int]
    policies_with_selector: dict[str, int]
    gaps: list[str]


def _slot(value, maximum):
    require(type(value) is int and 1 <= value <= maximum, "INVALID_SLOT")
    return value


def _choice(value, allowed):
    require(type(value) is str and value in allowed, "INVALID_CATEGORY")
    return value


def _flag(value):
    require(type(value) is bool or value == "UNKNOWN", "INVALID_FLAG")
    return "UNKNOWN" if value == "UNKNOWN" else ("YES" if value else "NO")


def _records(items, maximum, columns, counts):
    require(type(items) is list and len(items) <= maximum, "RECORD_LIMIT")
    seen = set()
    for row in items:
        fields(row, "slot listed detailed " + columns)
        slot = _slot(row["slot"], maximum)
        require(slot not in seen, "DUPLICATE_SLOT")
        seen.add(slot)
        listed, detailed = row["listed"], row["detailed"]
        require(type(listed) is bool and type(detailed) is bool and (listed or detailed), "INVALID_PRESENCE")
        counts["BOTH_RECORDS" if listed and detailed else "LIST_ONLY" if listed else "DETAIL_ONLY"] += 1
        yield row


def _networks(items, zones):
    counts = Counter()
    for row in _records(items, 256, "kind default zone", counts):
        kind = _choice(row["kind"], ("LAN", "VLAN_ONLY", "WAN", "VPN", "OTHER", "UNKNOWN"))
        counts[kind] += 1
        counts["DEFAULT_" + _flag(row["default"])] += 1
        if row["zone"] in ("NONE", "UNKNOWN"):
            counts["ZONE_" + row["zone"]] += 1
        else:
            _slot(row["zone"], zones)
            counts["ZONE_KNOWN"] += 1
    return counts


def _pairs(items, zones):
    require(type(items) is list and len(items) <= zones**2, "PAIR_LIMIT")
    indexed = {}
    totals = {}
    for label, count in (("self", zones), ("cross", zones * (zones-1))):
        totals[label] = dict(expected=count, unobserved=count, empty=0, nonempty=0, unknown=0)
    for row in items:
        fields(row, "source destination state")
        pair = _slot(row["source"], zones), _slot(row["destination"], zones)
        require(pair not in indexed, "DUPLICATE_PAIR")
        state = _choice(row["state"], ("EMPTY", "NONEMPTY", "UNKNOWN"))
        indexed[pair] = state
        summary = totals["self" if pair[0] == pair[1] else "cross"]
        summary["unobserved"] -= 1
        summary[state.lower()] += 1
    return indexed, totals


def _selector(item, family):
    if type(item) is dict and item.get("kind") == "CIDR":
        fields(item, "kind family prefix")
        version = _choice(item["family"], _WIDTHS)
        require(family in (version, "BOTH", "UNKNOWN"), "FAMILY_CONFLICT")
        bits = item["prefix"]
        require(type(bits) is int and 0 <= bits <= _WIDTHS[version], "INVALID_PREFIX")
        return version + ("_HOST" if bits == _WIDTHS[version] else "_BROAD")
    fields(item, "kind")
    return _choice(item["kind"], ("GROUP", "NETWORK", "ANY", "PORT", "PROTOCOL",
                                  "STATE", "OTHER", "UNKNOWN"))


def _policies(items, zones, indexed):
    counts, occurrences, affected = Counter(), Counter(), Counter()
    columns = "source destination enabled family action selectors"
    for row in _records(items, 1024, columns, counts):
        pair = row["source"], row["destination"]
        for slot in pair:
            if slot != "UNKNOWN":
                _slot(slot, zones)
        require(indexed.get(pair) != "EMPTY", "PAIR_CONFLICT")
        if "UNKNOWN" in pair:
            counts["UNKNOWN_DIRECTION"] += 1
        counts["ENABLED_" + _flag(row["enabled"])] += 1
        family = _choice(row["family"], _FAMILIES)
        counts["FAMILY_" + family] += 1
        counts["ACTION_" + _choice(row["action"], ("ALLOW", "BLOCK", "REJECT", "OTHER", "UNKNOWN"))] += 1
        selectors = row["selectors"]
        require(type(selectors) is list and len(selectors) <= 32, "SELECTOR_LIMIT")
        features = [_selector(item, family) for item in selectors]
        occurrences.update(features)
        affected.update(set(features))
        if features:
            counts["NON_SIMPLE"] += 1
    return counts, occurrences, affected


def _coverage(doc, nets, rules, gaps):
    methods = doc["capabilities"]
    require(type(methods) is list and len(methods) <= len(_METHODS)
            and all(m in _METHODS for m in methods) and len(set(methods)) == len(methods), "INVALID_CAPABILITIES")
    evidence = doc["evidence"]
    fields(evidence, " ".join(_METHODS) + " effective_order references")
    coverage = dict(zone_list=doc["zones"], pair_list=len(doc["pairs"]))
    for name, counts in (("network", nets), ("policy", rules)):
        coverage[name + "_list"] = counts["LIST_ONLY"] + counts["BOTH_RECORDS"]
        coverage[name + "_detail"] = counts["DETAIL_ONLY"] + counts["BOTH_RECORDS"]
        if counts["LIST_ONLY"]:
            gaps.add(name.upper() + "_DETAIL_GAP")
        if counts["DETAIL_ONLY"]:
            gaps.add(name.upper() + "_LIST_GAP")
    for method, count in coverage.items():
        state = evidence[method]
        if method not in methods:
            require(state == "UNAVAILABLE" and not count, "CAPABILITY_CONFLICT")
        elif count:
            require(state in ("PARTIAL", "OBSERVED"), "EVIDENCE_CONFLICT")
        else:
            require(state in ("UNKNOWN", "MISSING", "OBSERVED_EMPTY"), "EVIDENCE_CONFLICT")
        if state not in ("OBSERVED", "OBSERVED_EMPTY"):
            gaps.add(method.upper() + "_" + state)
    for name in ("effective_order", "references"):
        _choice(evidence[name], (*_ABSENT, "PARTIAL", "OBSERVED_EMPTY"))
        gaps.add(name.upper() + "_INCOMPLETE")
    return coverage


def _summary(doc: dict) -> Advisory:
    fields(doc, "contract capabilities evidence zones pairs networks policies")
    require(doc["contract"] == CONTRACT, "INVALID_ADVISORY")
    zones = doc["zones"]
    require(type(zones) is int and 0 <= zones <= 32, "INVALID_ZONE_COUNT")
    indexed, pairs = _pairs(doc["pairs"], zones)
    nets = _networks(doc["networks"], zones)
    rules, occurrences, affected = _policies(doc["policies"], zones, indexed)
    gaps = {"ADVISORY_ONLY", "ADDRESS_OCCUPANCY_UNKNOWN"}
    coverage = _coverage(doc, nets, rules, gaps)
    coverage.update(network_slots=len(doc["networks"]), policy_slots=len(doc["policies"]))
    if not zones:
        gaps.add("NO_ZONE_SAMPLE")
    for label, counts in pairs.items():
        for key in ("unobserved", "unknown"):
            if counts[key]:
                gaps.add(label.upper() + "_PAIRS_" + key.upper())
    for kind in ("VLAN_ONLY", "WAN", "VPN", "OTHER"):
        if nets[kind]:
            gaps.add("NETWORK_" + kind)
    if nets["DEFAULT_YES"]:
        gaps.add("DEFAULT_NETWORK")
    if rules["FAMILY_IPV6"] or rules["FAMILY_BOTH"] or affected["IPV6_HOST"] or affected["IPV6_BROAD"]:
        gaps.add("IPV6_SCOPE")
    if rules["ACTION_REJECT"]:
        gaps.add("REJECT_ACTION")
    if rules["NON_SIMPLE"]:
        gaps.add("NON_SIMPLE_SELECTORS")
    if affected["IPV4_BROAD"] or affected["IPV6_BROAD"]:
        gaps.add("BROADER_CIDR")
    if affected["GROUP"]:
        gaps.add("GROUP_UNRESOLVED")
    if any("UNKNOWN" in key or "OTHER" in key for data in (nets, rules, affected) for key in data):
        gaps.add("UNRESOLVED_FEATURES")
    return Advisory(mode="advisory_only", status="HOLD", grantable=False, address_occupancy="UNKNOWN",
                    capabilities=sorted(doc["capabilities"]), evidence=dict(sorted(doc["evidence"].items())),
                    coverage=coverage, pairs=pairs, networks=dict(sorted(nets.items())),
                    policies=dict(sorted(rules.items())), selector_occurrences=dict(sorted(occurrences.items())),
                    policies_with_selector=dict(sorted(affected.items())), gaps=sorted(gaps))


def classify(raw: bytes) -> Advisory:
    """Classify synthetic features only. Never emit inputs, observation data or an execution plan."""
    try:
        return _summary(_decode(raw))
    except Hold:
        raise
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError, IndexError):
        raise Hold("INVALID_ADVISORY") from None
