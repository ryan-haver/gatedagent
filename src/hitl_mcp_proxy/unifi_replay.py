"""Closed offline read adapter. Input is synthetic JSON, never a URL or MCP argument."""
from dataclasses import asdict, dataclass
import json
from typing import Literal, TypedDict
from uuid import UUID

from hitl_core.canonical import b64url_encode
from . import unifi_network
from .unifi_plan import Hold, digest, fields, label, private, require, validate_observation, vid

# A v1 replay shape, not an assertion about a deployed API or an export format.
CONTRACT = "unifi-replay-v1"
MAX_BYTES = 4 * 1024 * 1024
DIAGNOSTIC = "unifi-network-11.1.69-diagnostic-v1"


def uid(value):
    require(type(value) is str and len(value) == 36 and str(UUID(value)) == value
            and UUID(value).int != 0, "INVALID_ID")
    return value


def distinct(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "DUPLICATE_KEY")
    return obj


def _decode(raw: bytes) -> dict:
    require(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES, "CAPTURE_SIZE")
    return json.loads(raw.decode("utf8"), object_pairs_hook=distinct)


def rows(pages, revision, limit):
    require(type(pages) is list and 1 <= len(pages) <= limit, "MISSING_PAGES")
    indexed, offset, total = {}, 0, None
    for page in pages:
        fields(page, "revision offset count totalCount limit data")
        batch = page["data"]
        if total is None:
            total = page["totalCount"]
        require(page["revision"] == revision and type(batch) is list and
                all(type(page[k]) is int for k in ("offset", "count", "limit", "totalCount"))
                and page["totalCount"] == total and 0 < total <= limit and page["offset"] == offset
                and 0 < len(batch) == page["count"] <= page["limit"] <= 256, "INCOMPLETE_PAGE")
        for item in batch:
            key = uid(item["id"])
            require(key not in indexed, "DUPLICATE_ID")
            indexed[key] = item
        offset += len(batch)
    require(offset == total, "INCOMPLETE_PAGE")
    return indexed


def inventory(doc, protected, *, profile=None):
    """Check a closed projection of network details, zones and ordered user rules."""
    rev = label(doc["revision"])

    def collection(name, limit):
        pages = doc[name]
        if profile is not None:
            pages = unifi_network.pages(pages, profile["site"], rev, limit)
        return rows(pages, rev, limit)

    networks = collection("networks", 256)
    zones = collection("zones", 32)
    policies = collection("policies", 1024)
    ordering = doc["ordering"]
    if profile is not None:
        networks, zones, policies, ordering = unifi_network.translate(doc, profile, networks, zones, policies)
    membership, names, tags, prefixes = set(), set(), set(), []
    for zone_id, zone in zones.items():
        fields(zone, "id name networkIds")
        name = label(zone["name"]).casefold()
        require(name not in names and type(zone["networkIds"]) is list, "INVALID_ZONE")
        names.add(name)
        for item in zone["networkIds"]:
            require(uid(item) in networks and item not in membership
                    and networks[item]["firewallZoneId"] == zone_id, "ZONE_MISMATCH")
            membership.add(item)
    require(membership == set(networks), "MISSING_MEMBERSHIP")
    names.clear()
    baseline = []
    for row in networks.values():
        fields(row, "id name vlanId subnet firewallZoneId enabled")
        name, tag = label(row["name"]), vid(row["vlanId"])
        net = private(row["subnet"], True)
        require(name.casefold() not in names and tag not in tags and type(row["enabled"]) is bool
                and all(not net.overlaps(p) for p in prefixes), "NETWORK_MISMATCH")
        require(tag not in protected or row["enabled"], "DISABLED_PROTECTED_NETWORK")
        names.add(name.casefold())
        tags.add(tag)
        prefixes.append(net)
        baseline.append(dict(name=name, vlan=tag, subnet=str(net)))

    ordered = _ordered_ids(ordering, rev, zones, policies)
    return dict(networks=baseline, zones=[z["name"] for z in zones.values()], policies=ordered)


def _ordered_ids(ordering, rev, zones, policies):
    ordered, pairs = [], set()
    require(type(ordering) is list and len(ordering) == len(zones)**2, "ORDER_COVERAGE")
    for order in ordering:
        fields(order, "revision source destination beforeSystemDefined afterSystemDefined")
        pair = uid(order["source"]), uid(order["destination"])
        require(order["revision"] == rev and pair not in pairs and all(z in zones for z in pair),
                "INVALID_PAIR")
        pairs.add(pair)
        for position in ("beforeSystemDefined", "afterSystemDefined"):
            require(type(order[position]) is list, "INVALID_ORDER")
            for key in order[position]:
                require(uid(key) in policies and key not in ordered, "INVALID_ORDER")
                rule = policies[key]
                fields(rule, "id source destination enabled action")
                require((rule["source"], rule["destination"]) == pair and type(rule["enabled"]) is bool
                        and rule["action"] in ("allow", "deny"), "POLICY_MISMATCH")
                ordered.append(key)
    require(set(ordered) == set(policies), "MISSING_POLICY")
    return ordered


@dataclass(frozen=True)
class Pin:
    site: str
    version: str
    build: str
    profile: str
    contract: str = CONTRACT


@dataclass(frozen=True)
class Capture:
    observation: dict
    sequence: int
    background: str


class Replay:
    """Operator-owned source returns bounded JSON bytes for one complete observation."""
    def __init__(self, pin: Pin, profile, read, clock, *, supervisor=False):
        require(type(pin) is Pin and uid(pin.site) == profile["site"] and pin.profile == digest(profile)
                and (pin.contract == CONTRACT or
                     (pin.contract == unifi_network.CONTRACT and pin.version == unifi_network.VERSION))
                and label(pin.version) and label(pin.build), "INVALID_PIN")
        self.pin, self.profile, self.read, self.clock = pin, profile, read, clock
        self.supervisor = supervisor

    @property
    def identity(self):
        return digest(asdict(self.pin))

    def capture(self, *, closing_exception=False):
        require(not closing_exception or self.supervisor, "SUPERVISOR_ONLY")
        try:
            data = _decode(self.read())
            native = self.pin.contract == unifi_network.CONTRACT
            common = "pin reader sequence observed_at revision networks zones policies ordering evidence"
            fields(data, common + (" info networkDetails networkReferences zoneRoles" if native else ""))
            require(data["pin"] == asdict(self.pin) and digest(self.profile) == self.pin.profile
                    and data["reader"] == ("supervisor" if self.supervisor else "worker")
                    and type(data["sequence"]) is int and data["sequence"] > 0, "CAPTURE_IDENTITY")
            proof = data["evidence"]
            fields(proof, "prefixes routes reservations clients trunks host dependencies endpoints checks")
            revision = "replay." + b64url_encode(bytes.fromhex(digest(data)))
            background = digest({k: v for k, v in data.items() if k not in ("reader", "observed_at", "sequence")})
            state = inventory(data, self.profile["protected"], profile=self.profile if native else None)
            obs = dict(proof, **state, site=self.pin.site, observed_at=data["observed_at"], revision=revision)
            validate_observation(self.profile, obs, self.clock(), closing_exception=closing_exception)
            return Capture(obs, data["sequence"], background)
        except Hold:
            raise
        except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError, IndexError, StopIteration):
            raise Hold("INVALID_CAPTURE") from None

    def __call__(self):
        require(not self.supervisor, "SUPERVISOR_ONLY")
        return self.capture().observation


# Diagnostics never implement Replay, emit observations or participate in dispatch.
_RESOURCE_TYPES = ("CLIENT", "DEVICE", "STATIC_ROUTE", "OSPF_ROUTE", "NEXT_AI",
                   "WIFI", "NAT_RULE", "SD_WAN", "WAN")
_ORIGINS = ("USER_DEFINED", "SYSTEM_DEFINED", "DERIVED")


class Reference(TypedDict):
    count: int
    ids: list[str] | None


class Diagnostic(TypedDict):
    mode: Literal["diagnostic_only"]
    grantable: Literal[False]
    site: str
    revision: str
    references: dict[str, dict[str, Reference]]
    unresolved_members: dict[str, list[str]]
    policies_by_origin: dict[str, dict[str, unifi_network.Policy]]
    user_order: list[dict]


def _references(body: dict) -> dict[str, Reference]:
    fields(body, "referenceResources")
    resources = body["referenceResources"]
    require(type(resources) is list and len(resources) <= len(_RESOURCE_TYPES), "INVALID_REFERENCES")
    result = {}
    for row in resources:
        supplied = "references" in row
        fields(row, "resourceType referenceCount" + (" references" if supplied else ""))
        kind, count = row["resourceType"], row["referenceCount"]
        require(kind in _RESOURCE_TYPES and kind not in result and type(count) is int
                and 0 < count < 2**31, "INVALID_REFERENCE_RESOURCE")
        ids = None
        if supplied:
            items = row["references"]
            require(type(items) is list and len(items) == count <= 4096, "REFERENCE_COVERAGE")
            ids = []
            for item in items:
                fields(item, "referenceId")
                ids.append(uid(item["referenceId"]))
            require(len(set(ids)) == count, "DUPLICATE_REFERENCE")
        result[kind] = Reference(count=count, ids=ids)
    return result


def _unresolved(networks: dict, zones: dict) -> dict[str, list[str]]:
    tags, names = set(), set()
    for row in networks.values():
        fields(row, unifi_network.COMMON)
        unifi_network.gateway_fields(row)
        name = label(row["name"]).casefold()
        require(row["vlanId"] not in tags and name not in names and uid(row["zoneId"]) in zones,
                "NETWORK_MISMATCH")
        tags.add(row["vlanId"])
        names.add(name)
    names.clear()
    seen, unresolved = set(), {}
    for zone_id, zone in zones.items():
        fields(zone, "id name networkIds metadata")
        unifi_network.origin(zone, "USER_DEFINED", "SYSTEM_DEFINED")
        name = label(zone["name"]).casefold()
        members = zone["networkIds"]
        require(name not in names and type(members) is list and len(seen) + len(members) <= 4096,
                "INVALID_ZONE")
        names.add(name)
        for member in members:
            require(uid(member) not in seen, "DUPLICATE_MEMBERSHIP")
            seen.add(member)
            if member in networks:
                require(networks[member]["zoneId"] == zone_id, "ZONE_MISMATCH")
            else:
                unresolved.setdefault(zone_id, []).append(member)
    require(networks.keys() <= seen, "MISSING_MEMBERSHIP")
    return unresolved


def _diagnostic_policies(pages: list, revision: str, zones: dict) -> dict:
    # Only diagnostics admit a single, explicitly empty policy page.
    grouped = {origin: {} for origin in _ORIGINS}
    if len(pages) == 1 and pages[0]["data"] == []:
        page = pages[0]
        require(all(type(page[k]) is int and page[k] == 0 for k in ("offset", "count", "totalCount"))
                and type(page["limit"]) is int and 0 < page["limit"] <= 256, "INCOMPLETE_PAGE")
        return grouped
    for key, row in rows(pages, revision, 1024).items():
        policy = unifi_network.simple_policy(row, *_ORIGINS)
        require(policy["source"] in zones and policy["destination"] in zones, "UNKNOWN_POLICY_ZONE")
        grouped[row["metadata"]["origin"]][key] = policy
    return grouped


def diagnose(raw: bytes, *, site: str) -> Diagnostic:
    """Inspect one synthetic diagnostic envelope. No worker pin, profile or evidence."""
    try:
        doc = _decode(raw)
        fields(doc, "contract revision info networks networkReferences zones policies ordering")
        require(doc["contract"] == DIAGNOSTIC, "INVALID_DIAGNOSTIC")
        uid(site)
        rev = label(doc["revision"])
        info = unifi_network.response(doc["info"], site, rev)
        require(info == {"applicationVersion": unifi_network.VERSION}, "VERSION_MISMATCH")
        networks = rows(unifi_network.pages(doc["networks"], site, rev, 256), rev, 256)
        zones = rows(unifi_network.pages(doc["zones"], site, rev, 32), rev, 32)
        unresolved = _unresolved(networks, zones)
        reports = unifi_network.by_network(doc["networkReferences"], site, rev, networks)
        references = {key: _references(body) for key, body in reports.items()}
        grouped = _diagnostic_policies(unifi_network.pages(doc["policies"], site, rev, 1024), rev, zones)
        pairs = unifi_network.order_pairs(doc["ordering"], site, rev, zones)
        _ordered_ids(pairs, rev, zones, grouped["USER_DEFINED"])
        return Diagnostic(mode="diagnostic_only", grantable=False, site=site, revision=rev,
                          references=references, unresolved_members=unresolved,
                          policies_by_origin=grouped, user_order=pairs)
    except Hold:
        raise
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError, IndexError):
        raise Hold("INVALID_DIAGNOSTIC") from None
