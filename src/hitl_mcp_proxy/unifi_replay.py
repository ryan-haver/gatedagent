"""Closed offline read adapter. Input is synthetic JSON, never a URL or MCP argument."""
from dataclasses import asdict, dataclass
import json
from uuid import UUID

from hitl_core.canonical import b64url_encode
from . import unifi_network
from .unifi_plan import Hold, digest, fields, label, private, require, validate_observation, vid

# A v1 replay shape, not an assertion about a deployed API or an export format.
CONTRACT = "unifi-replay-v1"
MAX_BYTES = 4 * 1024 * 1024


def uid(value):
    require(type(value) is str and len(value) == 36 and str(UUID(value)) == value
            and UUID(value).int != 0, "INVALID_ID")
    return value


def distinct(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "DUPLICATE_KEY")
    return obj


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
    return dict(networks=baseline, zones=[z["name"] for z in zones.values()], policies=ordered)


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
            raw = self.read()
            require(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES, "CAPTURE_SIZE")
            data = json.loads(raw.decode("utf8"), object_pairs_hook=distinct)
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
