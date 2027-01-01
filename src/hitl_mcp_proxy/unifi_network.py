"""Strict subset of Network 11.1.69 GET bodies inside a synthetic replay envelope."""
from ipaddress import IPv4Network
from typing import TypedDict

from .unifi_plan import BOUNDARIES, fields, label, private, require, vid

VERSION = "11.1.69"
CONTRACT = "unifi-network-11.1.69-offline-v1"
COMMON = "id name default enabled management metadata vlanId zoneId"
FLAGS = "cellularBackupEnabled internetAccessEnabled isolationEnabled mdnsForwardingEnabled"


class Network(TypedDict):
    id: str
    name: str
    vlanId: int
    subnet: str
    firewallZoneId: str
    enabled: bool


class Policy(TypedDict):
    id: str
    source: str
    destination: str
    enabled: bool
    action: str


def response(frame: dict, site: str, revision: str, context: str = "") -> dict:
    fields(frame, "siteId revision body " + context)
    require(frame["siteId"] == site and frame["revision"] == revision, "RESPONSE_CONTEXT")
    return frame["body"]


def pages(frames: list, site: str, revision: str, limit: int) -> list[dict]:
    require(type(frames) is list and 1 <= len(frames) <= limit, "MISSING_PAGES")
    result = []
    for frame in frames:
        body = response(frame, site, revision)
        fields(body, "offset count totalCount limit data")
        result.append(dict(body, revision=revision))
    return result


def by_network(frames: list, site: str, revision: str, networks: dict) -> dict[str, dict]:
    require(type(frames) is list and len(frames) == len(networks), "NETWORK_COVERAGE")
    result = {}
    for frame in frames:
        body = response(frame, site, revision, "networkId")
        key = frame["networkId"]
        require(key in networks and key not in result, "NETWORK_COVERAGE")
        result[key] = body
    return result


def origin(row: dict, *allowed: str) -> None:
    fields(row["metadata"], "origin")
    require(row["metadata"]["origin"] in allowed, "UNSUPPORTED_ORIGIN")


def gateway_fields(row: dict) -> None:
    origin(row, "SYSTEM_DEFINED", "USER_DEFINED", "ORCHESTRATED")
    tag = vid(row["vlanId"])
    require(tag <= 4009 and row["default"] is (tag == 1) and type(row["enabled"]) is bool
            and row["management"] == "GATEWAY", "UNSUPPORTED_NETWORK")


def network(summary: dict, detail: dict, references: dict) -> Network:
    fields(references, "referenceResources")
    # Every defined resource has referenceCount >= 1, even without a list of IDs.
    require(references["referenceResources"] == [], "ACTIVE_DEPENDENCIES")
    return gateway_detail(summary, detail)


def gateway_detail(summary: dict, detail: dict) -> Network:
    """Join only the two network bodies. Reference coverage is a separate check."""
    fields(summary, COMMON)
    fields(detail, COMMON + " ipv4Configuration " + FLAGS)
    gateway_fields(summary)
    gateway_fields(detail)
    require(all(summary[k] == detail[k] for k in summary), "NETWORK_DETAIL_MISMATCH")
    require(all(type(detail[k]) is bool for k in FLAGS.split()), "INVALID_NETWORK_FLAGS")
    config = detail["ipv4Configuration"]
    fields(config, "hostIpAddress prefixLength autoScaleEnabled")
    address, bits = private(config["hostIpAddress"]), config["prefixLength"]
    require(config["autoScaleEnabled"] is False and type(bits) is int and 8 <= bits <= 30,
            "UNSUPPORTED_SUBNET")
    subnet = IPv4Network((address, bits), strict=False)
    require(address not in (subnet.network_address, subnet.broadcast_address), "INVALID_GATEWAY")
    return Network(id=summary["id"], name=summary["name"], vlanId=summary["vlanId"], subnet=str(subnet),
                   firewallZoneId=summary["zoneId"], enabled=summary["enabled"])


def boundaries(roles: dict, zones: dict, networks: dict[str, Network], profile: dict) -> dict[str, dict]:
    fields(roles, " ".join(BOUNDARIES))
    require(len(zones) == len(roles) and set(roles.values()) == set(zones), "ZONE_ROLES")
    names, result = set(), {}
    for role in BOUNDARIES:
        key = roles[role]
        zone = zones[key]
        fields(zone, "id name networkIds metadata")
        origin(zone, "USER_DEFINED", "SYSTEM_DEFINED")
        name = label(zone["name"]).casefold()
        require(name != profile["name"].casefold() and name not in names
                and (name not in BOUNDARIES or name == role), "ZONE_CONFLICT")
        names.add(name)
        result[key] = dict(id=key, name=role, networkIds=zone["networkIds"])
    for row in networks.values():
        if row["vlanId"] == profile["management"]:
            require(row["firewallZoneId"] == roles["management"], "MANAGEMENT_ZONE")
    return result


def policy(row: dict) -> Policy:
    return simple_policy(row, "USER_DEFINED")


def simple_policy(row: dict, *allowed_origins: str) -> Policy:
    """Decode a simple rule within the caller's explicit set of origins."""
    fields(row, "id name index source destination action metadata enabled ipProtocolScope "
                "loggingEnabled reportFlowEnabled")
    origin(row, *allowed_origins)
    label(row["name"])
    fields(row["source"], "zoneId")
    fields(row["destination"], "zoneId")
    require(type(row["index"]) is int and 0 <= row["index"] < 2**31
            and all(type(row[k]) is bool for k in ("enabled", "loggingEnabled", "reportFlowEnabled"))
            and row["ipProtocolScope"] == {"ipVersion": "IPV4"}, "UNSUPPORTED_POLICY")
    action = row["action"]
    if action == {"type": "BLOCK"}:
        effect = "deny"
    else:
        fields(action, "type allowReturnTraffic")
        require(action["type"] == "ALLOW" and action["allowReturnTraffic"] is False, "UNSUPPORTED_ACTION")
        effect = "allow"
    return Policy(id=row["id"], source=row["source"]["zoneId"], destination=row["destination"]["zoneId"],
                  enabled=row["enabled"], action=effect)


def translate(doc: dict, profile: dict, networks: dict, zones: dict, policies: dict) -> tuple:
    """Collections have already passed the common page and canonical ID checks."""
    site, revision = profile["site"], doc["revision"]
    info = response(doc["info"], site, revision)
    require(info == {"applicationVersion": VERSION}, "VERSION_MISMATCH")
    details = by_network(doc["networkDetails"], site, revision, networks)
    references = by_network(doc["networkReferences"], site, revision, networks)
    baseline = {k: network(row, details[k], references[k]) for k, row in networks.items()}
    mapped = boundaries(doc["zoneRoles"], zones, baseline, profile)
    rules = {k: policy(row) for k, row in policies.items()}
    return baseline, mapped, rules, order_pairs(doc["ordering"], site, revision, zones)


def order_pairs(frames: list, site: str, revision: str, zones: dict) -> list[dict]:
    require(type(frames) is list and len(frames) == len(zones)**2, "ORDER_COVERAGE")
    ordering = []
    for frame in frames:
        body = response(frame, site, revision, "sourceFirewallZoneId destinationFirewallZoneId")
        fields(body, "orderedFirewallPolicyIds")
        groups = body["orderedFirewallPolicyIds"]
        fields(groups, "beforeSystemDefined afterSystemDefined")
        ordering.append(dict(groups, revision=revision, source=frame["sourceFirewallZoneId"],
                             destination=frame["destinationFirewallZoneId"]))
    return ordering
