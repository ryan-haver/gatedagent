"""Closed UniFi qualification model. No API client, credential or live operation."""
from ipaddress import IPv4Address, IPv4Network
import re

from hitl_core.canonical import canonical_bytes, sha256_hex

TOOL = "qualify_network"
OPERATIONS = ("install", "open_test", "close_test", "retire")
FRESH_SECONDS = 300
RECOVERY_SECONDS = 600
ALLOW_SECONDS = 300
# RFC 1918 network prefixes in network byte order, independent of site inventory.
PRIVATE = tuple(IPv4Network((bytes(octets), bits)) for octets, bits in (
    ((10, 0, 0, 0), 8), ((172, 16, 0, 0), 12), ((192, 168, 0, 0), 16)))
BOUNDARIES = ("management", "internal", "gateway", "external", "vpn", "other")
CHECKS = ("complete", "console", "management", "supervisor", "l2_guard", "ipv6_guard",
          "device_bindings", "deny_defaults", "order_verified")


class Hold(ValueError):
    """Stable reason returned to the broker instead of raw provider data."""


def require(condition, code):
    if not condition:
        raise Hold(code)


def digest(value):
    return sha256_hex(canonical_bytes(value))


def fields(obj, names):
    require(type(obj) is dict and obj.keys() == set(names.split()), "INVALID_FIELDS")


def label(value):
    require(type(value) is str and re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", value), "INVALID_LABEL")
    return value


def private(value, network=False):
    try:
        require(type(value) is str, "INVALID_ADDRESS")
        parsed = IPv4Network(value) if network else IPv4Address(value)
    except ValueError:
        raise Hold("INVALID_ADDRESS") from None
    require(str(parsed) == value and any(parsed.subnet_of(p) if network else parsed in p for p in PRIVATE),
            "PRIVATE_IPV4_REQUIRED")
    return parsed


def vid(value):
    require(type(value) is int and 1 <= value <= 4094, "INVALID_VLAN")
    return value


def unique(items, parse, limit=256):
    require(type(items) is list and len(items) <= limit, "INVALID_LIST")
    parsed = [parse(x) for x in items]
    require(len(parsed) == len(set(parsed)), "DUPLICATE_VALUE")
    return parsed


def validate_profile(p):
    fields(p, "mode site name owner vlan subnet gateway guest sources path protected min_tier host management")
    label(p["host"])
    require(p["mode"] == "fixture" and p["min_tier"] in ("H1", "H2"), "FIXTURE_ONLY")
    for key in ("site", "name", "owner"):
        label(p[key])
    protected = unique(p["protected"], vid)
    require(vid(p["management"]) in protected and p["management"] > 1, "INVALID_MANAGEMENT")
    require(protected and vid(p["vlan"]) > 1 and p["vlan"] not in protected, "PROTECTED_VLAN")
    require(unique(p["path"], label, 16), "MISSING_PATH")
    net = private(p["subnet"], True)
    guest = private(p["guest"])
    require(16 <= net.prefixlen <= 29 and private(p["gateway"]) == net[1]
            and net[1] < guest < net.broadcast_address, "INVALID_HOST_RANGE")
    require(type(p["sources"]) is dict and 1 <= len(p["sources"]) <= 3, "INVALID_SOURCES")
    unique(list(p["sources"]), label)
    require(all(a not in net for a in unique(list(p["sources"].values()), private)), "SOURCE_IN_TARGET")
    return net


def validate_observation(p, obs, now, *, closing_exception=False):
    net = validate_profile(p)
    fields(obs, "site revision observed_at networks prefixes routes reservations clients zones policies trunks "
                "checks host dependencies endpoints")
    require(obs["site"] == p["site"], "SITE_MISMATCH")
    label(obs["revision"])
    stamp = obs["observed_at"]
    require(type(stamp) is int and 0 <= now - stamp < FRESH_SECONDS, "STALE_SNAPSHOT")
    fields(obs["checks"], " ".join(CHECKS))
    for check in CHECKS:
        if closing_exception and check == "management" and obs["checks"][check] is False:
            continue
        require(obs["checks"][check] is True, "MISSING_" + check.upper())
    require(type(obs["networks"]) is list and 0 < len(obs["networks"]) <= 256, "INCOMPLETE_NETWORKS")
    seen = set()
    for row in obs["networks"]:
        fields(row, "name vlan subnet")
        tag = vid(row["vlan"])
        require(tag not in seen and tag != p["vlan"] and label(row["name"]).casefold() != p["name"].casefold(),
                "NETWORK_CONFLICT")
        seen.add(tag)
        require(not net.overlaps(private(row["subnet"], True)), "SUBNET_CONFLICT")
    require(set(p["protected"]) <= seen, "MISSING_PROTECTED_NETWORK")
    for key in ("prefixes", "routes"):
        for prefix in unique(obs[key], lambda value: private(value, True)):
            require(not net.overlaps(prefix), "SUBNET_CONFLICT")
    reservations = obs["reservations"]
    require(type(reservations) is dict and len(reservations) <= 512, "INVALID_RESERVATIONS")
    unique(list(reservations), label, 512)
    addresses = unique(list(reservations.values()), private, 512) + unique(obs["clients"], private, 512)
    require(not any(ip in net for ip in addresses), "ADDRESS_CONFLICT")
    require(all(reservations.get(k) == v for k, v in p["sources"].items()), "DEVICE_MISMATCH")
    zones = unique(obs["zones"], label)
    require(set(BOUNDARIES) <= set(zones) and p["name"].casefold() not in {z.casefold() for z in zones},
            "ZONE_CONFLICT")
    require(unique(obs["policies"], label, 1024), "MISSING_POLICY_ORDER")
    require(type(obs["trunks"]) is dict and list(sorted(obs["trunks"])) == sorted(p["path"]), "PATH_MISMATCH")
    for port in p["path"]:
        t = obs["trunks"][port]
        fields(t, "native tagged")
        require(vid(t["native"]) == 1 and {p["vlan"], p["management"]} <= set(unique(t["tagged"], vid)),
                "TRUNK_NOT_VERIFIED")
    host = obs["host"]
    fields(host, "id pvid management tagged address_on_target")
    label(host["id"])
    tags = unique(host["tagged"], vid)
    require(host["id"] == p["host"] and vid(host["pvid"]) == 1 and vid(host["management"]) == p["management"]
            and host["management"] in tags and host["address_on_target"] is False, "HOST_GUARD")
    require(obs["dependencies"] == [], "ACTIVE_DEPENDENCIES")
    require(obs["endpoints"] in ([], [p["guest"]]), "UNEXPECTED_ENDPOINT")
    require(not obs["endpoints"] or p["vlan"] in tags, "GUEST_PATH_UNVERIFIED")


def image(p, phase):
    """Only the dedicated, owned delta. Existing zones and order are never rewritten."""
    if phase == "absent":
        return {}
    resource = {"owner": p["owner"], "zone": p["name"], "vlan": p["vlan"],
                "id": digest(p)[:24], "deny_new_both_directions": list(BOUNDARIES)}
    if phase == "zone":
        return resource
    resource.update(name=p["name"], subnet=p["subnet"], gateway=p["gateway"], dhcp=False,
                    routed_ipv6=False, ra=False, mdns=False, upnp=False, internet=False, allows=[])
    if phase == "listening":
        resource["allows"] = [{"from": ip + "/32", "to": p["guest"] + "/32", "protocol": "tcp",
                               "port": 443, "reply": "established"}
                              for ip in sorted(p["sources"].values())]
    return resource


def plan(p, obs, state, operation, now):
    require(operation in OPERATIONS, "UNSUPPORTED_OPERATION")
    validate_observation(p, obs, now)
    fields(state, "generation owned")
    require(type(state["generation"]) is int and state["generation"] >= 0, "INVALID_GENERATION")
    before, after = {"install": ("absent", "isolated"), "open_test": ("isolated", "listening"),
                     "close_test": ("listening", "isolated"), "retire": ("isolated", "absent")}[operation]
    require(digest(state["owned"]) == digest(image(p, before)), "OWNERSHIP_OR_STATE_CHANGED")
    if operation == "open_test":
        require(obs["endpoints"] == [p["guest"]] and p["vlan"] in obs["host"]["tagged"], "EMPTY_GUEST_REQUIRED")
    if operation in ("install", "retire"):
        require(not obs["endpoints"] and p["vlan"] not in obs["host"]["tagged"], "DISCONNECT_FIRST")
    target = f"unifi:fixture:{p['site']}:vlan:{p['vlan']}"
    undo = {"install": "remove owned network then zone", "open_test": "remove temporary HTTPS allows",
            "close_test": "keep closed, never reopen", "retire": "stop and reconcile, never recreate"}[operation]
    effect = (f"SIMULATION ONLY | {operation} {target} {p['name']} {p['subnet']} via {p['gateway']} | "
              f"{before} to {after} | {undo}")
    result = dict(mode="fixture", operation=operation, target=target, effect=effect, profile=digest(p),
                  snapshot=digest(obs), generation=state["generation"], observed_at=obs["observed_at"],
                  valid_before=obs["observed_at"] + FRESH_SECONDS, before=image(p, before), after=image(p, after),
                  dependencies={"host": obs["host"], "path": p["path"], "endpoints": obs["endpoints"],
                                "bindings": p["sources"], "protected": p["protected"]},
                  impact="Owned zone only. Preserve other policy order, management, trunks and host configuration.",
                  verification=list(CHECKS), rollback=undo, recovery_seconds=RECOVERY_SECONDS,
                  allow_seconds=ALLOW_SECONDS if operation == "open_test" else 0,
                  action_class="D", min_tier=p["min_tier"])
    return dict(result, plan_digest=digest(result))
