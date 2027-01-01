"""Synthetic Network 11.1.69 shapes. No HTTP client or site data."""
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
from ipaddress import IPv4Network

import pytest

from hitl_mcp_proxy.unifi_inventory import inventory_handler
from hitl_mcp_proxy.unifi_network import CONTRACT
from hitl_mcp_proxy.unifi_plan import Hold
from hitl_mcp_proxy.unifi_replay import Replay
from hitl_mcp_proxy.unifi_worker import Qualification
from hitl_worker_sdk.verifier import WorkerVerifier
from test_unifi_fixture import ip
from test_unifi_mcp import lab, portal  # noqa: F401
from test_unifi_recovery import interrupt, make_site
from test_unifi_replay import encode, key, transcript


def responses(now=1000):
    profile, pin, doc = transcript(now)
    pin = replace(pin, version="11.1.69", contract=CONTRACT)
    doc["pin"] = asdict(pin)

    def frame(body, **context):
        return dict(siteId=pin.site, revision="r1", body=body, **context)

    doc["info"] = frame(dict(applicationVersion="11.1.69"))
    overview = doc["networks"][0]["data"][0]
    subnet = IPv4Network(overview.pop("subnet"))
    overview.update(management="GATEWAY", default=False, metadata=dict(origin="USER_DEFINED"),
                    zoneId=overview.pop("firewallZoneId"))
    detail = dict(deepcopy(overview), cellularBackupEnabled=False, internetAccessEnabled=False,
                  isolationEnabled=True, mdnsForwardingEnabled=False,
                  ipv4Configuration=dict(hostIpAddress=str(subnet[1]), prefixLength=subnet.prefixlen,
                                         autoScaleEnabled=False))
    doc["networkDetails"] = [frame(detail, networkId=key(2))]
    doc["networkReferences"] = [frame(dict(referenceResources=[]), networkId=key(2))]
    doc["zoneRoles"] = {}
    for page in doc["zones"]:
        for zone in page["data"]:
            doc["zoneRoles"][zone["name"]] = zone["id"]
            zone.update(name="Zone-" + zone["name"], metadata=dict(origin="SYSTEM_DEFINED"))
    rule = doc["policies"][0]["data"][0]
    rule.update(action=dict(type="BLOCK"), ipProtocolScope=dict(ipVersion="IPV4"),
                source=dict(zoneId=rule["source"]), destination=dict(zoneId=rule["destination"]),
                index=1, metadata=dict(origin="USER_DEFINED"), name="Rule-a",
                loggingEnabled=True, reportFlowEnabled=False)
    for collection in ("networks", "zones", "policies"):
        for i, page in enumerate(doc[collection]):
            page.pop("revision")
            doc[collection][i] = frame(page)
    doc["ordering"] = [
        frame(dict(orderedFirewallPolicyIds={k: order[k] for k in ("beforeSystemDefined", "afterSystemDefined")}),
              sourceFirewallZoneId=order["source"], destinationFirewallZoneId=order["destination"])
        for order in doc["ordering"]]
    return profile, pin, doc


def read(profile, pin, doc):
    return Replay(pin, profile, lambda: encode(doc), lambda: 1000).capture()


def regroup(doc):
    groups = doc["ordering"][1]["body"]["orderedFirewallPolicyIds"]
    groups["beforeSystemDefined"].append(groups["afterSystemDefined"].pop())


def test_projection_and_no_fallback():
    p, pin, doc = responses()
    previous = transcript(1000)
    current, old = read(p, pin, doc), read(*previous)
    assert current.observation.pop("revision") != old.observation.pop("revision")
    assert current.observation == old.observation
    for wrong in (replace(pin, version="11.1.68"), replace(pin, contract="unifi-replay-v1")):
        with pytest.raises(Hold):
            read(p, wrong, dict(doc, pin=asdict(wrong)))
    with pytest.raises(Hold):
        read(p, pin, dict(previous[2], pin=asdict(pin)))


def test_role_key_order_does_not_change_observation():
    p, pin, doc = responses()
    initial = read(p, pin, doc)
    doc["zoneRoles"] = dict(reversed(doc["zoneRoles"].items()))
    assert read(p, pin, doc) == initial


def test_inventory_only(tmp_path):
    p, pin, doc = responses()
    path = tmp_path / "inventory.replay.json"
    path.write_bytes(encode(doc))
    cfg = dict(domain="unifi", worker_socket=str(tmp_path / "inventory-replay.sock"),
               unifi_replay_inventory=dict(profile=p, pin=asdict(pin), capture_sha256=sha256(encode(doc)).hexdigest()))
    handle = inventory_handler(cfg, tmp_path, clock=lambda: 1000)
    assert handle("catalog", {})["tools"] == []
    assert handle("fixture_inventory", {})["inventory"] == read(p, pin, doc).observation
    assert handle("fixture_preview", {})["code"] == "INVENTORY_ONLY"
    regroup(doc)
    path.write_bytes(encode(doc))
    assert handle("fixture_inventory", {}) == {"ok": False, "code": "CAPTURE_CHANGED"}


def test_order_independent_join_and_complete_reports():
    p, pin, doc = responses()
    page = doc["networks"][0]["body"]
    extra = dict(page["data"][0], id=key(4), name="Base", default=True, vlanId=1, zoneId=key(11))
    page["data"].append(extra)
    page.update(count=2, totalCount=2)
    doc["zones"][0]["body"]["data"][1]["networkIds"].append(key(4))
    detail = deepcopy(doc["networkDetails"][0])
    detail["networkId"] = key(4)
    detail["body"].update(extra)
    detail["body"]["ipv4Configuration"]["hostIpAddress"] = ip(2, 1)
    doc["networkDetails"].insert(0, detail)
    refs = doc["networkReferences"]
    refs.append(dict(refs[0], networkId=key(4)))
    assert read(p, pin, doc).observation["networks"][1]["subnet"] == ip(2, 0) + "/24"
    refs[1]["networkId"] = key(2)
    with pytest.raises(Hold, match="NETWORK_COVERAGE"):
        read(p, pin, doc)
    refs[1]["networkId"] = key(4)
    detail["body"]["ipv4Configuration"]["hostIpAddress"] = ip(90, 10)
    with pytest.raises(Hold, match="NETWORK_MISMATCH"):
        read(p, pin, doc)


@pytest.mark.parametrize("path,value", [
    ("info.body.applicationVersion", "11.1.68"), ("info.siteId", key(2)),
    ("networks.0.body.revision", "r1"), ("zones.1.revision", "different"),
    ("zones.1.body.count", True), ("networkDetails", []), ("networkReferences", []),
    ("networkReferences.0.networkId", key(9)), ("networkDetails.0.siteId", key(7)),
    ("networkDetails.0.body.id", key(4)), ("networkDetails.0.body.enabled", 1),
    ("networkDetails.0.body.management", "SWITCH"), ("networkDetails.0.body.default", 0),
    ("networks.0.body.data.0.metadata.origin", "SYSTEM_DEFINED"),
    ("networkDetails.0.body.ipv6Configuration", {}), ("networkDetails.0.body.isolationEnabled", 0),
    ("networkDetails.0.body.ipv4Configuration.additionalHostIpSubnets", []),
    ("networkDetails.0.body.ipv4Configuration.hostIpAddress", ip(90, 0)),
    ("networkDetails.0.body.ipv4Configuration.hostIpAddress", ip(90, 255)),
    ("networkDetails.0.body.ipv4Configuration.prefixLength", True),
    ("networkDetails.0.body.ipv4Configuration.prefixLength", 31),
    ("networkDetails.0.body.ipv4Configuration.autoScaleEnabled", True),
    ("networkReferences.0.body.referenceResources", [dict(resourceType="CLIENT", referenceCount=1)]),
    ("networkReferences.0.body.referenceResources", [dict(resourceType="WAN", referenceCount=False)]),
    ("networkReferences.0.body.referenceResources", [dict(resourceType="DEVICE", referenceCount=0)]),
    ("zoneRoles.management", key(11)), ("zones.0.body.data.0.networkIds", []),
    ("zones.0.body.data.0.name", "test-zone"), ("zones.0.body.data.0.name", "INTERNAL"),
    ("zones.0.body.data.0.name", "Zone-internal"), ("zones.0.body.data.0.metadata.origin", "DERIVED"),
    ("policies.0.body.data.0.metadata.origin", "SYSTEM_DEFINED"),
    ("policies.0.body.data.0.index", True), ("policies.0.body.data.0.loggingEnabled", 1),
    ("policies.0.body.data.0.ipProtocolScope.ipVersion", "IPV6"),
    ("policies.0.body.data.0.source.trafficFilter", {}), ("policies.0.body.data.0.source.zoneId", key(11)),
    ("policies.0.body.data.0.action", dict(type="ALLOW")),
    ("policies.0.body.data.0.action", dict(type="ALLOW", allowReturnTraffic=True)),
    ("policies.0.body.data.0.action", dict(type="REJECT")),
    ("ordering.0.destinationFirewallZoneId", key(11)), ("ordering.1.revision", "other"),
    ("ordering.1.body.orderedFirewallPolicyIds.afterSystemDefined", []),
    ("ordering.1.body.orderedFirewallPolicyIds.beforeSystemDefined", [key(3)]),
    ("evidence.dependencies", ["external"]), ("evidence.checks.order_verified", False),
])
def test_reject(path, value):
    p, pin, doc = responses()
    node = doc
    *parts, last = path.split(".")
    for part in parts:
        node = node[int(part)] if isinstance(node, list) else node[part]
    node[last] = value
    with pytest.raises(Hold):
        read(p, pin, doc)


def test_management_role_and_required_evidence():
    p, pin, doc = responses()
    doc["zoneRoles"].update(management=key(11), internal=key(10))
    with pytest.raises(Hold, match="MANAGEMENT_ZONE"):
        read(p, pin, doc)
    for section, field in (("networkDetails", "cellularBackupEnabled"), ("networkReferences", "referenceResources"),
                           ("ordering", "orderedFirewallPolicyIds"), ("networkDetails", "zoneId")):
        p, pin, doc = responses()
        del doc[section][0]["body"][field]
        with pytest.raises(Hold):
            read(p, pin, doc)


@pytest.mark.parametrize("change", ["group", "flag", "policy", "name"])
def test_unprojected_changes_bind_both_digests(change):
    p, pin, doc = responses()
    initial = read(p, pin, doc)
    if change == "group":
        regroup(doc)
    elif change == "flag":
        doc["networkDetails"][0]["body"]["mdnsForwardingEnabled"] = True
    elif change == "name":
        doc["zones"][0]["body"]["data"][0]["name"] = "Renamed"
    else:
        doc["policies"][0]["body"]["data"][0].update(enabled=False, action=dict(type="ALLOW", allowReturnTraffic=False))
    changed = read(p, pin, doc)
    assert changed.background != initial.background
    assert changed.observation.pop("revision") != initial.observation.pop("revision")
    assert changed.observation == initial.observation


@pytest.mark.parametrize("drift", [True, False])
def test_approval(lab, drift):
    p, pin, doc = responses(lab.now[0])

    def clock():
        return lab.now[0]

    verifier = WorkerVerifier(domain="unifi", trust=lab.trust, attest_priv_key=lab.wk,
                              state_db_path=lab.tmp_path / "network.db", freeze_file=lab.freeze, clock=clock)
    source = Replay(pin, p, lambda: encode(doc), clock)
    lab.gateway.workers["unifi"] = Qualification(verifier, p, source).handler(lab.peer("unifi"))
    cs, _ = lab.propose()
    lab.approve(cs)
    if drift:
        regroup(doc)
    result = lab.call("run_step", dict(cs_id=cs, step=1, epoch=1))
    if drift:
        assert not result["ok"] and "DRIFT" in result["code"]
        assert lab.call("unifi_inventory")["state"]["generation"] == 0
    else:
        assert result["state"] == "COMPLETED"


@pytest.mark.parametrize("phase", ["before", "restart", "unchanged"])
def test_recovery(tmp_path, phase):
    site = make_site(tmp_path, responses)
    site.crash()
    site.now[0] = 1600
    first = site.capture(1600, 2)
    if phase == "before":
        regroup(first)
    watch = site.observer(first, hook=interrupt("inverse_committed"))
    ticket = watch.recovery_ticket()
    if phase == "before":
        assert watch.supervise(ticket=ticket) == "HOLD"
        assert site.state()[0]["owned"]
        return
    with pytest.raises(SystemExit):
        watch.supervise(ticket=ticket)
    post = site.capture(1601, 3)
    if phase == "restart":
        regroup(post)
    assert site.observer(post).supervise(ticket=ticket) == ("HOLD" if phase == "restart" else "RECOVERED")
    assert not site.state()[0]["owned"]
