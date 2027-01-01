"""Synthetic only. A diagnostic report cannot be a qualification observation."""
from dataclasses import asdict, replace
from hashlib import sha256
from itertools import product
from types import SimpleNamespace

import pytest

from hitl_mcp_proxy.unifi_inventory import inventory_handler
from hitl_mcp_proxy.unifi_plan import Hold, TOOL
from hitl_mcp_proxy.unifi_replay import CONTRACT, DIAGNOSTIC, MAX_BYTES, Replay, diagnose
from hitl_mcp_proxy.unifi_worker import Qualification, configuration
from test_unifi_network import responses
from test_unifi_replay import encode, key


def example():
    _, _, doc = responses()
    return dict(contract=DIAGNOSTIC, **{k: doc[k] for k in (
        "revision", "info", "networks", "networkReferences", "zones", "policies", "ordering")})


def inspect(doc):
    return diagnose(encode(doc), site=key(1))


def large(policy_count=450):
    doc = example()

    def frame(body, **context):
        return dict(siteId=key(1), revision="r1", body=body, **context)

    def pages(rows):
        return [frame(dict(offset=i, count=len(rows[i:i+50]), totalCount=len(rows),
                           limit=50, data=rows[i:i+50])) for i in range(0, len(rows), 50)]

    zones = [dict(id=key(i+10), name=f"Z-{i}", metadata=dict(origin="USER_DEFINED"), networkIds=[])
             for i in range(12)]
    zones[-1]["networkIds"].append(key(9999))
    networks, refs = [], []
    for i in range(22):
        zone = zones[i % len(zones)]
        uid = key(100+i)
        zone["networkIds"].append(uid)
        networks.append(dict(id=uid, zoneId=zone["id"], name=f"N-{i}", management="GATEWAY",
                             metadata=dict(origin="USER_DEFINED"), default=False, vlanId=100+i, enabled=True))
        resources = [dict(resourceType="CLIENT", referenceCount=i+1),
                     dict(resourceType="DEVICE", referenceCount=2,
                          references=[dict(referenceId=key(500+i)), dict(referenceId=key(700+i))])]
        refs.append(frame(dict(referenceResources=resources), networkId=uid))

    pairs = list(product([z["id"] for z in zones], repeat=2))
    ordering = [frame(dict(orderedFirewallPolicyIds=dict(beforeSystemDefined=[], afterSystemDefined=[])),
                      sourceFirewallZoneId=a, destinationFirewallZoneId=b) for a, b in pairs]
    rules = []
    for i in range(policy_count):
        source, dest = pairs[i % len(pairs)]
        origin = "USER_DEFINED" if i < 300 else ("SYSTEM_DEFINED" if i < 400 else "DERIVED")
        rule = dict(doc["policies"][0]["body"]["data"][0], id=key(1000+i), index=i,
                    name=f"Policy-{i}", source=dict(zoneId=source), destination=dict(zoneId=dest),
                    metadata=dict(origin=origin), enabled=i % 5 != 0)
        rules.append(rule)
        if origin == "USER_DEFINED":
            groups = ordering[i % len(pairs)]["body"]["orderedFirewallPolicyIds"]
            groups["beforeSystemDefined" if i < 144 else "afterSystemDefined"].append(rule["id"])
    return dict(doc, networks=pages(networks), networkReferences=refs[::-1],
                zones=pages(zones), policies=pages(rules), ordering=ordering)


def test_large_mixed_site():
    doc = large()
    report = inspect(doc)
    assert report["mode"] == "diagnostic_only" and report["grantable"] is False
    assert len(report["references"]) == 22
    assert report["references"][key(100)] == {
        "CLIENT": {"count": 1, "ids": None}, "DEVICE": {"count": 2, "ids": [key(500), key(700)]}}
    assert report["references"][key(121)]["CLIENT"]["count"] == 22
    assert report["unresolved_members"] == {key(21): [key(9999)]}
    grouped = report["policies_by_origin"]
    assert {k: len(v) for k, v in grouped.items()} == {"USER_DEFINED": 300, "SYSTEM_DEFINED": 100, "DERIVED": 50}
    assert grouped["USER_DEFINED"][key(1000)]["enabled"] is False
    assert len(report["user_order"]) == 144
    first = report["user_order"][0]
    assert first["source"] == first["destination"] == key(10)
    assert first["beforeSystemDefined"] == [key(1000)]
    assert first["afterSystemDefined"] == [key(1144), key(1288)]
    doc["policies"][8]["body"]["offset"] -= 1
    with pytest.raises(Hold, match="INCOMPLETE_PAGE"):
        inspect(doc)


@pytest.mark.parametrize("empty", [True, False])
def test_no_user_rules(empty):
    doc = example()
    page = doc["policies"][0]["body"]
    if empty:
        page.update(count=0, totalCount=0, data=[])
    else:
        page["data"][0]["metadata"]["origin"] = "SYSTEM_DEFINED"
    doc["ordering"][1]["body"]["orderedFirewallPolicyIds"]["afterSystemDefined"] = []
    report = inspect(doc)
    groups = report["policies_by_origin"]
    assert groups["USER_DEFINED"] == {}
    assert len(groups["SYSTEM_DEFINED"]) == int(not empty)
    if empty:
        page["count"] = False
    else:
        page["data"][0]["source"]["zoneId"] = key(500)
    with pytest.raises(Hold):
        inspect(doc)


@pytest.mark.parametrize("resource", [
    dict(resourceType="CLIENT", referenceCount=count) for count in (True, -1, 0, 2**31, "1")
] + [dict(resourceType="OTHER", referenceCount=1),
     dict(resourceType="DEVICE", referenceCount=1, references=None),
     dict(resourceType="WAN", referenceCount=2, references=[dict(referenceId=key(5))]),
     dict(resourceType="WIFI", referenceCount=2, references=[dict(referenceId=key(6))]*2),
     dict(resourceType="CLIENT", referenceCount=1, references=[dict(referenceId=key(0))]),
     dict(resourceType="CLIENT", referenceCount=1, references=[dict(referenceId="bad")])])
def test_bad_reference(resource):
    doc = example()
    doc["networkReferences"][0]["body"]["referenceResources"] = [resource]
    with pytest.raises(Hold):
        inspect(doc)


@pytest.mark.parametrize("change", [
    lambda d: d.update(contract=CONTRACT), lambda d: d.update(evidence={}),
    lambda d: d["info"]["body"].update(applicationVersion="11.1.68"),
    lambda d: d["networkReferences"].clear(),
    lambda d: d["networkReferences"][0].update(networkId=key(99)),
    lambda d: d["networkReferences"][0].update(siteId=key(99)),
    lambda d: d["networkReferences"][0].update(revision="r2"),
    lambda d: d["networkReferences"][0]["body"].update(
        referenceResources=[dict(resourceType="NEXT_AI", referenceCount=1)]*2),
    lambda d: d["zones"][0]["body"]["data"][0].update(networkIds=[]),
    lambda d: d["networks"][0]["body"]["data"][0].update(zoneId=key(11)),
    lambda d: d["networks"][0]["body"]["data"][0].update(management="SWITCH"),
    lambda d: d["zones"][1]["body"]["data"][0].update(networkIds=[key(30)]*2),
    lambda d: d["policies"][0]["body"]["data"][0].update(metadata=dict(origin="UNKNOWN")),
    lambda d: d["policies"][0]["body"]["data"][0]["source"].update(trafficFilter={}),
    lambda d: d["policies"][0]["body"]["data"][0].update(metadata=dict(origin="DERIVED")),
    lambda d: d["ordering"].pop(0),
    lambda d: d["ordering"][0].update(destinationFirewallZoneId=key(11)),
    lambda d: d["ordering"][1]["body"]["orderedFirewallPolicyIds"].update(beforeSystemDefined=[key(3)]),
    lambda d: d["ordering"][1]["body"]["orderedFirewallPolicyIds"].update(afterSystemDefined=[]),
])
def test_closed_contract(change):
    doc = example()
    change(doc)
    with pytest.raises(Hold):
        inspect(doc)


def test_distinct_member_limit_across_zones():
    doc = example()
    members = doc["zones"][1]["body"]["data"][0]["networkIds"]
    members.extend(key(100+i) for i in range(4095))  # One known member in another zone.
    assert len(inspect(doc)["unresolved_members"][key(13)]) == 4095
    members.append(key(9999))
    with pytest.raises(Hold, match="INVALID_ZONE"):
        inspect(doc)


def test_supplied_reference_limit():
    doc = example()
    items = [dict(referenceId=key(100+i)) for i in range(4096)]
    row = dict(resourceType="CLIENT", referenceCount=len(items), references=items)
    doc["networkReferences"][0]["body"]["referenceResources"].append(row)
    assert len(inspect(doc)["references"][key(2)]["CLIENT"]["ids"]) == 4096
    items.append(dict(referenceId=key(9999)))
    row["referenceCount"] = len(items)
    with pytest.raises(Hold, match="REFERENCE_COVERAGE"):
        inspect(doc)


def test_origin_contracts_stay_distinct():
    p, pin, replay = responses()
    rule = replay["policies"][0]["body"]["data"][0]
    source = Replay(pin, p, lambda: encode(replay), lambda: 1000)
    for origin in ("SYSTEM_DEFINED", "DERIVED"):
        rule["metadata"]["origin"] = origin
        with pytest.raises(Hold, match="UNSUPPORTED_ORIGIN"):
            source()
    del rule["metadata"]
    with pytest.raises(Hold, match="INVALID_FIELDS"):
        source()


def test_unmatched_members_and_rule_directions():
    doc = example()
    for zone in doc["zones"][0]["body"]["data"][:2]:
        zone["networkIds"].append(key(60))
    with pytest.raises(Hold, match="DUPLICATE_MEMBERSHIP"):
        inspect(doc)
    doc = large()
    doc["policies"][-1]["body"]["data"][-1]["destination"]["zoneId"] = key(99)
    with pytest.raises(Hold, match="UNKNOWN_POLICY_ZONE"):
        inspect(doc)
    doc = example()
    doc["ordering"][1]["body"], doc["ordering"][6]["body"] = doc["ordering"][6]["body"], doc["ordering"][1]["body"]
    with pytest.raises(Hold, match="POLICY_MISMATCH"):
        inspect(doc)


def test_bounded_diagnostic():
    for raw in (b'{"contract":1,"contract":1}', b'x'*(MAX_BYTES+1), b'\xff', b'null', b'['*2000):
        with pytest.raises(Hold):
            diagnose(raw, site=key(1))


@pytest.mark.parametrize("factory", [example, large])
def test_worker_rejects_diagnostic_even_with_matching_digest(tmp_path, factory):
    _, _, replay = responses()
    doc = factory()
    report = inspect(doc)
    with pytest.raises(Hold):
        inspect(replay)
    assert not report["grantable"]
    assert_worker_refusal(tmp_path, doc, report)


def assert_worker_refusal(tmp_path, *payloads):
    profile, pin, _ = responses()
    clock = lambda: 1000
    for payload in payloads:
        data = encode(payload)
        path = tmp_path / "inventory.replay.json"
        path.write_bytes(data)
        for current in (pin, replace(pin, contract=CONTRACT)):
            with pytest.raises(Hold, match="INVALID_FIELDS"):
                Replay(current, profile, lambda: data, clock)()
            cfg = dict(domain="unifi", worker_socket=str(tmp_path / "inventory-replay.sock"),
                       unifi_replay_inventory=dict(profile=profile, pin=asdict(current),
                                                   capture_sha256=sha256(data).hexdigest()))
            with pytest.raises(Hold, match="INVALID_FIELDS"):
                inventory_handler(cfg, tmp_path, clock=clock)
        with pytest.raises(Hold, match="INVALID_PIN"):
            Replay(replace(pin, contract=DIAGNOSTIC), profile, lambda: data, clock)
        path.write_bytes(encode(dict(profile=profile, observation=payload)))
        with pytest.raises(Hold, match="INVALID_FIELDS"):
            configuration(dict(domain="unifi", unifi_fixture=str(path), trust="unused", key="unused",
                               state_db="unused", worker_socket="unused", ledger_socket="unused"))
        verifier = SimpleNamespace(domain="unifi", state_db_path=tmp_path / "fixture.db", _clock=clock)
        handle = Qualification(verifier, profile, lambda: payload).handler(None)
        for method, args in (("fixture_inventory", {}), ("fixture_preview", dict(operation="install")),
                             ("resolve", dict(tool=TOOL, params=dict(operation="install", plan_digest="a"*64)))):
            assert handle(method, args) == {"ok": False, "code": "INVALID_FIELDS"}
