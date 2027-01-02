"""Invented feature summaries only. No provider records, addresses or site inventory."""
from copy import deepcopy
from itertools import product

import pytest

from hitl_mcp_proxy.unifi_advisory import CONTRACT, classify
from hitl_mcp_proxy.unifi_plan import Hold
from hitl_mcp_proxy.unifi_replay import MAX_BYTES, diagnose
from test_unifi_diagnostic import assert_worker_refusal, example
from test_unifi_replay import encode, key


def exercise():
    methods = ["network_list", "network_detail", "zone_list", "pair_list", "policy_list", "policy_detail"]
    evidence = dict.fromkeys(methods, "OBSERVED")
    evidence.update(network_detail="PARTIAL", pair_list="PARTIAL", policy_detail="PARTIAL",
                    effective_order="PARTIAL", references="UNAVAILABLE")
    networks = [dict(slot=i, listed=True, detailed=i != 3, default=i == 1, kind=kind,
                     zone=i if i <= 2 else "UNKNOWN" if i == 3 else "NONE")
                for i, kind in enumerate(("LAN", "VLAN_ONLY", "WAN", "VPN"), 1)]
    pairs = [dict(source=1, destination=1, state="EMPTY"),
             dict(source=2, destination=2, state="UNKNOWN"),
             dict(source=1, destination=2, state="NONEMPTY")]
    policies = [
        dict(slot=1, listed=True, detailed=True, source=1, destination=2, enabled=True,
             family="BOTH", action="REJECT", selectors=[
                 dict(kind="CIDR", family="IPV4", prefix=0), dict(kind="CIDR", family="IPV6", prefix=0),
                 dict(kind="GROUP"), dict(kind="GROUP")]),
        dict(slot=2, listed=True, detailed=True, source=2, destination=1, enabled=False,
             family="IPV4", action="BLOCK", selectors=[dict(kind="CIDR", family="IPV4", prefix=32)]),
        dict(slot=3, listed=True, detailed=False, source=3, destination=3, enabled="UNKNOWN",
             family="IPV6", action="ALLOW", selectors=[dict(kind="CIDR", family="IPV6", prefix=128)])]
    return dict(contract=CONTRACT, capabilities=methods, evidence=evidence, zones=3, pairs=pairs,
                networks=networks, policies=policies)


def minimal():
    doc = exercise()
    doc["networks"] = doc["networks"][:1]
    doc["networks"][0]["default"] = False
    doc["policies"] = []
    doc["pairs"] = [dict(source=a, destination=b, state="EMPTY") for a, b in product(range(1, 4), repeat=2)]
    doc["evidence"].update(network_detail="OBSERVED", pair_list="OBSERVED", policy_list="OBSERVED_EMPTY",
                           policy_detail="OBSERVED_EMPTY", effective_order="OBSERVED_EMPTY")
    return doc


def report(doc):
    return classify(encode(doc))


def test_aggregate_and_unknowns():
    result = report(exercise())
    assert result["coverage"] == dict(network_list=4, network_detail=3, zone_list=3,
                                      pair_list=3, policy_list=3, policy_detail=2,
                                      network_slots=4, policy_slots=3)
    assert result["networks"] == dict(LAN=1, VLAN_ONLY=1, WAN=1, VPN=1, BOTH_RECORDS=3, LIST_ONLY=1,
                                     DEFAULT_YES=1, DEFAULT_NO=3, ZONE_KNOWN=2, ZONE_NONE=1, ZONE_UNKNOWN=1)
    assert result["policies"]["ACTION_REJECT"] == 1
    assert result["policies"]["NON_SIMPLE"] == 3
    for name in ("FAMILY_IPV4", "FAMILY_IPV6", "FAMILY_BOTH", "ENABLED_NO", "ENABLED_YES", "ENABLED_UNKNOWN"):
        assert result["policies"][name] == 1
    assert result["selector_occurrences"] == dict(IPV4_BROAD=1, IPV6_BROAD=1, IPV4_HOST=1, IPV6_HOST=1, GROUP=2)
    assert result["policies_with_selector"]["GROUP"] == 1
    assert result["address_occupancy"] == "UNKNOWN"
    assert {"BROADER_CIDR", "GROUP_UNRESOLVED", "ADDRESS_OCCUPANCY_UNKNOWN",
            "NON_SIMPLE_SELECTORS", "IPV6_SCOPE", "REJECT_ACTION", "NETWORK_DETAIL_GAP",
            "POLICY_DETAIL_GAP", "UNRESOLVED_FEATURES"} <= set(result["gaps"])


def test_pair_evidence_independent_of_policies():
    doc = exercise()
    result = report(doc)
    # A rule mentions the third diagonal, but no pair observation was supplied.
    assert result["pairs"]["self"] == dict(expected=3, empty=1, unknown=1, unobserved=1, nonempty=0)
    assert result["pairs"]["cross"] == dict(expected=6, empty=0, unknown=0, unobserved=5, nonempty=1)
    assert {"SELF_PAIRS_UNOBSERVED", "SELF_PAIRS_UNKNOWN", "CROSS_PAIRS_UNOBSERVED"} <= set(result["gaps"])
    doc["pairs"].append(dict(source=3, destination=3, state="EMPTY"))
    with pytest.raises(Hold, match="PAIR_CONFLICT"):
        report(doc)


def test_observed_empty_is_distinct_from_missing():
    doc = minimal()
    full = report(doc)
    assert full["pairs"]["self"]["empty"] == 3
    assert full["pairs"]["self"]["unobserved"] == 0
    assert "SELF_PAIRS_UNOBSERVED" not in full["gaps"]
    assert {"EFFECTIVE_ORDER_INCOMPLETE", "REFERENCES_INCOMPLETE"} <= set(full["gaps"])
    doc.update(pairs=[])
    for state in ("MISSING", "UNKNOWN", "OBSERVED_EMPTY", "UNAVAILABLE"):
        if state == "UNAVAILABLE":
            doc["capabilities"].remove("pair_list")
        doc["evidence"]["pair_list"] = state
        result = report(doc)
        assert result["evidence"]["pair_list"] == state
        assert result["pairs"]["self"]["empty"] == 0
        assert result["pairs"]["self"]["unobserved"] == 3


def test_no_zone_evidence_and_detail_only():
    doc = minimal()
    doc.update(zones=0, pairs=[])
    doc["networks"][0].update(zone="UNKNOWN", listed=False, default="UNKNOWN")
    doc["evidence"].update(network_list="UNAVAILABLE", pair_list="MISSING", zone_list="UNKNOWN")
    doc["capabilities"].remove("network_list")
    result = report(doc)
    assert result["networks"]["DETAIL_ONLY"] == result["networks"]["DEFAULT_UNKNOWN"] == 1
    assert {"NETWORK_LIST_GAP", "NO_ZONE_SAMPLE", "ZONE_LIST_UNKNOWN"} <= set(result["gaps"])


@pytest.mark.parametrize("prefix", [0, 128])
def test_ipv6_selector_keeps_policy_family_unknown(prefix):
    doc = exercise()
    doc["policies"] = [dict(doc["policies"][0], family="UNKNOWN",
                            selectors=[dict(kind="CIDR", family="IPV6", prefix=prefix)])]
    result = report(doc)
    assert result["policies"]["FAMILY_UNKNOWN"] == 1
    assert "FAMILY_IPV6" not in result["policies"]
    assert {"IPV6_SCOPE", "UNRESOLVED_FEATURES"} <= set(result["gaps"])
    assert result["address_occupancy"] == "UNKNOWN"


def test_unresolved_selectors_and_detail_only_policy():
    doc = exercise()
    doc["policies"][0].update(listed=False, family="UNKNOWN", action="OTHER", source="UNKNOWN",
                              selectors=[dict(kind="UNKNOWN"), dict(kind="OTHER")])
    result = report(doc)
    assert result["policies"]["UNKNOWN_DIRECTION"] == result["policies"]["DETAIL_ONLY"] == 1
    assert "POLICY_LIST_GAP" in result["gaps"] and result["selector_occurrences"]["UNKNOWN"] == 1


@pytest.mark.parametrize("factory", [minimal, exercise])
def test_separate_contract(tmp_path, factory):
    doc = factory()
    summary = report(doc)
    assert summary["mode"] == "advisory_only" and summary["status"] == "HOLD"
    assert summary["grantable"] is False and summary["address_occupancy"] == "UNKNOWN"
    for payload in (doc, summary):
        with pytest.raises(Hold):
            diagnose(encode(payload), site=key(1))
    with pytest.raises(Hold):
        report(example())
    with pytest.raises(Hold):
        report(summary)
    assert_worker_refusal(tmp_path, doc, summary)


def test_aggregate_determinism():
    doc = exercise()
    before = encode(report(doc))
    for field in ("capabilities", "networks", "pairs", "policies"):
        doc[field].reverse()
    doc["policies"][-1]["selectors"].reverse()
    doc["evidence"] = dict(reversed(doc["evidence"].items()))
    assert encode(report(doc)) == before


@pytest.mark.parametrize("change", [
    lambda d: d.update(contract="other"), lambda d: d.update(secret="untrusted"),
    lambda d: d.update(zones=True), lambda d: d.update(zones=33),
    lambda d: d["capabilities"].append("ordering"), lambda d: d["capabilities"].pop(),
    lambda d: d["capabilities"].__setitem__(0, "policy_list"),
    lambda d: d["evidence"].update(references="COMPLETE"),
    lambda d: d["evidence"].update(effective_order="OBSERVED"),
    lambda d: d["evidence"].update(network_detail="MISSING"),
    lambda d: d["evidence"].update(policy_list="OBSERVED_EMPTY"),
    lambda d: d["evidence"].pop("policy_detail"),
    lambda d: d["networks"].append(d["networks"][0]),
    lambda d: d["networks"][0].update(slot=True), lambda d: d["networks"][0].update(zone=9),
    lambda d: d["networks"][0].update(default=1), lambda d: d["networks"][0].update(kind="UNRECOGNIZED"),
    lambda d: d["pairs"].append(d["pairs"][0]), lambda d: d["pairs"][0].update(destination=True),
    lambda d: d["pairs"][0].update(state="MISSING"), lambda d: d["pairs"][0].update(source=0),
    lambda d: d["policies"].append(d["policies"][1]),
    lambda d: d["policies"][0].update(source=False), lambda d: d["policies"][0].update(destination=6),
    lambda d: d["policies"][0].update(family="IPV4"), lambda d: d["policies"][0].update(listed=1),
    lambda d: d["policies"][0].update(listed=False, detailed=False),
    lambda d: d["policies"][0].update(selectors=[dict(kind="GROUP")]*33),
    lambda d: d["policies"][0]["selectors"][0].update(prefix=-1),
    lambda d: d["policies"][0]["selectors"][1].update(prefix=129),
    lambda d: d["policies"][0]["selectors"][0].update(prefix=True),
    lambda d: d["policies"][0]["selectors"][0].update(prefix=33),
    lambda d: d["policies"][0]["selectors"][0].update(family="BOTH"),
    lambda d: d["policies"][0]["selectors"][0].update(address="untrusted"),
])
def test_invalid(change):
    doc = exercise()
    change(doc)
    with pytest.raises(Hold) as exc:
        report(doc)
    assert "untrusted" not in str(exc.value)


def test_collection_bounds():
    doc = exercise()
    doc.update(zones=32, pairs=[dict(source=a, destination=b, state="UNKNOWN")
                               for a, b in product(range(1, 33), repeat=2)])
    doc["networks"] = [dict(doc["networks"][1], slot=i) for i in range(1, 257)]
    doc["policies"] = [dict(doc["policies"][0], slot=i) for i in range(1, 1025)]
    doc["policies"][0]["selectors"] = [dict(kind="GROUP")]*32
    assert report(doc)["coverage"]["policy_slots"] == 1024
    for name in ("networks", "policies", "pairs"):
        bad = deepcopy(doc)
        bad[name].append(bad[name][0])
        with pytest.raises(Hold, match="LIMIT"):
            report(bad)


def test_bytes_only_and_closed_json():
    for raw in (b'{"zones":1,"zones":2}', b'x'*(MAX_BYTES+1), b'\xff', b'null', b'['*2000, exercise()):
        with pytest.raises(Hold):
            classify(raw)
