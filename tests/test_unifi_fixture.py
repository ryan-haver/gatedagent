"""Offline controller qualification. Uses no controller SDK or network."""
from copy import deepcopy
from ipaddress import IPv4Address

import pytest

from hitl_mcp_proxy.unifi_fixture import Fixture
from hitl_mcp_proxy.unifi_plan import BOUNDARIES, CHECKS, Hold, plan


def ip(octet, host):
    return str(IPv4Address(bytes((10, 200, octet, host))))


def sample(now=1000):
    p = dict(mode="fixture", site="training", owner="lab", name="test-zone", vlan=85, host="host-a", management=90,
             subnet=ip(85, 0) + "/24", gateway=ip(85, 1), guest=ip(85, 7), min_tier="H1",
             sources={"tablet": ip(1, 12), "desktop": ip(1, 13)}, path=["leaf-3", "core-7"], protected=[90])
    o = dict(site=p["site"], revision="rev1", observed_at=now,
             networks=[dict(name="management", subnet=ip(90, 0) + "/24", vlan=90)],
             prefixes=[ip(1, 0) + "/24"], routes=[], reservations=dict(p["sources"]), clients=[],
             zones=list(BOUNDARIES), policies=["baseline-one", "baseline-two"], endpoints=[], dependencies=[],
             trunks={port: dict(native=1, tagged=[85, 90]) for port in p["path"]},
             host=dict(id="host-a", pvid=1, management=90, tagged=[90], address_on_target=False),
             checks=dict.fromkeys(CHECKS, True))
    return p, o


@pytest.fixture
def model(tmp_path):
    p, obs = sample()
    now = [1000]
    def reopen(hook=lambda _: None):
        return Fixture(tmp_path / "worker.db", p, lambda: obs, clock=lambda: now[0], hook=hook)
    return reopen, obs, now


@pytest.mark.parametrize("patch", [
    {"vlan": True}, {"vlan": 4095}, {"vlan": 90}, {"vlan": 1}, {"mode": "live"},
    {"gateway": ip(85, 3)}, {"subnet": "0.0.0.0/0"}, {"guest": ip(85, 255)},
    {"guest": ip(85, 1)}, {"path": []}, {"sources": {}}, {"name": "management"},
    {"min_tier": "A1"}, {"url": "example"}, {"sources": {"desktop": ip(85, 12)}}])
def test_closed_target(patch):
    p, obs = sample()
    with pytest.raises(Hold):
        plan(dict(p, **patch), obs, {"generation": 0, "owned": {}}, "install", 1000)


@pytest.mark.parametrize("patch", [
    {"prefixes": [ip(84, 0) + "/23"]}, {"routes": [ip(85, 128) + "/25"]}, {"site": "other"},
    {"clients": [ip(85, 88)]}, {"reservations": {}}, {"zones": []}, {"policies": []},
    {"observed_at": 700}, {"observed_at": 1010}, {"trunks": {}}, {"dependencies": ["active"]},
    {"endpoints": [ip(85, 10)]}, {"networks": []}])
def test_inventory_conflict(patch, model):
    reopen, obs, _ = model
    obs.update(patch)
    with pytest.raises(Hold):
        reopen().inspect("install")


@pytest.mark.parametrize("check", CHECKS)
def test_missing_proof(check, model):
    reopen, obs, _ = model
    obs["checks"][check] = False
    with pytest.raises(Hold):
        reopen().inspect("install")


def test_lifecycle(model):
    reopen, obs, now = model
    f = reopen()
    baseline = deepcopy(obs)
    request = f.inspect("install")
    assert request == reopen().inspect("install")
    assert f.execute(request, "a", 1001)["ok"]
    assert reopen().execute(request, "a", 1001)["code"] == "DUPLICATE_REVIEW"
    with pytest.raises(Hold):
        f.inspect("open_test")
    obs["host"]["tagged"].append(85)
    obs["endpoints"] = [f.profile["guest"]]
    test = f.inspect("open_test")
    result = f.execute(test, "b", 1001)
    assert result["ok"] and result["checks"]["https_tablet"]
    assert not test["after"]["dhcp"] and len(test["after"]["allows"]) == 2
    with pytest.raises(Hold):
        f.inspect("retire")
    assert f.execute(f.inspect("close_test"), "c", 1001)["ok"]
    assert f.evidence("b")["recovery"] == "CLOSED" and f.evidence("b")["recovery_digest"]
    assert f.evidence("b")["verification"] == result["verification"]
    obs.update(baseline)
    assert f.execute(f.inspect("retire"), "d", 1001)["ok"]
    assert f.inspect()["state"]["owned"] == {}
    assert f.inspect("install")["plan_digest"] != request["plan_digest"]
    assert f.evidence("a")["plan_digest"] == request["plan_digest"]
    assert obs == baseline and f.supervise() == "CLEAR"


def test_automatic_close_independent_of_session(model):
    reopen, obs, now = model
    f = reopen()
    f.execute(f.inspect("install"), "a", 1001)
    obs["host"]["tagged"].append(85)
    obs["endpoints"] = [f.profile["guest"]]
    assert f.execute(f.inspect("open_test"), "b", 1001)["deadline"] == 1300
    now[0] = 1299
    assert reopen().supervise() == "ARMED"
    now[0] += 1
    obs["observed_at"] = now[0]
    assert reopen().supervise() == "RECOVERED"
    assert reopen().evidence("b")["verification"] and reopen().evidence("b")["recovery_digest"]
    assert reopen().inspect()["state"]["owned"]["allows"] == []


@pytest.mark.parametrize("stage", ["armed", "zone", "applied"])
def test_crash_then_separate_supervisor(stage, model):
    reopen, obs, now = model
    def crash(at):
        if at == stage:
            raise SystemExit()
    f = reopen(crash)
    with pytest.raises(SystemExit):
        f.execute(f.inspect("install"), "a", 1010)
    assert reopen().supervise() == "ARMED"
    obs["policies"].append("operator-rule")
    now[0] = 1600
    obs["observed_at"] = now[0]
    assert reopen().supervise() == "RECOVERED"
    assert reopen().inspect()["state"]["owned"] == {}
    assert obs["policies"][-1] == "operator-rule"
    assert reopen().supervise() == "CLEAR"


@pytest.mark.parametrize("failure", ["arm", "zone", "verify", "recover", "ownership", "dependencies"])
def test_failed_change_never_succeeds(failure, model):
    reopen, obs, _ = model
    def fault(at):
        if at == "verify" and failure == "ownership":
            with reopen().transaction() as db:
                Fixture._write(db, {"owner": "external"})
        if at == "verify" and failure == "dependencies":
            obs["dependencies"].append("new")
        if at == failure or (failure == "recover" and at == "verify"):
            raise OSError()
    f = reopen(fault)
    result = f.execute(f.inspect("install"), "a", 1010)
    assert not result["ok"]
    if failure in ("recover", "ownership", "dependencies"):
        assert result["state"] == "unknown" and reopen().supervise() == "HOLD"
    else:
        assert result["state"] == "failed" and reopen().supervise() == "CLEAR"
        assert f.inspect()["state"]["owned"] == {}


def test_drift_and_expiration(model):
    reopen, obs, now = model
    f = reopen()
    expected = f.inspect("install")
    assert f.execute(expected, "a", now[0])["code"] == "APPROVAL_EXPIRED"
    obs["policies"].reverse()
    assert f.execute(expected, "b", 1010)["code"] == "PLAN_DRIFT"
    assert f.inspect()["state"]["generation"] == 0
    def drift(stage):
        if stage == "armed":
            obs["revision"] = "rev2"
    assert reopen(drift).execute(f.inspect("install"), "c", 1010)["code"] == "PLAN_DRIFT"
    assert f.inspect()["state"]["generation"] == 0
    with pytest.raises(Hold):
        f.inspect("configure_trunk")


@pytest.mark.parametrize("failure", ["stale", "management", "console", "wrong_host"])
def test_unverified_recovery_holds(model, failure):
    reopen, obs, now = model
    def crash(at):
        if at == "applied":
            raise SystemExit()
    f = reopen(crash)
    with pytest.raises(SystemExit):
        f.execute(f.inspect("install"), "a", 1010)
    now[0] += 600
    if failure != "stale":
        obs["observed_at"] = now[0]
        if failure == "wrong_host":
            obs["host"]["id"] = "other-host"
        else:
            obs["checks"][failure] = False
    assert reopen().supervise() == "HOLD"
    assert not f.evidence("a")["recovery_digest"]


def test_checkpoint_integrity(model):
    reopen, _, _ = model
    f = reopen()
    f.execute(f.inspect("install"), "a", 1010)
    with f.transaction() as db:
        db.execute("UPDATE unifi_receipts SET checksum='incomplete'")
    with pytest.raises(Hold, match="CHECKPOINT_MISMATCH"):
        f.evidence("a")
