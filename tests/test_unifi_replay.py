"""Disconnected controller transcripts and independently invoked lease checks."""
from copy import deepcopy
from dataclasses import asdict, replace
from itertools import product
import json
from uuid import UUID

import pytest

from hitl_mcp_proxy.unifi_fixture import Fixture
from hitl_mcp_proxy.unifi_plan import BOUNDARIES, Hold, digest
from hitl_mcp_proxy.unifi_replay import MAX_BYTES, Pin, Replay
from hitl_mcp_proxy.unifi_worker import Qualification
from hitl_worker_sdk.verifier import WorkerVerifier
from test_unifi_fixture import sample
from test_unifi_mcp import lab, portal  # noqa: F401


def key(n):
    return str(UUID(int=n))


def page(data, offset=0, total=None):
    return dict(data=data, count=len(data), offset=offset, totalCount=total or len(data), limit=25, revision="r1")


def transcript(now):
    p, evidence = sample(now)
    p["site"] = key(1)
    pin = Pin(p["site"], "v-test", "build-a", digest(p))
    for field in ("site", "revision", "observed_at", "networks", "policies", "zones"):
        del evidence[field]
    network = sample(now)[1]["networks"][0]
    nets = [dict(id=key(2), name=network["name"], vlanId=p["management"], subnet=network["subnet"],
                 enabled=True, firewallZoneId=key(10))]
    zones = [dict(id=key(i), name=name, networkIds=[key(2)] if i == 10 else [])
             for i, name in enumerate(BOUNDARIES, 10)]
    rules = [dict(id=key(3), source=key(10), destination=key(11), action="deny", enabled=True)]
    orders = [dict(revision="r1", source=a["id"], destination=b["id"], beforeSystemDefined=[],
                   afterSystemDefined=[key(3)] if (a["id"], b["id"]) == (key(10), key(11)) else [])
              for a, b in product(zones, repeat=2)]
    doc = dict(pin=asdict(pin), reader="worker", sequence=1, observed_at=now, revision="r1",
               networks=[page(nets)], zones=[page(zones[:3], 0, 6), page(zones[3:], 3, 6)],
               policies=[page(rules)], ordering=orders, evidence=evidence)
    return p, pin, doc


def encode(doc):
    return json.dumps(doc).encode()


@pytest.mark.parametrize("change", [
    lambda d: d["pin"].update(site=key(99)), lambda d: d["pin"].update(build="other"),
    lambda d: d["pin"].update(version="other"), lambda d: d["pin"].update(contract="live"),
    lambda d: d["pin"].update(profile="other"), lambda d: d.update(reader="supervisor"),
    lambda d: d.update(observed_at=700), lambda d: d.update(observed_at=1001),
    lambda d: d["zones"][1].update(offset=2), lambda d: d["zones"].pop(),
    lambda d: d["zones"][1].update(revision="r2"), lambda d: d["networks"][0].update(count=True),
    lambda d: d["zones"][0]["data"][1].update(id=key(10)),
    lambda d: d["zones"][0]["data"][0].update(networkIds=[]),
    lambda d: d["networks"][0]["data"][0].update(firewallZoneId=key(11)),
    lambda d: d["networks"][0]["data"][0].update(vlanId=85),
    lambda d: d["networks"][0]["data"][0].update(enabled=False),
    lambda d: d["evidence"]["checks"].update(management=False),
    lambda d: d["zones"][0]["data"][1].update(networkIds=[key(2)]),
    lambda d: d["ordering"].pop(), lambda d: d["ordering"][0].update(destination=key(11)),
    lambda d: d["ordering"][1].update(afterSystemDefined=[]),
    lambda d: d["ordering"][1].update(beforeSystemDefined=[key(3)]),
    lambda d: d["policies"][0]["data"][0].update(source=key(12)),
    lambda d: d["ordering"][1].update(afterSystemDefined=[key(99)]),
    lambda d: d["evidence"]["checks"].update(console=False), lambda d: d.update(url="unused"),
])
def test_capture_rejected(change):
    p, pin, doc = transcript(1000)
    change(doc)
    with pytest.raises(Hold):
        Replay(pin, p, lambda: encode(doc), lambda: 1000)()


def test_bounded_json():
    p, pin, _ = transcript(1000)
    for value in (b'{"x":1,"x":2}', b'x' * (MAX_BYTES + 1), b'\xff', b'[' * 2000, b'null'):
        with pytest.raises(Hold):
            Replay(pin, p, lambda: value, lambda: 1000)()


@pytest.mark.parametrize("drift", [False, True])
def test_approved_replay(lab, drift):
    p, pin, doc = transcript(lab.now[0])
    path = lab.tmp_path / "replay.db"
    clock = lambda: lab.now[0]
    worker = WorkerVerifier(domain="unifi", trust=lab.trust, attest_priv_key=lab.wk,
                            state_db_path=path, freeze_file=lab.freeze, clock=clock)
    source = Replay(pin, p, lambda: encode(doc), clock)
    lab.gateway.workers["unifi"] = Qualification(worker, p, source).handler(lab.peer("unifi"))
    cs, _ = lab.propose()
    lab.approve(cs)
    if drift:
        prior = source()
        doc["policies"][0]["data"][0]["enabled"] = False
        changed = source()
        assert changed.pop("revision") != prior.pop("revision") and changed == prior
    reply = lab.call("run_step", dict(cs_id=cs, step=1, epoch=1))
    if drift:
        assert not reply["ok"] and "DRIFT" in reply["code"]
        assert lab.call("unifi_inventory")["state"]["generation"] == 0
    else:
        assert reply["state"] == "COMPLETED"
        assert lab.call("unifi_evidence", {"cs_id": cs})["evidence"]["verification"]
    for wrong in (lambda: source(), Replay(replace(pin, build="other"), p, lambda: encode(doc), clock)):
        with pytest.raises(Hold, match="PROFILE_MISMATCH"):
            Fixture(path, p, wrong, clock=clock)


@pytest.mark.parametrize("case", ["success", "stale", "repeat", "drift", "missing", "handoff", "early",
                                  "wait", "late", "timer", "clock_regression", "management_loss"])
def test_recovery_reader(tmp_path, case):
    now = [1000]
    clock = lambda: now[0]
    p, pin, doc = transcript(now[0])
    path = tmp_path / "worker.db"
    worker = Fixture(path, p, Replay(pin, p, lambda: encode(doc), clock), clock=clock)
    assert worker.execute(worker.inspect("install"), "a", 1010)["ok"]
    doc["evidence"]["endpoints"] = [p["guest"]]
    doc["evidence"]["host"]["tagged"].append(p["vlan"])
    assert worker.execute(worker.inspect("open_test"), "b", 1010)["ok"]
    assert worker.supervise() == "SUPERVISOR_REQUIRED"
    first = dict(deepcopy(doc), reader="supervisor", sequence=2, observed_at=1300)
    last = dict(deepcopy(first), sequence=3, observed_at=1301)
    if case == "stale":
        first["observed_at"] -= 1
    if case == "repeat":
        last["sequence"] = first["sequence"]
    if case == "drift":
        last["policies"][0]["data"][0]["enabled"] = False
    if case == "early":
        last["observed_at"] = first["observed_at"]
    if case == "management_loss":
        first["evidence"]["checks"]["management"] = last["evidence"]["checks"]["management"] = False
    captures = iter([] if case == "missing" else [first, last])

    def read():
        capture = next(captures)
        now[0] = max(now[0], capture["observed_at"])
        return encode(capture)

    def restart():
        return Fixture(path, p, Replay(pin, p, read, clock, supervisor=True), clock=clock)

    ticket = restart().recovery_ticket()
    assert ticket["deadline"] == 1300
    if case == "clock_regression":
        now[0] = 999
        with pytest.raises(Hold, match="CLOCK_REGRESSION"):
            restart().wait_for_recovery(sleep=lambda _: pytest.fail("unexpected wait"), monotonic=clock)
        assert restart().recovery_ticket() == ticket and worker.evidence("b")["recovery"] == "TEMPORARY"
        return
    if case == "handoff":
        def crash(stage):
            if stage == "armed":
                raise SystemExit()
        worker.hook = crash
        now[0] += 30
        with pytest.raises(SystemExit):
            worker.execute(worker.inspect("close_test"), "c", 1040)
        assert restart().supervise(ticket=ticket) == "STALE_TICKET"
        ticket = restart().recovery_ticket()
        assert ticket["attempt"] == "c" and ticket["deadline"] == 1300
    now[0] = 1299
    assert restart().supervise(ticket=ticket) == "ARMED"
    if case == "timer":
        with pytest.raises(Hold, match="TIMER_UNCONFIRMED"):
            restart().wait_for_recovery(sleep=lambda _: None, monotonic=clock)
        assert restart().recovery_ticket() == ticket
        return
    if case == "wait":
        def wait(seconds):
            assert seconds == 1
            now[0] += seconds
        assert restart().wait_for_recovery(sleep=wait, monotonic=clock) == "RECOVERED"
        assert worker.evidence("b")["recovery_digest"]
        return
    now[0] += 1
    if case == "late":
        now[0] += 5
    supervisor = restart()
    assert supervisor.supervise(ticket=dict(ticket, deadline=1301)) == "STALE_TICKET"
    if case in ("success", "handoff"):
        assert supervisor.supervise(ticket=ticket) == "RECOVERED"
        assert restart().supervise(ticket=ticket) == "CLEAR"
        assert worker.evidence("b")["recovery_digest"]
        doc["observed_at"] = now[0]
        assert worker.inspect()["state"]["owned"]["allows"] == []
    else:
        assert supervisor.supervise(ticket=ticket) == "HOLD"
        assert restart().supervise(ticket=ticket) == "HOLD"
        if case == "management_loss":
            doc["observed_at"] = now[0]
            assert worker.inspect()["state"]["owned"]["allows"] == []
            assert worker.evidence("b")["recovery"] == "HOLD"
