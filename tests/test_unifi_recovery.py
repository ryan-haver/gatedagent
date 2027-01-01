"""Interrupted synthetic changes. No real endpoint, scheduler or service."""
from copy import deepcopy
import json
import subprocess
import sys
from types import SimpleNamespace

import pytest

from hitl_mcp_proxy.unifi_fixture import Fixture
from hitl_mcp_proxy.unifi_plan import Hold
from hitl_mcp_proxy.unifi_replay import Pin, Replay
from hitl_mcp_proxy.unifi_worker import Qualification
from hitl_worker_sdk.verifier import WorkerVerifier
from test_unifi_mcp import lab, portal  # noqa: F401
from test_unifi_replay import encode, key, transcript


def interrupt(stage):
    def stop(at):
        if at == stage:
            raise SystemExit()
    return stop


@pytest.fixture
def site(tmp_path):
    return make_site(tmp_path, transcript)


def make_site(tmp_path, capture_factory):
    now = [1000]
    p, pin, doc = capture_factory(now[0])
    path = tmp_path / "controller.db"

    def clock():
        return now[0]

    def worker(stage=None):
        return Fixture(path, p, Replay(pin, p, lambda: encode(doc), clock), clock=clock, hook=interrupt(stage))

    def observer(*frames, hook=lambda stage: None):
        queue = iter(frames)
        def read():
            frame = next(queue)
            now[0] = max(clock(), frame["observed_at"])
            return encode(frame)
        return Fixture(path, p, Replay(pin, p, read, clock, supervisor=True), clock=clock, hook=hook)

    def capture(stamp, sequence):
        return dict(deepcopy(doc), observed_at=stamp, sequence=sequence, reader="supervisor")

    def run(op, attempt, stage=None):
        f = worker(stage)
        return f.execute(f.inspect(op), attempt, clock() + 10)

    def crash(op="install", stage="zone", attempt="a"):
        with pytest.raises(SystemExit):
            run(op, attempt, stage)

    def state():
        f = worker()
        with f.transaction() as db:
            return f._state(db)

    def guest():
        doc["evidence"]["endpoints"] = [p["guest"]]
        doc["evidence"]["host"]["tagged"].append(p["vlan"])

    return SimpleNamespace(**locals())


def test_worker_and_supervisor_exit_between_commits(site):
    # Separate processes have no shared Python state. The clock is simulated.
    program = """
import json, os, sys
from hitl_mcp_proxy.unifi_fixture import Fixture
from hitl_mcp_proxy.unifi_replay import Pin, Replay
profile, data = json.load(sys.stdin)
path, role = sys.argv[1:]
now = [1000]
def clock():
    return now[0]
def sleep(seconds):
    assert seconds == 300
    now[0] += seconds
def read():
    if role != "worker":
        data.update(reader="supervisor", observed_at=clock(), sequence=2 if role == "observer" else 3)
    return json.dumps(data).encode()
def stop(stage):
    if role == "worker" and stage == "applied":
        os._exit(41)
    if role == "observer" and stage == "inverse_committed":
        os._exit(42)
source = Replay(Pin(**data["pin"]), profile, read, clock, supervisor=role!="worker")
model = Fixture(path, profile, source, clock=clock, hook=stop)
if role == "worker":
    model.execute(model.inspect("open_test"), "b", 1010)
elif role == "observer":
    model.wait_for_recovery(sleep=sleep, monotonic=clock)
else:
    now[0] = 1301
    assert model.wait_for_recovery() == "RECOVERED"
"""
    def run(role):
        return subprocess.run([sys.executable, "-B", "-c", program, str(site.path), role],
                              input=encode([site.p, site.doc]), timeout=20).returncode

    assert site.run("install", "a")["ok"]
    site.guest()
    assert run("worker") == 41
    applied, lease = site.state()
    assert lease == "b" and applied["owned"]["allows"]
    assert run("observer") == 42
    restored, lease = site.state()
    assert lease == "b" and restored["owned"]["allows"] == []
    assert restored["generation"] == applied["generation"] + 1
    receipt = site.worker().evidence("b")
    assert receipt["recovery"] == "VERIFY_PENDING" and not receipt["recovery_digest"]
    assert run("restart") == 0
    assert site.state() == (restored, None)
    assert site.worker().evidence("b")["recovery_digest"]


@pytest.mark.parametrize("stage,count", [("armed", 0), ("zone", 2), ("applied", 3)])
def test_interrupted_install(site, stage, count):
    site.crash(stage=stage)
    site.now[0] = 1600
    model = site.observer(site.capture(1600, 2), site.capture(1601, 3))
    assert model.wait_for_recovery() == "RECOVERED"
    assert site.state() == (dict(generation=count, owned={}), None)
    assert site.worker().evidence("a")["verification"] is None


@pytest.mark.parametrize("case", ["zone", "policy", "order", "dependencies"])
@pytest.mark.parametrize("phase", ["before", "after"])
def test_interrupted_install_observation_drift(site, case, phase):
    site.crash(stage="applied")
    site.now[0] = 1600
    before, after = site.capture(1600, 2), site.capture(1601, 3)
    frame = before if phase == "before" else after
    if case == "zone":
        source, destination = frame["zones"][0]["data"][:2]
        destination["networkIds"] = source["networkIds"]
        source["networkIds"] = []
        frame["networks"][0]["data"][0]["firewallZoneId"] = key(11)
    elif case == "policy":
        frame["policies"][0]["data"][0]["enabled"] = False
    elif case == "order":
        order = frame["ordering"][1]
        order["beforeSystemDefined"], order["afterSystemDefined"] = order["afterSystemDefined"], []
    else:
        frame["evidence"]["dependencies"] = ["unexpected-reference"]
    if phase == "before":
        after = dict(deepcopy(before), sequence=3, observed_at=1601)
    assert site.observer(before, after).wait_for_recovery() == "HOLD"
    state, lease = site.state()
    assert lease == "a" and state["generation"] == (2 if phase == "before" else 3)
    assert bool(state["owned"]) == (phase == "before")
    assert not site.worker().evidence("a")["recovery_digest"]


@pytest.mark.parametrize("change", ["operator", "generation", "marker", "lost", "stale", "duplicate"])
def test_observer_restart_never_repeats_rollback(site, change):
    site.crash()
    site.now[0] = 1600
    observer = site.observer(site.capture(1600, 2), hook=interrupt("inverse_committed"))
    ticket = observer.recovery_ticket()
    with pytest.raises(SystemExit):
        observer.supervise(ticket=ticket)
    f = site.worker()
    assert f.evidence("a")["recovery"] == "VERIFY_PENDING"
    with pytest.raises(Hold, match="RECOVERY_PENDING"):
        site.doc["observed_at"] = site.clock()
        f.inspect("install")
    with f.transaction() as db:
        if change in ("operator", "generation"):
            f._write(db, {"owner": "operator"} if change == "operator" else {})
        if change == "marker":
            db.execute("UPDATE unifi_recovery SET marker='{}'")
    initial, _ = site.state()
    post = site.capture(1601, 2 if change == "stale" else 3)
    restarted = site.observer(*([] if change == "lost" else [post]))
    if change == "duplicate":
        assert restarted.supervise(ticket=ticket) == "RECOVERED"
        proof = f.evidence("a")
        assert site.observer().supervise(ticket=ticket) == "CLEAR"
        assert proof == f.evidence("a")
        assert site.state() == (initial, None)
    else:
        assert restarted.supervise(ticket=ticket) == "HOLD"
        assert site.state() == (initial, "a")
        assert site.observer().supervise(ticket=ticket) == "HOLD"


@pytest.mark.parametrize("stage", ["armed", "applied"])
def test_no_automatic_retirement_retry(site, stage):
    assert site.run("install", "a")["ok"]
    site.crash("retire", stage, "b")
    initial, _ = site.state()
    site.now[0] = 1600
    model = site.observer(site.capture(1600, 2), site.capture(1601, 3))
    assert model.wait_for_recovery() == ("HOLD" if stage == "armed" else "RECOVERED")
    assert site.state()[0] == initial


@pytest.mark.parametrize("case", ["handoff", "unrelated", "management"])
def test_wait_tracks_only_the_original_listener(site, case):
    assert site.run("install", "a")["ok"]
    site.guest()
    assert site.run("open_test", "b")["ok"]
    first, last = site.capture(1300, 2), site.capture(1301, 3)
    if case == "management":
        first["evidence"]["checks"]["management"] = False
    watch = site.observer(first, last)

    def sleep(seconds):
        assert seconds == 300
        site.now[0] = 1010
        if case == "handoff":
            site.crash("close_test", "armed", "c")
        elif case == "unrelated":
            assert site.run("close_test", "c")["ok"]
            assert site.run("open_test", "d")["ok"]
        site.now[0] = 1300

    result = watch.wait_for_recovery(sleep=sleep, monotonic=site.clock)
    state, lease = site.state()
    if case == "unrelated":
        assert result == "STALE_TICKET" and lease == "d" and state["owned"]["allows"]
    else:
        assert not state["owned"]["allows"]
        assert result == ("HOLD" if case == "management" else "RECOVERED")
        assert site.worker().evidence("b")["recovery"] == result


def test_missing_store_never_initialized(site):
    with pytest.raises(FileNotFoundError):
        site.observer()
    assert not site.path.exists()


def test_first_capture_expires_during_recovery(site):
    site.crash()
    initial = site.state()
    site.now[0] = 1600

    def delay(stage):
        if stage == "recover":
            site.now[0] += 300

    model = site.observer(site.capture(1600, 2), site.capture(1901, 3), hook=delay)
    assert model.wait_for_recovery() == "HOLD"
    assert site.state() == initial
    assert not model.evidence("a")["recovery_digest"]


def test_restarted_observer_rejects_queued_sample(site):
    site.crash()
    site.now[0] = 1600
    with pytest.raises(SystemExit):
        site.observer(site.capture(1600, 2), hook=interrupt("inverse_committed")).wait_for_recovery()
    initial = site.state()
    site.now[0] = 1610
    assert site.observer(site.capture(1601, 3)).wait_for_recovery() == "HOLD"
    assert site.state() == initial
    assert not site.worker().evidence("a")["recovery_digest"]


def test_original_waiter_finishes_pending_linked_close(site):
    assert site.run("install", "a")["ok"]
    site.guest()
    assert site.run("open_test", "b")["ok"]
    watch = site.observer(site.capture(1301, 3))
    original = watch.recovery_ticket()

    def sleep(seconds):
        site.now[0] += 10
        site.crash("close_test", "armed", "c")
        site.now[0] = original["deadline"]
        with pytest.raises(SystemExit):
            site.observer(site.capture(1300, 2), hook=interrupt("inverse_committed")).wait_for_recovery()
        assert watch.supervise(ticket=original) == "STALE_TICKET"
        assert watch.evidence("b")["recovery"] == watch.evidence("c")["recovery"] == "VERIFY_PENDING"

    assert watch.wait_for_recovery(sleep=sleep, monotonic=site.clock) == "RECOVERED"
    assert watch.evidence("b")["recovery_digest"] == watch.evidence("c")["recovery_digest"]
    assert site.state()[0]["generation"] == 4


def test_committed_inverse_does_not_settle_ordered_attempt(lab):
    p, pin, doc = transcript(lab.now[0])
    path = lab.tmp_path / "replay.db"

    def clock():
        return lab.now[0]

    def attach():
        verifier = WorkerVerifier(domain="unifi", trust=lab.trust, attest_priv_key=lab.wk,
                                  state_db_path=path, freeze_file=lab.freeze, clock=clock)
        process = Qualification(verifier, p, Replay(pin, p, lambda: encode(doc), clock))
        lab.gateway.workers["unifi"] = process.handler(lab.peer("unifi"))
        return process.fixture

    def supervisor(sequence):
        def read():
            return encode(dict(doc, reader="supervisor", observed_at=clock(), sequence=sequence))
        return Fixture(path, p, Replay(pin, p, read, clock, supervisor=True), clock=clock,
                       hook=interrupt("inverse_committed"))

    worker = attach()
    cs, _ = lab.propose()
    lab.approve(cs)
    worker.hook = interrupt("zone")
    request = dict(cs_id=cs, step=1, epoch=1)
    with pytest.raises(SystemExit):
        lab.call("run_step", request)
    del lab.gateway.workers["unifi"]
    lab.now[0] += 600
    with pytest.raises(SystemExit):
        supervisor(2).wait_for_recovery()
    lab.now[0] += 1
    assert supervisor(3).wait_for_recovery() == "RECOVERED"
    lab.now[0] += 300
    doc["observed_at"] = clock()
    attach()
    assert lab.call("reconcile_step", dict(cs_id=cs, step=1))["code"] == "READBACK_REQUIRED"
    report = lab.call("unifi_evidence", dict(cs_id=cs))
    assert report["operator_review"] and report["evidence_source"] == "local_only"
    assert report["attempt_status"] == "OUTCOME_UNKNOWN"
    assert report["evidence"]["recovery"] == "RECOVERED" and report["evidence"]["recovery_digest"]
    assert not lab.call("run_step", request)["ok"]
    assert lab.call("unifi_inventory")["state"] == dict(owned={}, generation=2)
