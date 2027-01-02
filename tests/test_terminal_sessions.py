"""No-start characterization of the disposable ordered pilot. No maintenance implementation."""
from contextlib import closing
import sqlite3

import pytest

from hitl_core.crypto import compute_step_nonce, verify_evidence_bundle
from test_mvp import pilot_with_ledger, step  # noqa: F401
from test_portal_ui import portal  # noqa: F401


@pytest.fixture
def closed_lab(pilot_with_ledger, tmp_path, monkeypatch):
    pilot, store = pilot_with_ledger
    agent, read, approve, _, proxy, downstream, _, _ = pilot
    assert store.db_path == tmp_path / "changes.db"
    unexpected = []

    def forbidden(*args, **kwargs):
        unexpected.append("start or execution")
        raise AssertionError("Reconciliation must never enter the execution path")

    monkeypatch.setattr(store, "mark_started", forbidden)
    monkeypatch.setattr(proxy, "execute_session_step", forbidden)
    monkeypatch.setattr(proxy.verifier, "_claim_for_execution", forbidden)
    yield store, agent, read, approve, proxy.verifier
    assert not unexpected and not downstream


def snapshot(store, cs):
    # Inspect only this test's temporary database, including fields absent from the export.
    with closing(sqlite3.connect(store.db_path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        session = db.execute("SELECT * FROM sessions WHERE cs_id=?", (cs,)).fetchone()
        epochs = db.execute("SELECT epoch,status,grant_digest,decided_at,bundle_digest FROM epochs "
                            "WHERE cs_id=? ORDER BY epoch", (cs,)).fetchall()
    return session, epochs


def bundle(store, cs):
    exported = store.export_evidence_bundle(cs_id=cs)["bundle"]
    assert verify_evidence_bundle(exported, store.trust) == (True, [])
    assert not any(e["event_type"] == "STEP_STARTED" for e in exported["events"])
    assert all(a["started_at"] is None for a in exported["session"]["attempts"])
    return exported


def propose(agent):
    return agent("propose", title="Maintenance rehearsal", rationale="Synthetic", steps=[step(1)],
                 session_minutes=30)["cs_id"]


def claim(store, cs):
    reply = store.claim_step(cs_id=cs, step=1, principal_id="build-agent", expected_epoch=1, worker_domain="fleet")
    assert reply["ok"], reply
    return reply


def metadata(reservation):
    spec = reservation["step_spec"]
    return dict(cs_id=reservation["cs_id"], epoch=reservation["epoch"], step=reservation["step"],
                attempt_id=reservation["attempt_id"], step_digest=spec["step_digest"],
                observed_target=spec["target_key"])


@pytest.mark.parametrize("close", ["cancel", "revoke", "expiry"])
def test_bare_reservation_is_not_readback_eligible(closed_lab, monkeypatch, close):
    store, agent, read, approve, worker = closed_lab
    cs = propose(agent)
    approve(read(cs))
    reserved = claim(store, cs)
    if close == "expiry":
        deadline = read(cs)["session_not_after"]
        monkeypatch.setattr(store, "_clock", lambda: deadline)
        expected = "EXPIRED"
    elif close == "cancel":
        expected = agent("cancel", cs_id=cs)["state"]
        assert expected == "CANCELLED"
    else:
        assert store.force_revoke(cs_id=cs)["ok"]
        expected = "REVOKED"
    assert agent("status", cs_id=cs)["state"] == expected
    before = snapshot(store, cs)
    original = bundle(store, cs)
    assert worker.pending_completions(cs) == []
    for _ in range(2):
        reply = agent("reconcile_step", cs_id=cs, step=1)
        assert reply["code"] == "READBACK_REQUIRED" and reply["attempt_status"] == "RESERVED"
        assert reply["attempt_id"] == reserved["attempt_id"]
    # Exercise the ledger's prior-state check directly with the disposable test signer.
    # No worker readback or delivery record is created for a bare reservation.
    rejected = store.reconcile_step(attempt_id=reserved["attempt_id"], worker_domain="fleet",
                                    outcome="failed", result={"evidence_ref": "synthetic"},
                                    attestation=worker.sign_attestation(**metadata(reserved), outcome="failed"))
    assert rejected == {"ok": False, "code": "ATTEMPT_ALREADY_SETTLED:RESERVED"}
    assert snapshot(store, cs) == before
    assert bundle(store, cs) == original


def test_original_prestart_report_settles_only_its_reservation(closed_lab, monkeypatch):
    store, agent, read, approve, worker = closed_lab
    now = [worker._clock()]
    monkeypatch.setattr(worker, "_clock", lambda: now[0])

    def interrupted():
        cs = propose(agent)
        approve(read(cs))
        claim1 = claim(store, cs)
        sibling = claim(store, cs)
        nonce = compute_step_nonce(cs_id=cs, epoch=1, step=1, step_digest=claim1["step_spec"]["step_digest"])
        # Stop at the journal boundary. No start request, even a rejected one.
        assert worker._record_pre_start(**metadata(claim1), nonce=nonce, lease_s=60, exec_token="synthetic") is not None
        assert store.force_revoke(cs_id=cs)["ok"]
        return cs, claim1["attempt_id"], sibling["attempt_id"]

    cs, original, sibling = interrupted()
    other, _, _ = interrupted()
    other_pending = worker.pending_completions(other)
    assert len(other_pending) == 1
    before = snapshot(store, cs)
    deferred = agent("reconcile_step", cs_id=cs, step=1)
    assert deferred["code"] == "DELIVERY_DEFERRED" and deferred["attempt_id"] == original
    assert deferred["deliver_after"] == now[0] + 60
    now[0] = deferred["deliver_after"]
    complete = store.complete_step
    deliveries = []

    def lose_first_ack(**params):
        result = complete(**params)
        deliveries.append((params, result))
        if len(deliveries) == 1:
            raise TimeoutError()
        return result

    monkeypatch.setattr(store, "complete_step", lose_first_ack)
    for index in range(3):
        result = agent("reconcile_step", cs_id=cs, step=1)
        assert result["code"] == "STEP_FAILED" and result["attempt_id"] == original
        assert result["state"] == "REVOKED" and result["after_revoke"]
        pending = worker.pending_completions(cs)
        if index == 0:
            assert [row["attempt_id"] for row in pending] == [original]
            assert pending[0]["last_error"] == "LEDGER_UNREACHABLE:TimeoutError"
        else:
            assert pending == []
        assert worker.pending_completions(other) == other_pending
    assert len(deliveries) == 2 and deliveries[0][0] == deliveries[1][0]
    assert deliveries[0][1]["ok"] and deliveries[1][1]["code"] == "ATTEMPT_ALREADY_SETTLED:FAILED"
    assert snapshot(store, cs) == before
    exported = bundle(store, cs)
    attempts = {a["attempt_id"]: a for a in exported["session"]["attempts"]}
    assert attempts[original]["status"] == "FAILED"
    assert attempts[original]["result"]["code"] == "WORKER_INTERRUPTED_BEFORE_EXECUTION"
    assert attempts[sibling]["status"] == "RESERVED"
    assert len(exported["attestations"]) == 1
    assert sum(e["event_type"] == "STEP_FAILED" for e in exported["events"]) == 1
    assert all(a["status"] == "RESERVED" for a in bundle(store, other)["session"]["attempts"])


@pytest.mark.parametrize("amend,close,terminal,last_status", [
    (False, "cancel", "CANCELLED", "PENDING"),
    (False, "revoke", "REVOKED", "PENDING"),
    (False, "deadline", "EXPIRED", "EXPIRED"),
    (True, "cancel", "CANCELLED", "PENDING"),
    (True, "revoke", "REVOKED", "PENDING"),
    (True, "ceiling", "EXPIRED", "PENDING"),
    (True, "deadline", "CANCELLED", "EXPIRED"),
])
def test_closed_epoch_is_not_a_review_queue(closed_lab, monkeypatch, amend, close, terminal, last_status):
    store, agent, read, approve, _ = closed_lab
    cs = propose(agent)
    if amend:
        approve(read(cs))
        reservation = claim(store, cs)
        first = snapshot(store, cs)[1][0]
        amended = agent("amend", cs_id=cs, from_step=1, steps=[step(2)], reason="New tail")
        assert amended["state"] == "AMENDMENT_PENDING"
    row = store.get_session(cs_id=cs)["session"]
    epoch = row["epoch"]
    if close == "cancel":
        assert agent("cancel", cs_id=cs)["ok"]
    elif close == "revoke":
        assert store.force_revoke(cs_id=cs)["ok"]
    else:
        deadline = row["session_not_after" if close == "ceiling" else "approval_deadline"]
        monkeypatch.setattr(store, "_clock", lambda: deadline)
        if amend and close == "deadline":
            assert agent("status", cs_id=cs)["state"] == "CANCEL_REQUIRED"
            assert agent("cancel", cs_id=cs)["ok"]
    assert agent("status", cs_id=cs)["state"] == terminal
    before = snapshot(store, cs)
    epochs = before[1]
    assert epochs[-1][:3] == (epoch, last_status, None)
    assert (epochs[-1][3] is None) == (last_status == "PENDING")
    assert store.list_sessions(bucket="pending")["count"] == 0
    assert store.activate_grant(cs_id=cs, epoch=epoch, grant={})["code"] == "SESSION_NOT_AWAITING_APPROVAL:" + terminal
    assert agent("reconcile_step", cs_id=cs, step=1)["code"] == "NO_ATTEMPT"
    assert store.cancel_session(cs_id=cs, principal_id="build-agent")["idempotent"]
    assert store.force_revoke(cs_id=cs)["already_terminal"]
    assert snapshot(store, cs) == before
    exported = bundle(store, cs)
    if amend:
        assert epochs[0] == first and first[1] == "APPROVED"
        assert len(exported["grants"]) == 1
        attempt, = exported["session"]["attempts"]
        assert attempt["attempt_id"] == reservation["attempt_id"] and attempt["status"] == "RESERVED"
