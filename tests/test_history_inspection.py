"""Passive inspection of generated copies only. No production paths or keys."""
from contextlib import closing
from hashlib import sha256
import json
import os
import sqlite3

import pytest

from hitl_core.cli import main
from hitl_ledger import inspection as history
from hitl_ledger.service import METHOD_ACL
from hitl_ledger.store import LedgerStore
from hitl_worker_sdk.verifier import WorkerVerifier

CS = "cs_0000000000000001"
SECOND = "cs_0000000000000002"
AID = "att_0000000000000001"


def session(db, cs, state, *, epoch=1, closed=None):
    db.execute("INSERT INTO sessions(cs_id,realm,principal_id,title,state,total_steps,epoch,created_at,updated_at,"
               "closed_at,approval_deadline,session_not_after,idle_deadline) VALUES(?,?,?,?,?,1,?,1,1,?,2,3,2)",
               (cs, "test", "private-actor", "private-title", state, epoch, closed))


def epoch(db, cs, status, number=1):
    db.execute("INSERT INTO epochs(cs_id,epoch,status,steps_json,bundle_digest,approval_deadline,created_at,"
               "decided_at,grant_json,grant_digest) VALUES(?,?,?,'[]','test',2,1,?,?,?)",
               (cs, number, status, None if status == "PENDING" else 1,
                "private-grant" if status == "APPROVED" else None,
                "private-digest" if status == "APPROVED" else None))


def attempt(db, cs, index, status="RESERVED", *, started=False, finished=False):
    aid = f"att_{index:016x}"
    proof = "private-proof" if finished and status != "ABORTED" else None
    db.execute("INSERT INTO step_attempts(attempt_id,cs_id,epoch,step,domain,tool,step_digest,status,created_at,"
               "started_at,finished_at,attestation_json,result_json) VALUES(?,?,1,1,'test','test','test',?,1,?,?,?,?)",
               (aid, cs, status, 1 if started else None, 2 if finished else None, proof, proof))
    if started:
        db.execute("INSERT INTO session_events(cs_id,event_type,actor,detail_json,created_at,prev_hash,event_hash)"
                   " VALUES(?, 'STEP_STARTED','private-actor',?,1,'chain','test')",
                   (cs, json.dumps(dict(attempt_id=aid, step=1))))


@pytest.fixture
def sample(tmp_path):
    # Use the real schema with no signing material, then work only on a standalone test copy.
    path = tmp_path / "test-source.db"
    LedgerStore(path, trust=None, ledger_priv_key=None, freeze_file=tmp_path / "freeze", clock=lambda: 1)
    with closing(sqlite3.connect(path)) as source, closing(sqlite3.connect(":memory:")) as db:
        db.executescript("\n".join(source.iterdump()))
        session(db, CS, "CANCELLED", epoch=2, closed=5)
        epoch(db, CS, "APPROVED")
        epoch(db, CS, "PENDING", 2)
        attempt(db, CS, 1)
        attempt(db, CS, 2, "FAILED", finished=True)
        session(db, SECOND, "PENDING_APPROVAL")
        epoch(db, SECOND, "PENDING")
        db.commit()
        yield db


def invoke(capsys, digest, *, directory="/offline", selected=None, realm="test"):
    args = ["inspect-history", "--snapshot-dir", str(directory), "--sha256", digest, "--realm", realm]
    if selected:
        args += ["--session", selected]
    capsys.readouterr()
    rc = main(args)
    output = capsys.readouterr()
    assert not output.err and "private-" not in output.out
    report = json.loads(output.out)
    assert report["status"] == "HOLD"
    assert report["activation_allowed"] is report["settlement_allowed"] is False
    return rc, report


def run(raw, capsys, monkeypatch, **opts):
    monkeypatch.setattr(history, "_snapshot", lambda directory: raw)
    return invoke(capsys, sha256(raw).hexdigest(), **opts)


def test_overdue_history_without_ledger_or_reap(sample, capsys, monkeypatch):
    db = sample
    for index, state in enumerate(("ACTIVE", "AMENDMENT_PENDING", "REVOKED"), 3):
        cs = f"cs_{index:016x}"
        session(db, cs, state, epoch=2 if index == 4 else 1, closed=4 if index == 5 else None)
        epoch(db, cs, "APPROVED")
        if index == 4:
            epoch(db, cs, "PENDING", 2)
        if index == 5:
            attempt(db, cs, 3, "OUTCOME_UNKNOWN", started=True, finished=True)
            attempt(db, cs, 4, "STARTED", started=True)
        if index == 3:
            attempt(db, cs, 5)
    db.commit()
    raw = db.serialize()

    def forbidden(*args, **kwargs):
        pytest.fail("live store, clock or worker path reached")

    for method in ("__init__", "_connect", "_now_checked", "_reap_locked", "get_session",
                   "list_sessions", "complete_step", "reconcile_step", "mark_started"):
        monkeypatch.setattr(LedgerStore, method, forbidden)
    monkeypatch.setattr(WorkerVerifier, "deliver_pending_completions", forbidden)
    connect = sqlite3.connect

    def memory_only(path):
        assert path == ":memory:"
        return connect(path)

    monkeypatch.setattr(history.sqlite3, "connect", memory_only)
    rc, report = run(raw, capsys, monkeypatch)
    assert rc == 0 and report["sessions"] == 5
    assert report["journal_status"] == "UNKNOWN" and "detail" not in report
    assert "att_" not in json.dumps(report) and "cs_" not in json.dumps(report)
    assert report["findings"] == dict(TERMINAL_PENDING=1, AWAITING_DECISION=2, TERMINAL_RESERVED=1,
                                      SIBLING_RESERVATION=1, PRIOR_EPOCH=2, OPEN_RESERVED=1,
                                      TERMINAL_STARTED=1, TERMINAL_OUTCOME_UNKNOWN=1, MULTIPLE_STARTS=1)
    assert report["session_states"]["ACTIVE"] == 1
    rc, focused = run(raw, capsys, monkeypatch, selected=CS)
    assert rc == 0 and focused["findings"] == report["findings"]
    assert focused["detail"]["epochs"][1]["flags"] == ["TERMINAL_PENDING"]
    reserved, failed = focused["detail"]["attempts"]
    assert reserved["attempt_id"] == AID and reserved["attempts_on_step"] == 2
    assert not failed["started"] and failed["flags"] == ["PRIOR_EPOCH"]
    _, conflicting = run(raw, capsys, monkeypatch, selected="cs_0000000000000005")
    assert all("MULTIPLE_STARTS" in a["flags"] for a in conflicting["detail"]["attempts"])
    assert db.serialize() == raw
    assert not any("inspect" in name for name in METHOD_ACL)


@pytest.mark.parametrize("status", ["ABORTED", "DRIFT_REJECTED", "FAILED"])
def test_prestart_outcomes(sample, status, capsys, monkeypatch):
    attempt(sample, CS, 3, status, finished=True)
    rc, result = run(sample.serialize(), capsys, monkeypatch, selected=CS)
    assert rc == 0 and result["detail"]["attempts"][-1]["flags"] == ["PRIOR_EPOCH"]


def test_pending_session_but_decided_epoch(sample, capsys, monkeypatch):
    sample.execute("UPDATE epochs SET status='DENIED',decided_at=2 WHERE cs_id=?", (SECOND,))
    rc, report = run(sample.serialize(), capsys, monkeypatch, selected=SECOND)
    assert rc == 0 and report["detail"]["epochs"][0]["flags"] == ["PENDING_SESSION_DECIDED"]
    assert "AWAITING_DECISION" not in report["findings"]
    assert "MULTIPLE_STARTS" not in report["findings"]


def test_contradictions_visible(sample, capsys, monkeypatch):
    sample.execute("UPDATE step_attempts SET started_at=1,finished_at=1 WHERE status='RESERVED'")
    sample.execute("UPDATE epochs SET grant_digest='private-marker' WHERE status='PENDING'")
    sample.execute("INSERT INTO resource_holds VALUES ('private-target', ?, 1)", (CS,))
    rc, report = run(sample.serialize(), capsys, monkeypatch, selected=CS)
    assert rc == 0
    assert report["findings"]["START_CONFLICT"] == report["findings"]["SETTLEMENT_CONFLICT"] == 1
    assert report["findings"]["DECISION_CONFLICT"] == 2
    assert report["findings"]["TERMINAL_RESOURCE_HOLD"] == report["detail"]["resource_holds"] == 1


@pytest.mark.parametrize("statement", [
    "UPDATE sessions SET realm='other' WHERE state='PENDING_APPROVAL'",
    "UPDATE sessions SET state='private-value'",
    "UPDATE sessions SET closed_at=NULL",
    "UPDATE sessions SET cs_id='private-identifier' WHERE state='CANCELLED'",
    "UPDATE step_attempts SET attempt_id='private-identifier' WHERE status='RESERVED'",
    "UPDATE step_attempts SET epoch=99",
    "UPDATE step_attempts SET step=0",
    "DELETE FROM epochs WHERE epoch=2",
    "DROP TABLE session_events",
    "CREATE VIEW extraneous AS SELECT * FROM sessions",
    "ALTER TABLE sessions ADD COLUMN generated TEXT GENERATED ALWAYS AS (title) VIRTUAL",
    "DELETE FROM sessions",
])
def test_bad_history_has_no_partial_report(sample, statement, capsys, monkeypatch):
    sample.execute(statement)
    rc, report = run(sample.serialize(), capsys, monkeypatch, selected=CS)
    assert rc == 2 and "code" in report and "detail" not in report and "sessions" not in report


def test_unbound_and_malformed_inputs(sample, capsys, monkeypatch):
    raw = sample.serialize()
    for bad in (b"private-value", raw[:18]+b"\x02\x02"+raw[20:], raw[:256]):
        assert run(bad, capsys, monkeypatch)[0] == 2
    monkeypatch.setattr(history, "_snapshot", lambda directory: raw)
    assert invoke(capsys, "0"*64)[1]["code"] == "DIGEST_MISMATCH"
    for opts in (dict(selected="bad"), dict(selected="cs_0123456789abcdef"), dict(realm="unrelated")):
        assert run(raw, capsys, monkeypatch, **opts)[0] == 2
    monkeypatch.setattr(history, "MAX_DETAIL", 1)
    assert run(raw, capsys, monkeypatch, selected=CS)[1]["code"] == "DETAIL_LIMIT"
    monkeypatch.setattr(history, "MAX_ROWS", 1)
    assert run(raw, capsys, monkeypatch)[1]["code"] == "HISTORY_LIMIT"
    monkeypatch.setattr(history, "MAX_BYTES", len(raw)-1)
    assert run(raw, capsys, monkeypatch)[1]["code"] == "SNAPSHOT_SIZE"


def test_missing_source_never_created(tmp_path, capsys):
    directory = tmp_path / "missing"
    rc, report = invoke(capsys, "0"*64, directory=directory)
    assert rc == 2 and not directory.exists()
    if os.name != "posix":
        assert report["code"] == "OWNER_PLATFORM_REQUIRED"


@pytest.mark.skipif(os.name != "posix", reason="POSIX owner checks")
def test_private_snapshot(sample, tmp_path, capsys, monkeypatch):
    directory = tmp_path.resolve() / "evidence"
    directory.mkdir(mode=0o700)
    path = directory / history.NAME
    raw = sample.serialize()
    path.write_bytes(raw)
    path.chmod(0o600)
    sha = sha256(raw).hexdigest()

    def check(owner_dir=directory):
        return invoke(capsys, sha, directory=owner_dir)[0]

    original = path.stat()
    assert check() == 0
    assert path.read_bytes() == raw and path.stat().st_mtime_ns == original.st_mtime_ns
    assert list(directory.iterdir()) == [path]
    directory.chmod(0o750)
    assert check() == 2
    directory.chmod(0o700)
    path.chmod(0o640)
    assert check() == 2
    path.chmod(0o600)
    alias = tmp_path / "alias"
    alias.symlink_to(directory)
    assert check(alias) == 2
    hard = tmp_path / "hard"
    os.link(path, hard)
    assert check() == 2
    hard.unlink()
    sidecar = directory / (history.NAME + "-wal")
    sidecar.touch()
    assert check() == 2
    sidecar.unlink()
    with monkeypatch.context() as patch:
        patch.setattr(os, "geteuid", lambda: original.st_uid+1)
        assert check() == 2
    real_fstat = os.fstat
    seen = []

    def changed(fd):
        info = real_fstat(fd)
        if info.st_ino == original.st_ino:
            seen.append(fd)
            if len(seen) == 2:
                return directory.stat()
        return info

    with monkeypatch.context() as patch:
        patch.setattr(os, "fstat", changed)
        assert check() == 2 and len(seen) == 2
    assert check() == 0 and path.read_bytes() == raw and list(directory.iterdir()) == [path]
