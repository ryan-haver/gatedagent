"""Shared Zero-Trust HITL Worker Verifier SDK.

Implements all 7 worker-side security invariants independently of broker-gw & broker-ledger:
  1. /etc/gatedagent/FREEZE absent & cs_id not in worker-local revoke/lock DB.
  2. Raw WebAuthn UV assertion verification via py_webauthn against root-owned trust.json.
  3. Compiled hard bounds re-check on operator grant terms.
  4. Recomputed step_digest + pure adapter validate() + live adapter precheck() drift guard.
  5. Predecessor worker Ed25519 completion attestation verification (blocks cross-domain skipping!).
  6. Deterministic single-use nonce H(cs_id|step|step_digest|epoch) burned in 0700 worker DB.
  7. Two-phase ledger mark_started CAS right before external call + signed WorkerCompletionAttestation.
     A durable local record precedes mark_started and every completion, so the ledger can always be
     converged without re-running a step (see pending_completions).
"""

from __future__ import annotations

import os
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hitl_core.canonical import canonical_bytes, sha256_hex
from hitl_core.crypto import (
    DOM_LOCK_V1,
    DOM_RESOLUTION_V1,
    DOM_REVOKE_V1,
    DOM_STEP_ATTEST_V1,
    compute_step_digest,
    compute_step_nonce,
    sign_domain_object,
    verify_approval_grant,
    verify_domain_object,
    verify_predecessor_attestation,
)
from hitl_core.trust import TrustBundle


UNSETTLED_STATES = frozenset({"submitting", "submitted", "unknown"})
# How long a completion intent recorded before an execution is held back from re-delivery: an
# execution still running in this worker must not be reported as interrupted. Adapters with a
# longer bound set ``execution_lease_s`` on their execute function.
DEFAULT_EXECUTION_LEASE_S = 900
# last_error marker of a pending completion recorded before ``mark_started`` (see _record_pre_start).
PRE_START_INTENT = "PRE_START_INTENT"
# What a pending_completions row is. ``kind`` (not the last_error text) decides every transition.
KIND_PRE_START = "pre_start"                # "never executed"; the only row an execution may claim
KIND_EXECUTION_INTENT = "execution_intent"  # "interrupted" (outcome_unknown) while the step executes
KIND_COMPLETION = "completion"              # a signed final outcome of this worker
KIND_RECONCILIATION = "reconciliation"      # an outcome established later from readback
# How long one delivery owns a row while it waits for the ledger's answer. A worker that dies
# while sending leaves the claim to expire; the next delivery then sends the same version again.
DELIVERY_CLAIM_S = 120


def classify_execution_outcome(exec_res: Any) -> str:
    """Map an adapter result to a ledger outcome. Submission is not success.

    An adapter that reports ``state`` submitted/unknown has handed the change to a system it has
    not read back: the step is ``outcome_unknown`` and the session halts for reconciliation.
    Only ``ok`` with no state (legacy adapters that wait for completion) or ``reconciled`` succeeds.
    """
    if not isinstance(exec_res, Mapping):
        return "outcome_unknown"
    state = exec_res.get("state", "")
    if not isinstance(state, str) or type(exec_res.get("ok")) is not bool:
        return "outcome_unknown"
    state = state.strip().lower()
    if state in UNSETTLED_STATES or state not in ("", "reconciled", "failed"):
        return "outcome_unknown"
    if state == "failed" or not exec_res["ok"]:
        return "failed"
    return "succeeded"


class WorkerVerifier:
    def __init__(
        self,
        *,
        domain: str,
        trust: TrustBundle,
        attest_priv_key: Ed25519PrivateKey,
        state_db_path: Path | str,
        freeze_file: Path | str = "/etc/gatedagent/FREEZE",
        clock: Callable[[], int] = lambda: int(time.time()),
    ) -> None:
        self.domain = domain
        self.trust = trust
        self.attest_priv_key = attest_priv_key
        self.state_db_path = Path(state_db_path)
        self.freeze_file = Path(freeze_file)
        self._clock = clock
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        self.state_db_path.parent.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(str(self.state_db_path), timeout=10.0, isolation_level=None)
        try:
            con.row_factory = sqlite3.Row
            # Switching a file to WAL does not wait on the busy timeout: retry while another process
            # (for instance one migrating the same file) holds it.
            deadline = time.monotonic() + 10.0
            while True:
                try:
                    con.execute("PRAGMA journal_mode=WAL")
                    break
                except sqlite3.OperationalError as exc:
                    if "locked" not in str(exc) or time.monotonic() >= deadline:
                        raise
                    time.sleep(0.01)
            con.execute("PRAGMA synchronous=FULL")
            return con
        except BaseException:
            con.close()
            raise

    def _init_db(self) -> None:
        con = self._connect()
        try:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS consumed_step_nonces (
                    nonce TEXT PRIMARY KEY,
                    cs_id TEXT NOT NULL,
                    step INTEGER NOT NULL,
                    attempt_id TEXT NOT NULL,
                    consumed_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS local_fences (
                    cs_id TEXT NOT NULL,
                    epoch INTEGER NOT NULL,
                    kind TEXT NOT NULL,
                    fenced_at INTEGER NOT NULL,
                    PRIMARY KEY (cs_id, epoch, kind)
                );
                -- A signed completion the ledger did not acknowledge. It is re-delivered as is,
                -- never re-executed: the mutation already happened (or was refused) exactly once.
                -- Every completion is written here BEFORE it is sent. A "never executed" pre-start
                -- record is written BEFORE mark_started is sent and is replaced, by a versioned
                -- compare-and-set, with an "interrupted" (outcome_unknown) intent before execution
                -- starts. So a worker that dies, or loses an answer, at any point from the
                -- mark_started request onward still leaves the ledger an honest outcome to settle
                -- (deliver_after holds a record back while the worker may still be running).
                -- kind/version/claim_token/claim_until/exec_token are added below: see
                -- "Durable completion delivery" for the claims that make delivery and execution
                -- mutually exclusive.
                CREATE TABLE IF NOT EXISTS pending_completions (
                    attempt_id TEXT PRIMARY KEY,
                    cs_id TEXT NOT NULL,
                    step INTEGER NOT NULL,
                    method TEXT NOT NULL,
                    request_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    last_error TEXT NOT NULL DEFAULT '',
                    delivered_at INTEGER,
                    deliver_after INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            con.execute("BEGIN IMMEDIATE")  # one migrating process at a time; columns read under the lock
            try:
                cols = {str(r[1]) for r in con.execute("PRAGMA table_info(pending_completions)")}
                if "deliver_after" not in cols:
                    con.execute("ALTER TABLE pending_completions ADD COLUMN deliver_after INTEGER NOT NULL DEFAULT 0")
                for col, decl in (("kind", "TEXT NOT NULL DEFAULT ''"), ("version", "INTEGER NOT NULL DEFAULT 0"),
                                  ("claim_token", "TEXT NOT NULL DEFAULT ''"), ("claim_until", "INTEGER NOT NULL DEFAULT 0"),
                                  ("exec_token", "TEXT NOT NULL DEFAULT ''")):
                    if col not in cols:
                        con.execute(f"ALTER TABLE pending_completions ADD COLUMN {col} {decl}")
                # Rows written by an earlier SDK: classify them once, at version 1. A legacy pre-start
                # or execution intent has no execution token, so no execution of this process can
                # ever claim it; it is only delivered (after its lease), exactly as stored.
                con.execute("DROP TRIGGER IF EXISTS pending_completions_versioned_update")
                con.execute("DROP TRIGGER IF EXISTS pending_completions_versioned_insert")
                con.execute(
                    "UPDATE pending_completions SET version=1, kind=CASE last_error WHEN ? THEN ? WHEN 'EXECUTION_INTENT' THEN ? "
                    "ELSE CASE method WHEN 'reconcile_step' THEN ? ELSE ? END END WHERE version < 1 OR kind=''",
                    (PRE_START_INTENT, KIND_PRE_START, KIND_EXECUTION_INTENT, KIND_RECONCILIATION, KIND_COMPLETION))
                # Every change must be a versioned compare-and-set: a write that does not advance the
                # version (a stale snapshot, or a process still running an earlier SDK) is refused.
                con.execute("CREATE TRIGGER pending_completions_versioned_update BEFORE UPDATE ON pending_completions "
                            "WHEN NEW.version <= OLD.version BEGIN SELECT RAISE(ABORT, 'PENDING_COMPLETION_UNVERSIONED_WRITE'); END")
                con.execute("CREATE TRIGGER pending_completions_versioned_insert BEFORE INSERT ON pending_completions "
                            "WHEN NEW.version < 1 OR NEW.kind = '' BEGIN SELECT RAISE(ABORT, 'PENDING_COMPLETION_UNVERSIONED_WRITE'); END")
                con.execute("COMMIT")
            except BaseException:
                con.execute("ROLLBACK")
                raise
        finally:
            con.close()
        try:
            os.chmod(self.state_db_path, 0o600)
        except OSError:
            pass

    def sign_resolution(
        self,
        *,
        tool: str,
        normalized_params: Mapping[str, Any],
        target_key: str,
        facts: Mapping[str, Any],
    ) -> Dict[str, Any]:
        """Worker-signed resolution facts bound into step_digest (blocks compromised-gw WYSIWYS spoof)."""
        payload = {
            "v": 1,
            "domain": self.domain,
            "tool": str(tool),
            "params_sha256": sha256_hex(canonical_bytes(dict(normalized_params))),
            "target_key": str(target_key),
            "facts": dict(facts),
            "resolved_at": int(self._clock()),
        }
        return sign_domain_object(
            DOM_RESOLUTION_V1,
            payload,
            self.attest_priv_key,
            key_id=f"worker-{self.domain}",
        )

    def sign_attestation(
        self,
        *,
        cs_id: str,
        epoch: int,
        step: int,
        attempt_id: str,
        step_digest: str,
        outcome: str,
        observed_target: str = "",
        result_digest: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload = {
            "v": 1,
            "cs_id": str(cs_id),
            "epoch": int(epoch),
            "step": int(step),
            "attempt_id": str(attempt_id),
            "domain": self.domain,
            "step_digest": str(step_digest),
            "outcome": str(outcome),
            "observed_target": str(observed_target),
            "finished_at": int(self._clock()),
        }
        if result_digest is not None:
            payload["result_digest"] = result_digest
        return sign_domain_object(
            DOM_STEP_ATTEST_V1,
            payload,
            self.attest_priv_key,
            key_id=f"worker-{self.domain}",
        )

    def accept_fence_envelope(self, envelope: Mapping[str, Any]) -> Tuple[bool, str]:
        """Accept signed revoke/lock fan-out directly from broker-approval or broker-ledger."""
        kind = str((envelope.get("payload") or {}).get("kind", ""))
        prefix = DOM_REVOKE_V1 if kind == "revoke" else DOM_LOCK_V1
        keyring = {**self.trust.portal_relay_pubkeys, **self.trust.ledger_pubkeys}
        ok, code, payload = verify_domain_object(prefix, envelope, keyring)
        if not ok:
            return False, f"FENCE_{code}"
        cs_id = str(payload.get("cs_id", ""))
        epoch = int(payload.get("epoch", 0))
        con = self._connect()
        try:
            con.execute(
                "INSERT OR REPLACE INTO local_fences (cs_id, epoch, kind, fenced_at) VALUES (?, ?, ?, ?)",
                (cs_id, epoch, kind, int(self._clock())),
            )
            return True, "OK"
        finally:
            con.close()

    def is_locally_fenced(self, cs_id: str, epoch: int) -> Tuple[bool, str]:
        con = self._connect()
        try:
            # Any 'revoke' fences the entire cs_id permanently; 'lock' fences that epoch (or any <= epoch)
            rev = con.execute("SELECT 1 FROM local_fences WHERE cs_id=? AND kind='revoke' LIMIT 1", (cs_id,)).fetchone()
            if rev:
                return True, "WORKER_LOCAL_REVOKE_FENCE"
            lk = con.execute("SELECT 1 FROM local_fences WHERE cs_id=? AND kind='lock' AND epoch >= ? LIMIT 1", (cs_id, int(epoch))).fetchone()
            if lk:
                return True, "WORKER_LOCAL_LOCK_FENCE"
            return False, "OK"
        finally:
            con.close()

    # === Durable completion delivery ===
    #
    # Every row of ``pending_completions`` is one attempt's record for the ledger. Each change to a
    # row is a compare-and-set that bumps ``version`` in one ``BEGIN IMMEDIATE`` transaction, and a
    # trigger refuses any write that does not (a stale or legacy writer cannot silently replace it).
    #
    # Two kinds of claim, mutually exclusive by construction:
    # * execution: ``_claim_for_execution`` turns this worker's own ``pre_start`` row, at the exact
    #   version it wrote, into an ``execution_intent``. It fails if any delivery ever claimed that
    #   row (a delivery claim bumps the version), so a "never executed" record that may have reached
    #   the ledger can never be followed by an execution.
    # * delivery: ``_claim_delivery`` takes one row that is not held by an execution lease and not
    #   claimed by another live delivery, and returns the request exactly as stored at the claimed
    #   version. Settling is conditional on that claim token and version: an answer about an older
    #   version never marks a newer one (for instance the final completion) as delivered.
    # The executing worker's final completion supersedes its own intent by its execution token, never
    # by a snapshot, and is then delivered under its own claim.

    @staticmethod
    def _txn(con: sqlite3.Connection) -> None:
        con.execute("BEGIN IMMEDIATE")

    def _row(self, con: sqlite3.Connection, attempt_id: str) -> Optional[sqlite3.Row]:
        return con.execute("SELECT * FROM pending_completions WHERE attempt_id=?", (attempt_id,)).fetchone()

    def _insert_row(self, *, attempt_id: str, cs_id: str, step: int, method: str, request: Mapping[str, Any], kind: str,
                    marker: str = "", deliver_after: int = 0, exec_token: str = "", nonce: Optional[str] = None) -> Optional[int]:
        """Create the attempt's record; never replaces one. Returns its version, or None if one exists."""
        import json as _json

        con = self._connect()
        try:
            self._txn(con)
            if kind == KIND_PRE_START:
                if not nonce:
                    raise ValueError("Missing pre-start nonce")
                now = int(self._clock())
                con.execute("DELETE FROM consumed_step_nonces WHERE consumed_at < ?", (now - 1209600,))
                consumed = con.execute(
                    "INSERT INTO consumed_step_nonces (nonce, cs_id, step, attempt_id, consumed_at) "
                    "VALUES (?, ?, ?, ?, ?) ON CONFLICT(nonce) DO NOTHING",
                    (nonce, cs_id, int(step), attempt_id, now))
                if not consumed.rowcount:
                    con.rollback()
                    return None
            cur = con.execute(
                "INSERT INTO pending_completions (attempt_id, cs_id, step, method, request_json, created_at, last_error, deliver_after, "
                "kind, version, claim_token, claim_until, exec_token) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, '', 0, ?) "
                "ON CONFLICT(attempt_id) DO NOTHING",
                (attempt_id, cs_id, int(step), method, _json.dumps(dict(request), sort_keys=True, default=str), int(self._clock()),
                 marker[:240], int(deliver_after), kind, exec_token),
            )
            if not cur.rowcount:
                con.rollback()
                return None
            con.commit()
            return 1
        finally:
            con.close()

    def _record_pre_start(self, *, cs_id: str, epoch: int, step: int, attempt_id: str, step_digest: str, observed_target: str, nonce: str,
                          lease_s: int, exec_token: str) -> Optional[int]:
        """Before ``mark_started``: what to tell the ledger if this worker dies, or loses the answer,
        between the remote STARTED commit and the execution intent.

        Nothing has executed in that interval: the execution claim (``_claim_for_execution``) must
        replace this row, at the version returned here, before ``execute_fn`` can run. So the
        recorded outcome is an honest ``failed`` (never executed). It is held back for the lease, like
        an execution intent, so a worker that is merely slow is not reported as interrupted while it
        may still proceed. Returns None (and nothing may start) if the attempt already has a record.
        """
        att = self.sign_attestation(cs_id=cs_id, epoch=epoch, step=step, attempt_id=attempt_id, step_digest=step_digest,
                                    outcome="failed", observed_target=observed_target)
        return self._insert_row(attempt_id=attempt_id, cs_id=cs_id, step=step, method="complete_step", kind=KIND_PRE_START,
                                nonce=nonce,
                                marker=PRE_START_INTENT, deliver_after=int(self._clock()) + int(lease_s), exec_token=exec_token,
                                request={"attempt_id": attempt_id, "outcome": "failed", "attestation": att,
                                         "result": {"ok": False, "state": "not_submitted", "code": "WORKER_INTERRUPTED_BEFORE_EXECUTION",
                                                    "next_action": "nothing was executed; propose the change again if still wanted"}})

    def _release_pre_start(self, attempt_id: str, version: int) -> Optional[int]:
        """The answer to ``mark_started`` was lost and this worker will not execute: deliverable now."""
        con = self._connect()
        try:
            # This worker will not execute: the record also gives up its execution token.
            cur = con.execute("UPDATE pending_completions SET deliver_after=0, exec_token='', version=version+1 WHERE attempt_id=? "
                              "AND version=? AND kind=? AND delivered_at IS NULL", (attempt_id, int(version), KIND_PRE_START))
            return int(version) + 1 if cur.rowcount == 1 else None
        finally:
            con.close()

    def _claim_for_execution(self, *, cs_id: str, epoch: int, step: int, attempt_id: str, step_digest: str, observed_target: str,
                             lease_s: int, version: int, exec_token: str) -> Optional[int]:
        """Before execution: replace this worker's pre-start record with an ``outcome_unknown`` intent.

        A compare-and-set on the exact version ``_record_pre_start`` returned, by this execution's
        token. Any delivery claim on the row (in flight, failed or acknowledged) changed its version,
        and the ledger may then hold the pre-start ``failed``: the step must not execute. Returns the
        new version, or None.
        """
        import json as _json

        if not exec_token:
            return None
        att = self.sign_attestation(cs_id=cs_id, epoch=epoch, step=step, attempt_id=attempt_id, step_digest=step_digest,
                                    outcome="outcome_unknown", observed_target=observed_target)
        request = {"attempt_id": attempt_id, "outcome": "outcome_unknown", "attestation": att,
                   "result": {"ok": False, "state": "unknown", "code": "WORKER_INTERRUPTED_BEFORE_COMPLETION",
                              "next_action": "change_reconcile_step settles it from readback; never re-run"}}
        con = self._connect()
        try:
            now = int(self._clock())
            cur = con.execute(
                "UPDATE pending_completions SET request_json=?, last_error=?, kind=?, deliver_after=?, created_at=?, version=version+1 "
                "WHERE attempt_id=? AND version=? AND kind=? AND exec_token=? AND exec_token != '' AND claim_token='' "
                "AND delivered_at IS NULL",
                (_json.dumps(request, sort_keys=True, default=str), "EXECUTION_INTENT", KIND_EXECUTION_INTENT, now + int(lease_s), now,
                 attempt_id, int(version), KIND_PRE_START, exec_token),
            )
            return int(version) + 1 if cur.rowcount == 1 else None
        finally:
            con.close()

    def _supersede_own(self, *, attempt_id: str, exec_token: str, from_kinds: Tuple[str, ...], request: Mapping[str, Any],
                       version: Optional[int] = None) -> bool:
        """This execution's own outcome replaces its own intent (by execution token, not by snapshot).

        A delivery of the intent that is in flight keeps its claim; its settlement sees the new
        version and leaves this completion pending, so the final outcome is never lost or overwritten.
        """
        import json as _json

        con = self._connect()
        try:
            q = ("UPDATE pending_completions SET request_json=?, last_error='', kind=?, deliver_after=0, delivered_at=NULL, "
                 "version=version+1 WHERE attempt_id=? AND exec_token=? AND kind IN (%s)" % ",".join("?" * len(from_kinds)))
            args: list = [_json.dumps(dict(request), sort_keys=True, default=str), KIND_COMPLETION, attempt_id, exec_token, *from_kinds]
            if version is not None:
                q += " AND version=?"
                args.append(int(version))
            return con.execute(q, args).rowcount == 1
        finally:
            con.close()

    def _claim_delivery(self, attempt_id: str, *, now: int) -> Tuple[Optional[Dict[str, Any]], str]:
        """Claim one undelivered record for sending. Returns (claim, reason) where the claim holds the
        request exactly as stored at the claimed version."""
        import json as _json
        import secrets as _secrets

        con = self._connect()
        try:
            self._txn(con)
            r = self._row(con, attempt_id)
            if r is None or r["delivered_at"] is not None:
                con.execute("COMMIT")
                return None, "NOTHING_PENDING"
            if int(r["deliver_after"] or 0) > now:
                con.execute("COMMIT")
                return None, "HELD_BY_EXECUTION_LEASE"
            if r["claim_token"] and int(r["claim_until"] or 0) > now:
                con.execute("COMMIT")
                return None, "DELIVERY_IN_FLIGHT"
            token = _secrets.token_hex(16)
            version = int(r["version"]) + 1
            # Delivering a "never executed" record ends its execution token for good: whatever the
            # ledger answers, this attempt can no longer be claimed for execution.
            con.execute("UPDATE pending_completions SET claim_token=?, claim_until=?, version=?, last_error='SENDING', "
                        "exec_token=CASE WHEN kind=? THEN '' ELSE exec_token END WHERE attempt_id=? AND version=?",
                        (token, now + DELIVERY_CLAIM_S, version, KIND_PRE_START, attempt_id, int(r["version"])))
            con.execute("COMMIT")
            return {"attempt_id": attempt_id, "token": token, "version": version, "method": str(r["method"]),
                    "request": _json.loads(r["request_json"]), "cs_id": str(r["cs_id"]), "step": int(r["step"]), "kind": str(r["kind"])}, "OK"
        except BaseException:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def _settle_delivery(self, claim: Mapping[str, Any], *, delivered: bool, code: str) -> bool:
        """Close a delivery claim. Marks delivered only the version that was sent; returns whether it did."""
        con = self._connect()
        try:
            self._txn(con)
            marked = False
            if delivered:
                marked = con.execute(
                    "UPDATE pending_completions SET delivered_at=?, last_error=?, claim_token='', claim_until=0, version=version+1 "
                    "WHERE attempt_id=? AND claim_token=? AND version=?",
                    (int(self._clock()), code[:240], claim["attempt_id"], claim["token"], int(claim["version"]))).rowcount == 1
            if not marked:
                # Not delivered, or a newer version (the final completion) replaced what was sent:
                # release only this claim; that newer record stays pending for its own delivery.
                con.execute("UPDATE pending_completions SET last_error=CASE WHEN ? THEN last_error ELSE ? END, claim_token='', "
                            "claim_until=0, version=version+1 WHERE attempt_id=? AND claim_token=?",
                            (1 if delivered else 0, code[:240], claim["attempt_id"], claim["token"]))
            con.execute("COMMIT")
            return marked
        except BaseException:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def _send_claimed(self, ledger_call: Callable[[str, Dict[str, Any]], Dict[str, Any]], claim: Mapping[str, Any]) -> Dict[str, Any]:
        """Send exactly the claimed version; anything but an acknowledged write stays for re-delivery."""
        try:
            comp = ledger_call(str(claim["method"]), dict(claim["request"]))
        except Exception as exc:  # socket gone, ledger restarting, timeout
            comp = {"ok": False, "code": f"LEDGER_UNREACHABLE:{type(exc).__name__}"}
        if isinstance(comp, Mapping) and comp.get("ok"):
            marked = self._settle_delivery(claim, delivered=True, code="")
            out = dict(comp)
            if not marked:
                out["superseded_while_sending"] = True
            return out
        code = str((comp or {}).get("code", "LEDGER_COMPLETION_REJECTED")) if isinstance(comp, Mapping) else "LEDGER_COMPLETION_REJECTED"
        if code.startswith("ATTEMPT_ALREADY_SETTLED"):
            # An earlier delivery committed (its answer was lost) or a reconciliation already
            # recorded the outcome: nothing is left to send, and nothing is overwritten.
            marked = self._settle_delivery(claim, delivered=True, code=code)
            out = {"ok": False, "code": code, "already_settled": True}
            if not marked:
                out["superseded_while_sending"] = True
            return out
        self._settle_delivery(claim, delivered=False, code=code)
        return {"ok": False, "code": code}

    def _deliver_one(self, ledger_call: Callable[[str, Dict[str, Any]], Dict[str, Any]], attempt_id: str) -> Dict[str, Any]:
        claim, why = self._claim_delivery(attempt_id, now=int(self._clock()))
        if claim is None:
            return {"ok": False, "code": f"COMPLETION_{why}", "not_sent": True}
        return self._send_claimed(ledger_call, claim)

    def _deliver(self, ledger_call: Callable[[str, Dict[str, Any]], Dict[str, Any]], *, method: str, request: Dict[str, Any],
                 cs_id: str, step: int) -> Dict[str, Any]:
        """Record a new completion for an attempt that has no record yet, then send it under a claim."""
        aid = str(request["attempt_id"])
        if self._insert_row(attempt_id=aid, cs_id=cs_id, step=step, method=method, request=request, kind=KIND_COMPLETION) is None:
            # The attempt already has a record: it is never replaced from here.
            return {"ok": False, "code": "COMPLETION_RECORD_EXISTS"}
        return self._deliver_one(ledger_call, aid)

    def pending_completions(self, cs_id: Optional[str] = None) -> list:
        con = self._connect()
        try:
            q = "SELECT attempt_id, cs_id, step, method, created_at, last_error, deliver_after FROM pending_completions WHERE delivered_at IS NULL"
            rows = con.execute(q + (" AND cs_id=?" if cs_id else "") + " ORDER BY created_at", ((cs_id,) if cs_id else ())).fetchall()
            return [dict(r) for r in rows]
        finally:
            con.close()

    def deliver_pending_completions(self, ledger_call: Callable[[str, Dict[str, Any]], Dict[str, Any]], *, cs_id: Optional[str] = None) -> Dict[str, Any]:
        """Re-send exactly the signed completions the ledger never acknowledged. Executes nothing.

        Only attempt ids are listed up front; each row is claimed, and its request read, in one
        transaction, so a concurrent execution claim or final completion is never overwritten and
        two deliveries never send the same row at once.
        """
        con = self._connect()
        try:
            q = "SELECT attempt_id FROM pending_completions WHERE delivered_at IS NULL"
            ids = [str(r[0]) for r in con.execute(q + (" AND cs_id=?" if cs_id else "") + " ORDER BY created_at", ((cs_id,) if cs_id else ()))]
        finally:
            con.close()
        delivered, still, deferred = [], [], []
        for aid in ids:
            now = int(self._clock())
            claim, why = self._claim_delivery(aid, now=now)
            if claim is None:
                if why != "NOTHING_PENDING":
                    con = self._connect()
                    try:
                        r = self._row(con, aid)
                    finally:
                        con.close()
                    until = int((r["deliver_after"] if why == "HELD_BY_EXECUTION_LEASE" else r["claim_until"]) or 0) if r else 0
                    # An execution intent inside its lease (the execution may still be running here),
                    # or another delivery of this row in flight.
                    deferred.append({"attempt_id": aid, "deliver_after": until, "reason": why})
                continue
            out = self._send_claimed(ledger_call, claim)
            (delivered if out.get("ok") or out.get("already_settled") else still).append(
                {"attempt_id": aid, "code": out.get("code", "OK"), "session": out.get("session")})
        return {"ok": not still, "delivered": delivered, "pending": still, "deferred": deferred}

    def deliver_reconciliation(
        self,
        ledger_call: Callable[[str, Dict[str, Any]], Dict[str, Any]],
        *,
        cs_id: str,
        epoch: int,
        step: int,
        attempt_id: str,
        step_digest: str,
        outcome: str,
        result: Mapping[str, Any],
        observed_target: str = "",
    ) -> Dict[str, Any]:
        """Record an outcome established later by independent readback (never by re-running the step).

        It may replace only an intent (a placeholder), or a record the ledger already acknowledged,
        and only at the version read in the same transaction; never a delivery in flight. A final completion that
        was never acknowledged is delivered first, as is; the ledger's answer to this reconciliation
        ("already settled" with a status) then shows whether the two agree.
        """
        import json as _json

        att = self.sign_attestation(cs_id=cs_id, epoch=epoch, step=step, attempt_id=attempt_id, step_digest=step_digest,
                                    outcome=outcome, observed_target=observed_target)
        request = {"attempt_id": attempt_id, "outcome": outcome, "result": dict(result), "attestation": att}
        first: Optional[Dict[str, Any]] = None
        for _ in range(2):
            now = int(self._clock())
            con = self._connect()
            try:
                self._txn(con)
                r = self._row(con, attempt_id)
                if r is None:
                    con.execute(
                        "INSERT INTO pending_completions (attempt_id, cs_id, step, method, request_json, created_at, last_error, "
                        "deliver_after, kind, version, claim_token, claim_until, exec_token) VALUES (?, ?, ?, 'reconcile_step', ?, ?, '', 0, ?, 1, '', 0, '')",
                        (attempt_id, cs_id, int(step), _json.dumps(request, sort_keys=True, default=str), now, KIND_RECONCILIATION))
                    con.execute("COMMIT")
                    return self._deliver_one(ledger_call, attempt_id)
                if r["claim_token"] and int(r["claim_until"] or 0) > now:
                    con.execute("COMMIT")
                    return {"ok": False, "code": "COMPLETION_DELIVERY_IN_FLIGHT", "retry_after_s": int(r["claim_until"]) - now}
                undelivered = r["delivered_at"] is None
                # An intent (pre-start or execution) is only a placeholder and is replaced even inside
                # its lease: the domain reconciler calls this only once its own record shows the
                # execution has ended. Replacing a pre-start record fences the execution claim (its
                # version changes); an execution still finishing supersedes this by its token.
                if undelivered and str(r["kind"]) not in (KIND_PRE_START, KIND_EXECUTION_INTENT) and first is None:
                    # A signed completion or reconciliation the ledger never acknowledged: never replaced.
                    con.execute("COMMIT")
                    first = self._deliver_one(ledger_call, attempt_id)
                    if not (first.get("ok") or first.get("already_settled")):
                        return {"ok": False, "code": "PENDING_COMPLETION_NOT_DELIVERED", "completion": first}
                    continue
                if undelivered and str(r["kind"]) not in (KIND_PRE_START, KIND_EXECUTION_INTENT):
                    con.execute("COMMIT")
                    return {"ok": False, "code": "PENDING_COMPLETION_NOT_DELIVERED"}
                # A replaced pre-start record also loses its execution token (it can never execute);
                # an execution intent keeps it, so a still-finishing execution supersedes this.
                cur = con.execute(
                    "UPDATE pending_completions SET method='reconcile_step', request_json=?, last_error='', kind=?, deliver_after=0, "
                    "delivered_at=NULL, exec_token=CASE WHEN kind='pre_start' THEN '' ELSE exec_token END, version=version+1 "
                    "WHERE attempt_id=? AND version=?",
                    (_json.dumps(request, sort_keys=True, default=str), KIND_RECONCILIATION, attempt_id, int(r["version"])))
                con.execute("COMMIT")
                if cur.rowcount != 1:
                    return {"ok": False, "code": "COMPLETION_RECORD_CHANGED"}
            except BaseException:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                raise
            finally:
                con.close()
            out = self._deliver_one(ledger_call, attempt_id)
            if first is not None:
                out["delivered_pending_first"] = {k: first.get(k) for k in ("ok", "code", "already_settled")}
            return out
        return {"ok": False, "code": "COMPLETION_RECORD_CHANGED"}

    def execute_verified_step(
        self,
        *,
        cs_id: str,
        step: int,
        principal_id: Optional[str],
        expected_epoch: Optional[int],
        ledger_call: Callable[[str, Dict[str, Any]], Dict[str, Any]],
        validate_fn: Callable[[str, Dict[str, Any], Dict[str, Any]], Tuple[bool, str]],
        precheck_fn: Callable[[str, Dict[str, Any], Dict[str, Any]], Tuple[bool, str]],
        execute_fn: Callable[[str, Dict[str, Any]], Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Full 7-point zero-trust verified step execution inside an isolated domain worker."""
        now = int(self._clock())
        if self.freeze_file.exists():
            return {"ok": False, "code": "BROKER_FROZEN"}

        # Phase 1: Pull frozen step + grant + predecessor attestation from broker-ledger
        claim = ledger_call(
            "claim_step",
            {
                "cs_id": cs_id,
                "step": int(step),
                "principal_id": principal_id,
                "expected_epoch": expected_epoch,
            },
        )
        if not claim.get("ok"):
            return claim

        attempt_id = str(claim["attempt_id"])
        epoch = int(claim["epoch"])
        fence_epoch = int(claim["fence_epoch"])
        step_spec = claim["step_spec"]
        grant = claim["grant"]
        first_issued_at = int(claim["first_issued_at"])
        tool = str(step_spec["tool"])
        params = dict(step_spec["params"])
        resolution = dict(step_spec.get("resolution") or {})
        min_tier = str(step_spec.get("min_tier", "H1"))

        # Check 1: Local worker revoke/lock fence (survives even ledger compromise!)
        fenced, f_code = self.is_locally_fenced(cs_id, epoch)
        if fenced:
            return {"ok": False, "code": f_code}

        # Check 2 & 3: Recompute step_digest independently and verify raw WebAuthn UV assertion!
        res_digest = sha256_hex(canonical_bytes(resolution))
        recomputed_step_digest = compute_step_digest(
            domain=self.domain,
            tool=tool,
            normalized_params=params,
            resolution_digest=res_digest,
            min_tier=min_tier,
        )
        ok_g, g_code, grant_meta = verify_approval_grant(
            grant,
            trust=self.trust,
            expected_cs_id=cs_id,
            expected_step=int(step),
            expected_step_digest=recomputed_step_digest,
            required_min_tier=min_tier,
            now=now,
        )
        if not ok_g:
            return {"ok": False, "code": f"WORKER_GRANT_REJECTED:{g_code}"}

        # Check 4: Verify predecessor worker completion attestation when step > 1!
        if int(step) > 1:
            prev_att = claim.get("prev_attestation")
            prev_meta = claim.get("prev_step_meta") or {}
            ok_p, p_code = verify_predecessor_attestation(
                prev_att,
                trust=self.trust,
                expected_cs_id=cs_id,
                expected_prev_step=int(step) - 1,
                expected_prev_domain=str(prev_meta.get("domain", "")),
                expected_prev_step_digest=str(prev_meta.get("step_digest", "")),
                first_issued_at=first_issued_at,
            )
            if not ok_p:
                return {"ok": False, "code": f"WORKER_PREDECESSOR_REJECTED:{p_code}"}

        # Check 5: Pure policy validation & live precheck drift guard
        # Attach verified grant metadata & authoritative principal_id on a copy AFTER res_digest
        # so domain validators (e.g. JSH parent-only release) can enforce approver/requester invariants
        # without breaking 3-arg validate_fn(tool, params, resolution) compatibility.
        val_resolution = dict(resolution)
        val_resolution["_verified_grant_meta"] = dict(grant_meta or {})
        val_resolution["_verified_step_count"] = len(grant["claims"]["steps"])
        val_resolution["_verified_principal_id"] = str(claim.get("principal_id") or principal_id or "")
        ok_v, v_code = validate_fn(tool, params, val_resolution)
        if not ok_v:
            return {"ok": False, "code": f"WORKER_POLICY_REJECTED:{v_code}"}

        ok_pre, pre_code = precheck_fn(tool, params, resolution)
        if not ok_pre:
            att = self.sign_attestation(
                cs_id=cs_id, epoch=epoch, step=step, attempt_id=attempt_id,
                step_digest=recomputed_step_digest, outcome="precondition_drift",
                observed_target=str(step_spec.get("target_key", "")),
            )
            comp = self._deliver(ledger_call, method="complete_step", cs_id=cs_id, step=int(step), request={
                "attempt_id": attempt_id, "outcome": "precondition_drift", "result": {"ok": False, "code": pre_code}, "attestation": att})
            out = {"ok": False, "code": f"STEP_PRECONDITION_DRIFT:{pre_code}"}
            if not comp.get("ok"):
                out.update(completion_pending=True, completion_code=comp.get("code"))
            return out

        # Check 6: Consume the nonce and persist its pre-start report in one transaction.
        nonce = compute_step_nonce(cs_id=cs_id, step=step, step_digest=recomputed_step_digest, epoch=epoch)
        # Check 7: Final atomic mark_started CAS right before external call. The pre-start record is
        # durable first: a death or a lost answer after the remote commit still leaves the ledger an
        # honest outcome (never executed) to settle the STARTED attempt with. Its version and this
        # execution's token are the only claim that can later turn it into an execution.
        import secrets as _secrets

        target_key = str(step_spec.get("target_key", ""))
        lease_s = int(getattr(execute_fn, "execution_lease_s", DEFAULT_EXECUTION_LEASE_S))
        exec_token = _secrets.token_hex(16)
        pre_v = self._record_pre_start(cs_id=cs_id, epoch=epoch, step=int(step), attempt_id=attempt_id, step_digest=recomputed_step_digest,
                                       observed_target=target_key, lease_s=lease_s, exec_token=exec_token, nonce=nonce)
        if pre_v is None:
            # This attempt already has a durable record here: never start it again.
            return {"ok": False, "code": "WORKER_STEP_NONCE_REPLAY_BLOCKED", "attempt_id": attempt_id}
        try:
            started = ledger_call("mark_started", {"attempt_id": attempt_id, "expected_fence_epoch": fence_epoch})
        except Exception as exc:  # socket gone or answer lost: the STARTED commit may or may not exist
            self._release_pre_start(attempt_id, pre_v)
            comp = self._deliver_one(ledger_call, attempt_id)
            return {"ok": False, "code": f"LEDGER_START_UNCONFIRMED:{type(exc).__name__}", "attempt_id": attempt_id,
                    "completion_pending": not (comp.get("ok") or comp.get("already_settled")),
                    "session": comp.get("session")}
        if not isinstance(started, Mapping) or not started.get("ok"):
            # The ledger answered: the attempt did not start (ABORTED or still RESERVED).
            self._release_pre_start(attempt_id, pre_v)
            comp = self._deliver_one(ledger_call, attempt_id)
            code = started.get("code") if isinstance(started, Mapping) else None
            return {"ok": False, "code": code or "LEDGER_START_REJECTED", "attempt_id": attempt_id,
                    "completion_pending": not (comp.get("ok") or comp.get("already_settled")),
                    "session": comp.get("session")}

        # Re-check FREEZE immediately before external call
        if self.freeze_file.exists():
            att = self.sign_attestation(
                cs_id=cs_id, epoch=epoch, step=step, attempt_id=attempt_id,
                step_digest=recomputed_step_digest, outcome="failed",
                observed_target=str(step_spec.get("target_key", "")),
            )
            # Same meaning as the pre-start record (never executed), with the reason; if a delivery
            # already claimed the pre-start record, that record is what the ledger gets.
            if self._supersede_own(attempt_id=attempt_id, exec_token=exec_token, from_kinds=(KIND_PRE_START,), version=pre_v, request={
                    "attempt_id": attempt_id, "outcome": "failed", "result": {"ok": False, "code": "BROKER_FROZEN"}, "attestation": att}):
                self._deliver_one(ledger_call, attempt_id)
            return {"ok": False, "code": "BROKER_FROZEN"}

        # Execute downstream mutation. Adapters that bind their own transport to the claimed attempt
        # (the pilot helper ticket) declare ``accepts_step_context`` and receive it read-only.
        ctx = {"cs_id": cs_id, "epoch": epoch, "step": int(step), "attempt_id": attempt_id, "step_digest": recomputed_step_digest,
               "target_key": target_key, "resolution": resolution, "nonce": nonce}
        if self._claim_for_execution(cs_id=cs_id, epoch=epoch, step=int(step), attempt_id=attempt_id, step_digest=recomputed_step_digest,
                                     observed_target=target_key, lease_s=lease_s, version=pre_v, exec_token=exec_token) is None:
            # A delivery claimed the "never executed" record (sent, sending, or tried): the ledger may hold it.
            return {"ok": False, "code": "PRE_START_INTENT_ALREADY_DELIVERED", "attempt_id": attempt_id,
                    "next_action": "nothing was executed; the ledger holds the interrupted outcome"}
        try:
            exec_res = execute_fn(tool, params, ctx) if getattr(execute_fn, "accepts_step_context", False) else execute_fn(tool, params)
            outcome = classify_execution_outcome(exec_res)
        except Exception as exc:
            exec_res = {"ok": False, "code": f"EXEC_EXCEPTION:{type(exc).__name__}", "error": str(exc)}
            outcome = "outcome_unknown"

        att = self.sign_attestation(
            cs_id=cs_id,
            epoch=epoch,
            step=step,
            attempt_id=attempt_id,
            step_digest=recomputed_step_digest,
            outcome=outcome,
            observed_target=str(step_spec.get("target_key", "")),
            result_digest=(sha256_hex(canonical_bytes(exec_res))
                           if self.domain == "unifi" and tool == "qualify_network" else None),
        )
        # The final outcome supersedes this execution's own intent, whatever happened to it meanwhile
        # (delivered after its lease, being delivered, or replaced by a readback reconciliation): it
        # is never lost or overwritten, and the ledger's answer shows whether the two agree.
        final = {"attempt_id": attempt_id, "outcome": outcome, "result": exec_res, "attestation": att}
        if self._supersede_own(attempt_id=attempt_id, exec_token=exec_token, from_kinds=(KIND_EXECUTION_INTENT, KIND_RECONCILIATION),
                               request=final):
            comp = self._deliver_one(ledger_call, attempt_id)
        else:
            # The intent record is gone (removed outside the SDK): record the outcome without replacing anything.
            comp = self._deliver(ledger_call, method="complete_step", cs_id=cs_id, step=int(step), request=final)
        out = {
            # End-to-end success needs the ledger to have recorded it: a lost receipt is not success.
            "ok": outcome == "succeeded" and bool(comp.get("ok")),
            "attempt_id": attempt_id,
            "step": int(step),
            "outcome": outcome,
            "result": exec_res,
            "session": comp.get("session"),
        }
        if not comp.get("ok"):
            out.update(code="LEDGER_COMPLETION_PENDING", completion_pending=True, completion_code=comp.get("code"),
                       next_action="change_reconcile_step re-delivers this signed completion; the step is never re-run")
        return out
