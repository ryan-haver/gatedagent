"""Sole-writer SQLite WAL LedgerStore for Sovereign HITL Change Sessions (UID broker-ledger).

Security invariants:
  - Owned exclusively by UID broker-ledger (0700 dir, 0600 DB). No other UID touches SQLite.
  - Every state mutation commits atomically in BEGIN IMMEDIATE with hash-chained audit event
    and transactional event_outbox row.
  - Verifies raw WebAuthn UV assertions independently against root-owned /etc/gatedagent/trust.json.
  - Enforces strict 1..N sequential cursor, cross-session resource_holds, approval-time step
    budget reservations, monotonic time high-water mark, and immediate execution fencing on
    amendment denial / expiry / revoke.
"""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hitl_core.bounds import (
    DEFAULT_SETTINGS,
    HARD_MAX_SESSION_LIFETIME_S,
    classify_settings_diff,
    compute_prefilled_terms,
    validate_operator_overrides,
    validate_settings_document,
)
from hitl_core.canonical import canonical_bytes, canonical_json, sha256_hex
from hitl_core.crypto import (
    DOM_CANCEL_V1,
    DOM_LOCK_V1,
    DOM_REVOKE_V1,
    DOM_STEP_ATTEST_V1,
    compute_bundle_digest,
    compute_grant_digest,
    compute_step_digest,
    sign_domain_object,
    verify_approval_grant,
    verify_domain_object,
    verify_settings_update,
)
from hitl_core.state_machine import (
    NON_TERMINAL_STATES,
    TERMINAL_STATES,
    NextAction,
    SessionState,
    scrub_denial_reason,
)
from hitl_core.trust import TrustBundle
from hitl_core.review import check_resolution, review_tier


class LedgerStore:
    def __init__(
        self,
        db_path: Path | str,
        *,
        trust: TrustBundle,
        ledger_priv_key: Ed25519PrivateKey,
        ledger_key_id: str = "ledger-v1",
        require_resolutions: bool = False,
        freeze_file: Path | str = "/etc/gatedagent/FREEZE",
        clock: Callable[[], int] = lambda: int(time.time()),
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.trust = trust
        self.require_resolutions = require_resolutions
        self.ledger_priv_key = ledger_priv_key
        self.ledger_key_id = ledger_key_id
        self.freeze_file = Path(freeze_file)
        self._clock = clock
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=FULL")
        con.execute("PRAGMA foreign_keys=ON")
        con.execute("PRAGMA busy_timeout=10000")
        return con

    def _now_checked(self, con: sqlite3.Connection) -> int:
        """Fail-closed backward clock-jump guard (> 60s rollback rejected)."""
        now = int(self._clock())
        row = con.execute("SELECT value FROM meta WHERE key='time_hwm'").fetchone()
        hwm = int(row["value"]) if row else 0
        if hwm > 0 and now < hwm - 60:
            raise RuntimeError(f"CLOCK_ROLLBACK_DETECTED:now={now}<hwm={hwm}")
        if now > hwm:
            con.execute(
                "INSERT INTO meta (key, value) VALUES ('time_hwm', ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(now),),
            )
        return now

    def _init_schema(self) -> None:
        with self._lock:
            con = self._connect()
            try:
                con.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS meta (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS settings_versions (
                        version INTEGER PRIMARY KEY AUTOINCREMENT,
                        settings_sha256 TEXT NOT NULL UNIQUE,
                        prev_sha256 TEXT NOT NULL,
                        values_json TEXT NOT NULL,
                        signed_envelope_json TEXT,
                        updated_by TEXT NOT NULL,
                        created_at INTEGER NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS principals (
                        principal_id TEXT PRIMARY KEY,
                        cooldown_until INTEGER NOT NULL DEFAULT 0,
                        quarantined INTEGER NOT NULL DEFAULT 0,
                        quarantine_reason TEXT NOT NULL DEFAULT '',
                        rogue_incidents_24h INTEGER NOT NULL DEFAULT 0,
                        last_rogue_at INTEGER NOT NULL DEFAULT 0
                    );

                    CREATE TABLE IF NOT EXISTS sessions (
                        cs_id TEXT PRIMARY KEY,
                        realm TEXT NOT NULL,
                        principal_id TEXT NOT NULL,
                        title TEXT NOT NULL,
                        rationale TEXT NOT NULL DEFAULT '',
                        state TEXT NOT NULL,
                        state_cause TEXT NOT NULL DEFAULT '',
                        epoch INTEGER NOT NULL DEFAULT 1,
                        fence_epoch INTEGER NOT NULL DEFAULT 1,
                        cursor INTEGER NOT NULL DEFAULT 1,
                        total_steps INTEGER NOT NULL,
                        completed_steps INTEGER NOT NULL DEFAULT 0,
                        requested_ttl_s INTEGER,
                        granted_terms_json TEXT,
                        first_issued_at INTEGER,
                        session_not_after INTEGER,
                        idle_deadline INTEGER,
                        idle_paused_at INTEGER,
                        idle_renewals_used INTEGER NOT NULL DEFAULT 0,
                        amendments_used INTEGER NOT NULL DEFAULT 0,
                        approval_deadline INTEGER,
                        lock_deadline INTEGER,
                        rogue_attempts INTEGER NOT NULL DEFAULT 0,
                        denial_json TEXT,
                        cancel_receipt_json TEXT,
                        revoke_receipt_json TEXT,
                        created_at INTEGER NOT NULL,
                        updated_at INTEGER NOT NULL,
                        closed_at INTEGER
                    );

                    CREATE TABLE IF NOT EXISTS epochs (
                        cs_id TEXT NOT NULL,
                        epoch INTEGER NOT NULL,
                        status TEXT NOT NULL,
                        frozen_prefix_len INTEGER NOT NULL DEFAULT 0,
                        steps_json TEXT NOT NULL,
                        bundle_digest TEXT NOT NULL,
                        prev_grant_digest TEXT,
                        grant_digest TEXT,
                        grant_json TEXT,
                        terms_json TEXT,
                        amendment_reason TEXT NOT NULL DEFAULT '',
                        approval_deadline INTEGER NOT NULL,
                        created_at INTEGER NOT NULL,
                        decided_at INTEGER,
                        PRIMARY KEY (cs_id, epoch),
                        FOREIGN KEY (cs_id) REFERENCES sessions(cs_id)
                    );

                    CREATE TABLE IF NOT EXISTS step_attempts (
                        attempt_id TEXT PRIMARY KEY,
                        cs_id TEXT NOT NULL,
                        epoch INTEGER NOT NULL,
                        step INTEGER NOT NULL,
                        domain TEXT NOT NULL,
                        tool TEXT NOT NULL,
                        step_digest TEXT NOT NULL,
                        status TEXT NOT NULL,
                        after_revoke INTEGER NOT NULL DEFAULT 0,
                        result_json TEXT,
                        attestation_json TEXT,
                        created_at INTEGER NOT NULL,
                        started_at INTEGER,
                        finished_at INTEGER,
                        FOREIGN KEY (cs_id) REFERENCES sessions(cs_id)
                    );
                    CREATE INDEX IF NOT EXISTS idx_attempts_cs_step ON step_attempts(cs_id, step, created_at);

                    CREATE TABLE IF NOT EXISTS resource_holds (
                        target_key TEXT PRIMARY KEY,
                        cs_id TEXT NOT NULL,
                        acquired_at INTEGER NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS rate_reservations (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        cs_id TEXT NOT NULL,
                        epoch INTEGER NOT NULL,
                        principal_id TEXT NOT NULL,
                        kind TEXT NOT NULL,
                        step_count INTEGER NOT NULL,
                        refunded INTEGER NOT NULL DEFAULT 0,
                        created_at INTEGER NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_rate_res_created ON rate_reservations(created_at, kind);

                    CREATE TABLE IF NOT EXISTS session_events (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        cs_id TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        actor TEXT NOT NULL,
                        detail_json TEXT NOT NULL,
                        created_at INTEGER NOT NULL,
                        prev_hash TEXT NOT NULL,
                        event_hash TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_events_cs ON session_events(cs_id, seq);

                    CREATE TABLE IF NOT EXISTS event_outbox (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        event_type TEXT NOT NULL,
                        cs_id TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        created_at INTEGER NOT NULL,
                        acked_at INTEGER
                    );
                    """
                )
                # Seed default settings if empty
                con.execute("BEGIN IMMEDIATE")
                cur = con.execute("SELECT COUNT(*) AS c FROM settings_versions").fetchone()
                if int(cur["c"]) == 0:
                    now = int(self._clock())
                    s_json = canonical_json(DEFAULT_SETTINGS)
                    s_sha = sha256_hex(s_json)
                    con.execute(
                        "INSERT INTO settings_versions (settings_sha256, prev_sha256, values_json, signed_envelope_json, updated_by, created_at) "
                        "VALUES (?, ?, ?, NULL, 'bootstrap', ?)",
                        (s_sha, "0" * 64, s_json, now),
                    )
                con.execute("COMMIT")
            except Exception:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                raise
            finally:
                con.close()
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass

    # === Internal Helpers ===

    def _active_settings(self, con: sqlite3.Connection) -> Tuple[int, str, Dict[str, int]]:
        row = con.execute(
            "SELECT version, settings_sha256, values_json FROM settings_versions ORDER BY version DESC LIMIT 1"
        ).fetchone()
        return int(row["version"]), str(row["settings_sha256"]), json.loads(row["values_json"])

    def _append_event(
        self,
        con: sqlite3.Connection,
        *,
        cs_id: str,
        event_type: str,
        actor: str,
        detail: Mapping[str, Any],
        now: int,
        outbox_payload: Optional[Mapping[str, Any]] = None,
    ) -> str:
        last = con.execute("SELECT event_hash FROM session_events ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = str(last["event_hash"]) if last else ("0" * 64)
        detail_json = canonical_json(dict(detail))
        body = {
            "cs_id": str(cs_id),
            "event_type": str(event_type),
            "actor": str(actor),
            "detail_json": detail_json,
            "created_at": int(now),
            "prev_hash": prev_hash,
        }
        ev_hash = sha256_hex(canonical_bytes(body))
        con.execute(
            "INSERT INTO session_events (cs_id, event_type, actor, detail_json, created_at, prev_hash, event_hash) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (str(cs_id), str(event_type), str(actor), detail_json, int(now), prev_hash, ev_hash),
        )
        if outbox_payload is not None:
            con.execute(
                "INSERT INTO event_outbox (event_type, cs_id, payload_json, created_at) VALUES (?, ?, ?, ?)",
                (str(event_type), str(cs_id), canonical_json(dict(outbox_payload)), int(now)),
            )
        return ev_hash

    def _release_holds_and_refund(self, con: sqlite3.Connection, cs_id: str, completed_steps: int) -> None:
        con.execute("DELETE FROM resource_holds WHERE cs_id=?", (cs_id,))
        # Refund unexecuted step reservations on cancel/revoke/void
        rows = con.execute(
            "SELECT id, step_count FROM rate_reservations WHERE cs_id=? AND kind='class_d_steps' AND refunded=0 ORDER BY id ASC",
            (cs_id,),
        ).fetchall()
        total_res = sum(int(r["step_count"]) for r in rows)
        unused = max(0, total_res - int(completed_steps))
        if unused > 0 and rows:
            # Mark all rows refunded and record exact consumed count if > 0
            con.execute("UPDATE rate_reservations SET refunded=1 WHERE cs_id=? AND kind='class_d_steps'", (cs_id,))
            if completed_steps > 0:
                con.execute(
                    "INSERT INTO rate_reservations (cs_id, epoch, principal_id, kind, step_count, refunded, created_at) "
                    "SELECT cs_id, epoch, principal_id, 'class_d_steps', ?, 0, created_at FROM rate_reservations WHERE id=?",
                    (int(completed_steps), int(rows[0]["id"])),
                )

    def _reap_locked(self, con: sqlite3.Connection, now: int) -> List[str]:
        """Synchronously advance any expired sessions before enforcing admission or reads."""
        reaped: List[str] = []
        rows = con.execute(
            "SELECT * FROM sessions WHERE state IN ('PENDING_APPROVAL','ACTIVE','AMENDMENT_PENDING','HALTED','CANCEL_REQUIRED')"
        ).fetchall()
        _, _, settings = self._active_settings(con)

        for r in rows:
            cs_id = str(r["cs_id"])
            st = str(r["state"])

            # 1. Pending initial approval TTL
            if st == SessionState.PENDING_APPROVAL.value and r["approval_deadline"] and now >= int(r["approval_deadline"]):
                con.execute(
                    "UPDATE sessions SET state='EXPIRED', state_cause='approval_ttl', fence_epoch=fence_epoch+1, updated_at=?, closed_at=? WHERE cs_id=?",
                    (now, now, cs_id),
                )
                con.execute("UPDATE epochs SET status='EXPIRED', decided_at=? WHERE cs_id=? AND epoch=?", (now, cs_id, int(r["epoch"])))
                self._append_event(con, cs_id=cs_id, event_type="EXPIRED", actor="ledger", detail={"cause": "approval_ttl"}, now=now)
                reaped.append(cs_id)
                continue

            # 2. Active session hard ceiling (checked across ACTIVE / HALTED / AMENDMENT_PENDING / CANCEL_REQUIRED)
            if r["session_not_after"] and now >= int(r["session_not_after"]):
                self._release_holds_and_refund(con, cs_id, int(r["completed_steps"]))
                con.execute(
                    "UPDATE sessions SET state='EXPIRED', state_cause='ceiling', fence_epoch=fence_epoch+1, updated_at=?, closed_at=? WHERE cs_id=?",
                    (now, now, cs_id),
                )
                self._append_event(con, cs_id=cs_id, event_type="EXPIRED", actor="ledger", detail={"cause": "ceiling"}, now=now)
                reaped.append(cs_id)
                continue

            # 3. Pending amendment TTL -> CANCEL_REQUIRED (prevents amend->expire->amend push spam!)
            if st == SessionState.AMENDMENT_PENDING.value and r["approval_deadline"] and now >= int(r["approval_deadline"]):
                lock_dl = min(int(r["session_not_after"]), now + int(settings["cancel_required_window_s"]))
                denial = {"code": "amendment_expired", "text": "Amendment approval window expired. Submit change_cancel and propose a fresh change session if still needed."}
                con.execute(
                    "UPDATE sessions SET state='CANCEL_REQUIRED', state_cause='amendment_expired', fence_epoch=fence_epoch+1, "
                    "lock_deadline=?, denial_json=?, updated_at=? WHERE cs_id=?",
                    (lock_dl, canonical_json(denial), now, cs_id),
                )
                con.execute("UPDATE epochs SET status='EXPIRED', decided_at=? WHERE cs_id=? AND epoch=?", (now, cs_id, int(r["epoch"])))
                self._append_event(con, cs_id=cs_id, event_type="AMENDMENT_EXPIRED_LOCKED", actor="ledger", detail=denial, now=now)
                reaped.append(cs_id)
                continue

            # 4. Idle timeout while ACTIVE or HALTED
            if st in (SessionState.ACTIVE.value, SessionState.HALTED.value) and r["idle_deadline"] and now >= int(r["idle_deadline"]):
                self._release_holds_and_refund(con, cs_id, int(r["completed_steps"]))
                con.execute(
                    "UPDATE sessions SET state='EXPIRED', state_cause='idle', fence_epoch=fence_epoch+1, updated_at=?, closed_at=? WHERE cs_id=?",
                    (now, now, cs_id),
                )
                self._append_event(con, cs_id=cs_id, event_type="EXPIRED", actor="ledger", detail={"cause": "idle"}, now=now)
                reaped.append(cs_id)
                continue

            # 5. CANCEL_REQUIRED lock_deadline elapsed -> VOIDED(ack_timeout) WITHOUT quarantining principal!
            if st == SessionState.CANCEL_REQUIRED.value and r["lock_deadline"] and now >= int(r["lock_deadline"]):
                self._release_holds_and_refund(con, cs_id, int(r["completed_steps"]))
                con.execute(
                    "UPDATE sessions SET state='VOIDED', state_cause='ack_timeout', fence_epoch=fence_epoch+1, updated_at=?, closed_at=? WHERE cs_id=?",
                    (now, now, cs_id),
                )
                self._append_event(con, cs_id=cs_id, event_type="VOIDED", actor="ledger", detail={"cause": "ack_timeout"}, now=now)
                reaped.append(cs_id)
                continue

        return reaped

    @staticmethod
    def _display_bound(step: Mapping[str, Any]) -> bool:
        """A step that states its exact effect in its (digest-bound) params must display exactly that.

        The passkey ceremony shows ``display``, which is not part of step_digest. For steps that carry
        ``params.effect`` (the pilot steps), the text the owner approves is therefore pinned to the
        digest the grant signs.
        """
        params = step.get("params") if isinstance(step, Mapping) else None
        if not isinstance(params, Mapping) or "effect" not in params:
            return True
        return str(step.get("display", "")) == str(params["effect"])

    def _compute_next_action(self, row: sqlite3.Row) -> str:
        st = str(row["state"])
        if st in (SessionState.PENDING_APPROVAL.value, SessionState.AMENDMENT_PENDING.value):
            return NextAction.AWAIT_DECISION.value
        if st == SessionState.ACTIVE.value:
            return NextAction.RUN_STEP.value if int(row["completed_steps"]) == 0 else NextAction.VERIFY_THEN_RUN_STEP.value
        if st == SessionState.STEP_RUNNING.value:
            return NextAction.SESSION_STATUS.value
        if st == SessionState.HALTED.value:
            if row["state_cause"] == "outcome_unknown":
                return NextAction.RECONCILE_STEP.value
            return NextAction.AMEND_OR_CANCEL.value
        if st == SessionState.CANCEL_REQUIRED.value:
            return NextAction.CANCEL_SESSION.value
        return NextAction.NONE.value

    def _format_session_view(self, con: sqlite3.Connection, row: sqlite3.Row, *, include_grants: bool = False) -> Dict[str, Any]:
        cs_id = str(row["cs_id"])
        epoch = int(row["epoch"])
        ep = con.execute("SELECT * FROM epochs WHERE cs_id=? AND epoch=?", (cs_id, epoch)).fetchone()
        steps = json.loads(ep["steps_json"]) if ep else []
        attempts = [
            dict(a)
            for a in con.execute(
                "SELECT attempt_id, epoch, step, domain, tool, status, after_revoke, result_json, created_at, started_at, finished_at "
                "FROM step_attempts WHERE cs_id=? ORDER BY created_at ASC, rowid ASC",
                (cs_id,),
            ).fetchall()
        ]
        for a in attempts:
            if a.get("result_json"):
                a["result"] = json.loads(a["result_json"])
            a.pop("result_json", None)

        granted_terms = json.loads(row["granted_terms_json"]) if row["granted_terms_json"] else None
        denial = json.loads(row["denial_json"]) if row["denial_json"] else None
        cancel_receipt = json.loads(row["cancel_receipt_json"]) if row["cancel_receipt_json"] else None
        cur = int(row["cursor"])
        next_step = steps[cur - 1] if 1 <= cur <= len(steps) else None

        _, _, settings = self._active_settings(con)
        prefill = compute_prefilled_terms(
            requested_session_ttl_s=row["requested_ttl_s"],
            active_settings=settings,
        )

        out: Dict[str, Any] = {
            "cs_id": cs_id,
            "realm": str(row["realm"]),
            "principal_id": str(row["principal_id"]),
            "title": str(row["title"]),
            "rationale": str(row["rationale"]),
            "state": str(row["state"]),
            "state_cause": str(row["state_cause"]),
            "epoch": epoch,
            "fence_epoch": int(row["fence_epoch"]),
            "cursor": cur,
            "total_steps": int(row["total_steps"]),
            "completed_steps": int(row["completed_steps"]),
            "partial": bool(int(row["completed_steps"]) > 0 and str(row["state"]) != SessionState.COMPLETED.value),
            "requested_ttl_s": row["requested_ttl_s"],
            "prefilled_terms": prefill,
            "granted_terms": granted_terms,
            "first_issued_at": row["first_issued_at"],
            "session_not_after": row["session_not_after"],
            "idle_deadline": row["idle_deadline"],
            "idle_renewals_used": int(row["idle_renewals_used"]),
            "amendments_used": int(row["amendments_used"]),
            "amendments_remaining": (
                max(0, int(granted_terms["granted_max_amendments"]) - int(row["amendments_used"]))
                if granted_terms
                else None
            ),
            "approval_deadline": row["approval_deadline"],
            "lock_deadline": row["lock_deadline"],
            "rogue_attempts": int(row["rogue_attempts"]),
            "operator_denial": denial,
            "cancel_receipt": cancel_receipt,
            "bundle_digest": str(ep["bundle_digest"]) if ep else "",
            "prev_grant_digest": ep["prev_grant_digest"] if ep else None,
            "frozen_prefix_len": int(ep["frozen_prefix_len"]) if ep else 0,
            "amendment_reason": str(ep["amendment_reason"]) if ep else "",
            "steps": steps,
            "next_step": (
                {"step": next_step["step"], "tool": next_step["tool"], "display": next_step["display"]}
                if next_step and str(row["state"]) == SessionState.ACTIVE.value
                else None
            ),
            "attempts": attempts,
            "next_action": self._compute_next_action(row),
            "created_at": int(row["created_at"]),
            "updated_at": int(row["updated_at"]),
            "closed_at": row["closed_at"],
        }
        if include_grants and ep and ep["grant_json"]:
            out["grant"] = json.loads(ep["grant_json"])
        return out

    # === Public API ===

    def get_settings(self) -> Dict[str, Any]:
        with self._lock:
            con = self._connect()
            try:
                ver, sha, vals = self._active_settings(con)
                hist = [
                    {
                        "version": int(r["version"]),
                        "settings_sha256": str(r["settings_sha256"]),
                        "prev_sha256": str(r["prev_sha256"]),
                        "values": json.loads(r["values_json"]),
                        "updated_by": str(r["updated_by"]),
                        "created_at": int(r["created_at"]),
                    }
                    for r in con.execute(
                        "SELECT version, settings_sha256, prev_sha256, values_json, updated_by, created_at "
                        "FROM settings_versions ORDER BY version DESC LIMIT 20"
                    ).fetchall()
                ]
                return {"ok": True, "version": ver, "settings_sha256": sha, "values": vals, "history": hist}
            finally:
                con.close()

    def propose_session(
        self,
        *,
        principal_id: str,
        title: str,
        rationale: str,
        steps: List[Dict[str, Any]],
        requested_ttl_s: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Stage a new ordered 1..N change session (PENDING_APPROVAL; zero mutations run)."""
        if self.freeze_file.exists():
            return {"ok": False, "code": "BROKER_FROZEN"}

        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                now = self._now_checked(con)
                self._reap_locked(con, now)
                _, _, settings = self._active_settings(con)

                # Check principal quarantine / cooldown / uncancelled CANCEL_REQUIRED
                p_row = con.execute("SELECT * FROM principals WHERE principal_id=?", (principal_id,)).fetchone()
                if p_row:
                    if int(p_row["quarantined"]):
                        con.execute("ROLLBACK")
                        return {"ok": False, "code": "PRINCIPAL_QUARANTINED", "reason": str(p_row["quarantine_reason"])}
                    if int(p_row["cooldown_until"]) > now:
                        con.execute("ROLLBACK")
                        return {"ok": False, "code": "PRINCIPAL_COOLDOWN_ACTIVE", "retry_after_s": int(p_row["cooldown_until"]) - now}

                uncancelled = con.execute(
                    "SELECT cs_id FROM sessions WHERE principal_id=? AND state='CANCEL_REQUIRED' LIMIT 1",
                    (principal_id,),
                ).fetchone()
                if uncancelled:
                    con.execute("ROLLBACK")
                    return {
                        "ok": False,
                        "code": "UNCANCELLED_DENIED_SESSION_EXISTS",
                        "blocking_cs_id": str(uncancelled["cs_id"]),
                        "next_action": NextAction.CANCEL_SESSION.value,
                    }

                if not isinstance(steps, list) or len(steps) < 1 or len(steps) > int(settings["max_steps_per_bundle"]):
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": f"STEP_COUNT_OUT_OF_RANGE:1..{settings['max_steps_per_bundle']}"}

                if requested_ttl_s is not None:
                    if isinstance(requested_ttl_s, bool) or not isinstance(requested_ttl_s, int) or requested_ttl_s < 300 or requested_ttl_s > HARD_MAX_SESSION_LIFETIME_S:
                        con.execute("ROLLBACK")
                        return {"ok": False, "code": f"INVALID_REQUESTED_TTL_S:300..{HARD_MAX_SESSION_LIFETIME_S}"}

                # Realm pending cap + active principal cap + hourly proposal cap
                pending_cnt = int(
                    con.execute("SELECT COUNT(*) AS c FROM sessions WHERE state IN ('PENDING_APPROVAL','AMENDMENT_PENDING')").fetchone()["c"]
                )
                if pending_cnt >= int(settings["max_pending_requests_realm"]):
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "MAX_PENDING_REQUESTS_REACHED"}

                active_p = int(
                    con.execute(
                        "SELECT COUNT(*) AS c FROM sessions WHERE principal_id=? AND state IN ('ACTIVE','STEP_RUNNING','AMENDMENT_PENDING','HALTED','CANCEL_REQUIRED')",
                        (principal_id,),
                    ).fetchone()["c"]
                )
                if active_p >= int(settings["max_active_sessions_principal"]):
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "MAX_ACTIVE_SESSIONS_PRINCIPAL_REACHED"}

                prop_1h = int(
                    con.execute(
                        "SELECT COUNT(*) AS c FROM sessions WHERE principal_id=? AND created_at > ?",
                        (principal_id, now - 3600),
                    ).fetchone()["c"]
                )
                if prop_1h >= int(settings["proposals_per_principal_per_hour"]):
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "PROPOSAL_HOURLY_RATE_LIMIT"}

                # Normalize 1..N steps and compute digests
                if any(s.get("domain") == "unifi" and s.get("tool") == "qualify_network" for s in steps):
                    if len(steps) != 1 or not self.require_resolutions:
                        con.execute("ROLLBACK")
                        return {"ok": False, "code": "SINGLE_SIGNED_FIXTURE_STEP_REQUIRED"}
                norm_steps: List[Dict[str, Any]] = []
                for idx, st in enumerate(steps, start=1):
                    if self.require_resolutions and not check_resolution(st, self.trust):
                        con.execute("ROLLBACK")
                        return {"ok": False, "code": "INVALID_WORKER_RESOLUTION"}
                    if not self._display_bound(st):
                        con.execute("ROLLBACK")
                        return {"ok": False, "code": f"STEP_{idx}_DISPLAY_NOT_BOUND_TO_EFFECT"}
                    res_obj = st.get("resolution") or {}
                    res_digest = sha256_hex(canonical_bytes(res_obj))
                    s_digest = compute_step_digest(
                        domain=str(st["domain"]),
                        tool=str(st["tool"]),
                        normalized_params=st["params"],
                        resolution_digest=res_digest,
                        min_tier=str(st.get("min_tier", "H1")),
                    )
                    norm_steps.append(
                        {
                            "step": idx,
                            "domain": str(st["domain"]),
                            "tool": str(st["tool"]),
                            "action_class": str(st.get("action_class", "D")),
                            "min_tier": str(st.get("min_tier", "H1")),
                            "target_key": str(st.get("target_key", f"{st['domain']}:{st['tool']}:{idx}")),
                            "display": str(st["display"]),
                            "params": dict(st["params"]),
                            "resolution": res_obj,
                            "resolution_digest": res_digest,
                            "step_digest": s_digest,
                        }
                    )

                cs_id = f"cs_{secrets.token_hex(8)}"
                b_digest = compute_bundle_digest(cs_id=cs_id, epoch=1, frozen_prefix_len=0, ordered_steps=norm_steps)
                approval_dl = now + int(settings["approval_request_ttl_s"])
                if norm_steps[0]["domain"] == "unifi" and norm_steps[0]["tool"] == "qualify_network":
                    approval_dl = min(approval_dl, norm_steps[0]["params"]["valid_before"] - 1)
                    if approval_dl <= now:
                        con.execute("ROLLBACK")
                        return {"ok": False, "code": "STALE_SNAPSHOT"}
                    # A lost reply must not create a second prompt for the same pending effect.
                    for pending in con.execute(
                            "SELECT * FROM sessions WHERE principal_id=? AND state='PENDING_APPROVAL'",
                            (principal_id,)):
                        prior = self._format_session_view(con, pending)
                        spec = prior["steps"][0]
                        if (spec["domain"] == "unifi" and spec["tool"] == "qualify_network"
                                and spec["params"] == norm_steps[0]["params"]):
                            con.execute("COMMIT")
                            if (pending["title"], pending["rationale"], pending["requested_ttl_s"]) != (
                                    title[:180], rationale[:500], requested_ttl_s):
                                return {"ok": False, "code": "FIXTURE_PROPOSAL_PENDING"}
                            return {"ok": True, "session": prior}

                con.execute(
                    "INSERT INTO sessions (cs_id, realm, principal_id, title, rationale, state, epoch, fence_epoch, cursor, "
                    "total_steps, completed_steps, requested_ttl_s, approval_deadline, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, 'PENDING_APPROVAL', 1, 1, 1, ?, 0, ?, ?, ?, ?)",
                    (cs_id, self.trust.realm, principal_id, title[:180], rationale[:500], len(norm_steps), requested_ttl_s, approval_dl, now, now),
                )
                con.execute(
                    "INSERT INTO epochs (cs_id, epoch, status, frozen_prefix_len, steps_json, bundle_digest, approval_deadline, created_at) "
                    "VALUES (?, 1, 'PENDING', 0, ?, ?, ?, ?)",
                    (cs_id, canonical_json(norm_steps), b_digest, approval_dl, now),
                )
                self._append_event(
                    con,
                    cs_id=cs_id,
                    event_type="PROPOSED",
                    actor=principal_id,
                    detail={"title": title[:120], "steps": len(norm_steps), "bundle_digest": b_digest, "requested_ttl_s": requested_ttl_s},
                    now=now,
                    outbox_payload={"kind": "approval_requested", "cs_id": cs_id, "epoch": 1, "title": title[:120], "step_count": len(norm_steps)},
                )
                row = con.execute("SELECT * FROM sessions WHERE cs_id=?", (cs_id,)).fetchone()
                view = self._format_session_view(con, row)
                con.execute("COMMIT")
                return {"ok": True, "session": view}
            except Exception as exc:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                return {"ok": False, "code": f"LEDGER_ERROR:{type(exc).__name__}", "error": str(exc)}
            finally:
                con.close()

    def activate_grant(
        self,
        *,
        cs_id: str,
        epoch: int,
        grant: Mapping[str, Any],
    ) -> Dict[str, Any]:
        """Verify raw WebAuthn UV assertion + operator overrides + holds + reserve step budget -> ACTIVE."""
        if self.freeze_file.exists():
            return {"ok": False, "code": "BROKER_FROZEN"}

        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                now = self._now_checked(con)
                self._reap_locked(con, now)
                _, _, settings = self._active_settings(con)

                s_row = con.execute("SELECT * FROM sessions WHERE cs_id=?", (cs_id,)).fetchone()
                if not s_row:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "SESSION_NOT_FOUND"}

                st = str(s_row["state"])
                is_delta = st == SessionState.AMENDMENT_PENDING.value
                if st not in (SessionState.PENDING_APPROVAL.value, SessionState.AMENDMENT_PENDING.value):
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": f"SESSION_NOT_AWAITING_APPROVAL:{st}"}
                if int(s_row["epoch"]) != int(epoch):
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "EPOCH_MISMATCH"}

                ep_row = con.execute("SELECT * FROM epochs WHERE cs_id=? AND epoch=?", (cs_id, epoch)).fetchone()
                if not ep_row or str(ep_row["status"]) != "PENDING":
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "EPOCH_NOT_PENDING"}

                steps = json.loads(ep_row["steps_json"])
                prefix_len = int(ep_row["frozen_prefix_len"])
                claims = grant.get("claims", {})
                terms = claims.get("terms", {})
                prior_terms = json.loads(s_row["granted_terms_json"]) if s_row["granted_terms_json"] else None

                # 1. Re-validate operator overrides strictly against CURRENT settings (zero silent clamping!)
                raw_overrides = {
                    "granted_session_ttl_s": terms.get("granted_session_ttl_s"),
                    "granted_idle_timeout_s": terms.get("granted_idle_timeout_s"),
                    "granted_max_amendments": terms.get("granted_max_amendments"),
                    "granted_idle_renewals_per_gap": terms.get("granted_idle_renewals_per_gap"),
                }
                ok_t, t_code, _ = validate_operator_overrides(
                    raw_overrides,
                    active_settings=settings,
                    requested_session_ttl_s=s_row["requested_ttl_s"],
                    is_delta=is_delta,
                    prior_terms=prior_terms,
                    first_issued_at=s_row["first_issued_at"],
                    now=now,
                )
                if not ok_t:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": t_code}

                issued = int(claims.get("issued_at", 0))
                first = int(s_row["first_issued_at"] or issued)
                if (claims.get("epoch") != epoch or claims.get("steps") != steps
                        or claims.get("bundle_digest") != ep_row["bundle_digest"]
                        or claims.get("prev_grant_digest") != ep_row["prev_grant_digest"]
                        or claims.get("frozen_prefix_len", 0) != prefix_len
                        or claims.get("first_issued_at") != first or issued < first or issued > now
                        or claims.get("session_not_after") != issued + terms["granted_session_ttl_s"]):
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "GRANT_REVISION_OR_TIME_MISMATCH"}
                if self.require_resolutions and not all(check_resolution(s, self.trust) for s in steps[prefix_len:]):
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "INVALID_WORKER_RESOLUTION"}
                strongest = review_tier(steps[prefix_len:])
                # 2. Independently verify raw WebAuthn UV assertion against trust.json
                check_step = prefix_len + 1 if prefix_len < len(steps) else len(steps)
                ok_g, g_code, g_info = verify_approval_grant(
                    grant,
                    trust=self.trust,
                    expected_cs_id=cs_id,
                    expected_step=check_step,
                    expected_step_digest=str(steps[check_step - 1]["step_digest"]),
                    required_min_tier=strongest,
                    now=now,
                )
                if not ok_g:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": g_code}

                if g_info["approver_owner"] == s_row["principal_id"]:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "DISTINCT_APPROVER_REQUIRED"}

                # 3. Check global active concurrency & cross-session resource_holds & hourly rate reservations
                if not is_delta:
                    active_g = int(
                        con.execute("SELECT COUNT(*) AS c FROM sessions WHERE state IN ('ACTIVE','STEP_RUNNING','AMENDMENT_PENDING','HALTED','CANCEL_REQUIRED')").fetchone()["c"]
                    )
                    if active_g >= int(settings["max_active_sessions_global"]):
                        con.execute("ROLLBACK")
                        return {"ok": False, "code": "MAX_ACTIVE_SESSIONS_GLOBAL_REACHED"}

                    sess_1h = int(
                        con.execute(
                            "SELECT COUNT(*) AS c FROM rate_reservations WHERE kind='class_d_session' AND refunded=0 AND created_at > ?",
                            (now - 3600,),
                        ).fetchone()["c"]
                    )
                    if sess_1h >= int(settings["class_d_sessions_per_hour"]):
                        con.execute("ROLLBACK")
                        return {"ok": False, "code": "CLASS_D_SESSION_HOURLY_CAP"}

                new_tail_steps = len(steps) - prefix_len
                steps_1h = int(
                    con.execute(
                        "SELECT COALESCE(SUM(step_count), 0) AS s FROM rate_reservations WHERE kind='class_d_steps' AND refunded=0 AND created_at > ?",
                        (now - 3600,),
                    ).fetchone()["s"]
                )
                if steps_1h + new_tail_steps > int(settings["class_d_step_budget_per_hour"]):
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "CLASS_D_STEP_BUDGET_HOURLY_CAP"}

                # Cross-session resource holds
                target_keys = sorted({str(s["target_key"]) for s in steps[prefix_len:]})
                for tk in target_keys:
                    held = con.execute("SELECT cs_id FROM resource_holds WHERE target_key=?", (tk,)).fetchone()
                    if held and str(held["cs_id"]) != cs_id:
                        con.execute("ROLLBACK")
                        return {"ok": False, "code": f"TARGET_HELD_BY:{held['cs_id']}:{tk}"}

                # Replace this session's holds with the active tail's target keys
                con.execute("DELETE FROM resource_holds WHERE cs_id=?", (cs_id,))
                for tk in target_keys:
                    con.execute(
                        "INSERT INTO resource_holds (target_key, cs_id, acquired_at) VALUES (?, ?, ?)",
                        (tk, cs_id, now),
                    )

                # Reserve step budget at approval so approved bundle NEVER starves mid-flight!
                if not is_delta:
                    con.execute(
                        "INSERT INTO rate_reservations (cs_id, epoch, principal_id, kind, step_count, refunded, created_at) "
                        "VALUES (?, ?, ?, 'class_d_session', 1, 0, ?)",
                        (cs_id, epoch, str(s_row["principal_id"]), now),
                    )
                else:
                    # Refund prior unexecuted tail reservation before reserving new tail
                    self._release_holds_and_refund(con, cs_id, int(s_row["completed_steps"]))
                    for tk in target_keys:
                        con.execute(
                            "INSERT OR REPLACE INTO resource_holds (target_key, cs_id, acquired_at) VALUES (?, ?, ?)",
                            (tk, cs_id, now),
                        )
                con.execute(
                    "INSERT INTO rate_reservations (cs_id, epoch, principal_id, kind, step_count, refunded, created_at) "
                    "VALUES (?, ?, ?, 'class_d_steps', ?, 0, ?)",
                    (cs_id, epoch, str(s_row["principal_id"]), new_tail_steps, now),
                )

                not_after = int(g_info["session_not_after"])
                first_issued = int(claims["first_issued_at"])
                idle_dl = min(not_after, now + int(terms["granted_idle_timeout_s"]))
                next_state = SessionState.COMPLETED.value if prefix_len >= len(steps) else SessionState.ACTIVE.value

                con.execute(
                    "UPDATE epochs SET status='APPROVED', grant_digest=?, grant_json=?, terms_json=?, decided_at=? WHERE cs_id=? AND epoch=?",
                    (g_info["grant_digest"], canonical_json(dict(grant)), canonical_json(dict(terms)), now, cs_id, epoch),
                )
                con.execute(
                    "UPDATE sessions SET state=?, state_cause='', total_steps=?, granted_terms_json=?, "
                    "first_issued_at=?, session_not_after=?, idle_deadline=?, idle_paused_at=NULL, idle_renewals_used=0, "
                    "approval_deadline=NULL, updated_at=?, closed_at=? WHERE cs_id=?",
                    (
                        next_state,
                        len(steps),
                        canonical_json(dict(terms)),
                        first_issued,
                        not_after,
                        idle_dl,
                        now,
                        now if next_state == SessionState.COMPLETED.value else None,
                        cs_id,
                    ),
                )
                self._append_event(
                    con,
                    cs_id=cs_id,
                    event_type="DELTA_APPROVED" if is_delta else "APPROVED",
                    actor=g_info["approver_owner"],
                    detail={
                        "epoch": epoch,
                        "grant_digest": g_info["grant_digest"],
                        "tier": g_info["approver_tier"],
                        "terms": dict(terms),
                        "session_not_after": not_after,
                    },
                    now=now,
                    outbox_payload={
                        "kind": "session_activated",
                        "cs_id": cs_id,
                        "epoch": epoch,
                        "granted_session_ttl_s": int(terms["granted_session_ttl_s"]),
                        "granted_max_amendments": int(terms["granted_max_amendments"]),
                    },
                )
                row = con.execute("SELECT * FROM sessions WHERE cs_id=?", (cs_id,)).fetchone()
                view = self._format_session_view(con, row)
                con.execute("COMMIT")
                return {"ok": True, "session": view}
            except Exception as exc:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                return {"ok": False, "code": f"LEDGER_ACTIVATE_ERROR:{type(exc).__name__}", "error": str(exc)}
            finally:
                con.close()

    def deny_pending(
        self,
        *,
        cs_id: str,
        epoch: int,
        denied_by: str,
        reason_code: str,
        reason_text: str = "",
        force_revoke: bool = False,
        quarantine_principal: bool = False,
    ) -> Dict[str, Any]:
        """Deny initial proposal (DENIED) or amendment (CANCEL_REQUIRED + atomic execution lock!)."""
        ok_r, r_err, clean_code, clean_text = scrub_denial_reason(reason_code, reason_text)
        if not ok_r:
            return {"ok": False, "code": r_err}

        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                now = self._now_checked(con)
                self._reap_locked(con, now)
                _, _, settings = self._active_settings(con)

                s_row = con.execute("SELECT * FROM sessions WHERE cs_id=?", (cs_id,)).fetchone()
                if not s_row:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "SESSION_NOT_FOUND"}
                st = str(s_row["state"])
                if st not in (SessionState.PENDING_APPROVAL.value, SessionState.AMENDMENT_PENDING.value):
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": f"SESSION_NOT_PENDING:{st}"}
                if int(s_row["epoch"]) != int(epoch):
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "EPOCH_MISMATCH"}

                denial_id = f"den_{secrets.token_hex(6)}"
                denial_obj = {
                    "denial_id": denial_id,
                    "code": clean_code,
                    "text": clean_text,
                    "denied_by": denied_by,
                    "denied_at": now,
                    "epoch": epoch,
                }
                con.execute("UPDATE epochs SET status='DENIED', decided_at=? WHERE cs_id=? AND epoch=?", (now, cs_id, epoch))

                principal_id = str(s_row["principal_id"])
                if st == SessionState.PENDING_APPROVAL.value or force_revoke:
                    final_st = SessionState.REVOKED.value if (st == SessionState.AMENDMENT_PENDING.value and force_revoke) else SessionState.DENIED.value
                    self._release_holds_and_refund(con, cs_id, int(s_row["completed_steps"]))
                    con.execute(
                        "UPDATE sessions SET state=?, state_cause=?, fence_epoch=fence_epoch+1, "
                        "denial_json=?, updated_at=?, closed_at=? WHERE cs_id=?",
                        (final_st, clean_code, canonical_json(denial_obj), now, now, cs_id),
                    )
                    ev_type = "DENIED_AND_REVOKED" if force_revoke else "DENIED"
                else:
                    # AMENDMENT_PENDING -> CANCEL_REQUIRED (hard execution fence!)
                    lock_dl = min(int(s_row["session_not_after"]), now + int(settings["cancel_required_window_s"]))
                    con.execute(
                        "UPDATE sessions SET state='CANCEL_REQUIRED', state_cause='amendment_denied', "
                        "fence_epoch=fence_epoch+1, lock_deadline=?, denial_json=?, updated_at=? WHERE cs_id=?",
                        (lock_dl, canonical_json(denial_obj), now, cs_id),
                    )
                    ev_type = "AMENDMENT_DENIED_LOCKED"

                # Track denials/hr -> automatic anti-spam cooldown if >= denials_before_cooldown
                denials_1h = int(
                    con.execute(
                        "SELECT COUNT(*) AS c FROM session_events WHERE event_type IN ('DENIED','AMENDMENT_DENIED_LOCKED','DENIED_AND_REVOKED') "
                        "AND cs_id IN (SELECT cs_id FROM sessions WHERE principal_id=?) AND created_at > ?",
                        (principal_id, now - 3600),
                    ).fetchone()["c"]
                ) + 1
                if quarantine_principal:
                    con.execute(
                        "INSERT INTO principals (principal_id, quarantined, quarantine_reason) VALUES (?, 1, ?) "
                        "ON CONFLICT(principal_id) DO UPDATE SET quarantined=1, quarantine_reason=excluded.quarantine_reason",
                        (principal_id, f"operator_quarantine:{denial_id}"),
                    )
                elif denials_1h >= int(settings["denials_before_cooldown"]):
                    cd_until = now + int(settings["denial_cooldown_s"])
                    con.execute(
                        "INSERT INTO principals (principal_id, cooldown_until) VALUES (?, ?) "
                        "ON CONFLICT(principal_id) DO UPDATE SET cooldown_until=MAX(cooldown_until, excluded.cooldown_until)",
                        (principal_id, cd_until),
                    )

                self._append_event(
                    con,
                    cs_id=cs_id,
                    event_type=ev_type,
                    actor=denied_by,
                    detail=denial_obj,
                    now=now,
                )
                row = con.execute("SELECT * FROM sessions WHERE cs_id=?", (cs_id,)).fetchone()
                view = self._format_session_view(con, row)
                # Return ledger-signed lock/revoke envelope for direct worker fan-out!
                lock_env = sign_domain_object(
                    DOM_REVOKE_V1 if force_revoke else DOM_LOCK_V1,
                    {"cs_id": cs_id, "epoch": epoch, "fence_epoch": int(row["fence_epoch"]), "kind": "revoke" if force_revoke else "lock", "at": now},
                    self.ledger_priv_key,
                    key_id=self.ledger_key_id,
                )
                con.execute("COMMIT")
                return {"ok": True, "session": view, "worker_fence_envelope": lock_env}
            except Exception as exc:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                return {"ok": False, "code": f"LEDGER_DENY_ERROR:{type(exc).__name__}", "error": str(exc)}
            finally:
                con.close()

    def propose_amendment(
        self,
        *,
        cs_id: str,
        principal_id: str,
        from_step: int,
        new_tail_steps: List[Dict[str, Any]],
        reason: str,
        requested_ttl_s: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Amend pending tail steps (from_step >= cursor); completed prefix stays immutable."""
        if self.freeze_file.exists():
            return {"ok": False, "code": "BROKER_FROZEN"}

        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                now = self._now_checked(con)
                self._reap_locked(con, now)
                _, _, settings = self._active_settings(con)

                s_row = con.execute("SELECT * FROM sessions WHERE cs_id=?", (cs_id,)).fetchone()
                if not s_row:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "SESSION_NOT_FOUND"}
                if str(s_row["principal_id"]) != principal_id:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "SESSION_OWNER_MISMATCH"}

                st = str(s_row["state"])
                if st == SessionState.CANCEL_REQUIRED.value:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "CANCEL_REQUIRED", "operator_denial": json.loads(s_row["denial_json"]) if s_row["denial_json"] else None, "next_action": NextAction.CANCEL_SESSION.value}
                if st not in (SessionState.ACTIVE.value, SessionState.HALTED.value):
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": f"AMEND_NOT_ALLOWED_IN_STATE:{st}"}
                if st == SessionState.HALTED.value and str(s_row["state_cause"]) == "outcome_unknown":
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "OUTCOME_UNKNOWN_RECONCILE_REQUIRED"}

                granted = json.loads(s_row["granted_terms_json"])
                max_am = int(granted["granted_max_amendments"])
                am_used = int(s_row["amendments_used"])
                if max_am == 0:
                    con.execute("ROLLBACK")
                    return {
                        "ok": False,
                        "code": "AMENDMENTS_DISABLED_BY_OPERATOR",
                        "next_action": NextAction.CANCEL_SESSION.value,
                    }
                if am_used >= max_am:
                    con.execute("ROLLBACK")
                    return {
                        "ok": False,
                        "code": "MAX_AMENDMENTS_EXHAUSTED",
                        "next_action": NextAction.CANCEL_SESSION.value,
                    }

                cur = int(s_row["cursor"])
                if int(from_step) < cur or int(from_step) > int(s_row["total_steps"]) + 1:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": f"INVALID_FROM_STEP:must_be_in_{cur}..{int(s_row['total_steps'])+1}"}

                prev_ep = con.execute("SELECT * FROM epochs WHERE cs_id=? AND epoch=?", (cs_id, int(s_row["epoch"]))).fetchone()
                old_steps = json.loads(prev_ep["steps_json"])
                prefix = old_steps[: int(from_step) - 1]
                prefix_len = len(prefix)
                # frozen_prefix_len tracks ONLY already-completed steps (1..cursor-1), never unexecuted kept steps.
                frozen_len = max(0, cur - 1)

                if not isinstance(new_tail_steps, list) or len(new_tail_steps) < 1:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "AMENDMENT_STEPS_REQUIRED"}
                if any(s.get("domain") == "unifi" and s.get("tool") == "qualify_network"
                       for s in old_steps + new_tail_steps):
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "FRESH_FIXTURE_SESSION_REQUIRED"}
                if prefix_len - frozen_len + len(new_tail_steps) > int(settings["max_steps_per_bundle"]):
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": f"TAIL_EXCEEDS_MAX_BUNDLE:{settings['max_steps_per_bundle']}"}
                if prefix_len + len(new_tail_steps) > int(settings["max_total_steps_per_session"]):
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": f"TOTAL_STEPS_EXCEEDS_MAX:{settings['max_total_steps_per_session']}"}

                combined: List[Dict[str, Any]] = list(prefix)
                for offset, st_in in enumerate(new_tail_steps):
                    step_num = prefix_len + offset + 1
                    if self.require_resolutions and not check_resolution(st_in, self.trust):
                        con.execute("ROLLBACK")
                        return {"ok": False, "code": "INVALID_WORKER_RESOLUTION"}
                    if not self._display_bound(st_in):
                        con.execute("ROLLBACK")
                        return {"ok": False, "code": f"STEP_{step_num}_DISPLAY_NOT_BOUND_TO_EFFECT"}
                    res_obj = st_in.get("resolution") or {}
                    res_digest = sha256_hex(canonical_bytes(res_obj))
                    s_digest = compute_step_digest(
                        domain=str(st_in["domain"]),
                        tool=str(st_in["tool"]),
                        normalized_params=st_in["params"],
                        resolution_digest=res_digest,
                        min_tier=str(st_in.get("min_tier", "H1")),
                    )
                    combined.append(
                        {
                            "step": step_num,
                            "domain": str(st_in["domain"]),
                            "tool": str(st_in["tool"]),
                            "action_class": str(st_in.get("action_class", "D")),
                            "min_tier": str(st_in.get("min_tier", "H1")),
                            "target_key": str(st_in.get("target_key", f"{st_in['domain']}:{st_in['tool']}:{step_num}")),
                            "display": str(st_in["display"]),
                            "params": dict(st_in["params"]),
                            "resolution": res_obj,
                            "resolution_digest": res_digest,
                            "step_digest": s_digest,
                        }
                    )

                new_epoch = int(s_row["epoch"]) + 1
                b_digest = compute_bundle_digest(cs_id=cs_id, epoch=new_epoch, frozen_prefix_len=frozen_len, ordered_steps=combined)
                amend_dl = min(int(s_row["session_not_after"]), now + int(settings["amendment_request_ttl_s"]))

                con.execute(
                    "INSERT INTO epochs (cs_id, epoch, status, frozen_prefix_len, steps_json, bundle_digest, prev_grant_digest, amendment_reason, approval_deadline, created_at) "
                    "VALUES (?, ?, 'PENDING', ?, ?, ?, ?, ?, ?, ?)",
                    (cs_id, new_epoch, frozen_len, canonical_json(combined), b_digest, prev_ep["grant_digest"], reason[:300], amend_dl, now),
                )
                con.execute(
                    "UPDATE sessions SET state='AMENDMENT_PENDING', epoch=?, total_steps=?, fence_epoch=fence_epoch+1, "
                    "amendments_used=amendments_used+1, idle_paused_at=?, approval_deadline=?, updated_at=? WHERE cs_id=?",
                    (new_epoch, len(combined), now, amend_dl, now, cs_id),
                )
                self._append_event(
                    con,
                    cs_id=cs_id,
                    event_type="AMENDMENT_PROPOSED",
                    actor=principal_id,
                    detail={"epoch": new_epoch, "from_step": from_step, "new_total": len(combined), "reason": reason[:200], "bundle_digest": b_digest},
                    now=now,
                    outbox_payload={"kind": "amendment_requested", "cs_id": cs_id, "epoch": new_epoch, "title": str(s_row["title"]), "reason": reason[:120]},
                )
                row = con.execute("SELECT * FROM sessions WHERE cs_id=?", (cs_id,)).fetchone()
                view = self._format_session_view(con, row)
                con.execute("COMMIT")
                return {"ok": True, "session": view}
            except Exception as exc:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                return {"ok": False, "code": f"LEDGER_AMEND_ERROR:{type(exc).__name__}", "error": str(exc)}
            finally:
                con.close()

    def cancel_session(
        self,
        *,
        cs_id: str,
        principal_id: str,
        reason: str = "",
    ) -> Dict[str, Any]:
        """Idempotent agent cancellation: voids remaining steps and returns signed CancellationReceipt."""
        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                now = self._now_checked(con)
                self._reap_locked(con, now)

                s_row = con.execute("SELECT * FROM sessions WHERE cs_id=?", (cs_id,)).fetchone()
                if not s_row:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "SESSION_NOT_FOUND"}
                if str(s_row["principal_id"]) != principal_id:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "SESSION_OWNER_MISMATCH"}

                # Idempotent: already terminal -> return existing receipt/disposition
                if str(s_row["state"]) in {s.value for s in TERMINAL_STATES}:
                    view = self._format_session_view(con, s_row)
                    con.execute("COMMIT")
                    return {"ok": True, "idempotent": True, "session": view, "cancel_receipt": view.get("cancel_receipt")}

                if str(s_row["state"]) == SessionState.STEP_RUNNING.value:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "STEP_CURRENTLY_RUNNING"}

                ep = con.execute("SELECT * FROM epochs WHERE cs_id=? AND epoch=?", (cs_id, int(s_row["epoch"]))).fetchone()
                steps = json.loads(ep["steps_json"]) if ep else []
                cur = int(s_row["cursor"])
                voided_steps = [s["step"] for s in steps if int(s["step"]) >= cur]
                completed_atts = [
                    sha256_hex(str(r["attestation_json"]))
                    for r in con.execute(
                        "SELECT attestation_json FROM step_attempts WHERE cs_id=? AND status='SUCCEEDED' AND attestation_json IS NOT NULL ORDER BY step ASC",
                        (cs_id,),
                    ).fetchall()
                ]
                denial = json.loads(s_row["denial_json"]) if s_row["denial_json"] else None
                receipt_payload = {
                    "v": 1,
                    "cs_id": cs_id,
                    "principal_id": principal_id,
                    "epoch": int(s_row["epoch"]),
                    "prior_state": str(s_row["state"]),
                    "reason": str(reason or "agent_cancelled")[:240],
                    "denial_id": denial.get("denial_id") if denial else None,
                    "completed_steps": int(s_row["completed_steps"]),
                    "completed_attestation_hashes": completed_atts,
                    "voided_steps": voided_steps,
                    "closed_at": now,
                }
                cancel_receipt = sign_domain_object(
                    DOM_CANCEL_V1,
                    receipt_payload,
                    self.ledger_priv_key,
                    key_id=self.ledger_key_id,
                )

                self._release_holds_and_refund(con, cs_id, int(s_row["completed_steps"]))
                con.execute(
                    "UPDATE sessions SET state='CANCELLED', state_cause=?, fence_epoch=fence_epoch+1, "
                    "cancel_receipt_json=?, updated_at=?, closed_at=? WHERE cs_id=?",
                    (str(s_row["state_cause"] or "agent_cancelled"), canonical_json(cancel_receipt), now, now, cs_id),
                )
                self._append_event(
                    con,
                    cs_id=cs_id,
                    event_type="CANCELLED",
                    actor=principal_id,
                    detail=receipt_payload,
                    now=now,
                )
                row = con.execute("SELECT * FROM sessions WHERE cs_id=?", (cs_id,)).fetchone()
                view = self._format_session_view(con, row)
                con.execute("COMMIT")
                return {"ok": True, "idempotent": False, "session": view, "cancel_receipt": cancel_receipt}
            except Exception as exc:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                return {"ok": False, "code": f"LEDGER_CANCEL_ERROR:{type(exc).__name__}", "error": str(exc)}
            finally:
                con.close()

    def force_revoke(self, *, cs_id: str, revoked_by: str = "admin", reason: str = "operator_force_revoke") -> Dict[str, Any]:
        """Instant 1-click Force-Revoke from ANY non-terminal state (increments fence_epoch)."""
        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                now = self._now_checked(con)
                s_row = con.execute("SELECT * FROM sessions WHERE cs_id=?", (cs_id,)).fetchone()
                if not s_row:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "SESSION_NOT_FOUND"}
                if str(s_row["state"]) in {s.value for s in TERMINAL_STATES}:
                    view = self._format_session_view(con, s_row)
                    con.execute("COMMIT")
                    return {"ok": True, "already_terminal": True, "session": view}

                new_fence = int(s_row["fence_epoch"]) + 1
                revoke_env = sign_domain_object(
                    DOM_REVOKE_V1,
                    {"cs_id": cs_id, "epoch": int(s_row["epoch"]), "fence_epoch": new_fence, "kind": "revoke", "revoked_by": revoked_by, "reason": reason[:200], "at": now},
                    self.ledger_priv_key,
                    key_id=self.ledger_key_id,
                )
                self._release_holds_and_refund(con, cs_id, int(s_row["completed_steps"]))
                con.execute(
                    "UPDATE sessions SET state='REVOKED', state_cause='operator_force_revoke', fence_epoch=?, "
                    "revoke_receipt_json=?, updated_at=?, closed_at=? WHERE cs_id=?",
                    (new_fence, canonical_json(revoke_env), now, now, cs_id),
                )
                self._append_event(
                    con,
                    cs_id=cs_id,
                    event_type="REVOKED",
                    actor=revoked_by,
                    detail={"reason": reason[:200], "fence_epoch": new_fence},
                    now=now,
                    outbox_payload={"kind": "session_revoked", "cs_id": cs_id, "revoked_by": revoked_by},
                )
                row = con.execute("SELECT * FROM sessions WHERE cs_id=?", (cs_id,)).fetchone()
                view = self._format_session_view(con, row)
                con.execute("COMMIT")
                return {"ok": True, "session": view, "worker_fence_envelope": revoke_env}
            except Exception as exc:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                return {"ok": False, "code": f"LEDGER_REVOKE_ERROR:{type(exc).__name__}", "error": str(exc)}
            finally:
                con.close()

    # === Two-Phase Worker Claim -> Mark Started -> Complete Step ===

    def claim_step(
        self,
        *,
        cs_id: str,
        step: int,
        worker_domain: str,
        principal_id: Optional[str] = None,
        expected_epoch: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Worker-only Phase 1 claim: validates cursor, state, deadlines, rogue detection, returns frozen proof."""
        if self.freeze_file.exists():
            return {"ok": False, "code": "BROKER_FROZEN"}

        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                now = self._now_checked(con)
                self._reap_locked(con, now)
                _, _, settings = self._active_settings(con)

                s_row = con.execute("SELECT * FROM sessions WHERE cs_id=?", (cs_id,)).fetchone()
                if not s_row:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "SESSION_NOT_FOUND"}
                if principal_id and str(s_row["principal_id"]) != principal_id:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "SESSION_OWNER_MISMATCH"}

                st = str(s_row["state"])
                # Rogue run_step detection while CANCEL_REQUIRED!
                if st == SessionState.CANCEL_REQUIRED.value:
                    rogue = int(s_row["rogue_attempts"]) + 1
                    limit = int(settings["rogue_attempts_before_void"])
                    pid = str(s_row["principal_id"])
                    if rogue >= limit:
                        self._release_holds_and_refund(con, cs_id, int(s_row["completed_steps"]))
                        con.execute(
                            "UPDATE sessions SET state='VOIDED', state_cause='rogue_attempt', rogue_attempts=?, "
                            "fence_epoch=fence_epoch+1, updated_at=?, closed_at=? WHERE cs_id=?",
                            (rogue, now, now, cs_id),
                        )
                        # 30m cooldown first offense; Passkey quarantine on 2nd offense within 24h
                        p_row = con.execute("SELECT rogue_incidents_24h, last_rogue_at FROM principals WHERE principal_id=?", (pid,)).fetchone()
                        recent = int(p_row["rogue_incidents_24h"]) if (p_row and now - int(p_row["last_rogue_at"]) < 86400) else 0
                        new_inc = recent + 1
                        quarantine = 1 if new_inc >= 2 else 0
                        cd_until = now + int(settings["denial_cooldown_s"])
                        con.execute(
                            "INSERT INTO principals (principal_id, cooldown_until, quarantined, quarantine_reason, rogue_incidents_24h, last_rogue_at) "
                            "VALUES (?, ?, ?, ?, ?, ?) "
                            "ON CONFLICT(principal_id) DO UPDATE SET cooldown_until=MAX(cooldown_until, excluded.cooldown_until), "
                            "quarantined=MAX(quarantined, excluded.quarantined), quarantine_reason=excluded.quarantine_reason, "
                            "rogue_incidents_24h=excluded.rogue_incidents_24h, last_rogue_at=excluded.last_rogue_at",
                            (pid, cd_until, quarantine, f"rogue_step_while_locked:{cs_id}", new_inc, now),
                        )
                        self._append_event(
                            con,
                            cs_id=cs_id,
                            event_type="VOIDED_ROGUE_ATTEMPT",
                            actor=pid,
                            detail={"step": step, "rogue_attempts": rogue, "quarantined": bool(quarantine)},
                            now=now,
                            outbox_payload={"kind": "security_rogue_attempt", "cs_id": cs_id, "principal_id": pid, "quarantined": bool(quarantine)},
                        )
                        con.execute("COMMIT")
                        return {"ok": False, "code": "VOIDED_ROGUE_STEP_ATTEMPT", "next_action": NextAction.NONE.value}

                    con.execute("UPDATE sessions SET rogue_attempts=?, updated_at=? WHERE cs_id=?", (rogue, now, cs_id))
                    self._append_event(
                        con,
                        cs_id=cs_id,
                        event_type="ROGUE_STEP_BLOCKED",
                        actor=pid,
                        detail={"step": step, "rogue_attempts": rogue},
                        now=now,
                        outbox_payload={"kind": "security_rogue_warning", "cs_id": cs_id, "principal_id": pid, "attempt": rogue},
                    )
                    con.execute("COMMIT")
                    return {
                        "ok": False,
                        "code": "AMENDMENT_DENIED_CANCEL_REQUIRED",
                        "operator_denial": json.loads(s_row["denial_json"]) if s_row["denial_json"] else None,
                        "next_action": NextAction.CANCEL_SESSION.value,
                    }

                if st != SessionState.ACTIVE.value:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": f"SESSION_NOT_ACTIVE:{st}", "next_action": self._compute_next_action(s_row)}

                epoch = int(s_row["epoch"])
                if expected_epoch is not None and int(expected_epoch) != epoch:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": f"STALE_EPOCH:expected={epoch}"}

                cur = int(s_row["cursor"])
                if int(step) != cur:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": f"STEP_OUT_OF_ORDER:expected={cur}"}

                ep = con.execute("SELECT * FROM epochs WHERE cs_id=? AND epoch=?", (cs_id, epoch)).fetchone()
                steps = json.loads(ep["steps_json"])
                step_obj = steps[cur - 1]
                if str(step_obj["domain"]) != worker_domain:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": f"WORKER_DOMAIN_MISMATCH:expected={step_obj['domain']}"}

                # Fetch predecessor attestation if step > 1
                prev_attest = None
                prev_step_meta = None
                if cur > 1:
                    prev_row = con.execute(
                        "SELECT attestation_json FROM step_attempts WHERE cs_id=? AND step=? AND status='SUCCEEDED' ORDER BY finished_at DESC LIMIT 1",
                        (cs_id, cur - 1),
                    ).fetchone()
                    if not prev_row or not prev_row["attestation_json"]:
                        con.execute("ROLLBACK")
                        return {"ok": False, "code": "MISSING_PREDECESSOR_ATTESTATION"}
                    prev_attest = json.loads(prev_row["attestation_json"])
                    prev_step_meta = {
                        "step": cur - 1,
                        "domain": str(steps[cur - 2]["domain"]),
                        "step_digest": str(steps[cur - 2]["step_digest"]),
                    }

                attempt_id = f"att_{secrets.token_hex(8)}"
                con.execute(
                    "INSERT INTO step_attempts (attempt_id, cs_id, epoch, step, domain, tool, step_digest, status, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, 'RESERVED', ?)",
                    (attempt_id, cs_id, epoch, cur, worker_domain, str(step_obj["tool"]), str(step_obj["step_digest"]), now),
                )
                con.execute("COMMIT")
                return {
                    "ok": True,
                    "attempt_id": attempt_id,
                    "cs_id": cs_id,
                    "principal_id": str(s_row["principal_id"]),
                    "epoch": epoch,
                    "fence_epoch": int(s_row["fence_epoch"]),
                    "step": cur,
                    "first_issued_at": int(s_row["first_issued_at"]),
                    "step_spec": step_obj,
                    "grant": json.loads(ep["grant_json"]),
                    "prev_attestation": prev_attest,
                    "prev_step_meta": prev_step_meta,
                }
            except Exception as exc:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                return {"ok": False, "code": f"LEDGER_CLAIM_ERROR:{type(exc).__name__}", "error": str(exc)}
            finally:
                con.close()

    def mark_started(self, *, attempt_id: str, worker_domain: str, expected_fence_epoch: int) -> Dict[str, Any]:
        """Worker-only Phase 2 atomic CAS immediately before invoking downstream API (exact revoke boundary!)."""
        if self.freeze_file.exists():
            return {"ok": False, "code": "BROKER_FROZEN"}

        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                now = self._now_checked(con)
                self._reap_locked(con, now)

                att = con.execute("SELECT * FROM step_attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
                if not att or str(att["domain"]) != worker_domain or str(att["status"]) != "RESERVED":
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "ATTEMPT_NOT_RESERVED"}

                cs_id = str(att["cs_id"])
                s_row = con.execute("SELECT * FROM sessions WHERE cs_id=?", (cs_id,)).fetchone()
                if (
                    not s_row
                    or str(s_row["state"]) != SessionState.ACTIVE.value
                    or int(s_row["fence_epoch"]) != int(expected_fence_epoch)
                    or int(s_row["epoch"]) != int(att["epoch"])
                    or int(s_row["cursor"]) != int(att["step"])
                ):
                    con.execute("UPDATE step_attempts SET status='ABORTED', finished_at=? WHERE attempt_id=?", (now, attempt_id))
                    con.execute("COMMIT")
                    return {"ok": False, "code": "FENCE_OR_STATE_CHANGED_BEFORE_START"}

                con.execute("UPDATE step_attempts SET status='STARTED', started_at=? WHERE attempt_id=?", (now, attempt_id))
                con.execute(
                    "UPDATE sessions SET state='STEP_RUNNING', idle_paused_at=?, updated_at=? WHERE cs_id=?",
                    (now, now, cs_id),
                )
                self._append_event(
                    con,
                    cs_id=cs_id,
                    event_type="STEP_STARTED",
                    actor=f"worker-{worker_domain}",
                    detail={"attempt_id": attempt_id, "step": int(att["step"]), "tool": str(att["tool"])},
                    now=now,
                )
                con.execute("COMMIT")
                return {"ok": True, "started_at": now}
            except Exception as exc:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                return {"ok": False, "code": f"LEDGER_START_ERROR:{type(exc).__name__}", "error": str(exc)}
            finally:
                con.close()

    def complete_step(
        self,
        *,
        attempt_id: str,
        worker_domain: str,
        outcome: str,
        result: Mapping[str, Any],
        attestation: Mapping[str, Any],
    ) -> Dict[str, Any]:
        """Record worker-signed completion attestation; advance cursor or HALT on failure/unknown."""
        if outcome not in ("succeeded", "failed", "outcome_unknown", "precondition_drift"):
            return {"ok": False, "code": f"INVALID_OUTCOME:{outcome}"}

        pub = self.trust.worker_attest_pubkeys.get(worker_domain)
        if pub is None:
            return {"ok": False, "code": f"UNKNOWN_WORKER_DOMAIN:{worker_domain}"}
        ok_a, a_code, a_payload = verify_domain_object(
            DOM_STEP_ATTEST_V1, attestation, {worker_domain: pub, f"worker-{worker_domain}": pub}
        )
        if not ok_a:
            return {"ok": False, "code": f"ATTESTATION_{a_code}"}

        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                now = self._now_checked(con)
                att = con.execute("SELECT * FROM step_attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
                if not att or str(att["domain"]) != worker_domain:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "ATTEMPT_NOT_FOUND"}

                if str(att["status"]) not in ("RESERVED", "STARTED"):
                    # A re-delivered completion never overwrites a settled (or reconciled) attempt.
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": f"ATTEMPT_ALREADY_SETTLED:{att['status']}"}
                cs_id = str(att["cs_id"])
                if (worker_domain == "unifi" and att["tool"] == "qualify_network"
                        and (outcome == "succeeded" or "result_digest" in a_payload)
                        and a_payload.get("result_digest") != sha256_hex(canonical_bytes(dict(result)))):
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "EVIDENCE_MISMATCH"}
                interrupted = (outcome == "failed" and result.get("state") == "not_submitted"
                               and result.get("code") == "WORKER_INTERRUPTED_BEFORE_EXECUTION")
                if (any(a_payload.get(k) != att[k] for k in ("cs_id", "step", "attempt_id", "step_digest", "domain", "epoch"))
                        or a_payload.get("outcome") != outcome
                        or (att["status"] == "RESERVED" and outcome != "precondition_drift" and not interrupted)):
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "ATTESTATION_MISMATCH"}

                s_row = con.execute("SELECT * FROM sessions WHERE cs_id=?", (cs_id,)).fetchone()
                after_revoke = 1 if str(s_row["state"]) in (SessionState.REVOKED.value, SessionState.EXPIRED.value) else 0
                status_map = {
                    "succeeded": "SUCCEEDED",
                    "failed": "FAILED",
                    "outcome_unknown": "OUTCOME_UNKNOWN",
                    "precondition_drift": "DRIFT_REJECTED",
                }
                con.execute(
                    "UPDATE step_attempts SET status=?, after_revoke=?, result_json=?, attestation_json=?, finished_at=? WHERE attempt_id=?",
                    (status_map[outcome], after_revoke, canonical_json(dict(result)), canonical_json(dict(attestation)), now, attempt_id),
                )

                # Reservations precede mark_started. A late report from an older
                # reservation must never settle another worker's running step.
                live = (s_row["epoch"] == att["epoch"] and s_row["cursor"] == att["step"] and (
                    (att["status"] == "STARTED" and s_row["state"] == SessionState.STEP_RUNNING.value)
                    or (att["status"] == "RESERVED" and s_row["state"] == SessionState.ACTIVE.value)))
                if live:
                    if outcome == "succeeded":
                        new_completed = int(s_row["completed_steps"]) + 1
                        new_cursor = int(s_row["cursor"]) + 1
                        total = int(s_row["total_steps"])
                        granted = json.loads(s_row["granted_terms_json"])
                        if new_completed >= total:
                            con.execute("DELETE FROM resource_holds WHERE cs_id=?", (cs_id,))
                            con.execute(
                                "UPDATE sessions SET state='COMPLETED', state_cause='', completed_steps=?, cursor=?, "
                                "idle_paused_at=NULL, updated_at=?, closed_at=? WHERE cs_id=?",
                                (new_completed, new_cursor, now, now, cs_id),
                            )
                        else:
                            idle_dl = min(int(s_row["session_not_after"]), now + int(granted["granted_idle_timeout_s"]))
                            con.execute(
                                "UPDATE sessions SET state='ACTIVE', completed_steps=?, cursor=?, "
                                "idle_deadline=?, idle_paused_at=NULL, idle_renewals_used=0, updated_at=? WHERE cs_id=?",
                                (new_completed, new_cursor, idle_dl, now, cs_id),
                            )
                    else:
                        cause = "outcome_unknown" if outcome == "outcome_unknown" else ("drift" if outcome == "precondition_drift" else "step_failed")
                        granted = json.loads(s_row["granted_terms_json"])
                        idle_dl = min(int(s_row["session_not_after"]), now + int(granted["granted_idle_timeout_s"]))
                        con.execute(
                            "UPDATE sessions SET state='HALTED', state_cause=?, idle_deadline=?, idle_paused_at=NULL, updated_at=? WHERE cs_id=?",
                            (cause, idle_dl, now, cs_id),
                        )

                self._append_event(
                    con,
                    cs_id=cs_id,
                    event_type=f"STEP_{status_map[outcome]}",
                    actor=f"worker-{worker_domain}",
                    detail={"attempt_id": attempt_id, "step": int(att["step"]), "outcome": outcome, "after_revoke": bool(after_revoke)},
                    now=now,
                )
                row = con.execute("SELECT * FROM sessions WHERE cs_id=?", (cs_id,)).fetchone()
                view = self._format_session_view(con, row)
                con.execute("COMMIT")
                return {"ok": True, "session": view}
            except Exception as exc:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                return {"ok": False, "code": f"LEDGER_COMPLETE_ERROR:{type(exc).__name__}", "error": str(exc)}
            finally:
                con.close()

    def reconcile_step(
        self,
        *,
        attempt_id: str,
        worker_domain: str,
        outcome: str,
        result: Mapping[str, Any],
        attestation: Mapping[str, Any],
    ) -> Dict[str, Any]:
        """Worker-only: record the outcome independent readback established for an unsettled attempt.

        Accepted only for an attempt that started and never settled (``STARTED``: the worker lost the
        completion or died) or settled as ``OUTCOME_UNKNOWN``. Nothing is executed. ``succeeded``
        advances the cursor exactly as a normal completion would, but only while the session is still
        in the state that attempt left it (STEP_RUNNING, or HALTED by outcome_unknown on that step).
        A session that expired or was revoked meanwhile keeps its terminal state; the attempt record
        is still corrected so the evidence is honest.
        """
        if outcome not in ("succeeded", "failed", "outcome_unknown"):
            return {"ok": False, "code": f"INVALID_OUTCOME:{outcome}"}
        pub = self.trust.worker_attest_pubkeys.get(worker_domain)
        if pub is None:
            return {"ok": False, "code": f"UNKNOWN_WORKER_DOMAIN:{worker_domain}"}
        ok_a, a_code, a_payload = verify_domain_object(DOM_STEP_ATTEST_V1, attestation, {worker_domain: pub, f"worker-{worker_domain}": pub})
        if not ok_a:
            return {"ok": False, "code": f"ATTESTATION_{a_code}"}
        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                now = self._now_checked(con)
                att = con.execute("SELECT * FROM step_attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
                if not att or str(att["domain"]) != worker_domain:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "ATTEMPT_NOT_FOUND"}
                prior = str(att["status"])
                if prior not in ("STARTED", "OUTCOME_UNKNOWN"):
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": f"ATTEMPT_ALREADY_SETTLED:{prior}"}
                if outcome == "outcome_unknown" and prior != "STARTED":
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "NOTHING_TO_RECORD"}
                cs_id = str(att["cs_id"])
                if (a_payload.get("domain") != worker_domain or a_payload.get("epoch") != att["epoch"]
                        or str(a_payload.get("cs_id")) != cs_id or int(a_payload.get("step", -1)) != int(att["step"])
                        or str(a_payload.get("attempt_id")) != attempt_id or str(a_payload.get("step_digest")) != str(att["step_digest"])
                        or str(a_payload.get("outcome")) != outcome):
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "ATTESTATION_MISMATCH"}
                s_row = con.execute("SELECT * FROM sessions WHERE cs_id=?", (cs_id,)).fetchone()
                status_map = {"succeeded": "SUCCEEDED", "failed": "FAILED", "outcome_unknown": "OUTCOME_UNKNOWN"}
                prior_result = json.loads(att["result_json"]) if att["result_json"] else None
                recorded = {"reconciled": dict(result), "prior_status": prior, "prior_result": prior_result}
                con.execute(
                    "UPDATE step_attempts SET status=?, result_json=?, attestation_json=?, finished_at=? WHERE attempt_id=?",
                    (status_map[outcome], canonical_json(recorded), canonical_json(dict(attestation)), now, attempt_id),
                )
                st, cause = str(s_row["state"]), str(s_row["state_cause"])
                on_this_step = int(s_row["cursor"]) == int(att["step"]) and int(s_row["epoch"]) == int(att["epoch"])
                live = on_this_step and (st == SessionState.STEP_RUNNING.value or (st == SessionState.HALTED.value and cause == "outcome_unknown"))
                granted = json.loads(s_row["granted_terms_json"]) if s_row["granted_terms_json"] else None
                if live and granted:
                    idle_dl = min(int(s_row["session_not_after"]), now + int(granted["granted_idle_timeout_s"]))
                    if outcome == "succeeded":
                        new_completed = int(s_row["completed_steps"]) + 1
                        new_cursor = int(s_row["cursor"]) + 1
                        if new_completed >= int(s_row["total_steps"]):
                            con.execute("DELETE FROM resource_holds WHERE cs_id=?", (cs_id,))
                            con.execute(
                                "UPDATE sessions SET state='COMPLETED', state_cause='', completed_steps=?, cursor=?, "
                                "idle_paused_at=NULL, updated_at=?, closed_at=? WHERE cs_id=?",
                                (new_completed, new_cursor, now, now, cs_id),
                            )
                        else:
                            con.execute(
                                "UPDATE sessions SET state='ACTIVE', state_cause='', completed_steps=?, cursor=?, idle_deadline=?, "
                                "idle_paused_at=NULL, idle_renewals_used=0, updated_at=? WHERE cs_id=?",
                                (new_completed, new_cursor, idle_dl, now, cs_id),
                            )
                    else:
                        con.execute(
                            "UPDATE sessions SET state='HALTED', state_cause=?, idle_deadline=?, idle_paused_at=NULL, updated_at=? WHERE cs_id=?",
                            ("outcome_unknown" if outcome == "outcome_unknown" else "step_failed", idle_dl, now, cs_id),
                        )
                self._append_event(
                    con,
                    cs_id=cs_id,
                    event_type=f"STEP_RECONCILED_{status_map[outcome]}",
                    actor=f"worker-{worker_domain}",
                    detail={"attempt_id": attempt_id, "step": int(att["step"]), "prior_status": prior, "outcome": outcome, "session_advanced": bool(live)},
                    now=now,
                )
                row = con.execute("SELECT * FROM sessions WHERE cs_id=?", (cs_id,)).fetchone()
                view = self._format_session_view(con, row)
                con.execute("COMMIT")
                return {"ok": True, "session": view, "session_advanced": bool(live)}
            except Exception as exc:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                return {"ok": False, "code": f"LEDGER_RECONCILE_ERROR:{type(exc).__name__}", "error": str(exc)}
            finally:
                con.close()

    # === Status, Explicit Verification Renewal, Settings, History & Reporting ===

    def get_session(
        self,
        *,
        cs_id: str,
        principal_id: Optional[str] = None,
        extend_idle: bool = False,
        include_grants: bool = False,
    ) -> Dict[str, Any]:
        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                now = self._now_checked(con)
                self._reap_locked(con, now)

                row = con.execute("SELECT * FROM sessions WHERE cs_id=?", (cs_id,)).fetchone()
                if not row:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "SESSION_NOT_FOUND"}
                if principal_id and str(row["principal_id"]) != principal_id:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": "SESSION_OWNER_MISMATCH"}

                idle_extended = False
                if extend_idle and str(row["state"]) in (SessionState.ACTIVE.value, SessionState.HALTED.value):
                    granted = json.loads(row["granted_terms_json"])
                    cap = int(granted["granted_idle_renewals_per_gap"])
                    used = int(row["idle_renewals_used"])
                    if used < cap:
                        new_idle = min(int(row["session_not_after"]), now + int(granted["granted_idle_timeout_s"]))
                        con.execute(
                            "UPDATE sessions SET idle_deadline=?, idle_renewals_used=?, updated_at=? WHERE cs_id=?",
                            (new_idle, used + 1, now, cs_id),
                        )
                        self._append_event(
                            con,
                            cs_id=cs_id,
                            event_type="IDLE_RENEWED",
                            actor=str(principal_id or "operator"),
                            detail={"renewals_used": used + 1, "cap": cap, "new_idle_deadline": new_idle},
                            now=now,
                        )
                        idle_extended = True
                        row = con.execute("SELECT * FROM sessions WHERE cs_id=?", (cs_id,)).fetchone()
                    else:
                        con.execute("COMMIT")
                        view = self._format_session_view(con, row, include_grants=include_grants)
                        return {"ok": False, "code": "IDLE_RENEWAL_CAP_REACHED", "session": view}

                view = self._format_session_view(con, row, include_grants=include_grants)
                con.execute("COMMIT")
                return {"ok": True, "idle_extended": idle_extended, "session": view}
            except Exception as exc:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                return {"ok": False, "code": f"LEDGER_GET_ERROR:{type(exc).__name__}", "error": str(exc)}
            finally:
                con.close()

    def list_sessions(
        self,
        *,
        bucket: Optional[str] = None,
        principal_id: Optional[str] = None,
        limit: int = 50,
        summary: bool = False,
    ) -> Dict[str, Any]:
        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                now = self._now_checked(con)
                self._reap_locked(con, now)

                clauses: List[str] = []
                params: List[Any] = []
                if principal_id:
                    clauses.append("principal_id=?")
                    params.append(principal_id)

                b = (bucket or "all").lower()
                if b == "pending":
                    clauses.append("state IN ('PENDING_APPROVAL','AMENDMENT_PENDING')")
                elif b == "active":
                    clauses.append("state IN ('ACTIVE','STEP_RUNNING','AMENDMENT_PENDING','HALTED','CANCEL_REQUIRED')")
                elif b == "completed":
                    clauses.append("state='COMPLETED'")
                elif b == "partial":
                    clauses.append("completed_steps > 0 AND state != 'COMPLETED'")
                elif b in ("expired", "denied", "cancelled", "voided", "revoked", "halted"):
                    clauses.append("state=?")
                    params.append(b.upper())
                elif b == "history":
                    clauses.append("state IN ('COMPLETED','DENIED','EXPIRED','CANCELLED','VOIDED','REVOKED','HALTED')")

                where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
                lim = max(1, min(200, int(limit)))
                rows = con.execute(
                    f"SELECT * FROM sessions {where} ORDER BY updated_at DESC LIMIT ?",
                    (*params, lim),
                ).fetchall()
                if summary:
                    fields = ("cs_id", "epoch", "title", "principal_id", "state", "total_steps")
                    items = [{k: row[k] for k in fields} for row in rows]
                else:
                    items = [self._format_session_view(con, r) for r in rows]
                con.execute("COMMIT")
                return {"ok": True, "count": len(items), "sessions": items}
            finally:
                con.close()

    def update_settings(self, *, settings_update: Mapping[str, Any]) -> Dict[str, Any]:
        """Apply Passkey-UV-signed Settings update; tightening immediately intersects active sessions!"""
        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                now = self._now_checked(con)
                _, prev_sha, old_vals = self._active_settings(con)

                ok, code, verified = verify_settings_update(
                    settings_update,
                    trust=self.trust,
                    expected_prev_sha256=prev_sha,
                )
                if not ok:
                    con.execute("ROLLBACK")
                    return {"ok": False, "code": code}

                new_vals = verified["values"]
                diff = classify_settings_diff(old_vals, new_vals)
                con.execute(
                    "INSERT INTO settings_versions (settings_sha256, prev_sha256, values_json, signed_envelope_json, updated_by, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (verified["settings_sha256"], prev_sha, canonical_json(new_vals), canonical_json(dict(settings_update)), verified["approver_owner"], now),
                )

                # Tightening immediately intersects active sessions (pulls deadlines earlier, never loosens!)
                if diff["has_tightening"]:
                    act_rows = con.execute("SELECT cs_id, first_issued_at, session_not_after, idle_deadline, granted_terms_json FROM sessions WHERE state IN ('ACTIVE','HALTED')").fetchall()
                    for ar in act_rows:
                        if not ar["first_issued_at"] or not ar["session_not_after"]:
                            continue
                        new_max_end = int(ar["first_issued_at"]) + int(new_vals["session_ceiling_max_s"])
                        eff_end = min(int(ar["session_not_after"]), new_max_end)
                        eff_idle = min(int(ar["idle_deadline"] or eff_end), eff_end, now + int(new_vals["idle_timeout_max_s"]))
                        if eff_end < int(ar["session_not_after"]) or eff_idle < int(ar["idle_deadline"] or eff_end):
                            con.execute(
                                "UPDATE sessions SET session_not_after=?, idle_deadline=?, updated_at=? WHERE cs_id=?",
                                (eff_end, eff_idle, now, str(ar["cs_id"])),
                            )

                self._append_event(
                    con,
                    cs_id="SETTINGS",
                    event_type="SETTINGS_UPDATED",
                    actor=verified["approver_owner"],
                    detail={"settings_sha256": verified["settings_sha256"], "tightened": diff["tightened"], "loosened": diff["loosened"]},
                    now=now,
                    outbox_payload=(
                        {"kind": "settings_loosened_alert", "updated_by": verified["approver_owner"], "loosened": diff["loosened"]}
                        if diff["has_loosening"]
                        else None
                    ),
                )
                con.execute("COMMIT")
                return {"ok": True, "settings_sha256": verified["settings_sha256"], "values": new_vals, "diff": diff}
            except Exception as exc:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                return {"ok": False, "code": f"SETTINGS_UPDATE_ERROR:{type(exc).__name__}", "error": str(exc)}
            finally:
                con.close()

    def clear_principal_quarantine(self, *, principal_id: str, cleared_by: str = "admin") -> Dict[str, Any]:
        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                now = self._now_checked(con)
                con.execute(
                    "UPDATE principals SET quarantined=0, cooldown_until=0, quarantine_reason='' WHERE principal_id=?",
                    (principal_id,),
                )
                self._append_event(con, cs_id="PRINCIPAL", event_type="QUARANTINE_CLEARED", actor=cleared_by, detail={"principal_id": principal_id}, now=now)
                con.execute("COMMIT")
                return {"ok": True, "principal_id": principal_id}
            finally:
                con.close()

    def export_evidence_bundle(self, *, cs_id: str) -> Dict[str, Any]:
        """Export a session and the full ledger-wide event chain. Restrict to estate auditors."""
        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN")
                s_row = con.execute("SELECT * FROM sessions WHERE cs_id=?", (cs_id,)).fetchone()
                if not s_row:
                    return {"ok": False, "code": "SESSION_NOT_FOUND"}
                events = [dict(r) for r in con.execute("SELECT seq, cs_id, event_type, actor, detail_json, created_at, prev_hash, event_hash FROM session_events ORDER BY seq ASC").fetchall()]
                grants = [json.loads(r["grant_json"]) for r in con.execute("SELECT grant_json FROM epochs WHERE cs_id=? AND grant_json IS NOT NULL ORDER BY epoch ASC", (cs_id,)).fetchall()]
                atts = [json.loads(r["attestation_json"]) for r in con.execute("SELECT attestation_json FROM step_attempts WHERE cs_id=? AND attestation_json IS NOT NULL ORDER BY step ASC", (cs_id,)).fetchall()]
                return {
                    "ok": True,
                    "event_scope": "ledger_wide",
                    "event_count": len(events),
                    "session_event_count": sum(e["cs_id"] == cs_id for e in events),
                    "bundle": {
                        "format": "hitl.evidence.v2",
                        "cs_id": cs_id,
                        "session": self._format_session_view(con, s_row),
                        "grants": grants,
                        "attestations": atts,
                        "events": events,
                    },
                }
            finally:
                con.close()

    def pull_notify_outbox(self, *, limit: int = 20) -> Dict[str, Any]:
        with self._lock:
            con = self._connect()
            try:
                rows = con.execute(
                    "SELECT id, event_type, cs_id, payload_json, created_at FROM event_outbox WHERE acked_at IS NULL ORDER BY id ASC LIMIT ?",
                    (max(1, min(100, int(limit))),),
                ).fetchall()
                items = [
                    {
                        "id": int(r["id"]),
                        "event_type": str(r["event_type"]),
                        "cs_id": str(r["cs_id"]),
                        "payload": json.loads(r["payload_json"]),
                        "created_at": int(r["created_at"]),
                    }
                    for r in rows
                ]
                head = con.execute("SELECT seq, event_hash, created_at FROM session_events ORDER BY seq DESC LIMIT 1").fetchone()
                return {
                    "ok": True,
                    "items": items,
                    "chain_head": dict(head) if head else {"seq": 0, "event_hash": "0" * 64, "created_at": 0},
                }
            finally:
                con.close()

    def ack_notify_outbox(self, *, ids: List[int]) -> Dict[str, Any]:
        if not ids:
            return {"ok": True, "acked": 0}
        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                now = self._now_checked(con)
                for oid in ids:
                    con.execute("UPDATE event_outbox SET acked_at=? WHERE id=?", (now, int(oid)))
                con.execute("COMMIT")
                return {"ok": True, "acked": len(ids)}
            finally:
                con.close()

    def get_metrics_snapshot(self) -> Dict[str, Any]:
        with self._lock:
            con = self._connect()
            try:
                counts = {
                    str(r["state"]): int(r["c"])
                    for r in con.execute("SELECT state, COUNT(*) AS c FROM sessions GROUP BY state").fetchall()
                }
                head = con.execute("SELECT seq, event_hash, created_at FROM session_events ORDER BY seq DESC LIMIT 1").fetchone()
                holds = int(con.execute("SELECT COUNT(*) AS c FROM resource_holds").fetchone()["c"])
                quarantined = int(con.execute("SELECT COUNT(*) AS c FROM principals WHERE quarantined=1").fetchone()["c"])
                outbox_lag = int(con.execute("SELECT COUNT(*) AS c FROM event_outbox WHERE acked_at IS NULL").fetchone()["c"])
                return {
                    "ok": True,
                    "state_counts": counts,
                    "active_holds": holds,
                    "quarantined_principals": quarantined,
                    "outbox_pending": outbox_lag,
                    "chain_head": dict(head) if head else {"seq": 0, "event_hash": "0" * 64, "created_at": 0},
                    "frozen": self.freeze_file.exists(),
                }
            finally:
                con.close()
