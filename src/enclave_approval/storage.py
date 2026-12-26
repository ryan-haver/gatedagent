"""Replicable CAS ledger, passkey store, WebAuthn ceremonies, sessions & outbox (R1-C1/C2/C4 + Q3 hardened).

Enforces every ratified D1-D7, H1-H5 & Milestone 414 Audit requirement:
  - Constraint-violating CAS guard (`ledger_cas_guard` CHECK(v=0)) first in every transaction.
  - Active `policy_digest`, `frozen==0`, `recovery_epoch`, and principal membership enforced on
    every approval/claim transition (while keeping `CANCEL`/`DENY` working even when frozen).
  - `exposure_expires_at` strictly bounded to `(now, now + max_lease_s]` for public-edge open/renew.
  - Idempotent `claim_id` stored atomically with `state='EXECUTING'` + `PLAN_EXECUTING` event.
  - Full lifecycle terminal states (`EXECUTED`, `FAILED`, `OUTCOME_UNKNOWN`, `EXPIRED`) +
    `RECOVERY_EPOCH_BUMPED` event emission.
  - Raft-replicated `webauthn_credentials` (`PENDING_ACTIVATION` / `ACTIVE` / `REVOKED`),
    `auth_challenges`, `oidc_states`, and hashed `portal_sessions` supporting zero-CLI GUI
    enrollment with anti-rogue-passkey gating and offline LAN passkey-only login.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .events import EVENT_SCHEMA, GENESIS_HASH, compute_event_hash
from .policy import PUBLIC_EDGE_OPEN_ACTIONS, EnclavePolicy, canonical_json

TERMINAL_STATES = frozenset({"EXECUTED", "FAILED", "OUTCOME_UNKNOWN", "DENIED", "CANCELLED", "REVOKED", "EXPIRED"})


def compute_plan_digest(
    *,
    enclave_id: str,
    action: str,
    slot_id: str,
    public_hostname: str,
    plan_generation: int,
    params: Dict[str, Any],
    registry_digest: str,
    policy_digest: str,
    exposure_expires_at: int,
) -> str:
    """Canonical SHA-256 digest over EVERY security-relevant field of a staged plan (B2)."""
    doc = {
        "enclave_id": str(enclave_id),
        "action": str(action),
        "slot_id": str(slot_id),
        "public_hostname": str(public_hostname),
        "plan_generation": int(plan_generation),
        "params": params,
        "registry_digest": str(registry_digest),
        "policy_digest": str(policy_digest),
        "exposure_expires_at": int(exposure_expires_at),
    }
    return hashlib.sha256(canonical_json(doc)).hexdigest()


def derive_stage2_challenge(
    *,
    enclave_id: str,
    plan_id: str,
    plan_generation: int,
    action: str,
    plan_digest: str,
    policy_digest: str,
    principal_id: str,
    nonce_hex: str,
) -> str:
    """Deterministic Stage-2 WebAuthn challenge bound to full plan digest + nonce (B1)."""
    raw = (
        f"stage2:{enclave_id}:{plan_id}:{int(plan_generation)}:{action}:"
        f"{plan_digest}:{policy_digest}:{principal_id}:{nonce_hex}"
    ).encode("utf-8")
    return secrets.base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")


class ApprovalStoreError(RuntimeError):
    """Base error for approval store operations."""


class CASConflictError(ApprovalStoreError):
    """Raised when optimistic CAS version guard aborts the transaction."""


class QuorumUnavailableError(ApprovalStoreError):
    """Raised when the Raft quorum cannot satisfy a linearizable read or commit."""


class ClockSkewError(ApprovalStoreError):
    """Raised when local wall clock is behind the ledger high-water mark beyond tolerance."""


class OutboxFullError(ApprovalStoreError):
    """Raised when the pending outbox queue exceeds capacity (fail-closed backpressure)."""


class EpochFencedError(ApprovalStoreError):
    """Raised when an operation references a stale recovery_epoch."""


SCHEMA_STATEMENTS: Tuple[str, ...] = (
    """CREATE TABLE IF NOT EXISTS ledger_meta (
        id INTEGER PRIMARY KEY CHECK(id = 1),
        version INTEGER NOT NULL DEFAULT 0,
        recovery_epoch INTEGER NOT NULL DEFAULT 1,
        high_water_ts INTEGER NOT NULL DEFAULT 0,
        frozen INTEGER NOT NULL DEFAULT 0,
        bootstrap_completed INTEGER NOT NULL DEFAULT 0
    )""",
    """CREATE TABLE IF NOT EXISTS ledger_cas_guard (
        v INTEGER NOT NULL CHECK(v = 0)
    )""",
    """CREATE TABLE IF NOT EXISTS plans (
        plan_id TEXT PRIMARY KEY,
        enclave_id TEXT NOT NULL,
        action TEXT NOT NULL,
        slot_id TEXT NOT NULL DEFAULT '',
        public_hostname TEXT NOT NULL DEFAULT '',
        plan_generation INTEGER NOT NULL DEFAULT 1,
        params_json TEXT NOT NULL,
        params_sha256 TEXT NOT NULL,
        policy_digest TEXT NOT NULL,
        registry_digest TEXT NOT NULL,
        stages_required INTEGER NOT NULL,
        state TEXT NOT NULL,
        recovery_epoch INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        stage1_expires_at INTEGER NOT NULL,
        stage2_expires_at INTEGER NOT NULL DEFAULT 0,
        ready_expires_at INTEGER NOT NULL DEFAULT 0,
        exposure_expires_at INTEGER NOT NULL DEFAULT 0,
        stage1_principal TEXT NOT NULL DEFAULT '',
        stage1_at INTEGER NOT NULL DEFAULT 0,
        stage1_evidence_hash TEXT NOT NULL DEFAULT '',
        stage1_receipt_json TEXT NOT NULL DEFAULT '',
        stage2_principal TEXT NOT NULL DEFAULT '',
        stage2_at INTEGER NOT NULL DEFAULT 0,
        stage2_evidence_hash TEXT NOT NULL DEFAULT '',
        stage2_receipt_json TEXT NOT NULL DEFAULT '',
        claim_id TEXT NOT NULL DEFAULT '',
        terminal_reason TEXT NOT NULL DEFAULT '',
        updated_at INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS approval_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL UNIQUE,
        stream_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        prev_hash TEXT NOT NULL,
        event_hash TEXT NOT NULL UNIQUE,
        payload_json TEXT NOT NULL,
        occurred_at INTEGER NOT NULL,
        UNIQUE(stream_id, seq),
        UNIQUE(stream_id, prev_hash)
    )""",
    """CREATE TABLE IF NOT EXISTS event_outbox (
        event_id TEXT PRIMARY KEY,
        stream_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        payload_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        claimed_by TEXT NOT NULL DEFAULT '',
        claim_expires_at INTEGER NOT NULL DEFAULT 0,
        delivered_at INTEGER NOT NULL DEFAULT 0
    )""",
    """CREATE TABLE IF NOT EXISTS webauthn_ceremonies (
        challenge_b64 TEXT PRIMARY KEY,
        plan_id TEXT NOT NULL,
        stage TEXT NOT NULL,
        principal_id TEXT NOT NULL,
        rp_id TEXT NOT NULL,
        origin TEXT NOT NULL,
        params_sha256 TEXT NOT NULL,
        recovery_epoch INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        consumed_at INTEGER NOT NULL DEFAULT 0,
        outcome TEXT NOT NULL DEFAULT ''
    )""",
    """CREATE TABLE IF NOT EXISTS webauthn_credentials (
        credential_id TEXT PRIMARY KEY,
        principal_id TEXT NOT NULL,
        role TEXT NOT NULL,
        label TEXT NOT NULL,
        public_key_b64 TEXT NOT NULL,
        sign_count INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        activated_at INTEGER NOT NULL DEFAULT 0,
        activated_by TEXT NOT NULL DEFAULT '',
        revoked_at INTEGER NOT NULL DEFAULT 0,
        revoked_by TEXT NOT NULL DEFAULT ''
    )""",
    """CREATE TABLE IF NOT EXISTS auth_challenges (
        challenge_b64 TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        principal_id TEXT NOT NULL,
        plan_id TEXT NOT NULL DEFAULT '',
        nonce_hex TEXT NOT NULL DEFAULT '',
        origin TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        consumed_at INTEGER NOT NULL DEFAULT 0
    )""",
    """CREATE TABLE IF NOT EXISTS oidc_states (
        state_id TEXT PRIMARY KEY,
        nonce TEXT NOT NULL,
        code_verifier TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        consumed_at INTEGER NOT NULL DEFAULT 0
    )""",
    """CREATE TABLE IF NOT EXISTS portal_sessions (
        token_sha256 TEXT PRIMARY KEY,
        principal_id TEXT NOT NULL,
        auth_method TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        revoked_at INTEGER NOT NULL DEFAULT 0
    )""",
    """CREATE TABLE IF NOT EXISTS consumed_operations (
        op_key TEXT PRIMARY KEY,
        plan_id TEXT NOT NULL,
        plan_generation INTEGER NOT NULL,
        recovery_epoch INTEGER NOT NULL,
        consumed_at INTEGER NOT NULL,
        outcome TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS hub_delivery_state (
        hub_id TEXT PRIMARY KEY,
        hub_instance_id TEXT NOT NULL DEFAULT '',
        acked_seq INTEGER NOT NULL DEFAULT 0,
        acked_event_hash TEXT NOT NULL DEFAULT '',
        last_success_at INTEGER NOT NULL DEFAULT 0,
        last_reset_at INTEGER NOT NULL DEFAULT 0,
        last_error TEXT NOT NULL DEFAULT ''
    )""",
    """CREATE TABLE IF NOT EXISTS stage2_decisions (
        plan_id TEXT PRIMARY KEY,
        enclave_id TEXT NOT NULL,
        plan_generation INTEGER NOT NULL,
        decision TEXT NOT NULL,
        delivery_state TEXT NOT NULL DEFAULT 'QUEUED_LOCAL',
        proof_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        applied_at INTEGER NOT NULL DEFAULT 0
    )""",
)


LEDGER_META_SEED_SQL = (
    "INSERT OR IGNORE INTO ledger_meta (id, version, recovery_epoch, high_water_ts, frozen, bootstrap_completed) "
    "VALUES (1, 0, 1, 0, 0, 0)"
)


class BaseApprovalStore:
    """Backend-agnostic transactional approval ledger (SQLite local or 3-voter rqlite Raft)."""

    def __init__(
        self,
        policy: EnclavePolicy,
        *,
        peer_kid: str,
        max_outbox_pending: int = 10000,
        max_clock_backward_s: int = 60,
        configured_hub_ids: Sequence[str] = (),
        require_ntp_sync: bool = False,
        ntp_check_fn: Optional[Callable[[], bool]] = None,
        clock_fn: Callable[[], int] = lambda: int(time.time()),
    ) -> None:
        self.policy = policy
        self.peer_kid = peer_kid
        self.max_outbox_pending = max_outbox_pending
        self.max_clock_backward_s = max_clock_backward_s
        self.configured_hub_ids = tuple(configured_hub_ids or ())
        self.require_ntp_sync = bool(require_ntp_sync)
        self._ntp_check_fn = ntp_check_fn
        self._ntp_cache: Tuple[float, bool] = (0.0, True)
        self._now = clock_fn
        self._init_schema()

    def _init_schema(self) -> None:
        raise NotImplementedError

    def _query(self, sql: str, params: Sequence[Any] = ()) -> List[Dict[str, Any]]:
        raise NotImplementedError

    def _execute_batch(self, statements: List[Tuple[str, Sequence[Any]]]) -> None:
        raise NotImplementedError

    def _read_meta(self) -> Dict[str, Any]:
        rows = self._query("SELECT version, recovery_epoch, high_water_ts, frozen, bootstrap_completed FROM ledger_meta WHERE id = 1")
        if not rows:
            raise ApprovalStoreError("LEDGER_META_MISSING")
        return rows[0]

    def is_bootstrap_completed(self) -> bool:
        return bool(int(self._read_meta().get("bootstrap_completed", 0)))

    def _check_clock(self, meta: Dict[str, Any], now: int) -> None:
        hwm = int(meta["high_water_ts"])
        if hwm > 0 and now < hwm - self.max_clock_backward_s:
            raise ClockSkewError(f"CLOCK_BEHIND_HWM:{now}<{hwm}-{self.max_clock_backward_s}")

    def _check_ntp_sync(self) -> None:
        """Verify host/guest clock synchronization when --require-ntp-sync is enabled (exempts DENY/CANCEL/EXPIRE/outcomes!)."""
        if not self.require_ntp_sync:
            return
        if self._ntp_check_fn is not None:
            if not self._ntp_check_fn():
                raise ClockSkewError("NTP_NOT_SYNCHRONIZED")
            return
        now_m = time.monotonic()
        if (now_m - self._ntp_cache[0]) < 15.0:
            if not self._ntp_cache[1]:
                raise ClockSkewError("NTP_NOT_SYNCHRONIZED")
            return
        synced = False
        try:
            import subprocess
            out = subprocess.check_output(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], text=True, timeout=2.0).strip().lower()
            synced = (out == "yes")
        except Exception:
            synced = False  # Fail closed on timedatectl error/timeout when --require-ntp-sync is enabled (G2)
        self._ntp_cache = (now_m, synced)
        if not synced:
            raise ClockSkewError("NTP_NOT_SYNCHRONIZED")

    def _stream_head(self, stream_id: str) -> Tuple[int, str]:
        rows = self._query(
            "SELECT seq, event_hash FROM approval_events WHERE stream_id = ? ORDER BY seq DESC LIMIT 1",
            (stream_id,),
        )
        if not rows:
            return 0, GENESIS_HASH
        return int(rows[0]["seq"]), str(rows[0]["event_hash"])

    def _pending_outbox_count(self) -> int:
        """Measure backlog on the healthiest hub (Q3 consensus); falls back to legacy event_outbox if no hub watermarks exist."""
        hub_rows = self._query("SELECT hub_id, acked_seq FROM hub_delivery_state")
        if hub_rows or self.configured_hub_ids:
            head_seq, _ = self._stream_head(self.policy.enclave_id)
            acked_map = {str(r["hub_id"]): int(r["acked_seq"]) for r in hub_rows}
            ids = self.configured_hub_ids or tuple(acked_map.keys())
            best_acked = max((acked_map.get(hid, 0) for hid in ids), default=0)
            return max(0, head_seq - best_acked)
        rows = self._query("SELECT COUNT(*) AS c FROM event_outbox WHERE delivered_at = 0")
        return int(rows[0]["c"]) if rows else 0

    # --- Per-Hub Watermarks (No ledger_meta.version bump; conditional monotonic updates per Round-2 N4) ---

    def get_hub_delivery_state(self, hub_id: str) -> Dict[str, Any]:
        rows = self._query("SELECT * FROM hub_delivery_state WHERE hub_id = ?", (hub_id,))
        if not rows:
            return {
                "hub_id": hub_id,
                "hub_instance_id": "",
                "acked_seq": 0,
                "acked_event_hash": "",
                "last_success_at": 0,
                "last_reset_at": 0,
                "last_error": "",
            }
        return dict(rows[0])

    def advance_hub_watermark(
        self,
        *,
        hub_id: str,
        hub_instance_id: str,
        acked_seq: int,
        acked_event_hash: str,
        now: Optional[int] = None,
    ) -> None:
        ts = self._now() if now is None else int(now)
        cur = self.get_hub_delivery_state(hub_id)
        if not cur["hub_instance_id"] and cur["acked_seq"] == 0 and cur["last_success_at"] == 0:
            self._execute_batch([(
                """INSERT OR IGNORE INTO hub_delivery_state
                   (hub_id, hub_instance_id, acked_seq, acked_event_hash, last_success_at, last_reset_at, last_error)
                   VALUES (?, ?, ?, ?, ?, 0, '')""",
                (hub_id, hub_instance_id, int(acked_seq), acked_event_hash, ts),
            )])
        self._execute_batch([(
            """UPDATE hub_delivery_state
               SET acked_seq = ?, acked_event_hash = ?, last_success_at = ?, last_error = ''
               WHERE hub_id = ? AND (hub_instance_id = ? OR hub_instance_id = '') AND acked_seq < ?""",
            (int(acked_seq), acked_event_hash, ts, hub_id, hub_instance_id, int(acked_seq)),
        )])
        if hub_instance_id:
            self._execute_batch([(
                "UPDATE hub_delivery_state SET hub_instance_id = ? WHERE hub_id = ? AND hub_instance_id = ''",
                (hub_instance_id, hub_id),
            )])

    def reset_hub_instance(self, *, hub_id: str, new_instance_id: str, now: Optional[int] = None) -> bool:
        """Conditionally reset a hub's watermark when hub_instance_id changes (DB rebuilt); rate-limited 1/hr."""
        if not new_instance_id:
            return False
        ts = self._now() if now is None else int(now)
        cur = self.get_hub_delivery_state(hub_id)
        old_id = str(cur["hub_instance_id"])
        if old_id == new_instance_id:
            return False
        if not old_id:
            self._execute_batch([(
                """INSERT INTO hub_delivery_state (hub_id, hub_instance_id, acked_seq, acked_event_hash, last_success_at, last_reset_at, last_error)
                   VALUES (?, ?, 0, '', 0, 0, '')
                   ON CONFLICT(hub_id) DO UPDATE SET hub_instance_id=excluded.hub_instance_id WHERE hub_delivery_state.hub_instance_id=''""",
                (hub_id, new_instance_id),
            )])
            return True
        if cur["last_reset_at"] and (ts - int(cur["last_reset_at"])) < 3600:
            return False
        self._execute_batch([(
            """UPDATE hub_delivery_state
               SET hub_instance_id = ?, acked_seq = 0, acked_event_hash = '', last_reset_at = ?, last_error = 'INSTANCE_RESET'
               WHERE hub_id = ? AND hub_instance_id = ?""",
            (new_instance_id, ts, hub_id, old_id),
        )])
        return True

    def record_hub_error(self, *, hub_id: str, error: str) -> None:
        self._execute_batch([
            (
                "INSERT OR IGNORE INTO hub_delivery_state (hub_id, hub_instance_id, acked_seq, acked_event_hash, last_success_at, last_reset_at, last_error) VALUES (?, '', 0, '', 0, 0, ?)",
                (hub_id, error[:160]),
            ),
            (
                "UPDATE hub_delivery_state SET last_error = ? WHERE hub_id = ?",
                (error[:160], hub_id),
            ),
        ])

    # --- Primary Enclave Authoritative Stage-2 Decision Persistence ---

    def record_stage2_decision(
        self,
        *,
        plan_id: str,
        enclave_id: str,
        plan_generation: int,
        decision: str,
        proof_json: str,
        delivery_state: str = "QUEUED_LOCAL",
    ) -> Dict[str, Any]:
        """Persist immutable Stage-2 decision in primary enclave ledger BEFORE hub fan-out."""
        if decision not in {"APPROVED_READY", "DENIED", "CANCELLED"}:
            raise ApprovalStoreError(f"INVALID_STAGE2_DECISION:{decision}")
        if delivery_state not in {"QUEUED_LOCAL", "SUBMITTED", "APPLIED_BY_ENCLAVE", "EXPIRED_OR_CANCELLED"}:
            raise ApprovalStoreError(f"INVALID_DELIVERY_STATE:{delivery_state}")

        def _op(meta: Dict[str, Any], now: int) -> Dict[str, Any]:
            if decision == "APPROVED_READY":
                self._check_ntp_sync()
            existing = self._query("SELECT * FROM stage2_decisions WHERE plan_id = ?", (plan_id,))
            if existing:
                row = dict(existing[0])
                if row["decision"] == decision and row["proof_json"] == proof_json:
                    return row
                raise ApprovalStoreError(f"STAGE2_DECISION_CONFLICT:{row['decision']}")
            stmts = self._cas_prefix(int(meta["version"]), now, advance_hwm=(decision == "APPROVED_READY"))
            stmts.append((
                """INSERT INTO stage2_decisions (plan_id, enclave_id, plan_generation, decision, delivery_state, proof_json, created_at, applied_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, 0)""",
                (plan_id, enclave_id, int(plan_generation), decision, delivery_state, proof_json, now),
            ))
            self._execute_batch(stmts)
            return dict(self._query("SELECT * FROM stage2_decisions WHERE plan_id = ?", (plan_id,))[0])

        return self._run_cas(_op, check_clock=(decision == "APPROVED_READY"))

    def list_pending_stage2_decisions(self) -> List[Dict[str, Any]]:
        return self._query("SELECT * FROM stage2_decisions WHERE applied_at = 0 ORDER BY created_at ASC")

    def list_all_stage2_decisions(self, limit: int = 100) -> List[Dict[str, Any]]:
        return self._query("SELECT * FROM stage2_decisions ORDER BY created_at DESC LIMIT ?", (int(limit),))

    def get_stage2_decisions_for_plans(self, plan_ids: Sequence[str]) -> List[Dict[str, Any]]:
        """Fetch stage2_decisions for an exact list of displayed plan_ids regardless of history volume (Astra-M2)."""
        pids = [str(p) for p in plan_ids if p]
        if not pids:
            return []
        out: List[Dict[str, Any]] = []
        for i in range(0, len(pids), 100):
            chunk = pids[i : i + 100]
            ph = ",".join("?" for _ in chunk)
            out.extend(self._query(f"SELECT * FROM stage2_decisions WHERE plan_id IN ({ph})", chunk))
        return out

    def update_stage2_delivery_state(self, plan_id: str, delivery_state: str, *, terminal: bool = False) -> None:
        if delivery_state not in {"QUEUED_LOCAL", "SUBMITTED", "APPLIED_BY_ENCLAVE", "EXPIRED_OR_CANCELLED", "LEGACY_TERMINAL"}:
            raise ApprovalStoreError(f"INVALID_DELIVERY_STATE:{delivery_state}")
        if terminal:
            self._execute_batch([(
                "UPDATE stage2_decisions SET delivery_state = ?, applied_at = ? WHERE plan_id = ? AND applied_at = 0",
                (delivery_state, self._now(), plan_id),
            )])
        else:
            self._execute_batch([(
                "UPDATE stage2_decisions SET delivery_state = ? WHERE plan_id = ? AND applied_at = 0 AND delivery_state = 'QUEUED_LOCAL'",
                (delivery_state, plan_id),
            )])

    def mark_stage2_decision_applied(self, plan_id: str) -> None:
        self.update_stage2_delivery_state(plan_id, "APPLIED_BY_ENCLAVE", terminal=True)

    def _cas_prefix(self, expected_version: int, now: int, *, advance_hwm: bool = True) -> List[Tuple[str, Sequence[Any]]]:
        if advance_hwm:
            upd = ("UPDATE ledger_meta SET version = version + 1, high_water_ts = MAX(high_water_ts, ?) WHERE id = 1", (now,))
        else:
            upd = ("UPDATE ledger_meta SET version = version + 1 WHERE id = 1", ())
        return [
            (
                "INSERT INTO ledger_cas_guard(v) SELECT 1 WHERE (SELECT version FROM ledger_meta WHERE id = 1) != ?",
                (expected_version,),
            ),
            upd,
        ]

    def _append_event_stmts(
        self,
        *,
        stream_id: str,
        next_seq: int,
        prev_hash: str,
        plan_id: str,
        plan_generation: int,
        event_type: str,
        action: str,
        stage: str,
        principal_id: str,
        params_sha256: str,
        evidence_hash: str,
        occurred_at: int,
        expires_at: int,
    ) -> Tuple[str, List[Tuple[str, Sequence[Any]]]]:
        ev_id = f"ev_{secrets.token_hex(12)}"
        payload = {
            "schema": EVENT_SCHEMA,
            "event_id": ev_id,
            "enclave_id": self.policy.enclave_id,
            "stream_id": stream_id,
            "seq": next_seq,
            "prev_hash": prev_hash,
            "plan_id": plan_id,
            "plan_generation": plan_generation,
            "event_type": event_type,
            "action": action,
            "stage": stage,
            "principal_id": principal_id,
            "policy_digest": self.policy.policy_digest,
            "params_sha256": params_sha256,
            "evidence_hash": evidence_hash,
            "occurred_at": occurred_at,
            "expires_at": expires_at,
            "issuer_kid": self.peer_kid,
        }
        ev_hash = compute_event_hash(payload)
        pjson = canonical_json(payload).decode("utf-8")
        stmts: List[Tuple[str, Sequence[Any]]] = [
            (
                """INSERT INTO approval_events
                   (event_id, stream_id, seq, prev_hash, event_hash, payload_json, occurred_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (ev_id, stream_id, next_seq, prev_hash, ev_hash, pjson, occurred_at),
            ),
            (
                """INSERT INTO event_outbox (event_id, stream_id, seq, payload_json, created_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (ev_id, stream_id, next_seq, pjson, occurred_at),
            ),
        ]
        return ev_id, stmts

    def _run_cas(self, fn: Callable[[Dict[str, Any], int], Any], max_retries: int = 5, *, check_clock: bool = True) -> Any:
        for attempt in range(max_retries):
            meta = self._read_meta()
            now = self._now()
            if check_clock:
                self._check_clock(meta, now)
            try:
                return fn(meta, now)
            except CASConflictError:
                if attempt + 1 >= max_retries:
                    raise
                time.sleep(0.02 * (attempt + 1))

    # --- Plans & Approvals ---

    def stage_plan(
        self,
        *,
        action: str,
        params: Dict[str, Any],
        registry_digest: str,
        slot_id: str = "",
        public_hostname: str = "",
        plan_generation: int = 1,
        exposure_expires_at: int = 0,
        actor: str = "agent",
    ) -> Dict[str, Any]:
        stages = self.policy.stages_for(action)
        if not stages:
            raise ApprovalStoreError(f"ACTION_NOT_APPROVAL_GATED:{action}")
        stages_req = len(stages)
        # B2: Reject params contradicting top-level slot_id, hostname, or public_hostname (including internal conflicts)!
        p_slot = str(params.get("slot_id") or "").strip()
        if p_slot and slot_id and p_slot != slot_id:
            raise ApprovalStoreError("PARAMS_SLOT_ID_MISMATCH")
        p_h1 = str(params.get("hostname") or "").strip()
        p_h2 = str(params.get("public_hostname") or "").strip()
        if p_h1 and p_h2 and p_h1 != p_h2:
            raise ApprovalStoreError("PARAMS_HOSTNAME_ALIAS_CONFLICT")
        for ph in (p_h1, p_h2):
            if ph and public_hostname and ph != public_hostname:
                raise ApprovalStoreError("PARAMS_HOSTNAME_MISMATCH")
        canon_params = canonical_json(params).decode("utf-8")
        act_spec = self.policy.actions[action]

        def _op(meta: Dict[str, Any], now: int) -> Dict[str, Any]:
            self._check_ntp_sync()
            if int(meta["frozen"]):
                raise ApprovalStoreError("LEDGER_FROZEN")
            if self._pending_outbox_count() >= self.max_outbox_pending:
                raise OutboxFullError("OUTBOX_CAPACITY_EXCEEDED")

            # Enforce strict exposure lease bounds for public-edge open/renew actions!
            eff_exp = int(exposure_expires_at)
            if action in PUBLIC_EDGE_OPEN_ACTIONS:
                max_lease = int(act_spec["max_lease_s"])
                if eff_exp == 0:
                    eff_exp = now + max_lease
                if eff_exp <= now or eff_exp > now + max_lease:
                    raise ApprovalStoreError(f"EXPOSURE_LEASE_OUT_OF_BOUNDS:{eff_exp}")

            # B2: Full canonical plan digest covering action, slot, hostname, generation, params, registry, policy, expiry!
            params_sha256 = compute_plan_digest(
                enclave_id=self.policy.enclave_id,
                action=action,
                slot_id=slot_id,
                public_hostname=public_hostname,
                plan_generation=plan_generation,
                params=params,
                registry_digest=registry_digest,
                policy_digest=self.policy.policy_digest,
                exposure_expires_at=eff_exp,
            )

            plan_id = f"pln_{secrets.token_hex(8)}"
            s1_exp = now + self.policy.stage1_ttl_s
            epoch = int(meta["recovery_epoch"])
            stream_id = self.policy.enclave_id
            seq, prev_hash = self._stream_head(stream_id)
            stmts = self._cas_prefix(int(meta["version"]), now)
            stmts.append((
                """INSERT INTO plans (
                    plan_id, enclave_id, action, slot_id, public_hostname, plan_generation,
                    params_json, params_sha256, policy_digest, registry_digest, stages_required,
                    state, recovery_epoch, created_at, stage1_expires_at, exposure_expires_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING_PRIMARY', ?, ?, ?, ?, ?)""",
                (
                    plan_id, self.policy.enclave_id, action, slot_id, public_hostname, plan_generation,
                    canon_params, params_sha256, self.policy.policy_digest, registry_digest, stages_req,
                    epoch, now, s1_exp, eff_exp, now,
                ),
            ))
            _, ev_stmts = self._append_event_stmts(
                stream_id=stream_id, next_seq=seq + 1, prev_hash=prev_hash,
                plan_id=plan_id, plan_generation=plan_generation, event_type="PLAN_STAGED",
                action=action, stage="primary", principal_id=actor,
                params_sha256=params_sha256, evidence_hash="", occurred_at=now, expires_at=s1_exp,
            )
            stmts.extend(ev_stmts)
            self._execute_batch(stmts)
            return self.get_plan(plan_id)

        return self._run_cas(_op)

    def get_plan(self, plan_id: str) -> Dict[str, Any]:
        rows = self._query("SELECT * FROM plans WHERE plan_id = ?", (plan_id,))
        if not rows:
            raise ApprovalStoreError(f"PLAN_NOT_FOUND:{plan_id}")
        return dict(rows[0])

    def _window_closed(self, plan, deadline, now):
        return now > int(plan[deadline])

    def _require_policy_match(self, plan: Dict[str, Any]) -> None:
        if str(plan.get("policy_digest", "")) != self.policy.policy_digest:
            raise ApprovalStoreError("POLICY_DIGEST_MISMATCH")

    def create_webauthn_ceremony(
        self,
        *,
        plan_id: str,
        stage: str,
        principal_id: str,
        origin: str,
        ttl_s: int = 180,
    ) -> Dict[str, Any]:
        if stage not in {"primary", "secondary"}:
            raise ApprovalStoreError("INVALID_STAGE")

        def _op(meta: Dict[str, Any], now: int) -> Dict[str, Any]:
            self._check_ntp_sync()
            if int(meta["frozen"]):
                raise ApprovalStoreError("LEDGER_FROZEN")
            plan = self.get_plan(plan_id)
            if int(plan["recovery_epoch"]) != int(meta["recovery_epoch"]):
                raise EpochFencedError("STALE_RECOVERY_EPOCH")
            self._require_policy_match(plan)
            expected_state = "PENDING_PRIMARY" if stage == "primary" else "PENDING_SECONDARY"
            if plan["state"] != expected_state:
                raise ApprovalStoreError(f"INVALID_STATE_FOR_CEREMONY:{plan['state']}")
            if stage == "primary":
                if self._window_closed(plan, "stage1_expires_at", now):
                    raise ApprovalStoreError("STAGE1_EXPIRED")
                if principal_id not in self.policy.owner_principals:
                    raise ApprovalStoreError("PRINCIPAL_NOT_AUTHORIZED_PRIMARY")
            if stage == "secondary":
                if self._window_closed(plan, "stage2_expires_at", now):
                    raise ApprovalStoreError("STAGE2_EXPIRED")
                if principal_id not in self.policy.secondary_principals:
                    raise ApprovalStoreError("PRINCIPAL_NOT_AUTHORIZED_SECONDARY")
                if principal_id == plan["stage1_principal"]:
                    raise ApprovalStoreError("SEPARATION_OF_DUTIES_VIOLATION")
            # Bind challenge cryptographically to plan_id + params_sha256 + stage + nonce (WYSIWYS!)
            nonce = secrets.token_bytes(16)
            bind_raw = f"{plan_id}:{plan['params_sha256']}:{stage}:{principal_id}:".encode("utf-8") + nonce
            ch = secrets.base64.urlsafe_b64encode(hashlib.sha256(bind_raw).digest()).decode("ascii").rstrip("=")
            exp = now + ttl_s
            stmts = self._cas_prefix(int(meta["version"]), now)
            stmts.append((
                """INSERT INTO webauthn_ceremonies
                   (challenge_b64, plan_id, stage, principal_id, rp_id, origin, params_sha256, recovery_epoch, created_at, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    ch, plan_id, stage, principal_id, self.policy.portal_fqdn, origin,
                    plan["params_sha256"], int(meta["recovery_epoch"]), now, exp,
                ),
            ))
            self._execute_batch(stmts)
            return {
                "challenge_b64": ch,
                "plan_id": plan_id,
                "stage": stage,
                "principal_id": principal_id,
                "rp_id": self.policy.portal_fqdn,
                "origin": origin,
                "params_sha256": plan["params_sha256"],
                "expires_at": exp,
            }

        return self._run_cas(_op)

    def get_ceremony(self, challenge_b64: str) -> Optional[Dict[str, Any]]:
        rows = self._query("SELECT * FROM webauthn_ceremonies WHERE challenge_b64 = ?", (challenge_b64,))
        return dict(rows[0]) if rows else None

    def finish_webauthn_approval(
        self,
        *,
        challenge_b64: str,
        verified_ok: bool,
        evidence_hash: str,
        receipt_json: str = "",
    ) -> Dict[str, Any]:
        """Atomically burn the single-use ceremony (pass OR fail!) and advance plan state on pass."""
        def _op(meta: Dict[str, Any], now: int) -> Dict[str, Any]:
            rows = self._query("SELECT * FROM webauthn_ceremonies WHERE challenge_b64 = ?", (challenge_b64,))
            if not rows:
                raise ApprovalStoreError("CEREMONY_NOT_FOUND")
            cer = rows[0]
            if int(cer["consumed_at"]) != 0:
                raise ApprovalStoreError("CEREMONY_ALREADY_CONSUMED")
            if now > int(cer["expires_at"]):
                raise ApprovalStoreError("CEREMONY_EXPIRED")
            if int(cer["recovery_epoch"]) != int(meta["recovery_epoch"]):
                raise EpochFencedError("STALE_RECOVERY_EPOCH")

            stmts = self._cas_prefix(int(meta["version"]), now)
            stmts.append((
                "UPDATE webauthn_ceremonies SET consumed_at = ?, outcome = ? WHERE challenge_b64 = ?",
                (now, "VERIFIED" if verified_ok else "FAILED", challenge_b64),
            ))
            if not verified_ok:
                self._execute_batch(stmts)
                return {"ok": False, "code": "WEBAUTHN_VERIFICATION_FAILED", "ceremony_burned": True}

            # R1-C4 + Q6: Recheck NTP sync, frozen, policy_digest & active principal membership inside CAS commit!
            self._check_ntp_sync()
            if int(meta["frozen"]):
                raise ApprovalStoreError("LEDGER_FROZEN")
            plan = self.get_plan(cer["plan_id"])
            if int(plan["recovery_epoch"]) != int(meta["recovery_epoch"]):
                raise EpochFencedError("STALE_RECOVERY_EPOCH")
            self._require_policy_match(plan)
            if self._pending_outbox_count() >= self.max_outbox_pending:
                raise OutboxFullError("OUTBOX_CAPACITY_EXCEEDED")

            stage = cer["stage"]
            principal = cer["principal_id"]
            stream_id = self.policy.enclave_id
            seq, prev_hash = self._stream_head(stream_id)

            if stage == "primary":
                if principal not in self.policy.owner_principals:
                    raise ApprovalStoreError("PRINCIPAL_NO_LONGER_AUTHORIZED_PRIMARY")
                if plan["state"] != "PENDING_PRIMARY":
                    raise ApprovalStoreError(f"PLAN_NOT_PENDING_PRIMARY:{plan['state']}")
                if self._window_closed(plan, "stage1_expires_at", now):
                    raise ApprovalStoreError("STAGE1_EXPIRED")
                if int(plan["stages_required"]) == 1:
                    ready_exp = now + self.policy.ready_ttl_s
                    stmts.append((
                        """UPDATE plans SET state='APPROVED_READY', stage1_principal=?, stage1_at=?,
                           stage1_evidence_hash=?, stage1_receipt_json=?, ready_expires_at=?, updated_at=? WHERE plan_id=?""",
                        (principal, now, evidence_hash, receipt_json, ready_exp, now, plan["plan_id"]),
                    ))
                    _, ev1 = self._append_event_stmts(
                        stream_id=stream_id, next_seq=seq + 1, prev_hash=prev_hash,
                        plan_id=plan["plan_id"], plan_generation=int(plan["plan_generation"]),
                        event_type="PLAN_APPROVED_READY", action=plan["action"], stage="not_required",
                        principal_id=principal, params_sha256=plan["params_sha256"],
                        evidence_hash=evidence_hash, occurred_at=now, expires_at=ready_exp,
                    )
                    stmts.extend(ev1)
                else:
                    s2_exp = now + self.policy.stage2_ttl_s
                    stmts.append((
                        """UPDATE plans SET state='PENDING_SECONDARY', stage1_principal=?, stage1_at=?,
                           stage1_evidence_hash=?, stage1_receipt_json=?, stage2_expires_at=?, updated_at=? WHERE plan_id=?""",
                        (principal, now, evidence_hash, receipt_json, s2_exp, now, plan["plan_id"]),
                    ))
                    _, ev1 = self._append_event_stmts(
                        stream_id=stream_id, next_seq=seq + 1, prev_hash=prev_hash,
                        plan_id=plan["plan_id"], plan_generation=int(plan["plan_generation"]),
                        event_type="STAGE1_APPROVED", action=plan["action"], stage="primary",
                        principal_id=principal, params_sha256=plan["params_sha256"],
                        evidence_hash=evidence_hash, occurred_at=now, expires_at=s2_exp,
                    )
                    stmts.extend(ev1)
            else:
                if principal not in self.policy.secondary_principals:
                    raise ApprovalStoreError("PRINCIPAL_NO_LONGER_AUTHORIZED_SECONDARY")
                if plan["state"] != "PENDING_SECONDARY":
                    raise ApprovalStoreError(f"PLAN_NOT_PENDING_SECONDARY:{plan['state']}")
                if self._window_closed(plan, "stage2_expires_at", now):
                    raise ApprovalStoreError("STAGE2_EXPIRED")
                if principal == plan["stage1_principal"]:
                    raise ApprovalStoreError("SEPARATION_OF_DUTIES_VIOLATION")
                ready_exp = now + self.policy.ready_ttl_s
                stmts.append((
                    """UPDATE plans SET state='APPROVED_READY', stage2_principal=?, stage2_at=?,
                       stage2_evidence_hash=?, stage2_receipt_json=?, ready_expires_at=?, updated_at=? WHERE plan_id=?""",
                    (principal, now, evidence_hash, receipt_json, ready_exp, now, plan["plan_id"]),
                ))
                _, ev2 = self._append_event_stmts(
                    stream_id=stream_id, next_seq=seq + 1, prev_hash=prev_hash,
                    plan_id=plan["plan_id"], plan_generation=int(plan["plan_generation"]),
                    event_type="PLAN_APPROVED_READY", action=plan["action"], stage="secondary",
                    principal_id=principal, params_sha256=plan["params_sha256"],
                    evidence_hash=evidence_hash, occurred_at=now, expires_at=ready_exp,
                )
                stmts.extend(ev2)

            self._execute_batch(stmts)
            return {"ok": True, "plan": self.get_plan(plan["plan_id"])}

        return self._run_cas(_op)

    def apply_verified_stage2_decision(
        self,
        *,
        plan_id: str,
        decision: str,
        principal_id: str,
        evidence_hash: str,
        receipt_json: str = "",
        reason: str = "stage2_hub_decision",
    ) -> Dict[str, Any]:
        """Apply a cryptographically verified remote Stage-2 decision pulled from configured hubs."""
        if decision in {"DENIED", "CANCELLED"}:
            return self.cancel_or_deny_plan(plan_id=plan_id, principal_id=principal_id, new_state=decision, reason=reason)
        if decision != "APPROVED_READY":
            raise ApprovalStoreError(f"INVALID_STAGE2_DECISION:{decision}")

        def _op(meta: Dict[str, Any], now: int) -> Dict[str, Any]:
            self._check_ntp_sync()
            if int(meta["frozen"]):
                raise ApprovalStoreError("LEDGER_FROZEN")
            plan = self.get_plan(plan_id)
            if int(plan["recovery_epoch"]) != int(meta["recovery_epoch"]):
                raise EpochFencedError("STALE_RECOVERY_EPOCH")
            self._require_policy_match(plan)
            if plan["state"] != "PENDING_SECONDARY":
                raise ApprovalStoreError(f"PLAN_NOT_PENDING_SECONDARY:{plan['state']}")
            if self._window_closed(plan, "stage2_expires_at", now):
                raise ApprovalStoreError("STAGE2_EXPIRED")
            if principal_id not in self.policy.secondary_principals:
                raise ApprovalStoreError("PRINCIPAL_NOT_AUTHORIZED_SECONDARY")
            if principal_id == plan["stage1_principal"]:
                raise ApprovalStoreError("SEPARATION_OF_DUTIES_VIOLATION")
            ready_exp = now + self.policy.ready_ttl_s
            stream_id = self.policy.enclave_id
            seq, prev_hash = self._stream_head(stream_id)
            stmts = self._cas_prefix(int(meta["version"]), now)
            stmts.append((
                """UPDATE plans SET state='APPROVED_READY', stage2_principal=?, stage2_at=?,
                   stage2_evidence_hash=?, stage2_receipt_json=?, ready_expires_at=?, updated_at=? WHERE plan_id=?""",
                (principal_id, now, evidence_hash, receipt_json, ready_exp, now, plan_id),
            ))
            _, ev2 = self._append_event_stmts(
                stream_id=stream_id, next_seq=seq + 1, prev_hash=prev_hash,
                plan_id=plan_id, plan_generation=int(plan["plan_generation"]),
                event_type="PLAN_APPROVED_READY", action=plan["action"], stage="secondary",
                principal_id=principal_id, params_sha256=plan["params_sha256"],
                evidence_hash=evidence_hash, occurred_at=now, expires_at=ready_exp,
            )
            stmts.extend(ev2)
            self._execute_batch(stmts)
            return self.get_plan(plan_id)

        return self._run_cas(_op)

    def cancel_or_deny_plan(self, *, plan_id: str, principal_id: str, new_state: str, reason: str) -> Dict[str, Any]:
        """Subtract-only cancel/deny/revoke — intentionally succeeds even while frozen!"""
        if new_state not in {"DENIED", "CANCELLED", "REVOKED"}:
            raise ApprovalStoreError("INVALID_TERMINAL_DECISION")

        def _op(meta: Dict[str, Any], now: int) -> Dict[str, Any]:
            plan = self.get_plan(plan_id)
            if plan["state"] in TERMINAL_STATES or plan["state"] == "EXECUTING":
                raise ApprovalStoreError(f"CANNOT_CANCEL_STATE:{plan['state']}")
            stream_id = self.policy.enclave_id
            seq, prev_hash = self._stream_head(stream_id)
            stmts = self._cas_prefix(int(meta["version"]), now, advance_hwm=False)
            stmts.append((
                "UPDATE plans SET state = ?, terminal_reason = ?, updated_at = ? WHERE plan_id = ?",
                (new_state, reason[:64], now, plan_id),
            ))
            stmts.append((
                "UPDATE webauthn_ceremonies SET consumed_at = ?, outcome = ? WHERE plan_id = ? AND consumed_at = 0",
                (now, new_state, plan_id),
            ))
            ev_type = f"PLAN_{new_state}"
            _, ev_stmts = self._append_event_stmts(
                stream_id=stream_id, next_seq=seq + 1, prev_hash=prev_hash,
                plan_id=plan_id, plan_generation=int(plan["plan_generation"]),
                event_type=ev_type, action=plan["action"], stage="system",
                principal_id=principal_id, params_sha256=plan["params_sha256"],
                evidence_hash="", occurred_at=now, expires_at=0,
            )
            stmts.extend(ev_stmts)
            self._execute_batch(stmts)
            return self.get_plan(plan_id)

        # Exempt subtract-only DENY/CANCEL/REVOKE from high-water clock check so fast-clock peer cannot block emergency deny (G3)
        return self._run_cas(_op, check_clock=False)

    def claim_for_execution(self, *, plan_id: str, claim_id: str = "") -> Dict[str, Any]:
        """Atomically transition APPROVED_READY -> EXECUTING with required caller claim_id & policy check (R1-C2/C4)."""
        cid = str(claim_id or "").strip()
        if not cid:
            raise ApprovalStoreError("CLAIM_ID_REQUIRED")

        def _op(meta: Dict[str, Any], now: int) -> Dict[str, Any]:
            self._check_ntp_sync()
            if int(meta["frozen"]):
                raise ApprovalStoreError("LEDGER_FROZEN")
            plan = self.get_plan(plan_id)
            if int(plan["recovery_epoch"]) != int(meta["recovery_epoch"]):
                raise EpochFencedError("STALE_RECOVERY_EPOCH")
            self._require_policy_match(plan)
            # Idempotent retry recovery for the SAME claimant after an ambiguous network commit
            if plan["state"] == "EXECUTING" and claim_id and plan.get("claim_id") == claim_id:
                return plan
            if plan["state"] != "APPROVED_READY":
                raise ApprovalStoreError(f"PLAN_NOT_READY:{plan['state']}")
            if self._window_closed(plan, "ready_expires_at", now):
                raise ApprovalStoreError("READY_WINDOW_EXPIRED")
            op_key = f"{plan['enclave_id']}:{plan['plan_id']}:{plan['plan_generation']}"
            existing = self._query("SELECT op_key FROM consumed_operations WHERE op_key = ?", (op_key,))
            if existing:
                raise ApprovalStoreError("OPERATION_ALREADY_CONSUMED")
            stream_id = self.policy.enclave_id
            seq, prev_hash = self._stream_head(stream_id)
            stmts = self._cas_prefix(int(meta["version"]), now)
            stmts.append((
                "UPDATE plans SET state = 'EXECUTING', claim_id = ?, updated_at = ? WHERE plan_id = ? AND state = 'APPROVED_READY'",
                (cid, now, plan_id),
            ))
            stmts.append((
                """INSERT INTO consumed_operations (op_key, plan_id, plan_generation, recovery_epoch, consumed_at, outcome)
                   VALUES (?, ?, ?, ?, ?, 'EXECUTING')""",
                (op_key, plan_id, int(plan["plan_generation"]), int(meta["recovery_epoch"]), now),
            ))
            _, ev_stmts = self._append_event_stmts(
                stream_id=stream_id, next_seq=seq + 1, prev_hash=prev_hash,
                plan_id=plan_id, plan_generation=int(plan["plan_generation"]),
                event_type="PLAN_EXECUTING", action=plan["action"], stage="executor",
                principal_id=f"broker:{self.policy.enclave_id}", params_sha256=plan["params_sha256"],
                evidence_hash=cid, occurred_at=now, expires_at=0,
            )
            stmts.extend(ev_stmts)
            self._execute_batch(stmts)
            claimed = self.get_plan(plan_id)
            if claimed["state"] != "EXECUTING" or claimed.get("claim_id") != cid:
                raise QuorumUnavailableError("CLAIM_POSTCHECK_MISMATCH")
            return claimed

        return self._run_cas(_op)

    def record_execution_outcome(self, *, plan_id: str, claim_id: str, outcome: str, reason: str = "") -> Dict[str, Any]:
        """Record terminal executor outcome (EXECUTED / FAILED / OUTCOME_UNKNOWN) with required claim_id (R1-C2)."""
        if outcome not in {"EXECUTED", "FAILED", "OUTCOME_UNKNOWN"}:
            raise ApprovalStoreError(f"INVALID_EXECUTION_OUTCOME:{outcome}")
        cid = str(claim_id or "").strip()
        if not cid:
            raise ApprovalStoreError("CLAIM_ID_REQUIRED")

        def _op(meta: Dict[str, Any], now: int) -> Dict[str, Any]:
            plan = self.get_plan(plan_id)
            if plan["state"] != "EXECUTING":
                raise ApprovalStoreError(f"PLAN_NOT_EXECUTING:{plan['state']}")
            if plan.get("claim_id") != cid:
                raise ApprovalStoreError("CLAIM_ID_MISMATCH")
            op_key = f"{plan['enclave_id']}:{plan['plan_id']}:{plan['plan_generation']}"
            stream_id = self.policy.enclave_id
            seq, prev_hash = self._stream_head(stream_id)
            stmts = self._cas_prefix(int(meta["version"]), now, advance_hwm=False)
            stmts.append((
                "UPDATE plans SET state = ?, terminal_reason = ?, updated_at = ? WHERE plan_id = ?",
                (outcome, reason[:64], now, plan_id),
            ))
            stmts.append((
                "UPDATE consumed_operations SET outcome = ? WHERE op_key = ?",
                (outcome, op_key),
            ))
            _, ev_stmts = self._append_event_stmts(
                stream_id=stream_id, next_seq=seq + 1, prev_hash=prev_hash,
                plan_id=plan_id, plan_generation=int(plan["plan_generation"]),
                event_type=f"PLAN_{outcome}", action=plan["action"], stage="executor",
                principal_id=f"broker:{self.policy.enclave_id}", params_sha256=plan["params_sha256"],
                evidence_hash=claim_id, occurred_at=now, expires_at=0,
            )
            stmts.extend(ev_stmts)
            self._execute_batch(stmts)
            return self.get_plan(plan_id)

        # Exempt execution outcome recording from high-water clock check (G3)
        return self._run_cas(_op, check_clock=False)

    def expire_stale_plans(self) -> int:
        """Sweep expired PENDING_PRIMARY / PENDING_SECONDARY / APPROVED_READY plans to EXPIRED."""
        now = self._now()
        rows = self._query(
            """SELECT plan_id, state, action, stage1_expires_at, stage2_expires_at, ready_expires_at
               FROM plans WHERE state IN ('PENDING_PRIMARY', 'PENDING_SECONDARY', 'APPROVED_READY')"""
        )
        expired_count = 0
        for r in rows:
            st = r["state"]
            is_exp = (
                (st == "PENDING_PRIMARY" and self._window_closed(r, "stage1_expires_at", now))
                or (st == "PENDING_SECONDARY" and int(r["stage2_expires_at"]) > 0
                    and self._window_closed(r, "stage2_expires_at", now))
                or (st == "APPROVED_READY" and int(r["ready_expires_at"]) > 0
                    and self._window_closed(r, "ready_expires_at", now))
            )
            if not is_exp:
                continue
            pid = str(r["plan_id"])

            def _op(meta: Dict[str, Any], ts: int) -> bool:
                plan = self.get_plan(pid)
                if plan["state"] != st:
                    return False
                stream_id = self.policy.enclave_id
                seq, prev_hash = self._stream_head(stream_id)
                stmts = self._cas_prefix(int(meta["version"]), ts, advance_hwm=False)
                stmts.append((
                    "UPDATE plans SET state = 'EXPIRED', terminal_reason = 'TTL_EXPIRED', updated_at = ? WHERE plan_id = ?",
                    (ts, pid),
                ))
                stmts.append((
                    "UPDATE webauthn_ceremonies SET consumed_at = ?, outcome = 'EXPIRED' WHERE plan_id = ? AND consumed_at = 0",
                    (ts, pid),
                ))
                _, ev_stmts = self._append_event_stmts(
                    stream_id=stream_id, next_seq=seq + 1, prev_hash=prev_hash,
                    plan_id=pid, plan_generation=int(plan["plan_generation"]),
                    event_type="PLAN_EXPIRED", action=plan["action"], stage="system",
                    principal_id="system:sweeper", params_sha256=plan["params_sha256"],
                    evidence_hash="", occurred_at=ts, expires_at=0,
                )
                stmts.extend(ev_stmts)
                self._execute_batch(stmts)
                return True

            if self._run_cas(_op, check_clock=False):
                expired_count += 1
        return expired_count

    def bump_recovery_epoch_and_freeze(self, *, principal_id: str, freeze: bool = True) -> int:
        """Full-cluster restore safety: freeze, bump recovery_epoch, void non-terminal plans & emit event."""
        def _op(meta: Dict[str, Any], now: int) -> int:
            new_epoch = int(meta["recovery_epoch"]) + 1
            stream_id = self.policy.enclave_id
            seq, prev_hash = self._stream_head(stream_id)
            stmts = self._cas_prefix(int(meta["version"]), now, advance_hwm=False)
            stmts.append((
                "UPDATE ledger_meta SET recovery_epoch = ?, frozen = ? WHERE id = 1",
                (new_epoch, 1 if freeze else 0),
            ))
            stmts.append((
                """UPDATE plans SET state = 'REVOKED', terminal_reason = 'RECOVERY_EPOCH_BUMP', updated_at = ?
                   WHERE state IN ('PENDING_PRIMARY', 'PENDING_SECONDARY', 'APPROVED_READY')""",
                (now,),
            ))
            stmts.append((
                "UPDATE webauthn_ceremonies SET consumed_at = ?, outcome = 'REVOKED' WHERE consumed_at = 0",
                (now,),
            ))
            stmts.append((
                "UPDATE auth_challenges SET consumed_at = ? WHERE kind = 'stage2' AND consumed_at = 0",
                (now,),
            ))
            _, ev_stmts = self._append_event_stmts(
                stream_id=stream_id, next_seq=seq + 1, prev_hash=prev_hash,
                plan_id="pln_0000000000000000", plan_generation=new_epoch,
                event_type="RECOVERY_EPOCH_BUMPED", action="system", stage="system",
                principal_id=principal_id, params_sha256="",
                evidence_hash=f"epoch:{new_epoch}:frozen:{int(bool(freeze))}", occurred_at=now, expires_at=0,
            )
            stmts.extend(ev_stmts)
            self._execute_batch(stmts)
            return new_epoch

        return self._run_cas(_op, check_clock=False)

    # --- Passkey Credentials & Auth Challenges (Q3 GUI Enrollment w/ Anti-Rogue-Passkey Gate) ---

    def list_credentials(self, *, principal_id: Optional[str] = None, status: Optional[str] = None) -> List[Dict[str, Any]]:
        clauses, params = [], []
        if principal_id:
            clauses.append("principal_id = ?")
            params.append(principal_id)
        if status:
            clauses.append("status = ?")
            params.append(status)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        return self._query(f"SELECT * FROM webauthn_credentials{where} ORDER BY created_at ASC", params)

    def get_credential(self, credential_id: str) -> Optional[Dict[str, Any]]:
        rows = self._query("SELECT * FROM webauthn_credentials WHERE credential_id = ?", (credential_id,))
        return dict(rows[0]) if rows else None

    def enroll_passkey(
        self,
        *,
        credential_id: str,
        principal_id: str,
        role: str,
        label: str,
        public_key_b64: str,
        sign_count: int,
        stepup_verified: bool = False,
        allow_initial_bootstrap: bool = False,
        actor: str = "",
    ) -> Dict[str, Any]:
        """Store a newly verified FIDO2 passkey with anti-rogue-passkey activation gate (Q3)."""
        if role not in {"owner", "secondary"}:
            raise ApprovalStoreError("INVALID_CREDENTIAL_ROLE")

        def _op(meta: Dict[str, Any], now: int) -> Dict[str, Any]:
            all_active = self._query("SELECT credential_id FROM webauthn_credentials WHERE status = 'ACTIVE'")
            user_active = self._query(
                "SELECT credential_id FROM webauthn_credentials WHERE principal_id = ? AND status = 'ACTIVE'",
                (principal_id,),
            )
            # Anti-rogue-passkey invariant (B5 hardened):
            # 1) If user ALREADY has an ACTIVE passkey, adding another MUST have passed existing-passkey UV step-up!
            boot_done = bool(int(meta.get("bootstrap_completed", 0)))
            if user_active:
                if not stepup_verified:
                    raise ApprovalStoreError("EXISTING_PASSKEY_UV_REQUIRED_TO_ADD_CREDENTIAL")
                status = "ACTIVE"
                act_at, act_by = now, (actor or principal_id)
                ev_type = "PASSKEY_ACTIVATED"
            # 2) First admin credential ONLY when bootstrap_completed==0 AND out-of-band bootstrap token verified!
            # (Does not require revoking non-admin users' active keys during break-glass admin recovery!)
            elif (not boot_done) and allow_initial_bootstrap:
                status = "ACTIVE"
                act_at, act_by = now, f"bootstrap:{principal_id}"
                ev_type = "PASSKEY_ACTIVATED"
            # 3) Otherwise -> PENDING_ACTIVATION until estate admin activates with a fresh WebAuthn tap!
            else:
                status = "PENDING_ACTIVATION"
                act_at, act_by = 0, ""
                ev_type = "PASSKEY_ENROLLED_PENDING"

            stream_id = self.policy.enclave_id
            seq, prev_hash = self._stream_head(stream_id)
            stmts = self._cas_prefix(int(meta["version"]), now)
            stmts.append((
                """INSERT INTO webauthn_credentials
                   (credential_id, principal_id, role, label, public_key_b64, sign_count, status, created_at, activated_at, activated_by)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (credential_id, principal_id, role, label[:64], public_key_b64, int(sign_count), status, now, act_at, act_by),
            ))
            # Permanently disarm one-time bootstrap as soon as ANY passkey activates (never re-arms after revocation!)
            if status == "ACTIVE":
                stmts.append(("UPDATE ledger_meta SET bootstrap_completed = 1 WHERE id = 1", ()))
            _, ev_stmts = self._append_event_stmts(
                stream_id=stream_id, next_seq=seq + 1, prev_hash=prev_hash,
                plan_id="pln_0000000000000000", plan_generation=1,
                event_type=ev_type, action="passkey_manage", stage="system",
                principal_id=principal_id, params_sha256=hashlib.sha256(credential_id.encode()).hexdigest(),
                evidence_hash=credential_id[:32], occurred_at=now, expires_at=0,
            )
            stmts.extend(ev_stmts)
            self._execute_batch(stmts)
            return self.get_credential(credential_id) or {}

        return self._run_cas(_op)

    def activate_passkey(self, *, credential_id: str, activated_by: str) -> Dict[str, Any]:
        def _op(meta: Dict[str, Any], now: int) -> Dict[str, Any]:
            cred = self.get_credential(credential_id)
            if not cred:
                raise ApprovalStoreError("CREDENTIAL_NOT_FOUND")
            if cred["status"] != "PENDING_ACTIVATION":
                raise ApprovalStoreError(f"CREDENTIAL_NOT_PENDING:{cred['status']}")
            stream_id = self.policy.enclave_id
            seq, prev_hash = self._stream_head(stream_id)
            stmts = self._cas_prefix(int(meta["version"]), now)
            stmts.append((
                "UPDATE webauthn_credentials SET status='ACTIVE', activated_at=?, activated_by=? WHERE credential_id=?",
                (now, activated_by, credential_id),
            ))
            stmts.append(("UPDATE ledger_meta SET bootstrap_completed = 1 WHERE id = 1", ()))
            _, ev_stmts = self._append_event_stmts(
                stream_id=stream_id, next_seq=seq + 1, prev_hash=prev_hash,
                plan_id="pln_0000000000000000", plan_generation=1,
                event_type="PASSKEY_ACTIVATED", action="passkey_manage", stage="system",
                principal_id=activated_by, params_sha256=hashlib.sha256(credential_id.encode()).hexdigest(),
                evidence_hash=credential_id[:32], occurred_at=now, expires_at=0,
            )
            stmts.extend(ev_stmts)
            self._execute_batch(stmts)
            return self.get_credential(credential_id) or {}

        return self._run_cas(_op)

    def revoke_passkey(self, *, credential_id: str, revoked_by: str) -> Dict[str, Any]:
        def _op(meta: Dict[str, Any], now: int) -> Dict[str, Any]:
            cred = self.get_credential(credential_id)
            if not cred:
                raise ApprovalStoreError("CREDENTIAL_NOT_FOUND")
            stream_id = self.policy.enclave_id
            seq, prev_hash = self._stream_head(stream_id)
            stmts = self._cas_prefix(int(meta["version"]), now)
            stmts.append((
                "UPDATE webauthn_credentials SET status='REVOKED', revoked_at=?, revoked_by=? WHERE credential_id=?",
                (now, revoked_by, credential_id),
            ))
            stmts.append((
                "UPDATE portal_sessions SET revoked_at=? WHERE principal_id=? AND revoked_at=0",
                (now, cred["principal_id"]),
            ))
            _, ev_stmts = self._append_event_stmts(
                stream_id=stream_id, next_seq=seq + 1, prev_hash=prev_hash,
                plan_id="pln_0000000000000000", plan_generation=1,
                event_type="PASSKEY_REVOKED", action="passkey_manage", stage="system",
                principal_id=revoked_by, params_sha256=hashlib.sha256(credential_id.encode()).hexdigest(),
                evidence_hash=credential_id[:32], occurred_at=now, expires_at=0,
            )
            stmts.extend(ev_stmts)
            self._execute_batch(stmts)
            return self.get_credential(credential_id) or {}

        return self._run_cas(_op)

    def update_credential_sign_count(self, *, credential_id: str, new_sign_count: int) -> None:
        def _op(meta: Dict[str, Any], now: int) -> None:
            stmts = self._cas_prefix(int(meta["version"]), now, advance_hwm=False)
            stmts.append((
                "UPDATE webauthn_credentials SET sign_count = ? WHERE credential_id = ?",
                (int(new_sign_count), credential_id),
            ))
            self._execute_batch(stmts)

        self._run_cas(_op, check_clock=False)

    def create_auth_challenge(
        self,
        *,
        kind: str,
        principal_id: str,
        origin: str,
        plan_id: str = "",
        challenge_override: str = "",
        nonce_hex: str = "",
        ttl_s: int = 180,
    ) -> Dict[str, Any]:
        if kind not in {"login", "register", "stepup", "stage2"}:
            raise ApprovalStoreError("INVALID_CHALLENGE_KIND")
        ch = challenge_override.strip() or secrets.base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("=")

        def _op(meta: Dict[str, Any], now: int) -> Dict[str, Any]:
            exp = now + ttl_s
            stmts = self._cas_prefix(int(meta["version"]), now, advance_hwm=False)
            stmts.append((
                """INSERT INTO auth_challenges (challenge_b64, kind, principal_id, plan_id, nonce_hex, origin, created_at, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (ch, kind, principal_id, plan_id, nonce_hex, origin, now, exp),
            ))
            self._execute_batch(stmts)
            return {"challenge_b64": ch, "kind": kind, "principal_id": principal_id, "plan_id": plan_id, "nonce_hex": nonce_hex, "origin": origin, "expires_at": exp}

        return self._run_cas(_op, check_clock=False)

    def consume_auth_challenge(self, *, challenge_b64: str, expected_kind: str) -> Dict[str, Any]:
        def _op(meta: Dict[str, Any], now: int) -> Dict[str, Any]:
            rows = self._query("SELECT * FROM auth_challenges WHERE challenge_b64 = ?", (challenge_b64,))
            if not rows:
                raise ApprovalStoreError("AUTH_CHALLENGE_NOT_FOUND")
            row = dict(rows[0])
            if row["kind"] != expected_kind:
                raise ApprovalStoreError("AUTH_CHALLENGE_KIND_MISMATCH")
            if int(row["consumed_at"]) != 0:
                raise ApprovalStoreError("AUTH_CHALLENGE_ALREADY_CONSUMED")
            if now > int(row["expires_at"]):
                raise ApprovalStoreError("AUTH_CHALLENGE_EXPIRED")
            stmts = self._cas_prefix(int(meta["version"]), now, advance_hwm=False)
            stmts.append(("UPDATE auth_challenges SET consumed_at = ? WHERE challenge_b64 = ?", (now, challenge_b64)))
            self._execute_batch(stmts)
            return row

        return self._run_cas(_op, check_clock=False)

    def create_oidc_state(self, *, nonce: str, code_verifier: str, ttl_s: int = 300) -> str:
        state_id = secrets.token_urlsafe(24)

        def _op(meta: Dict[str, Any], now: int) -> str:
            stmts = self._cas_prefix(int(meta["version"]), now, advance_hwm=False)
            stmts.append((
                "INSERT INTO oidc_states (state_id, nonce, code_verifier, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
                (state_id, nonce, code_verifier, now, now + ttl_s),
            ))
            self._execute_batch(stmts)
            return state_id

        return self._run_cas(_op, check_clock=False)

    def consume_oidc_state(self, state_id: str) -> Dict[str, Any]:
        def _op(meta: Dict[str, Any], now: int) -> Dict[str, Any]:
            rows = self._query("SELECT * FROM oidc_states WHERE state_id = ?", (state_id,))
            if not rows:
                raise ApprovalStoreError("OIDC_STATE_NOT_FOUND")
            row = dict(rows[0])
            if int(row["consumed_at"]) != 0:
                raise ApprovalStoreError("OIDC_STATE_ALREADY_USED")
            if now > int(row["expires_at"]):
                raise ApprovalStoreError("OIDC_STATE_EXPIRED")
            stmts = self._cas_prefix(int(meta["version"]), now, advance_hwm=False)
            stmts.append(("UPDATE oidc_states SET consumed_at = ? WHERE state_id = ?", (now, state_id)))
            self._execute_batch(stmts)
            return row

        return self._run_cas(_op, check_clock=False)

    # --- Sessions ---

    def create_session(self, *, principal_id: str, auth_method: str, ttl_s: int = 900) -> str:
        """Store only SHA-256(token) in replicated state (supports local passkey-only login during OIDC outages)."""
        raw_token = secrets.token_urlsafe(32)
        tok_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

        def _op(meta: Dict[str, Any], now: int) -> str:
            stmts = self._cas_prefix(int(meta["version"]), now, advance_hwm=False)
            stmts.append((
                """INSERT INTO portal_sessions (token_sha256, principal_id, auth_method, created_at, expires_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (tok_hash, principal_id, auth_method, now, now + ttl_s),
            ))
            self._execute_batch(stmts)
            return raw_token

        return self._run_cas(_op, check_clock=False)

    def revoke_session(self, raw_token: str) -> None:
        tok_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

        def _op(meta: Dict[str, Any], now: int) -> None:
            stmts = self._cas_prefix(int(meta["version"]), now, advance_hwm=False)
            stmts.append(("UPDATE portal_sessions SET revoked_at = ? WHERE token_sha256 = ?", (now, tok_hash)))
            self._execute_batch(stmts)

        self._run_cas(_op, check_clock=False)

    def consume_stepup_session(self, raw_token: str, principal_id: str) -> bool:
        """Atomically verify & consume a single-use step-up UV token in ONE CAS transaction (N4)."""
        if not raw_token:
            return False
        tok_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

        def _op(meta: Dict[str, Any], now: int) -> bool:
            rows = self._query("SELECT * FROM portal_sessions WHERE token_sha256 = ?", (tok_hash,))
            if not rows:
                return False
            row = rows[0]
            if (
                row.get("auth_method") != "stepup"
                or row.get("principal_id") != principal_id
                or int(row["revoked_at"]) != 0
                or now > int(row["expires_at"])
            ):
                return False
            stmts = self._cas_prefix(int(meta["version"]), now, advance_hwm=False)
            stmts.append(("UPDATE portal_sessions SET revoked_at = ? WHERE token_sha256 = ? AND revoked_at = 0", (now, tok_hash)))
            self._execute_batch(stmts)
            return True

        return bool(self._run_cas(_op, check_clock=False))

    def prune_expired_ephemeral(self, retention_s: int = 3600) -> int:
        """Prune expired auth_challenges, oidc_states, and portal_sessions to bound Raft table growth (N2)."""
        cutoff = self._now() - int(retention_s)
        c1 = self._query("SELECT COUNT(*) AS c FROM auth_challenges WHERE expires_at < ?", (cutoff,))[0]["c"]
        c2 = self._query("SELECT COUNT(*) AS c FROM oidc_states WHERE expires_at < ?", (cutoff,))[0]["c"]
        c3 = self._query("SELECT COUNT(*) AS c FROM portal_sessions WHERE expires_at < ?", (cutoff,))[0]["c"]
        total = int(c1) + int(c2) + int(c3)
        if total == 0:
            return 0

        def _op(meta: Dict[str, Any], now: int) -> int:
            stmts = self._cas_prefix(int(meta["version"]), now, advance_hwm=False)
            stmts.append(("DELETE FROM auth_challenges WHERE expires_at < ?", (cutoff,)))
            stmts.append(("DELETE FROM oidc_states WHERE expires_at < ?", (cutoff,)))
            stmts.append(("DELETE FROM portal_sessions WHERE expires_at < ?", (cutoff,)))
            self._execute_batch(stmts)
            return total

        return int(self._run_cas(_op, check_clock=False))

    def verify_session(self, raw_token: str) -> Optional[Dict[str, Any]]:
        tok_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        rows = self._query("SELECT * FROM portal_sessions WHERE token_sha256 = ?", (tok_hash,))
        if not rows:
            return None
        row = rows[0]
        if int(row["revoked_at"]) != 0 or self._now() > int(row["expires_at"]):
            return None
        return dict(row)

    def list_events(self, stream_id: Optional[str] = None) -> List[Dict[str, Any]]:
        sid = stream_id or self.policy.enclave_id
        return self._query("SELECT * FROM approval_events WHERE stream_id = ? ORDER BY seq ASC", (sid,))


class SQLiteApprovalStore(BaseApprovalStore):
    """Local SQLite WAL implementation (used for unit tests, single-node dev, and offline fixtures)."""

    def __init__(self, db_path: Path, policy: EnclavePolicy, **kwargs: Any) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        super().__init__(policy, **kwargs)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            for stmt in SCHEMA_STATEMENTS:
                conn.execute(stmt)
            # Idempotent forward migrations BEFORE seeding ledger_meta (supports pre-M414 legacy DBs cleanly!)
            lm_cols = {r[1] for r in conn.execute("PRAGMA table_info(ledger_meta)").fetchall()}
            if "bootstrap_completed" not in lm_cols:
                conn.execute("ALTER TABLE ledger_meta ADD COLUMN bootstrap_completed INTEGER NOT NULL DEFAULT 0")
            ac_cols = {r[1] for r in conn.execute("PRAGMA table_info(auth_challenges)").fetchall()}
            if "nonce_hex" not in ac_cols:
                conn.execute("ALTER TABLE auth_challenges ADD COLUMN nonce_hex TEXT NOT NULL DEFAULT ''")
            s2_cols = {r[1] for r in conn.execute("PRAGMA table_info(stage2_decisions)").fetchall()}
            if s2_cols and "delivery_state" not in s2_cols:
                conn.execute("ALTER TABLE stage2_decisions ADD COLUMN delivery_state TEXT NOT NULL DEFAULT 'QUEUED_LOCAL'")
            # Always backfill any already-applied rows that still carry default QUEUED_LOCAL (Astra-M1)
            conn.execute("UPDATE stage2_decisions SET delivery_state = 'LEGACY_TERMINAL' WHERE applied_at > 0 AND delivery_state = 'QUEUED_LOCAL'")
            conn.execute(LEDGER_META_SEED_SQL)
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _query(self, sql: str, params: Sequence[Any] = ()) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            cur = conn.execute(sql, tuple(params))
            return [dict(r) for r in cur.fetchall()]
        finally:
            conn.close()

    def _execute_batch(self, statements: List[Tuple[str, Sequence[Any]]]) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            for sql, params in statements:
                conn.execute(sql, tuple(params))
            conn.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            conn.execute("ROLLBACK")
            msg = str(exc)
            if "CHECK constraint failed" in msg or "ledger_cas_guard" in msg:
                raise CASConflictError(msg) from exc
            raise ApprovalStoreError(f"INTEGRITY_ERROR:{msg}") from exc
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()
