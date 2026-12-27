"""Q4 Durable Broker Claim Consumer & Crash Reconciliation (Enclave VIP Client).

Implements the ratified Full-HA Q4 broker contract:
  1. Persist a unique local `claim_id` (`clm_<32 hex>`) in a durable SQLite WAL journal
     (`PRAGMA synchronous=FULL`) BEFORE calling `POST /api/v1/claim`.
  2. Persist `CLAIMED_EXECUTING` locally BEFORE invoking any external side-effect executor.
  3. Persist `EXECUTED_PENDING_REPORT` locally BEFORE calling `POST /api/v1/complete`.
  4. On restart / crash reconciliation (`reconcile_in_flight()`), NEVER blindly re-execute:
     - `CLAIMED_EXECUTING` -> reconcile directly to `OUTCOME_UNKNOWN`.
     - `INTENT_RECORDED` -> query `GET /api/v1/plans/<plan_id>`:
         * if server shows `EXECUTING` with our `claim_id` -> report `OUTCOME_UNKNOWN`
         * if server is already terminal -> mark `COMPLETED` locally
         * if server never transitioned to `EXECUTING` -> mark `ABORTED_BEFORE_EXEC`
     - `EXECUTED_PENDING_REPORT` -> replay `POST /api/v1/complete` with persisted outcome.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from functools import wraps
import http.client
import json
import secrets
import socket
import sqlite3
import ssl
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

MAX_RESPONSE_BYTES = 4 * 1024 * 1024  # 4 MiB safety cap
VALID_OUTCOMES = frozenset({"EXECUTED", "FAILED", "OUTCOME_UNKNOWN"})
SERVER_TERMINAL_STATES = frozenset({"EXECUTED", "FAILED", "OUTCOME_UNKNOWN", "DENIED", "CANCELLED", "REVOKED", "EXPIRED"})


class BrokerClaimError(RuntimeError):
    """Raised when a broker claim or reconciliation call fails closed."""


class _PinnedSNIHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials an IP VIP while verifying TLS against the portal FQDN."""

    def __init__(self, host: str, port: int, *, context: ssl.SSLContext, timeout: float, tls_server_hostname: str) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._tls_server_hostname = tls_server_hostname

    def connect(self) -> None:
        raw = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self._tls_server_hostname)


class EnclaveVIPClient:
    """Direct-TLS HTTPS client for an enclave's Keepalived approval VIP."""

    def __init__(
        self,
        vip_url: str,
        *,
        bearer_token: str = "",
        bearer_token_file: Optional[Path] = None,
        tls_server_hostname: Optional[str] = None,
        ca_file: Optional[Path] = None,
        timeout: float = 10.0,
    ) -> None:
        parsed = urlparse(vip_url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise BrokerClaimError(f"INVALID_VIP_URL:{vip_url}")
        self.vip_url = vip_url.rstrip("/")
        self.host = parsed.hostname
        self.port = int(parsed.port or 443)
        self.tls_server_hostname = (tls_server_hostname or self.host).strip()
        self.timeout = float(timeout)
        if bearer_token:
            self._token = bearer_token.strip()
        elif bearer_token_file is not None:
            self._token = Path(bearer_token_file).read_text(encoding="utf-8").strip()
        else:
            self._token = ""
        if not self._token:
            raise BrokerClaimError("BROKER_TOKEN_EMPTY")
        ctx = ssl.create_default_context(
            purpose=ssl.Purpose.SERVER_AUTH,
            cafile=str(ca_file) if ca_file is not None else None,
        )
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        self._ctx = ctx

    def request(self, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Tuple[int, Dict[str, Any]]:
        payload = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else None
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/json",
            "Host": self.tls_server_hostname,
        }
        if payload is not None:
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(payload))
        conn = _PinnedSNIHTTPSConnection(
            self.host,
            self.port,
            context=self._ctx,
            timeout=self.timeout,
            tls_server_hostname=self.tls_server_hostname,
        )
        try:
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise BrokerClaimError("VIP_RESPONSE_TOO_LARGE")
            status = int(resp.status)
            try:
                data = json.loads(raw.decode("utf-8")) if raw else {}
            except Exception as exc:
                raise BrokerClaimError(f"VIP_INVALID_JSON:{status}") from exc
            if not isinstance(data, dict):
                raise BrokerClaimError(f"VIP_NON_OBJECT_JSON:{status}")
            return status, data
        except BrokerClaimError:
            raise
        except Exception as exc:
            raise BrokerClaimError(f"VIP_REQUEST_FAILED:{type(exc).__name__}:{exc}") from exc
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def healthz(self) -> Dict[str, Any]:
        status, data = self.request("GET", "/healthz")
        if status != 200 or not data.get("ok"):
            raise BrokerClaimError(f"VIP_UNHEALTHY:{status}:{data.get('error_code', '')}")
        return data

    def stage_plan(
        self,
        *,
        action: str,
        params: Dict[str, Any],
        registry_digest: str = "",
        slot_id: str = "",
        public_hostname: str = "",
        plan_generation: int = 1,
        exposure_expires_at: int = 0,
    ) -> Dict[str, Any]:
        status, data = self.request(
            "POST",
            "/api/v1/stage",
            {
                "action": action,
                "params": params,
                "registry_digest": registry_digest,
                "slot_id": slot_id,
                "public_hostname": public_hostname,
                "plan_generation": int(plan_generation),
                "exposure_expires_at": int(exposure_expires_at),
            },
        )
        if status != 200 or not data.get("ok"):
            raise BrokerClaimError(f"STAGE_FAILED:{status}:{data.get('error_code', '')}")
        return dict(data["plan"])

    def get_plan(self, plan_id: str) -> Optional[Dict[str, Any]]:
        status, data = self.request("GET", f"/api/v1/plans/{plan_id}")
        if status == 404:
            return None
        if status != 200 or not data.get("ok"):
            raise BrokerClaimError(f"GET_PLAN_FAILED:{status}:{data.get('error_code', '')}")
        return dict(data["plan"])

    def list_plans(self) -> List[Dict[str, Any]]:
        status, data = self.request("GET", "/api/plans")
        if status != 200 or not data.get("ok"):
            raise BrokerClaimError(f"LIST_PLANS_FAILED:{status}:{data.get('error_code', '')}")
        return list(data.get("plans") or [])

    def claim_plan(self, *, plan_id: str, claim_id: str) -> Dict[str, Any]:
        status, data = self.request("POST", "/api/v1/claim", {"plan_id": plan_id, "claim_id": claim_id})
        if status != 200 or not data.get("ok"):
            raise BrokerClaimError(f"CLAIM_FAILED:{status}:{data.get('error_code', '')}")
        return dict(data["plan"])

    def complete_plan(self, *, plan_id: str, claim_id: str, outcome: str, reason: str = "") -> Dict[str, Any]:
        if outcome not in VALID_OUTCOMES:
            raise BrokerClaimError(f"INVALID_OUTCOME:{outcome}")
        status, data = self.request(
            "POST",
            "/api/v1/complete",
            {"plan_id": plan_id, "claim_id": claim_id, "outcome": outcome, "reason": reason[:64]},
        )
        if status != 200 or not data.get("ok"):
            raise BrokerClaimError(f"COMPLETE_FAILED:{status}:{data.get('error_code', '')}")
        return dict(data["plan"])


def _serialize_journal(operation):
    """A second worker or startup recovery must never treat a live claim as a crash."""
    @wraps(operation)
    def run(self, *args, **kwargs):
        # A separate SQLite writer lock spans network I/O without holding a transaction on
        # the journal itself. Process death releases the lock before recovery can begin.
        gate = sqlite3.connect(str(self.db_path) + ".guard", timeout=5.0)
        try:
            try:
                gate.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError:
                raise BrokerClaimError("CLAIM_JOURNAL_BUSY") from None
            return operation(self, *args, **kwargs)
        finally:
            gate.close()
    return run


class BrokerClaimJournal:
    """Crash-safe durable claim journal enforcing Q4 never-re-execute semantics."""

    def __init__(self, db_path: Path, *, now_fn: Optional[Callable[[], int]] = None) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._now = now_fn or (lambda: int(time.time()))
        self._init_schema()

    @contextmanager
    def _connect(self):
        con = sqlite3.connect(str(self.db_path), timeout=10.0)
        try:
            con.row_factory = sqlite3.Row
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA synchronous=FULL")
            con.execute("PRAGMA busy_timeout=5000")
            with con:
                yield con
        finally:
            con.close()

    def _init_schema(self) -> None:
        with self._connect() as con:
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS broker_claims (
                    plan_id TEXT PRIMARY KEY,
                    claim_id TEXT NOT NULL UNIQUE,
                    action TEXT NOT NULL DEFAULT '',
                    params_json TEXT NOT NULL DEFAULT '{}',
                    state TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    claimed_at INTEGER NOT NULL DEFAULT 0,
                    executed_at INTEGER NOT NULL DEFAULT 0,
                    reported_at INTEGER NOT NULL DEFAULT 0,
                    outcome TEXT NOT NULL DEFAULT '',
                    reason TEXT NOT NULL DEFAULT '',
                    result_json TEXT NOT NULL DEFAULT '{}'
                )
                """
            )
            con.execute("CREATE INDEX IF NOT EXISTS idx_broker_claims_state ON broker_claims(state)")

    def get_record(self, plan_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as con:
            row = con.execute("SELECT * FROM broker_claims WHERE plan_id = ?", (plan_id,)).fetchone()
            return dict(row) if row is not None else None

    def list_records(self, *, states: Optional[Tuple[str, ...]] = None) -> List[Dict[str, Any]]:
        with self._connect() as con:
            if states:
                ph = ",".join("?" for _ in states)
                rows = con.execute(
                    f"SELECT * FROM broker_claims WHERE state IN ({ph}) ORDER BY created_at ASC",
                    states,
                ).fetchall()
            else:
                rows = con.execute("SELECT * FROM broker_claims ORDER BY created_at DESC LIMIT 200").fetchall()
            return [dict(r) for r in rows]

    def record_intent(self, *, plan_id: str, action: str = "", params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Durably persist a fresh `claim_id` BEFORE calling `/api/v1/claim`."""
        now = self._now()
        claim_id = f"clm_{secrets.token_hex(16)}"
        pjson = json.dumps(params or {}, sort_keys=True, separators=(",", ":"))
        with self._connect() as con:
            existing = con.execute("SELECT * FROM broker_claims WHERE plan_id = ?", (plan_id,)).fetchone()
            if existing is not None:
                if existing["state"] == "ABORTED_BEFORE_EXEC":
                    raise BrokerClaimError(f"ABORTED_BEFORE_EXEC:VERIFY_AND_RETIRE_ORIGINAL_THEN_REPROPOSE:{plan_id}")
                raise BrokerClaimError(f"PLAN_ALREADY_IN_LOCAL_JOURNAL:{plan_id}:{existing['state']}")
            con.execute(
                """
                INSERT INTO broker_claims (plan_id, claim_id, action, params_json, state, created_at)
                VALUES (?, ?, ?, ?, 'INTENT_RECORDED', ?)
                """,
                (plan_id, claim_id, str(action), pjson, now),
            )
        return self.get_record(plan_id) or {}

    def mark_claimed_executing(self, *, plan_id: str, claim_id: str, action: str, params_json: str) -> None:
        now = self._now()
        with self._connect() as con:
            cur = con.execute(
                """
                UPDATE broker_claims
                SET state = 'CLAIMED_EXECUTING', action = ?, params_json = ?, claimed_at = ?
                WHERE plan_id = ? AND claim_id = ? AND state = 'INTENT_RECORDED'
                """,
                (str(action), str(params_json), now, plan_id, claim_id),
            )
            if cur.rowcount != 1:
                raise BrokerClaimError(f"JOURNAL_STATE_TRANSITION_FAILED:INTENT_TO_EXECUTING:{plan_id}")

    def mark_executed_pending_report(
        self,
        *,
        plan_id: str,
        claim_id: str,
        outcome: str,
        reason: str,
        result: Optional[Dict[str, Any]] = None,
    ) -> None:
        if outcome not in VALID_OUTCOMES:
            raise BrokerClaimError(f"INVALID_OUTCOME:{outcome}")
        now = self._now()
        rjson = json.dumps(result or {}, sort_keys=True, separators=(",", ":"))
        with self._connect() as con:
            cur = con.execute(
                """
                UPDATE broker_claims
                SET state = 'EXECUTED_PENDING_REPORT', executed_at = ?, outcome = ?, reason = ?, result_json = ?
                WHERE plan_id = ? AND claim_id = ? AND state = 'CLAIMED_EXECUTING'
                """,
                (now, outcome, reason[:64], rjson, plan_id, claim_id),
            )
            if cur.rowcount != 1:
                raise BrokerClaimError(f"JOURNAL_STATE_TRANSITION_FAILED:EXECUTING_TO_PENDING_REPORT:{plan_id}")

    def mark_completed(self, *, plan_id: str, claim_id: str, outcome: str, reason: str = "") -> None:
        now = self._now()
        with self._connect() as con:
            con.execute(
                """
                UPDATE broker_claims
                SET state = 'COMPLETED', reported_at = ?, outcome = ?, reason = ?
                WHERE plan_id = ? AND claim_id = ?
                """,
                (now, outcome, reason[:64], plan_id, claim_id),
            )

    def mark_aborted_before_exec(self, *, plan_id: str, claim_id: str, reason: str) -> None:
        now = self._now()
        with self._connect() as con:
            con.execute(
                """
                UPDATE broker_claims
                SET state = 'ABORTED_BEFORE_EXEC', reported_at = ?, reason = ?
                WHERE plan_id = ? AND claim_id = ? AND state = 'INTENT_RECORDED'
                """,
                (now, reason[:64], plan_id, claim_id),
            )

    def _report_or_accept_terminal(
        self,
        client: EnclaveVIPClient,
        *,
        plan_id: str,
        claim_id: str,
        outcome: str,
        reason: str,
    ) -> str:
        """Report outcome to enclave VIP; if server is already terminal, accept idempotently."""
        try:
            client.complete_plan(plan_id=plan_id, claim_id=claim_id, outcome=outcome, reason=reason)
            self.mark_completed(plan_id=plan_id, claim_id=claim_id, outcome=outcome, reason=reason)
            return outcome
        except BrokerClaimError as exc:
            # Check if server already reached terminal state (e.g. previous report succeeded before crash)
            plan = client.get_plan(plan_id)
            if plan is not None and str(plan.get("state", "")) in SERVER_TERMINAL_STATES:
                srv_state = str(plan["state"])
                self.mark_completed(
                    plan_id=plan_id,
                    claim_id=claim_id,
                    outcome=srv_state,
                    reason=str(plan.get("terminal_reason") or reason),
                )
                return srv_state
            raise exc

    @_serialize_journal
    def reconcile_in_flight(self, client: EnclaveVIPClient) -> Dict[str, Any]:
        return self._reconcile_in_flight(client)

    def _reconcile_in_flight(self, client: EnclaveVIPClient) -> Dict[str, Any]:
        """Reconcile any crashed in-flight claims cleanly; NEVER blindly re-execute side effects."""
        in_flight = self.list_records(states=("INTENT_RECORDED", "CLAIMED_EXECUTING", "EXECUTED_PENDING_REPORT"))
        summary: Dict[str, Any] = {
            "checked": len(in_flight),
            "reconciled_unknown": [],
            "replayed_reports": [],
            "aborted_before_exec": [],
            "errors": [],
        }
        for rec in in_flight:
            pid = str(rec["plan_id"])
            cid = str(rec["claim_id"])
            st = str(rec["state"])
            try:
                if st == "CLAIMED_EXECUTING":
                    # Crashed mid-execution: side-effect state is ambiguous -> ALWAYS OUTCOME_UNKNOWN!
                    reason = "broker_crash_during_execution_reconciled"
                    self._report_or_accept_terminal(
                        client,
                        plan_id=pid,
                        claim_id=cid,
                        outcome="OUTCOME_UNKNOWN",
                        reason=reason,
                    )
                    summary["reconciled_unknown"].append(pid)
                elif st == "EXECUTED_PENDING_REPORT":
                    # Execution finished locally before crash -> replay persisted outcome cleanly.
                    out = str(rec.get("outcome") or "OUTCOME_UNKNOWN")
                    if out not in VALID_OUTCOMES:
                        out = "OUTCOME_UNKNOWN"
                    rsn = str(rec.get("reason") or "replayed_after_crash")
                    self._report_or_accept_terminal(
                        client,
                        plan_id=pid,
                        claim_id=cid,
                        outcome=out,
                        reason=rsn,
                    )
                    summary["replayed_reports"].append(pid)
                elif st == "INTENT_RECORDED":
                    # Crashed before confirming /api/v1/claim locally: inspect server truth first.
                    srv = client.get_plan(pid)
                    if srv is None:
                        raise BrokerClaimError("PLAN_MISSING_REQUIRES_READBACK")
                    srv_state = str(srv.get("state", ""))
                    if srv_state == "EXECUTING" and str(srv.get("claim_id", "")) == cid:
                        reason = "broker_crash_after_claim_before_local_commit"
                        self._report_or_accept_terminal(
                            client,
                            plan_id=pid,
                            claim_id=cid,
                            outcome="OUTCOME_UNKNOWN",
                            reason=reason,
                        )
                        summary["reconciled_unknown"].append(pid)
                    elif srv_state in SERVER_TERMINAL_STATES:
                        self.mark_completed(
                            plan_id=pid,
                            claim_id=cid,
                            outcome=srv_state,
                            reason=str(srv.get("terminal_reason") or "server_already_terminal"),
                        )
                        summary["replayed_reports"].append(pid)
                    elif srv_state not in {"APPROVED_READY", "PENDING_PRIMARY", "PENDING_SECONDARY"}:
                        raise BrokerClaimError("CLAIM_STATE_REQUIRES_READBACK")
                    else:
                        # Server is still APPROVED_READY / PENDING / etc.; execution NEVER started!
                        self.mark_aborted_before_exec(
                            plan_id=pid,
                            claim_id=cid,
                            reason=f"aborted_before_claim:{srv_state}",
                        )
                        summary["aborted_before_exec"].append(pid)
            except Exception as exc:
                summary["errors"].append({"plan_id": pid, "state": st, "error": str(exc)[:160]})
        return summary

    @_serialize_journal
    def claim_and_execute(
        self,
        client: EnclaveVIPClient,
        *,
        plan_id: str,
        executor: Callable[[Dict[str, Any], str], Tuple[str, str, Dict[str, Any]]],
    ) -> Dict[str, Any]:
        """Run full Q4 durable claim -> execute -> report lifecycle for one approved plan.

        First reconciles any previously crashed claims. Persists `claim_id` before `/api/v1/claim`,
        persists `CLAIMED_EXECUTING` before calling `executor(claimed_plan, claim_id)`, persists
        `EXECUTED_PENDING_REPORT` before `/api/v1/complete`, and reports the terminal outcome.
        """
        reconcile = self._reconcile_in_flight(client)
        if reconcile["errors"]:
            raise BrokerClaimError(f"RECONCILE_ERRORS_PRESENT:{reconcile['errors'][0]['error']}")

        rec = self.record_intent(plan_id=plan_id)
        claim_id = str(rec["claim_id"])

        try:
            claimed = client.claim_plan(plan_id=plan_id, claim_id=claim_id)
        except Exception as exc:
            # Verify whether claim actually landed on server before aborting local intent
            srv = client.get_plan(plan_id)
            if srv is not None and srv.get("state") == "EXECUTING" and srv.get("claim_id") == claim_id:
                self._report_or_accept_terminal(
                    client,
                    plan_id=plan_id,
                    claim_id=claim_id,
                    outcome="OUTCOME_UNKNOWN",
                    reason="claim_commit_ambiguous_network_error",
                )
            elif srv and srv.get("state") == "APPROVED_READY":
                self.mark_aborted_before_exec(
                    plan_id=plan_id, claim_id=claim_id,
                    reason=f"claim_rejected:{type(exc).__name__}"[:64],
                )
                raise BrokerClaimError(
                    f"ABORTED_BEFORE_EXEC:VERIFY_AND_RETIRE_ORIGINAL_THEN_REPROPOSE:{plan_id}"
                ) from exc
            # Other states require reconciliation. Never issue a second claim.
            raise

        if str(claimed.get("state", "")) != "EXECUTING" or str(claimed.get("claim_id", "")) != claim_id:
            raise BrokerClaimError("CLAIM_RESPONSE_INVARIANT_MISMATCH")

        self.mark_claimed_executing(
            plan_id=plan_id,
            claim_id=claim_id,
            action=str(claimed.get("action", "")),
            params_json=str(claimed.get("params_json", "{}")),
        )

        # Execute the real side effect exactly once
        try:
            outcome, reason, result = executor(claimed, claim_id)
            if outcome not in VALID_OUTCOMES:
                reason = f"invalid_executor_outcome:{outcome}"[:64]
                outcome = "OUTCOME_UNKNOWN"
        except Exception as exc:
            outcome = "OUTCOME_UNKNOWN"
            reason = f"executor_exception:{type(exc).__name__}"[:64]
            result = {"error": type(exc).__name__[:64]}

        self.mark_executed_pending_report(
            plan_id=plan_id,
            claim_id=claim_id,
            outcome=outcome,
            reason=reason,
            result=result,
        )

        final_state = self._report_or_accept_terminal(
            client,
            plan_id=plan_id,
            claim_id=claim_id,
            outcome=outcome,
            reason=reason,
        )
        return {
            "ok": final_state == outcome == "EXECUTED",
            "reported": final_state == outcome,
            "execution_outcome": outcome,
            "requires_readback": outcome == "OUTCOME_UNKNOWN" or final_state != outcome,
            "plan_id": plan_id,
            "claim_id": claim_id,
            "outcome": final_state,
            "reason": reason,
            "result": result,
            "reconciled": reconcile,
        }


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Q4 Durable Broker Claim Consumer CLI")
    p.add_argument("--vip-url", required=True, help="Enclave VIP HTTPS URL (e.g. https://198.51.100.40:443)")
    p.add_argument("--tls-server-hostname", required=True, help="Portal FQDN for TLS SNI/hostname verification")
    p.add_argument("--token-file", type=Path, required=True, help="0400 broker Bearer token file")
    p.add_argument("--journal-db", type=Path, required=True, help="Local durable SQLite WAL claim journal path")
    p.add_argument("--ca-file", type=Path, default=None, help="Optional custom CA bundle (default: system CA)")
    p.add_argument("cmd", choices=["health", "reconcile", "status"], help="Operation to run")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    client = EnclaveVIPClient(
        args.vip_url,
        bearer_token_file=args.token_file,
        tls_server_hostname=args.tls_server_hostname,
        ca_file=args.ca_file,
    )
    journal = BrokerClaimJournal(args.journal_db)
    if args.cmd == "health":
        hz = client.healthz()
        in_flight = journal.list_records(states=("INTENT_RECORDED", "CLAIMED_EXECUTING", "EXECUTED_PENDING_REPORT"))
        print(json.dumps({"ok": True, "vip": hz, "in_flight_claims": len(in_flight)}, sort_keys=True))
        return 0
    if args.cmd == "reconcile":
        res = journal.reconcile_in_flight(client)
        print(json.dumps({"ok": len(res["errors"]) == 0, "reconcile": res}, sort_keys=True))
        return 0 if not res["errors"] else 1
    if args.cmd == "status":
        print(json.dumps({"ok": True, "records": journal.list_records()}, sort_keys=True))
        return 0
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokerClaimError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        sys.exit(1)
