"""Direct-TLS Multi-Node Enclave Approval Portal & Estate Tracker HTTP Service (R1-C1/C3 + Q3).

Implements every ratified D1-D7, H1-H5 & Milestone 414 Audit requirement:
  - Worker-thread TLSv1.3 (`BoundedTLSThreadingHTTPServer`) preventing single-client accept DoS.
  - Strict broker vs. human privilege separation:
      * Broker Bearer token ONLY accesses `/api/v1/stage`, `/api/v1/claim`, `/api/v1/complete`,
        `/api/v1/cancel` (always attributed to `broker:<enclave_id>`), and read-only `GET /api/plans`.
      * Broker token NEVER accesses WebAuthn ceremonies, passkey management, human deny, or
        Primary Estate Tracker Stage-2 routes. `verified_ok` is completely absent from HTTP!
  - Full zero-CLI FIDO2 WebAuthn frontend (`py_webauthn` ES256/EdDSA/RS256, `UV=required`,
    W3C L3 zero-counter synced passkeys):
      * Dual sign-in: OIDC PKCE `S256` (Pocket ID, Keycloak, Authentik, etc.) + offline LAN passkey-only login.
      * GUI passkey enrollment with anti-rogue-passkey gate:
          - Initial enclave admin bootstrap works ONLY when 0 active credentials exist AND the
            user is an estate admin (`secondary_principals` or Primary enclave `owner_principals`).
          - Any subsequent first passkey for a new user lands in `PENDING_ACTIVATION` until
            activated by an estate admin with a fresh FIDO2 passkey UV step-up tap.
          - Adding a 2nd+ passkey for a user with an active passkey requires existing-passkey UV.
      * Real FIDO2 passkey approval for local plans + Primary Estate Tracker Stage-2 approvals
        emitting signed `approval_receipt/v1` + raw WebAuthn assertion to all configured hubs.
  - Strict CSP (no `'unsafe-inline'`), `Origin` & `Sec-Fetch-Site` CSRF validation, and
    `busy_timeout` resilient read-only `tracker.db` queries.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import hmac
import html
import json
import re
import secrets
import sqlite3
import ssl
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qs, urlparse

from .change_sessions import SessionReview
from .events import sign_approval_denial, sign_approval_receipt
from .hub_sync import HubClient
from .oidc_client import OIDCConfig, build_authorize_url, exchange_code_and_get_principal, generate_pkce_pair
from .policy import EnclavePolicy, canonical_json
from .rqlite_store import RqliteApprovalStore
from .storage import (
    ApprovalStoreError,
    BaseApprovalStore,
    ClockSkewError,
    EpochFencedError,
    OutboxFullError,
    QuorumUnavailableError,
    derive_stage2_challenge,
)
from .tls_server import BoundedTLSThreadingHTTPServer
from .webauthn_verify import (
    extract_challenge_from_credential,
    make_authentication_options,
    make_registration_options,
    verify_authentication,
    verify_registration,
)

MAX_BODY_BYTES = 65536
PLAN_ID_RE = re.compile(r"^pln_[a-f0-9]{16}$")
STATIC_DIR = Path(__file__).resolve().parent / "static"
SESSION_COOKIE = "__Host-approve-session"
OIDC_STATE_COOKIE = "__Host-oidc-state"


def _extract_cookie(cookie_header: str, name: str) -> Optional[str]:
    for part in cookie_header.split(";"):
        part = part.strip()
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        if k.strip() == name:
            return v.strip()
    return None


def _render_portal_html(policy: EnclavePolicy) -> str:
    return (STATIC_DIR / "portal.html").read_text(encoding="utf-8").format(
        display_name=html.escape(policy.display_name),
        hostname=html.escape(policy.portal_fqdn),
    )


class PortalApp:
    """HTTP handler factory for an enclave approval peer."""

    def __init__(
        self,
        policy: EnclavePolicy,
        store: BaseApprovalStore,
        *,
        peer_kid: str,
        broker_token: str,
        receipt_key_pem: Optional[bytes] = None,
        receipt_kid: Optional[str] = None,
        oidc_config: Optional[OIDCConfig] = None,
        hub_client: Optional[HubClient] = None,
        hub_clients: Optional[Sequence[HubClient]] = None,
        tracker_db_path: Optional[Path] = None,
        expected_enclaves: Sequence[str] = (),
        allowed_origins: Optional[Tuple[str, ...]] = None,
        secure_cookies: bool = True,
        allow_admin_bootstrap: bool = False,
        bootstrap_token_file: Optional[Path] = None,
        prelogin_rate_limit_per_min: int = 20,
        tls_cert_path: Optional[Path] = None,
        certs_dir: Optional[Path] = None,
        session_review: Optional[SessionReview] = None,
    ) -> None:
        self.policy = policy
        self.session_review = session_review
        self.store = store
        self.peer_kid = peer_kid
        self.broker_token = broker_token
        self.receipt_key_pem = receipt_key_pem
        self.receipt_kid = receipt_kid or peer_kid
        self.oidc_config = oidc_config
        self.hub_clients: List[HubClient] = (
            list(hub_clients) if hub_clients else ([hub_client] if hub_client else [])
        )
        self.hub_client: Optional[HubClient] = self.hub_clients[0] if self.hub_clients else None
        self.tracker_db_path = tracker_db_path
        self.expected_enclaves = tuple(expected_enclaves)
        self.allowed_origins = allowed_origins or (f"https://{policy.portal_fqdn}",)
        self.secure_cookies = secure_cookies
        self.allow_admin_bootstrap = allow_admin_bootstrap
        self.bootstrap_token_file = Path(bootstrap_token_file) if bootstrap_token_file else None
        self._prelogin_limit = max(2, int(prelogin_rate_limit_per_min))
        self.tls_cert_path = Path(tls_cert_path) if tls_cert_path else None
        self.certs_dir = Path(certs_dir) if certs_dir else None
        self._rate_lock = __import__("threading").Lock()
        self._rate_buckets: Dict[str, List[float]] = {}
        self._hub_health_cache: Tuple[float, Dict[str, Any]] = (0.0, {})

    @property
    def known_principals(self) -> Tuple[str, ...]:
        seen: List[str] = []
        for p in (*self.policy.owner_principals, *self.policy.secondary_principals):
            if p not in seen:
                seen.append(p)
        return tuple(seen)

    @property
    def admin_principals(self) -> Tuple[str, ...]:
        """Estate admins authorized to activate pending passkeys and approve Stage 2."""
        return self.policy.secondary_principals or self.policy.owner_principals

    def _is_known_principal(self, principal_id: str) -> bool:
        return principal_id in self.policy.owner_principals or principal_id in self.policy.secondary_principals

    def _principal_role(self, principal_id: str) -> str:
        if principal_id in self.policy.owner_principals:
            return "owner"
        if principal_id in self.policy.secondary_principals:
            return "secondary"
        raise ApprovalStoreError("UNKNOWN_PRINCIPAL")

    def _check_broker_auth(self, auth_header: str) -> bool:
        if not self.broker_token or not auth_header.startswith("Bearer "):
            return False
        return hmac.compare_digest(auth_header[7:].strip(), self.broker_token)

    def _cookie_attrs(self, *, same_site: str = "Strict", max_age: int = 900) -> str:
        parts = [f"Path=/", "HttpOnly", f"SameSite={same_site}", f"Max-Age={max_age}"]
        if self.secure_cookies:
            parts.append("Secure")
        return "; ".join(parts)

    def _session_cookie_header(self, raw_token: str, max_age: int = 900) -> str:
        return f"{SESSION_COOKIE}={raw_token}; {self._cookie_attrs(same_site='Strict', max_age=max_age)}"

    def _oidc_state_cookie_header(self, state_id: str, max_age: int = 300) -> str:
        return f"{OIDC_STATE_COOKIE}={state_id}; {self._cookie_attrs(same_site='Lax', max_age=max_age)}"

    def _check_prelogin_rate_limit(self, src_ip: str) -> bool:
        """Per-IP sliding window limiter on unauthenticated Raft-writing pre-login routes (N2)."""
        now = time.monotonic()
        cutoff = now - 60.0
        with self._rate_lock:
            hits = [t for t in self._rate_buckets.get(src_ip, []) if t > cutoff]
            if len(hits) >= self._prelogin_limit:
                self._rate_buckets[src_ip] = hits
                return False
            hits.append(now)
            self._rate_buckets[src_ip] = hits
            return True

    def _bootstrap_token_ready(self) -> bool:
        if self.store.is_bootstrap_completed():
            return False
        if self.bootstrap_token_file and self.bootstrap_token_file.is_file():
            try:
                st = self.bootstrap_token_file.stat()
                # Short-lived bootstrap token file (max 30 min age)
                if (time.time() - st.st_mtime) <= 1800 and self.bootstrap_token_file.read_text(encoding="utf-8").strip():
                    return True
            except Exception:
                return False
        return False

    def _verify_and_burn_bootstrap_token(self, presented: str) -> bool:
        """Verify out-of-band single-use bootstrap code and immediately unlink the token file (B5)."""
        if self.store.is_bootstrap_completed():
            return False
        if not self.bootstrap_token_file or not self.bootstrap_token_file.is_file():
            return False
        try:
            st = self.bootstrap_token_file.stat()
            if (time.time() - st.st_mtime) > 1800:
                return False
            expected = self.bootstrap_token_file.read_text(encoding="utf-8").strip()
            if not expected or not presented or not hmac.compare_digest(presented.strip(), expected):
                return False
            try:
                self.bootstrap_token_file.unlink()
            except Exception:
                pass
            return True
        except Exception:
            return False

    def _verify_and_consume_stepup(self, stepup_token: str, principal_id: str) -> bool:
        """Atomically verify & revoke single-use step-up UV token in ONE CAS transaction (N4)."""
        return self.store.consume_stepup_session(stepup_token, principal_id)

    def _verify_stepup_peek(self, stepup_token: str, principal_id: str) -> bool:
        if not stepup_token:
            return False
        sess = self.store.verify_session(stepup_token)
        return bool(sess and sess.get("auth_method") == "stepup" and sess.get("principal_id") == principal_id)

    @staticmethod
    def _review_summary(row: Dict[str, Any]) -> Dict[str, Any]:
        keys = ("plan_id", "enclave_id", "action", "state", "plan_generation", "updated_at",
                "stage1_expires_at", "stage2_expires_at", "expires_at", "stage1_principal",
                "stages_required", "params_sha256", "policy_digest", "public_hostname", "slot_id",
                "delivery_status", "local_decision", "verified_against_chain")
        summary = {key: row[key] for key in keys if key in row}
        summary["version"] = hashlib.sha256(canonical_json(row)).hexdigest()
        try:
            args = json.loads(row.get("params_json") or "null")
        except (TypeError, ValueError):
            args = None
        summary["has_params"] = isinstance(args, dict)
        if isinstance(args, dict):
            summary["preview"] = {k: args[k] for k in ("operation", "vmid", "from", "to")
                                  if type(args.get(k)) in (str, int) and len(str(args[k])) <= 80}
        return summary

    def _portal_plans(self) -> List[Dict[str, Any]]:
        # One consistent read. Terminal history must never crowd out active work.
        rows = self.store._query(
            """SELECT * FROM plans
               WHERE state IN ('PENDING_PRIMARY','PENDING_SECONDARY','APPROVED_READY','EXECUTING')
                  OR plan_id IN (
                      SELECT plan_id FROM plans
                      WHERE state NOT IN ('PENDING_PRIMARY','PENDING_SECONDARY','APPROVED_READY','EXECUTING')
                      ORDER BY updated_at DESC, plan_id LIMIT 50
                  )
               ORDER BY updated_at DESC, plan_id"""
        )
        for row in rows:
            if row["policy_digest"] == self.policy.policy_digest:
                row["execution_mode"] = self.policy.actions.get(row["action"], {}).get("execute")
        return rows

    def _local_events(self) -> List[Dict[str, Any]]:
        rows = self.store._query(
            "SELECT payload_json, event_hash FROM approval_events ORDER BY occurred_at DESC, id DESC LIMIT 100"
        )
        return [dict(json.loads(row["payload_json"]), event_hash=row["event_hash"]) for row in rows]

    def _read_tracker(self, *, summary: bool = False, detail: Optional[Tuple[str, str]] = None) -> Dict[str, Any]:
        if not self.tracker_db_path or not self.tracker_db_path.is_file():
            return {"ok": True, "heartbeats": [], "events": [], "escalations": [], "observed_at": int(time.time())}
        now = int(time.time())
        last_exc: Optional[Exception] = None
        for attempt in range(4):
            con = None
            try:
                con = sqlite3.connect(f"file:{self.tracker_db_path}?mode=ro", uri=True, timeout=5.0)
                con.row_factory = sqlite3.Row
                con.execute("PRAGMA busy_timeout=5000")
                hbs = []
                for r in (() if detail else con.execute("SELECT * FROM enclave_heartbeats ORDER BY enclave_id ASC")):
                    d = dict(r)
                    age = max(0, now - int(d["last_seen_at"]))
                    d["age_s"] = age
                    d["status"] = "HEALTHY" if age <= 900 else f"UNKNOWN_SINCE:{d['last_seen_at']}"
                    hbs.append(d)
                evs = [] if summary or detail else [dict(r) for r in con.execute("SELECT * FROM verified_events ORDER BY occurred_at DESC, seq DESC LIMIT 100").fetchall()]
                # Astra-H2: Always return ALL PENDING_SECONDARY escalations first, then recent terminal history!
                if detail:
                    escs = [dict(r) for r in con.execute(
                        "SELECT * FROM tracked_escalations WHERE plan_id=? AND enclave_id=?", detail)]
                else:
                    escs = [dict(r) for r in con.execute(
                        """SELECT * FROM tracked_escalations WHERE state='PENDING_SECONDARY'
                           OR plan_id IN (SELECT plan_id FROM tracked_escalations
                             WHERE state!='PENDING_SECONDARY' ORDER BY updated_at DESC, plan_id LIMIT 50)
                           ORDER BY state='PENDING_SECONDARY' DESC, updated_at DESC, plan_id""")]
                # Astra-H1/M2: Look up delivery_status for EVERY displayed escalation (never capped at 200 history rows!)
                try:
                    disp_pids = [str(e.get("plan_id") or "") for e in escs if e.get("plan_id")]
                    local_decs = {
                        str(d["plan_id"]): {
                            "local_decision": str(d["decision"]),
                            "delivery_status": str(d.get("delivery_state") or ("LEGACY_TERMINAL" if int(d.get("applied_at", 0)) > 0 else "QUEUED_LOCAL")),
                        }
                        for d in self.store.get_stage2_decisions_for_plans(disp_pids)
                    }
                    for e in escs:
                        info = local_decs.get(str(e.get("plan_id")))
                        if info:
                            e["local_decision"] = info["local_decision"]
                            e["delivery_status"] = info["delivery_status"]
                except Exception:
                    # Unknown delivery state must not offer another decision.
                    for e in escs:
                        if e["state"] == "PENDING_SECONDARY":
                            e["delivery_status"] = "STATUS_UNAVAILABLE"
                if summary:
                    escs = [self._review_summary(e) for e in escs]
                return {"ok": True, "heartbeats": hbs, "events": evs, "escalations": escs, "observed_at": now}
            except sqlite3.OperationalError as exc:
                last_exc = exc
                time.sleep(0.05 * (attempt + 1))
            finally:
                if con is not None:
                    con.close()
        raise ApprovalStoreError(f"TRACKER_DB_BUSY:{last_exc}")

    def _get_verified_escalation(self, plan_id: str, enclave_id: str) -> Optional[Dict[str, Any]]:
        if not self.tracker_db_path or not self.tracker_db_path.is_file():
            return None
        con = sqlite3.connect(f"file:{self.tracker_db_path}?mode=ro", uri=True, timeout=5.0)
        con.row_factory = sqlite3.Row
        try:
            con.execute("PRAGMA busy_timeout=5000")
            row = con.execute(
                """SELECT * FROM tracked_escalations
                   WHERE plan_id = ? AND enclave_id = ? AND state = 'PENDING_SECONDARY' AND verified_against_chain = 1""",
                (plan_id, enclave_id),
            ).fetchone()
            return dict(row) if row else None
        finally:
            con.close()

    def _make_signed_receipt_bundle(
        self,
        *,
        enclave_id: str,
        plan_id: str,
        plan_generation: int,
        action: str,
        stage: str,
        principal_id: str,
        params_sha256: str,
        policy_digest: str,
        credential_id: str,
        challenge_b64: str,
        raw_assertion: Dict[str, Any],
        challenge_nonce: str = "",
    ) -> Tuple[str, str]:
        if not self.receipt_key_pem:
            raise ApprovalStoreError("RECEIPT_KEY_MISSING")
        receipt_payload = {
            "enclave_id": enclave_id,
            "plan_id": plan_id,
            "plan_generation": int(plan_generation),
            "action": action,
            "stage": stage,
            "principal_id": principal_id,
            "params_sha256": params_sha256,
            "policy_digest": policy_digest,
            "credential_id": credential_id,
            "challenge_b64": challenge_b64,
            "challenge_nonce": challenge_nonce,
            "verified_at": int(time.time()),
        }
        receipt_env = sign_approval_receipt(receipt_payload, self.receipt_key_pem, self.receipt_kid)
        bundle = {"receipt": receipt_env, "webauthn_assertion": raw_assertion}
        raw_json = canonical_json(bundle).decode("utf-8")
        ev_hash = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()
        return ev_hash, raw_json

    def _make_signed_denial_bundle(
        self,
        *,
        enclave_id: str,
        plan_id: str,
        plan_generation: int,
        action: str,
        principal_id: str,
        params_sha256: str,
        policy_digest: str,
        decision: str = "DENIED",
        reason: str = "stage2_denied",
    ) -> str:
        if not self.receipt_key_pem:
            raise ApprovalStoreError("RECEIPT_KEY_MISSING")
        denial_payload = {
            "enclave_id": enclave_id,
            "plan_id": plan_id,
            "plan_generation": int(plan_generation),
            "action": action,
            "params_sha256": params_sha256,
            "policy_digest": policy_digest,
            "principal_id": principal_id,
            "decision": decision,
            "reason": reason[:64],
            "decided_at": int(time.time()),
        }
        denial_env = sign_approval_denial(denial_payload, self.receipt_key_pem, self.receipt_kid)
        return canonical_json({"denial": denial_env}).decode("utf-8")

    def _fanout_stage2_decision(
        self,
        plan_id: str,
        decision: str,
        stage2_assertion: Optional[Dict[str, Any]] = None,
    ) -> int:
        """Bounded parallel fan-out of an already Raft-persisted Stage-2 decision to ALL configured hubs (stays well below 15s watchdog!)."""
        if not self.hub_clients:
            return 0

        def _send_one(hub: HubClient) -> int:
            try:
                old_to = getattr(hub, "timeout", 5.0)
                if hasattr(hub, "timeout") and old_to > 3.0:
                    hub.timeout = 3.0
                try:
                    res = hub.decide_escalation(plan_id, decision, stage2_assertion=stage2_assertion)
                    return 1 if res.get("ok") else 0
                finally:
                    if hasattr(hub, "timeout"):
                        hub.timeout = old_to
            except Exception:
                return 0

        accepted = 0
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(self.hub_clients)))
        futs = [ex.submit(_send_one, h) for h in self.hub_clients]
        try:
            done, _ = concurrent.futures.wait(futs, timeout=4.0)
            for f in done:
                try:
                    accepted += int(f.result())
                except Exception:
                    pass
        finally:
            ex.shutdown(wait=False, cancel_futures=True)
        return accepted

    def _cert_days_remaining(self, cert_path: Path) -> Optional[float]:
        try:
            from cryptography import x509
            import datetime as _dt

            raw = cert_path.read_bytes()
            cert = x509.load_pem_x509_certificate(raw)
            not_after = getattr(cert, "not_valid_after_utc", None)
            if not_after is None:
                not_after = cert.not_valid_after.replace(tzinfo=_dt.timezone.utc)
            rem = (not_after - _dt.datetime.now(_dt.timezone.utc)).total_seconds() / 86400.0
            return round(rem, 2)
        except Exception:
            return None

    def _probe_hubs_cached(self, ttl_s: float = 60.0) -> Dict[str, Any]:
        now_m = time.monotonic()
        cached_at, cached_val = self._hub_health_cache
        if cached_val and (now_m - cached_at) < ttl_s:
            return cached_val
        out: Dict[str, Any] = {}
        for hc in self.hub_clients:
            try:
                data = hc.request("GET", "/healthz")
                if isinstance(data, dict) and data.get("ok"):
                    out[hc.hub_id] = {
                        "ok": True,
                        "hub_instance_id": str(data.get("hub_instance_id", "")),
                        "max_capacity_pct": float(data.get("max_capacity_pct", 0.0)),
                        "event_counts": data.get("event_counts") or {},
                        "capacity_days_at_24h_rate": data.get("capacity_days_at_24h_rate") or {},
                    }
                else:
                    out[hc.hub_id] = {"ok": False, "error": "BAD_HEALTHZ"}
            except Exception as exc:
                out[hc.hub_id] = {"ok": False, "error": f"{type(exc).__name__}"}
        self._hub_health_cache = (now_m, out)
        return out

    def deep_health(
        self,
        *,
        public_cert_warn_days: float = 21.0,
        mtls_cert_warn_days: float = 30.0,
        hub_lag_warn_s: int = 900,
        hub_capacity_warn_pct: float = 70.0,
    ) -> Tuple[bool, Dict[str, Any]]:
        """Read-only Gate-4 health summary (quorum, hub lag/capacity, tracker integrity, cert expiry)."""
        now = int(time.time())
        meta = self.store._read_meta()
        failures: List[str] = []

        if meta["frozen"]:
            failures.append("ledger_frozen")
        ntp = "disabled"
        try:
            self.store._check_clock(meta, now)
        except ClockSkewError:
            failures.append("clock_behind_high_water")
        if self.store.require_ntp_sync:
            try:
                self.store._check_ntp_sync()
                ntp = "synchronized"
            except Exception:
                ntp = "unavailable"
                failures.append("ntp_not_synchronized")
        backlog = self.store._pending_outbox_count()
        if backlog >= self.store.max_outbox_pending:
            failures.append("outbox_full")
        if self.tls_cert_path and not self.tls_cert_path.is_file():
            failures.append("public_portal_cert_missing")

        # 1. Public portal TLS cert expiry (< 21d)
        public_cert_days: Optional[float] = None
        if self.tls_cert_path and self.tls_cert_path.is_file():
            public_cert_days = self._cert_days_remaining(self.tls_cert_path)
            if public_cert_days is None:
                failures.append("public_portal_cert_unreadable")
            elif public_cert_days < public_cert_warn_days:
                failures.append(f"public_portal_cert_expiring:{public_cert_days}d")

        # 2. Internal mTLS cert expiry (< 30d)
        mtls_certs: Dict[str, Optional[float]] = {}
        if self.certs_dir and self.certs_dir.is_dir():
            for cf in sorted(self.certs_dir.glob("*.crt")):
                days = self._cert_days_remaining(cf)
                mtls_certs[cf.name] = days
                if days is None:
                    failures.append(f"mtls_cert_unreadable:{cf.name}")
                elif days < mtls_cert_warn_days:
                    failures.append(f"mtls_cert_expiring:{cf.name}:{days}d")

        # 3. Hub delivery lag (from local Raft hub_delivery_state) + cached hub capacity
        hub_lag: Dict[str, Any] = {}
        try:
            head_seq = int(self.store._stream_head(self.policy.enclave_id)[0])
        except Exception:
            head_seq = 0
            failures.append("stream_head_unavailable")
        for hc in self.hub_clients:
            st = self.store.get_hub_delivery_state(hc.hub_id)
            last_ok = int(st.get("last_success_at") or 0)
            acked = int(st.get("acked_seq") or 0)
            pending = max(0, head_seq - acked)
            age_s = (now - last_ok) if last_ok > 0 else -1
            hub_lag[hc.hub_id] = {
                "acked_seq": acked,
                "pending_events": pending,
                "last_success_age_s": age_s,
                "last_error": str(st.get("last_error") or "")[:80],
            }
            if last_ok == 0:
                failures.append(f"hub_sync_unobserved:{hc.hub_id}")
            elif age_s > hub_lag_warn_s:
                failures.append(f"hub_sync_stale:{hc.hub_id}")
            if st.get("last_error"):
                failures.append(f"hub_sync_error:{hc.hub_id}")
            if pending > 0 and (age_s < 0 or age_s > hub_lag_warn_s):
                failures.append(f"hub_outbox_lag:{hc.hub_id}:{age_s}s:pending={pending}")

        hub_probes = self._probe_hubs_cached()
        for hid, info in hub_probes.items():
            if not info.get("ok"):
                failures.append(f"hub_unreachable:{hid}:{info.get('error', 'ERR')}")
            elif float(info.get("max_capacity_pct", 0.0)) >= hub_capacity_warn_pct:
                failures.append(f"hub_capacity_high:{hid}:{info.get('max_capacity_pct')}%")

        # 4. EstateTrackerDB integrity & enclave heartbeat freshness (Primary enclave only)
        tracker_heads: Dict[str, Any] = {}
        if self.policy.is_primary and self.tracker_db_path and self.tracker_db_path.is_file():
            try:
                import sqlite3 as _sq

                con = _sq.connect(f"file:{self.tracker_db_path}?mode=ro", uri=True, timeout=2.0)
                try:
                    for eid, hseq, seen_at, gap in con.execute(
                        "SELECT enclave_id, last_seq, last_seen_at, gap_detected FROM enclave_heartbeats ORDER BY enclave_id"
                    ):
                        age = max(0, now - int(seen_at))
                        tracker_heads[str(eid)] = {
                            "last_seq": int(hseq),
                            "heartbeat_age_s": age,
                            "gap_detected": int(gap),
                        }
                        if int(gap) != 0:
                            failures.append(f"tracker_gap_or_fork:{eid}")
                        elif age > hub_lag_warn_s:
                            failures.append(f"enclave_heartbeat_stale:{eid}:{age}s")
                finally:
                    con.close()
            except Exception as exc:
                failures.append(f"tracker_db_unreadable:{type(exc).__name__}")

        tracker_status = "disabled"
        if self.policy.is_primary and (self.tracker_db_path or self.expected_enclaves):
            tracker_status = "observed"
            if not self.tracker_db_path or not self.tracker_db_path.is_file():
                tracker_status = "missing"
            elif not tracker_heads:
                tracker_status = "unobserved"
            elif any(e not in tracker_heads for e in self.expected_enclaves):
                tracker_status = "incomplete"
            if tracker_status != "observed":
                failures.append("tracker_" + tracker_status)
        session_status = "disabled"
        if self.session_review:
            try:
                self.session_review.rpc("get_settings")
                session_status = "available"
            except ApprovalStoreError:
                session_status = "unavailable"
                failures.append("session_ledger_unavailable")
        healthy = len(failures) == 0
        payload = {
            "ok": healthy,
            "healthy": healthy,
            "service": "enclave-approval-portal",
            "enclave_id": self.policy.enclave_id,
            "peer_kid": self.peer_kid,
            "quorum_ok": True,
            "frozen": bool(meta["frozen"]),
            "public_cert_days_remaining": public_cert_days,
            "mtls_certs_days_remaining": mtls_certs,
            "hub_delivery": hub_lag,
            "hub_probes": hub_probes,
            "ntp": ntp,
            "tracker_status": tracker_status,
            "session_ledger": session_status,
            "relay_backlog": backlog,
            "relay_limit": self.store.max_outbox_pending if self.store.configured_hub_ids else None,
            "tracker_heads": tracker_heads,
            "failures": failures,
        }
        return healthy, payload

    def make_handler(self):
        app = self

        class PortalHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _common_headers(self) -> None:
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
                )
                if app.secure_cookies:
                    self.send_header("Strict-Transport-Security", "max-age=63072000; includeSubDomains")

            def _send_json(
                self,
                code: int,
                obj: Dict[str, Any],
                *,
                cookies: Optional[List[str]] = None,
            ) -> None:
                raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
                self.send_response(code)
                self._common_headers()
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                for c in cookies or ():
                    self.send_header("Set-Cookie", c)
                self.end_headers()
                self.wfile.write(raw)

            def _send_bytes(self, code: int, raw: bytes, content_type: str) -> None:
                self.send_response(code)
                self._common_headers()
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _send_redirect(self, location: str, *, cookies: Optional[List[str]] = None) -> None:
                self.send_response(HTTPStatus.FOUND)
                self._common_headers()
                self.send_header("Location", location)
                self.send_header("Content-Length", "0")
                for c in cookies or ():
                    self.send_header("Set-Cookie", c)
                self.end_headers()

            def _read_json(self) -> Optional[Dict[str, Any]]:
                try:
                    n = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    return None
                if n < 0 or n > MAX_BODY_BYTES:
                    return None
                raw = self.rfile.read(n) if n else b"{}"
                try:
                    obj = json.loads(raw.decode("utf-8"))
                    return obj if isinstance(obj, dict) else None
                except Exception:
                    return None

            def _session(self) -> Optional[Dict[str, Any]]:
                tok = _extract_cookie(self.headers.get("Cookie", ""), SESSION_COOKIE)
                if not tok:
                    return None
                sess = app.store.verify_session(tok)
                if not sess or sess.get("auth_method") not in {"oidc", "passkey"}:
                    return None
                return sess

            def _check_csrf_origin(self) -> Optional[str]:
                """Enforce exact Origin & Sec-Fetch-Site on browser POST requests; returns verified origin or None."""
                sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
                if sfs and sfs != "same-origin":
                    return None
                origin = (self.headers.get("Origin") or "").strip()
                if not origin or origin not in app.allowed_origins:
                    return None
                return origin

            def _public_cred_view(self, c: Dict[str, Any]) -> Dict[str, Any]:
                return {
                    "credential_id": c["credential_id"],
                    "principal_id": c["principal_id"],
                    "role": c["role"],
                    "label": c["label"],
                    "status": c["status"],
                    "sign_count": int(c["sign_count"]),
                    "created_at": int(c["created_at"]),
                    "activated_at": int(c["activated_at"]),
                    "activated_by": c["activated_by"],
                }

            def do_GET(self) -> None:
                parsed = urlparse(self.path)
                try:
                    if parsed.path == "/healthz":
                        meta = app.store._read_meta()
                        self._send_json(HTTPStatus.OK, {
                            "ok": True,
                            "service": "enclave-approval-portal",
                            "enclave_id": app.policy.enclave_id,
                            "portal_fqdn": app.policy.portal_fqdn,
                            "peer_kid": app.peer_kid,
                            "policy_digest": app.policy.policy_digest,
                            "ledger_version": int(meta["version"]),
                            "recovery_epoch": int(meta["recovery_epoch"]),
                            "frozen": bool(meta["frozen"]),
                            "quorum_ok": True,
                        })
                        return

                    if parsed.path == "/healthz/deep":
                        healthy, payload = app.deep_health()
                        self._send_json(HTTPStatus.OK if healthy else HTTPStatus.SERVICE_UNAVAILABLE, payload)
                        return

                    if parsed.path == "/":
                        doc = _render_portal_html(app.policy).encode("utf-8")
                        self._send_bytes(HTTPStatus.OK, doc, "text/html; charset=utf-8")
                        return

                    if parsed.path in {"/static/app.css", "/static/app.js"}:
                        fname = parsed.path.split("/")[-1]
                        fpath = STATIC_DIR / fname
                        if not fpath.is_file():
                            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error_code": "ASSET_NOT_FOUND"})
                            return
                        ctype = "text/css; charset=utf-8" if fname.endswith(".css") else "application/javascript; charset=utf-8"
                        self._send_bytes(HTTPStatus.OK, fpath.read_bytes(), ctype)
                        return

                    if parsed.path == "/auth/oidc/login":
                        if not app.oidc_config:
                            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error_code": "OIDC_NOT_CONFIGURED"})
                            return
                        if not app._check_prelogin_rate_limit(str(self.client_address[0])):
                            self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error_code": "RATE_LIMITED"})
                            return
                        verifier, challenge = generate_pkce_pair()
                        nonce = secrets.token_urlsafe(24)
                        state = app.store.create_oidc_state(nonce=nonce, code_verifier=verifier, ttl_s=300)
                        url = build_authorize_url(app.oidc_config, state=state, nonce=nonce, code_challenge=challenge)
                        self._send_redirect(url, cookies=[app._oidc_state_cookie_header(state, max_age=300)])
                        return

                    if parsed.path == "/auth/oidc/callback":
                        if not app.oidc_config:
                            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error_code": "OIDC_NOT_CONFIGURED"})
                            return
                        qs = parse_qs(parsed.query)
                        code = (qs.get("code") or [""])[0]
                        state = (qs.get("state") or [""])[0]
                        cookie_state = _extract_cookie(self.headers.get("Cookie", ""), OIDC_STATE_COOKIE) or ""
                        if not code or not state or not cookie_state or not hmac.compare_digest(state, cookie_state):
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "OIDC_STATE_MISMATCH"})
                            return
                        st_row = app.store.consume_oidc_state(state)
                        info = exchange_code_and_get_principal(
                            app.oidc_config,
                            code=code,
                            code_verifier=str(st_row["code_verifier"]),
                            expected_nonce=str(st_row["nonce"]),
                        )
                        if not info or not app._is_known_principal(str(info["principal_id"])):
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "OIDC_PRINCIPAL_NOT_AUTHORIZED"})
                            return
                        raw_tok = app.store.create_session(principal_id=str(info["principal_id"]), auth_method="oidc", ttl_s=900)
                        self._send_redirect(
                            "/#oidc-return",
                            cookies=[
                                app._session_cookie_header(raw_tok, max_age=900),
                                app._oidc_state_cookie_header("", max_age=0),
                            ],
                        )
                        return

                    if parsed.path == "/api/me":
                        # Strictly human browser session endpoint (never broker token!)
                        sess = self._session()
                        if not sess:
                            self._send_json(HTTPStatus.OK, {
                                "ok": True,
                                "authenticated": False,
                                "enclave_id": app.policy.enclave_id,
                                "oidc_enabled": app.oidc_config is not None,
                                "known_principals": list(app.known_principals),
                            })
                            return
                        principal = str(sess["principal_id"])
                        is_admin = principal in app.admin_principals
                        my_active = app.store.list_credentials(principal_id=principal, status="ACTIVE")
                        can_activate = is_admin and len(my_active) > 0
                        creds = (
                            app.store.list_credentials()
                            if is_admin
                            else app.store.list_credentials(principal_id=principal)
                        )
                        self._send_json(HTTPStatus.OK, {
                            "ok": True,
                            "authenticated": True,
                            "principal_id": principal,
                            "auth_method": sess["auth_method"],
                            "enclave_id": app.policy.enclave_id,
                            "display_name": app.policy.display_name,
                            "enclave_role": app.policy.enclave_role,
                            "oidc_enabled": app.oidc_config is not None,
                            "is_estate_tracker": app.policy.is_primary,
                            "tracker_configured": bool(app.tracker_db_path and app.tracker_db_path.is_file()),
                            "hub_configured": bool(app.hub_clients),
                            "session_review": bool(app.session_review and is_admin),
                            "can_review_estate": is_admin and app.policy.is_primary,
                            "can_review_primary": principal in app.policy.owner_principals,
                            "can_review_secondary": principal in app.policy.secondary_principals,
                            "peer_kid": app.peer_kid,
                            "policy_digest": app.policy.policy_digest,
                            "storage_backend": "rqlite" if isinstance(app.store, RqliteApprovalStore) else "SQLite",
                            "can_activate_passkeys": can_activate,
                            "bootstrap_available": (is_admin and app._bootstrap_token_ready()),
                            "credentials": [self._public_cred_view(c) for c in creds],
                        })
                        return

                    if parsed.path == "/api/changes" and app.session_review:
                        sess = self._session()
                        if not sess or sess["principal_id"] not in app.admin_principals:
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "REVIEWER_REQUIRED"})
                            return
                        ids = parse_qs(parsed.query, keep_blank_values=True).get("cs", [])
                        self._send_json(HTTPStatus.OK, app.session_review.read(
                            sess["principal_id"], ids[0] if len(ids) == 1 else "" if ids else None))
                        return

                    if parsed.path == "/api/audit":
                        if not self._session():
                            self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error_code": "AUTH_REQUIRED"})
                            return
                        self._send_json(HTTPStatus.OK, {"ok": True, "events": app._local_events()})
                        return

                    query = parse_qs(parsed.query)
                    summary = query.get("view") == ["summary"]
                    if parsed.path == "/api/review":
                        if not self._session():
                            self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error_code": "AUTH_REQUIRED"})
                            return
                        pid, enc, source, version = (query.get(k, [""])[0] for k in
                                                     ("plan", "enclave", "source", "version"))
                        rows = []
                        if PLAN_ID_RE.fullmatch(pid) and enc:
                            if source == "estate" and app.policy.is_primary:
                                rows = app._read_tracker(detail=(pid, enc))["escalations"]
                            elif source == "local" and enc == app.policy.enclave_id:
                                rows = app.store._query("SELECT * FROM plans WHERE plan_id=?", (pid,))
                                for row in rows:
                                    if row["policy_digest"] == app.policy.policy_digest:
                                        row["execution_mode"] = app.policy.actions.get(row["action"], {}).get("execute")
                        if len(rows) != 1 or app._review_summary(rows[0])["version"] != version:
                            self._send_json(HTTPStatus.CONFLICT, {"ok": False, "error_code": "REQUEST_CHANGED"})
                            return
                        self._send_json(HTTPStatus.OK, {"ok": True, "plan": rows[0], "version": version})
                        return

                    if parsed.path == "/api/plans":
                        is_broker = app._check_broker_auth(self.headers.get("Authorization", ""))
                        sess = None if is_broker else self._session()
                        if not is_broker and not sess:
                            self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error_code": "AUTH_REQUIRED"})
                            return
                        rows = (
                            app.store._query("SELECT * FROM plans ORDER BY created_at DESC LIMIT 50")
                            if is_broker else app._portal_plans()
                        )
                        if summary and not is_broker:
                            rows = [app._review_summary(row) for row in rows]
                        self._send_json(HTTPStatus.OK, {"ok": True, "enclave_id": app.policy.enclave_id, "plans": rows})
                        return

                    if parsed.path.startswith("/api/v1/plans/"):
                        is_broker = app._check_broker_auth(self.headers.get("Authorization", ""))
                        sess = None if is_broker else self._session()
                        if not is_broker and not sess:
                            self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error_code": "AUTH_REQUIRED"})
                            return
                        pid = parsed.path[len("/api/v1/plans/"):].strip()
                        if not PLAN_ID_RE.fullmatch(pid):
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "INVALID_PLAN_ID"})
                            return
                        try:
                            plan = app.store.get_plan(pid)
                        except ApprovalStoreError:
                            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error_code": "PLAN_NOT_FOUND"})
                            return
                        self._send_json(HTTPStatus.OK, {"ok": True, "enclave_id": app.policy.enclave_id, "plan": plan})
                        return

                    if parsed.path == "/api/tracker" and app.policy.is_primary:
                        sess = self._session()
                        if not sess:
                            self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error_code": "AUTH_REQUIRED"})
                            return
                        self._send_json(HTTPStatus.OK, app._read_tracker(summary=summary))
                        return

                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error_code": "NOT_FOUND"})
                except QuorumUnavailableError as exc:
                    self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error_code": "NO_QUORUM", "detail": str(exc)[:120]})
                except ApprovalStoreError as exc:
                    self._send_json(HTTPStatus.CONFLICT, {"ok": False, "error_code": str(exc)[:120]})
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error_code": f"INTERNAL:{type(exc).__name__}"})

            def do_POST(self) -> None:
                parsed = urlparse(self.path)
                body = self._read_json()
                if body is None:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "INVALID_JSON"})
                    return
                try:
                    # ============================================================
                    # 1. BROKER-ONLY API (NEVER grants approval or human authority!)
                    # ============================================================
                    if parsed.path == "/api/v1/stage":
                        if not app._check_broker_auth(self.headers.get("Authorization", "")):
                            self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error_code": "BROKER_AUTH_REQUIRED"})
                            return
                        plan = app.store.stage_plan(
                            action=str(body.get("action", "")),
                            params=body.get("params") if isinstance(body.get("params"), dict) else {},
                            registry_digest=str(body.get("registry_digest", "")),
                            slot_id=str(body.get("slot_id", "")),
                            public_hostname=str(body.get("public_hostname", "")),
                            plan_generation=int(body.get("plan_generation", 1)),
                            exposure_expires_at=int(body.get("exposure_expires_at", 0)),
                            actor=f"broker:{app.policy.enclave_id}",
                        )
                        self._send_json(HTTPStatus.OK, {"ok": True, "plan": plan})
                        return

                    if parsed.path == "/api/v1/claim":
                        if not app._check_broker_auth(self.headers.get("Authorization", "")):
                            self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error_code": "BROKER_AUTH_REQUIRED"})
                            return
                        pid = str(body.get("plan_id", ""))
                        raw_cid = body.get("claim_id")
                        cid = raw_cid.strip() if isinstance(raw_cid, str) else ""
                        if not PLAN_ID_RE.fullmatch(pid):
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "INVALID_PLAN_ID"})
                            return
                        if not cid:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "CLAIM_ID_REQUIRED"})
                            return
                        plan = app.store.claim_for_execution(plan_id=pid, claim_id=cid)
                        self._send_json(HTTPStatus.OK, {"ok": True, "plan": plan})
                        return

                    if parsed.path == "/api/v1/complete":
                        if not app._check_broker_auth(self.headers.get("Authorization", "")):
                            self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error_code": "BROKER_AUTH_REQUIRED"})
                            return
                        pid = str(body.get("plan_id", ""))
                        raw_cid = body.get("claim_id")
                        cid = raw_cid.strip() if isinstance(raw_cid, str) else ""
                        if not PLAN_ID_RE.fullmatch(pid):
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "INVALID_PLAN_ID"})
                            return
                        if not cid:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "CLAIM_ID_REQUIRED"})
                            return
                        plan = app.store.record_execution_outcome(
                            plan_id=pid,
                            claim_id=cid,
                            outcome=str(body.get("outcome", "")),
                            reason=str(body.get("reason", "")),
                        )
                        self._send_json(HTTPStatus.OK, {"ok": True, "plan": plan})
                        return

                    if parsed.path == "/api/v1/cancel":
                        if not app._check_broker_auth(self.headers.get("Authorization", "")):
                            self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error_code": "BROKER_AUTH_REQUIRED"})
                            return
                        pid = str(body.get("plan_id", ""))
                        if not PLAN_ID_RE.fullmatch(pid):
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "INVALID_PLAN_ID"})
                            return
                        # Broker can ONLY cancel as broker:<enclave_id>, never impersonate a human!
                        plan = app.store.cancel_or_deny_plan(
                            plan_id=pid,
                            principal_id=f"broker:{app.policy.enclave_id}",
                            new_state="CANCELLED",
                            reason=str(body.get("reason", "broker_cancelled")),
                        )
                        self._send_json(HTTPStatus.OK, {"ok": True, "plan": plan})
                        return

                    # ============================================================
                    # 2. BROWSER HUMAN ROUTES — Require strict same-origin CSRF check!
                    # ============================================================
                    origin = self._check_csrf_origin()
                    if not origin:
                        self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "INVALID_ORIGIN"})
                        return

                    # --- 2a. Offline LAN Passkey-Only Login ---
                    if parsed.path == "/api/auth/passkey/begin":
                        if not app._check_prelogin_rate_limit(str(self.client_address[0])):
                            self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error_code": "RATE_LIMITED"})
                            return
                        principal = str(body.get("principal_id") or "").strip()
                        if principal and not app._is_known_principal(principal):
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "UNKNOWN_PRINCIPAL"})
                            return
                        active_creds = app.store.list_credentials(
                            principal_id=(principal or None),
                            status="ACTIVE",
                        )
                        if not active_creds:
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "NO_ACTIVE_PASSKEY"})
                            return
                        ch = app.store.create_auth_challenge(kind="login", principal_id=principal, origin=origin)
                        opts = make_authentication_options(
                            rp_id=app.policy.portal_fqdn,
                            challenge_b64=ch["challenge_b64"],
                            allow_credential_ids=[c["credential_id"] for c in active_creds],
                        )
                        self._send_json(HTTPStatus.OK, {"ok": True, "options": opts})
                        return

                    if parsed.path == "/api/auth/passkey/finish":
                        try:
                            ch_b64 = extract_challenge_from_credential(body)
                        except ValueError as exc:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": str(exc)})
                            return
                        ch_row = app.store.consume_auth_challenge(challenge_b64=ch_b64, expected_kind="login")
                        cred_id = str(body.get("id") or body.get("rawId") or "")
                        cred = app.store.get_credential(cred_id)
                        if not cred or cred["status"] != "ACTIVE":
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "CREDENTIAL_NOT_ACTIVE"})
                            return
                        if ch_row["principal_id"] and cred["principal_id"] != ch_row["principal_id"]:
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "PRINCIPAL_MISMATCH"})
                            return
                        try:
                            new_cnt = verify_authentication(
                                credential=body,
                                expected_challenge_b64=ch_b64,
                                expected_origin=str(ch_row["origin"]),
                                expected_rp_id=app.policy.portal_fqdn,
                                public_key_b64=str(cred["public_key_b64"]),
                                current_sign_count=int(cred["sign_count"]),
                            )
                        except Exception:
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "WEBAUTHN_VERIFICATION_FAILED"})
                            return
                        app.store.update_credential_sign_count(credential_id=cred_id, new_sign_count=new_cnt)
                        raw_tok = app.store.create_session(principal_id=str(cred["principal_id"]), auth_method="passkey", ttl_s=900)
                        self._send_json(
                            HTTPStatus.OK,
                            {"ok": True, "principal_id": cred["principal_id"], "auth_method": "passkey"},
                            cookies=[app._session_cookie_header(raw_tok, max_age=900)],
                        )
                        return

                    if parsed.path == "/api/auth/logout":
                        raw_tok = _extract_cookie(self.headers.get("Cookie", ""), SESSION_COOKIE)
                        if raw_tok:
                            app.store.revoke_session(raw_tok)
                        self._send_json(
                            HTTPStatus.OK,
                            {"ok": True},
                            cookies=[app._session_cookie_header("", max_age=0)],
                        )
                        return

                    # --- All remaining human routes require an authenticated human session! ---
                    sess = self._session()
                    if not sess:
                        self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error_code": "AUTH_REQUIRED"})
                        return
                    principal = str(sess["principal_id"])

                    if parsed.path.startswith("/api/changes/") and app.session_review:
                        if principal not in app.admin_principals:
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "REVIEWER_REQUIRED"})
                            return
                        self._send_json(HTTPStatus.OK, app.session_review.decide(
                            parsed.path.removeprefix("/api/changes/"), principal, origin, body))
                        return

                    # --- 2b. Passkey UV Step-Up ---
                    if parsed.path == "/api/passkeys/stepup/begin":
                        active_creds = app.store.list_credentials(principal_id=principal, status="ACTIVE")
                        if not active_creds:
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "NO_ACTIVE_PASSKEY"})
                            return
                        ch = app.store.create_auth_challenge(kind="stepup", principal_id=principal, origin=origin, ttl_s=120)
                        opts = make_authentication_options(
                            rp_id=app.policy.portal_fqdn,
                            challenge_b64=ch["challenge_b64"],
                            allow_credential_ids=[c["credential_id"] for c in active_creds],
                        )
                        self._send_json(HTTPStatus.OK, {"ok": True, "options": opts})
                        return

                    if parsed.path == "/api/passkeys/stepup/finish":
                        try:
                            ch_b64 = extract_challenge_from_credential(body)
                        except ValueError as exc:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": str(exc)})
                            return
                        ch_row = app.store.consume_auth_challenge(challenge_b64=ch_b64, expected_kind="stepup")
                        if ch_row["principal_id"] != principal:
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "PRINCIPAL_MISMATCH"})
                            return
                        cred_id = str(body.get("id") or body.get("rawId") or "")
                        cred = app.store.get_credential(cred_id)
                        if not cred or cred["status"] != "ACTIVE" or cred["principal_id"] != principal:
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "CREDENTIAL_NOT_ACTIVE"})
                            return
                        try:
                            new_cnt = verify_authentication(
                                credential=body,
                                expected_challenge_b64=ch_b64,
                                expected_origin=str(ch_row["origin"]),
                                expected_rp_id=app.policy.portal_fqdn,
                                public_key_b64=str(cred["public_key_b64"]),
                                current_sign_count=int(cred["sign_count"]),
                            )
                        except Exception:
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "WEBAUTHN_VERIFICATION_FAILED"})
                            return
                        app.store.update_credential_sign_count(credential_id=cred_id, new_sign_count=new_cnt)
                        stepup_tok = app.store.create_session(principal_id=principal, auth_method="stepup", ttl_s=120)
                        self._send_json(HTTPStatus.OK, {"ok": True, "stepup_token": stepup_tok})
                        return

                    # --- 2c. Passkey Enrollment (Zero-CLI w/ Anti-Rogue-Passkey Gate) ---
                    if parsed.path == "/api/passkeys/register/begin":
                        if not app._is_known_principal(principal):
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "UNKNOWN_PRINCIPAL"})
                            return
                        my_active = app.store.list_credentials(principal_id=principal, status="ACTIVE")
                        if my_active and not app._verify_stepup_peek(str(body.get("stepup_token") or ""), principal):
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "EXISTING_PASSKEY_UV_REQUIRED"})
                            return
                        existing_ids = [
                            c["credential_id"]
                            for c in app.store.list_credentials(principal_id=principal)
                            if c["status"] != "REVOKED"
                        ]
                        ch = app.store.create_auth_challenge(kind="register", principal_id=principal, origin=origin, ttl_s=180)
                        opts = make_registration_options(
                            rp_id=app.policy.portal_fqdn,
                            rp_name=f"{app.policy.display_name} Approvals",
                            principal_id=principal,
                            display_name=principal,
                            challenge_b64=ch["challenge_b64"],
                            exclude_credential_ids=existing_ids,
                        )
                        self._send_json(HTTPStatus.OK, {"ok": True, "options": opts})
                        return

                    if parsed.path == "/api/passkeys/register/finish":
                        try:
                            ch_b64 = extract_challenge_from_credential(body)
                        except ValueError as exc:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": str(exc)})
                            return
                        ch_row = app.store.consume_auth_challenge(challenge_b64=ch_b64, expected_kind="register")
                        if ch_row["principal_id"] != principal:
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "PRINCIPAL_MISMATCH"})
                            return
                        my_active = app.store.list_credentials(principal_id=principal, status="ACTIVE")
                        stepup_ok = False
                        if my_active:
                            stepup_ok = app._verify_and_consume_stepup(str(body.get("stepup_token") or ""), principal)
                            if not stepup_ok:
                                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "EXISTING_PASSKEY_UV_REQUIRED"})
                                return
                        try:
                            cred_id, pub_b64, sign_cnt = verify_registration(
                                credential=body,
                                expected_challenge_b64=ch_b64,
                                expected_origin=str(ch_row["origin"]),
                                expected_rp_id=app.policy.portal_fqdn,
                            )
                        except Exception:
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "WEBAUTHN_REGISTRATION_FAILED"})
                            return
                        # B5: Never auto-activate via OIDC alone! Require single-use out-of-band bootstrap token
                        # (or explicit allow_admin_bootstrap test hook), permanently disarmed after first activation!
                        allow_boot = False
                        if principal in app.admin_principals and not app.store.is_bootstrap_completed():
                            if app._verify_and_burn_bootstrap_token(str(body.get("bootstrap_token") or "")):
                                allow_boot = True
                            elif app.allow_admin_bootstrap and app.bootstrap_token_file is None:
                                allow_boot = True
                        rec = app.store.enroll_passkey(
                            credential_id=cred_id,
                            principal_id=principal,
                            role=app._principal_role(principal),
                            label=str(body.get("label") or "Passkey"),
                            public_key_b64=pub_b64,
                            sign_count=sign_cnt,
                            stepup_verified=stepup_ok,
                            allow_initial_bootstrap=allow_boot,
                            actor=principal,
                        )
                        self._send_json(HTTPStatus.OK, {"ok": True, "credential": self._public_cred_view(rec)})
                        return

                    if parsed.path == "/api/passkeys/activate":
                        if principal not in app.admin_principals:
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "ADMIN_REQUIRED"})
                            return
                        if not app._verify_and_consume_stepup(str(body.get("stepup_token") or ""), principal):
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "ADMIN_PASSKEY_UV_REQUIRED"})
                            return
                        rec = app.store.activate_passkey(
                            credential_id=str(body.get("credential_id") or ""),
                            activated_by=principal,
                        )
                        self._send_json(HTTPStatus.OK, {"ok": True, "credential": self._public_cred_view(rec)})
                        return

                    if parsed.path == "/api/passkeys/revoke":
                        cred_id = str(body.get("credential_id") or "")
                        target = app.store.get_credential(cred_id)
                        if not target:
                            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error_code": "CREDENTIAL_NOT_FOUND"})
                            return
                        if target["principal_id"] != principal and principal not in app.admin_principals:
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "FORBIDDEN"})
                            return
                        if not app._verify_and_consume_stepup(str(body.get("stepup_token") or ""), principal):
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "PASSKEY_UV_REQUIRED"})
                            return
                        rec = app.store.revoke_passkey(credential_id=cred_id, revoked_by=principal)
                        self._send_json(HTTPStatus.OK, {"ok": True, "credential": self._public_cred_view(rec)})
                        return

                    # --- 2d. Local Plan Approval (Real FIDO2 WebAuthn UV) ---
                    if parsed.path == "/api/approve/begin":
                        pid = str(body.get("plan_id") or "")
                        stage = str(body.get("stage") or "primary")
                        if not PLAN_ID_RE.fullmatch(pid):
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "INVALID_PLAN_ID"})
                            return
                        active_creds = app.store.list_credentials(principal_id=principal, status="ACTIVE")
                        if not active_creds:
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "NO_ACTIVE_PASSKEY"})
                            return
                        plan = app.store.get_plan(pid)
                        req_hash = str(body.get("params_sha256") or "")
                        if req_hash and req_hash != plan["params_sha256"]:
                            self._send_json(HTTPStatus.CONFLICT, {"ok": False, "error_code": "PARAMS_HASH_MISMATCH"})
                            return
                        cer = app.store.create_webauthn_ceremony(
                            plan_id=pid,
                            stage=stage,
                            principal_id=principal,
                            origin=origin,
                        )
                        opts = make_authentication_options(
                            rp_id=app.policy.portal_fqdn,
                            challenge_b64=cer["challenge_b64"],
                            allow_credential_ids=[c["credential_id"] for c in active_creds],
                        )
                        self._send_json(HTTPStatus.OK, {"ok": True, "options": opts, "plan_id": pid, "stage": stage})
                        return

                    if parsed.path == "/api/approve/finish":
                        try:
                            ch_b64 = extract_challenge_from_credential(body)
                        except ValueError as exc:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": str(exc)})
                            return
                        cer = app.store.get_ceremony(ch_b64)
                        if not cer:
                            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error_code": "CEREMONY_NOT_FOUND"})
                            return
                        if cer["principal_id"] != principal:
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "PRINCIPAL_MISMATCH"})
                            return
                        cred_id = str(body.get("id") or body.get("rawId") or "")
                        cred = app.store.get_credential(cred_id)
                        if not cred or cred["status"] != "ACTIVE" or cred["principal_id"] != principal:
                            app.store.finish_webauthn_approval(challenge_b64=ch_b64, verified_ok=False, evidence_hash="")
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "CREDENTIAL_NOT_ACTIVE"})
                            return
                        try:
                            new_cnt = verify_authentication(
                                credential=body,
                                expected_challenge_b64=ch_b64,
                                expected_origin=str(cer["origin"]),
                                expected_rp_id=str(cer["rp_id"]),
                                public_key_b64=str(cred["public_key_b64"]),
                                current_sign_count=int(cred["sign_count"]),
                            )
                        except Exception:
                            app.store.finish_webauthn_approval(challenge_b64=ch_b64, verified_ok=False, evidence_hash="")
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "WEBAUTHN_VERIFICATION_FAILED"})
                            return
                        app.store.update_credential_sign_count(credential_id=cred_id, new_sign_count=new_cnt)
                        plan = app.store.get_plan(str(cer["plan_id"]))
                        ev_hash, receipt_json = app._make_signed_receipt_bundle(
                            enclave_id=app.policy.enclave_id,
                            plan_id=str(plan["plan_id"]),
                            plan_generation=int(plan["plan_generation"]),
                            action=str(plan["action"]),
                            stage=str(cer["stage"]),
                            principal_id=principal,
                            params_sha256=str(plan["params_sha256"]),
                            policy_digest=str(plan["policy_digest"]),
                            credential_id=cred_id,
                            challenge_b64=ch_b64,
                            raw_assertion=body,
                        )
                        res = app.store.finish_webauthn_approval(
                            challenge_b64=ch_b64,
                            verified_ok=True,
                            evidence_hash=ev_hash,
                            receipt_json=receipt_json,
                        )
                        self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.FORBIDDEN, res)
                        return

                    if parsed.path in {"/api/plans/deny", "/api/plans/cancel"}:
                        if not app._is_known_principal(principal):
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "FORBIDDEN"})
                            return
                        pid = str(body.get("plan_id") or "")
                        if not PLAN_ID_RE.fullmatch(pid):
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "INVALID_PLAN_ID"})
                            return
                        new_state = "DENIED" if parsed.path.endswith("/deny") else "CANCELLED"
                        plan = app.store.cancel_or_deny_plan(
                            plan_id=pid,
                            principal_id=principal,
                            new_state=new_state,
                            reason=str(body.get("reason") or f"human_{new_state.lower()}"),
                        )
                        self._send_json(HTTPStatus.OK, {"ok": True, "plan": plan})
                        return

                    # --- 2e. Primary Estate Tracker Cross-Enclave Stage-2 Approval ---
                    if parsed.path.startswith("/api/tracker/stage2/") and app.policy.is_primary:
                        if principal not in app.admin_principals:
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "STAGE2_ADMIN_REQUIRED"})
                            return
                        if not app.hub_clients:
                            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error_code": "HUB_CLIENT_UNAVAILABLE"})
                            return
                        pid = str(body.get("plan_id") or "")
                        enc_id = str(body.get("enclave_id") or "")
                        if not PLAN_ID_RE.fullmatch(pid) or not enc_id:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "INVALID_ESCALATION_REF"})
                            return

                        esc = app._get_verified_escalation(pid, enc_id)
                        if not esc:
                            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error_code": "VERIFIED_ESCALATION_NOT_FOUND"})
                            return

                        if parsed.path == "/api/tracker/stage2/deny":
                            denial_json = app._make_signed_denial_bundle(
                                enclave_id=enc_id,
                                plan_id=pid,
                                plan_generation=int(esc.get("plan_generation", 1)),
                                action=str(esc["action"]),
                                principal_id=principal,
                                params_sha256=str(esc.get("params_sha256", "")),
                                policy_digest=str(esc.get("policy_digest", "")),
                                decision="DENIED",
                                reason=str(body.get("reason") or "stage2_denied"),
                            )
                            app.store.record_stage2_decision(
                                plan_id=pid,
                                enclave_id=enc_id,
                                plan_generation=int(esc.get("plan_generation", 1)),
                                decision="DENIED",
                                proof_json=denial_json,
                            )
                            accepted = app._fanout_stage2_decision(pid, "DENIED", json.loads(denial_json))
                            if accepted >= 1:
                                app.store.update_stage2_delivery_state(pid, "SUBMITTED", terminal=False)
                                self._send_json(HTTPStatus.OK, {"ok": True, "hub_state": "SUBMITTED", "delivery_status": "SUBMITTED", "decision": "DENIED", "hubs_accepted": accepted})
                            else:
                                self._send_json(HTTPStatus.ACCEPTED, {"ok": True, "hub_state": "QUEUED_LOCAL", "delivery_status": "QUEUED_LOCAL", "decision": "DENIED", "hubs_accepted": 0})
                            return

                        if parsed.path == "/api/tracker/stage2/begin":
                            app.store._check_ntp_sync()
                            active_creds = app.store.list_credentials(principal_id=principal, status="ACTIVE")
                            if not active_creds:
                                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "NO_ACTIVE_PASSKEY"})
                                return
                            req_hash = str(body.get("params_sha256") or "")
                            if req_hash and esc.get("params_sha256") and req_hash != esc["params_sha256"]:
                                self._send_json(HTTPStatus.CONFLICT, {"ok": False, "error_code": "PARAMS_HASH_MISMATCH"})
                                return
                            nonce_hex = secrets.token_hex(16)
                            s2_ch = derive_stage2_challenge(
                                enclave_id=enc_id,
                                plan_id=pid,
                                plan_generation=int(esc.get("plan_generation", 1)),
                                action=str(esc["action"]),
                                plan_digest=str(esc.get("params_sha256", "")),
                                policy_digest=str(esc.get("policy_digest", "")),
                                principal_id=principal,
                                nonce_hex=nonce_hex,
                            )
                            ch = app.store.create_auth_challenge(
                                kind="stage2",
                                principal_id=principal,
                                plan_id=pid,
                                challenge_override=s2_ch,
                                nonce_hex=nonce_hex,
                                origin=origin,
                                ttl_s=180,
                            )
                            opts = make_authentication_options(
                                rp_id=app.policy.portal_fqdn,
                                challenge_b64=ch["challenge_b64"],
                                allow_credential_ids=[c["credential_id"] for c in active_creds],
                            )
                            self._send_json(HTTPStatus.OK, {"ok": True, "options": opts})
                            return

                        if parsed.path == "/api/tracker/stage2/finish":
                            assertion = body.get("assertion")
                            if not isinstance(assertion, dict):
                                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "MISSING_ASSERTION"})
                                return
                            try:
                                ch_b64 = extract_challenge_from_credential(assertion)
                            except ValueError as exc:
                                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": str(exc)})
                                return
                            ch_row = app.store.consume_auth_challenge(challenge_b64=ch_b64, expected_kind="stage2")
                            if ch_row["principal_id"] != principal or ch_row["plan_id"] != pid:
                                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "CHALLENGE_BINDING_MISMATCH"})
                                return
                            cred_id = str(assertion.get("id") or assertion.get("rawId") or "")
                            cred = app.store.get_credential(cred_id)
                            if not cred or cred["status"] != "ACTIVE" or cred["principal_id"] != principal:
                                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "CREDENTIAL_NOT_ACTIVE"})
                                return
                            try:
                                new_cnt = verify_authentication(
                                    credential=assertion,
                                    expected_challenge_b64=ch_b64,
                                    expected_origin=str(ch_row["origin"]),
                                    expected_rp_id=app.policy.portal_fqdn,
                                    public_key_b64=str(cred["public_key_b64"]),
                                    current_sign_count=int(cred["sign_count"]),
                                )
                            except Exception:
                                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "WEBAUTHN_VERIFICATION_FAILED"})
                                return
                            app.store.update_credential_sign_count(credential_id=cred_id, new_sign_count=new_cnt)
                            _, bundle_json = app._make_signed_receipt_bundle(
                                enclave_id=enc_id,
                                plan_id=pid,
                                plan_generation=int(esc.get("plan_generation", 1)),
                                action=str(esc["action"]),
                                stage="secondary",
                                principal_id=principal,
                                params_sha256=str(esc.get("params_sha256", "")),
                                policy_digest=str(esc.get("policy_digest", "")),
                                credential_id=cred_id,
                                challenge_b64=ch_b64,
                                challenge_nonce=str(ch_row.get("nonce_hex") or ""),
                                raw_assertion=assertion,
                            )
                            # Q3: Persist authoritatively in Primary Raft BEFORE fan-out to hubs!
                            app.store.record_stage2_decision(
                                plan_id=pid,
                                enclave_id=enc_id,
                                plan_generation=int(esc.get("plan_generation", 1)),
                                decision="APPROVED_READY",
                                proof_json=bundle_json,
                            )
                            accepted = app._fanout_stage2_decision(pid, "APPROVED_READY", json.loads(bundle_json))
                            if accepted >= 1:
                                app.store.update_stage2_delivery_state(pid, "SUBMITTED", terminal=False)
                                self._send_json(HTTPStatus.OK, {"ok": True, "hub_state": "SUBMITTED", "delivery_status": "SUBMITTED", "decision": "APPROVED_READY", "hubs_accepted": accepted})
                            else:
                                self._send_json(HTTPStatus.ACCEPTED, {"ok": True, "hub_state": "QUEUED_LOCAL", "delivery_status": "QUEUED_LOCAL", "decision": "APPROVED_READY", "hubs_accepted": 0})
                            return

                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error_code": "NOT_FOUND"})
                except QuorumUnavailableError as exc:
                    self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error_code": "NO_QUORUM", "detail": str(exc)[:120]})
                except (ClockSkewError, OutboxFullError, EpochFencedError, ApprovalStoreError) as exc:
                    self._send_json(HTTPStatus.CONFLICT, {"ok": False, "error_code": str(exc)[:120]})
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error_code": f"INTERNAL:{type(exc).__name__}"})

        return PortalHandler


def serve_portal(
    *,
    bind: str,
    port: int,
    app: PortalApp,
    tls_cert: Optional[Path] = None,
    tls_key: Optional[Path] = None,
    cert_spool_path: Optional[Path] = None,
    cert_trust_store_path: Optional[Path] = None,
) -> BoundedTLSThreadingHTTPServer:
    ctx: Optional[ssl.SSLContext] = None
    if tls_cert and tls_key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=str(tls_cert), keyfile=str(tls_key))
    return BoundedTLSThreadingHTTPServer(
        (bind, port),
        app.make_handler(),
        ssl_context=ctx,
        tls_cert_path=tls_cert,
        tls_key_path=tls_key,
        cert_spool_path=cert_spool_path,
        cert_trust_store_path=cert_trust_store_path,
        expected_fqdn=app.policy.portal_fqdn,
    )
