"""Multi-Hub Outbound mTLS Sync, Dual-Relay Failover, Signed Stage-2 Decisions & Tracker Merge (Full-HA v2.1).

Implements every ratified 3-family v2.1 Full-HA invariant:
  - Q1/Q2: `HubClient` supports `hub_id` + multiple `endpoints[]` (direct client-side failover across
    host-separated NetBird relays with one pinned `tls_server_hostname` & CA, loaded from `hubs.json`).
  - Q3 Outbox: `flush_hub_outbox_once()` reads directly from permanent `approval_events` (`seq > acked_seq`),
    handles `hub_instance_id` rebuild resets, and advances per-hub `hub_delivery_state` watermarks
    conditionally (`WHERE hub_id=? AND hub_instance_id=? AND acked_seq < ?`) without bumping `ledger_meta.version`.
  - Q3 Stage-2: `flush_stage2_decisions_once()` mirrors Primary enclave `stage2_decisions` to ALL hubs;
    `pull_stage2_decisions_once()` polls ALL hubs, requires signed `approval_denial/v1` for denials
    (ignoring unsigned hub denials!), enforces fail-safe denial precedence, and independently verifies
    the secondary approver's raw FIDO2 WebAuthn assertion via `py_webauthn`.
  - Q3 Tracker Merge (`EstateTrackerDB`): `PRIMARY KEY (enclave_id, seq)` + `UNIQUE (enclave_id, event_id)`,
    per-`(hub_id, hub_instance_id)` cursors, out-of-order `pending_events` buffering, `FORK` detection,
    and **advisory-only hub escalation state** (terminal state strictly from verified signed origin events,
    Primary `stage2_decisions`, or signed `expires_at` evaluated locally!).
  - Q5 Cert Pull: `pull_peer_cert_once()` pulls public leaf+chain PEM from `/v1/certs/{fqdn}/{peer_kid}`
    and writes it to a spool file for `enclave-portal` itself to validate and hot-reload.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import http.client
import json
import os
import socket
import sqlite3
import ssl
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Union

from .events import (
    GENESIS_HASH,
    sign_event,
    sign_heartbeat,
    verify_approval_denial,
    verify_approval_receipt,
    verify_event,
    verify_heartbeat,
)
from .policy import EnclavePolicy
from .storage import BaseApprovalStore, compute_plan_digest, derive_stage2_challenge
from .webauthn_verify import verify_authentication

TERMINAL_EVENT_TO_STATE: Dict[str, str] = {
    "PLAN_APPROVED_READY": "APPROVED_READY",
    "PLAN_EXECUTING": "EXECUTING",
    "PLAN_EXECUTED": "EXECUTED",
    "PLAN_FAILED": "FAILED",
    "PLAN_OUTCOME_UNKNOWN": "OUTCOME_UNKNOWN",
    "PLAN_DENIED": "DENIED",
    "PLAN_CANCELLED": "CANCELLED",
    "PLAN_REVOKED": "REVOKED",
    "PLAN_EXPIRED": "EXPIRED",
}


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, *, context: ssl.SSLContext, timeout: float, tls_server_hostname: str) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._tls_server_hostname = tls_server_hostname

    def connect(self) -> None:
        raw = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self._tls_server_hostname)


class HubClient:
    """mTLS TLSv1.3 client for an independent zero-signing-key approval-hub with multi-endpoint relay failover."""

    def __init__(
        self,
        base_url: str,
        client_cert: Path,
        client_key: Path,
        ca_cert: Path,
        *,
        hub_id: str = "hub-a",
        endpoints: Optional[Sequence[str]] = None,
        tls_server_hostname: str = "127.0.0.1",
        timeout: float = 5.0,
    ) -> None:
        self.hub_id = str(hub_id)
        raw_eps = list(endpoints) if endpoints else [base_url]
        self.endpoints: List[tuple[str, int]] = []
        for ep in raw_eps:
            parsed = urllib.parse.urlparse(str(ep).rstrip("/"))
            self.endpoints.append((parsed.hostname or "127.0.0.1", parsed.port or 8446))
        self.host, self.port = self.endpoints[0]
        self.client_cert = Path(client_cert)
        self.client_key = Path(client_key)
        self.ca_cert = Path(ca_cert)
        self.tls_server_hostname = tls_server_hostname
        self.timeout = timeout

    def _ctx(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(cafile=str(self.ca_cert))
        ctx.load_cert_chain(certfile=str(self.client_cert), keyfile=str(self.client_key))
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx

    MAX_HUB_RESPONSE_BYTES = 4 * 1024 * 1024  # 4 MiB hard cap against malicious/runaway hub (B2)

    def request(self, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Try each dial route for this logical hub with a strict total wall-clock deadline & response size cap (B2)."""
        data = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else None
        last_exc: Optional[Exception] = None
        ctx = self._ctx()
        for host, port in self.endpoints:
            deadline = time.monotonic() + float(self.timeout)
            headers = {"Accept": "application/json", "Host": f"{self.tls_server_hostname}:{port}"}
            if data is not None:
                headers["Content-Type"] = "application/json"
            conn = _PinnedHTTPS(
                host, port, context=ctx, timeout=self.timeout, tls_server_hostname=self.tls_server_hostname
            )
            timed_out = threading.Event()

            def _hard_abort(c=conn, ev=timed_out) -> None:
                ev.set()
                s = getattr(c, "sock", None)
                if s is not None:
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except Exception:
                        pass
                    try:
                        s.close()
                    except Exception:
                        pass

            timer = threading.Timer(float(self.timeout), _hard_abort)
            timer.daemon = True
            timer.start()
            try:
                conn.request(method, path, body=data, headers=headers)
                rem = deadline - time.monotonic()
                if rem <= 0 or timed_out.is_set():
                    raise TimeoutError("HUB_TOTAL_DEADLINE_EXCEEDED")
                if conn.sock is not None:
                    conn.sock.settimeout(rem)
                resp = conn.getresponse()
                chunks: List[bytes] = []
                total = 0
                while True:
                    rem = deadline - time.monotonic()
                    if rem <= 0 or timed_out.is_set():
                        raise TimeoutError("HUB_TOTAL_DEADLINE_EXCEEDED")
                    if conn.sock is not None:
                        conn.sock.settimeout(rem)
                    chunk = resp.read1(16384)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > self.MAX_HUB_RESPONSE_BYTES:
                        raise OSError("HUB_RESPONSE_TOO_LARGE")
                    chunks.append(chunk)
                if timed_out.is_set():
                    raise TimeoutError("HUB_TOTAL_DEADLINE_EXCEEDED")
                raw = b"".join(chunks).decode("utf-8", "replace")
                obj = json.loads(raw) if raw.strip() else {}
                obj["_http_status"] = resp.status
                return obj
            except Exception as exc:
                last_exc = TimeoutError("HUB_TOTAL_DEADLINE_EXCEEDED") if timed_out.is_set() else exc
                continue
            finally:
                timer.cancel()
                try:
                    conn.close()
                except Exception:
                    pass
        if last_exc is not None:
            raise last_exc
        return {"ok": False, "error_code": "NO_ENDPOINTS"}

    def healthz(self) -> Dict[str, Any]:
        return self.request("GET", "/healthz")

    def publish_event(self, envelope: Dict[str, Any]) -> Dict[str, Any]:
        return self.request("POST", "/v1/events", {"envelope": envelope})

    def publish_heartbeat(self, envelope: Dict[str, Any]) -> Dict[str, Any]:
        return self.request("POST", "/v1/heartbeat", {"envelope": envelope})

    def fetch_events(self, since_cursor: int = 0, limit: int = 100) -> Dict[str, Any]:
        return self.request("GET", f"/v1/events?since={int(since_cursor)}&limit={int(limit)}")

    def post_escalation(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self.request("POST", "/v1/escalations", payload)

    def fetch_escalations(self, state: str = "PENDING_SECONDARY", enclave: str = "", limit: int = 200, offset: int = 0) -> Dict[str, Any]:
        qs = f"state={urllib.parse.quote(state)}&limit={int(limit)}&offset={int(offset)}"
        if enclave:
            qs += f"&enclave={urllib.parse.quote(enclave)}"
        return self.request("GET", f"/v1/escalations?{qs}")

    def get_escalation(self, plan_id: str) -> Dict[str, Any]:
        return self.request("GET", f"/v1/escalations/{urllib.parse.quote(plan_id)}")

    def decide_escalation(self, plan_id: str, decision: str, stage2_assertion: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        body: Dict[str, Any] = {"decision": decision}
        if stage2_assertion is not None:
            body["stage2_assertion"] = stage2_assertion
        return self.request("POST", f"/v1/escalations/{urllib.parse.quote(plan_id)}/decide", body)

    def publish_peer_cert(self, fqdn: str, peer_kid: str, cert_pem: str) -> Dict[str, Any]:
        return self.request("POST", f"/v1/certs/{urllib.parse.quote(fqdn)}/{urllib.parse.quote(peer_kid)}", {"cert_pem": cert_pem})

    def fetch_peer_cert(self, fqdn: str, peer_kid: str) -> Dict[str, Any]:
        return self.request("GET", f"/v1/certs/{urllib.parse.quote(fqdn)}/{urllib.parse.quote(peer_kid)}")


def load_hub_clients(
    config_path: Path,
    *,
    default_client_cert: Optional[Path] = None,
    default_client_key: Optional[Path] = None,
    default_ca_cert: Optional[Path] = None,
) -> List[HubClient]:
    """Load structured hubs.json ({hubs: [{hub_id, endpoints[], tls_server_hostname, ca_cert?, client_cert?, client_key?}]})."""
    raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
    entries = raw.get("hubs") if isinstance(raw, dict) else raw
    if not isinstance(entries, list) or not entries:
        raise ValueError("INVALID_HUBS_CONFIG")
    clients: List[HubClient] = []
    for e in entries:
        eps = [str(u) for u in (e.get("endpoints") or ([e["url"]] if e.get("url") else []))]
        if not eps:
            raise ValueError(f"HUB_MISSING_ENDPOINTS:{e.get('hub_id')}")
        clients.append(HubClient(
            eps[0],
            Path(e.get("client_cert") or default_client_cert),
            Path(e.get("client_key") or default_client_key),
            Path(e.get("ca_cert") or default_ca_cert),
            hub_id=str(e["hub_id"]),
            endpoints=eps,
            tls_server_hostname=str(e.get("tls_server_hostname") or "127.0.0.1"),
            timeout=float(e.get("timeout_s") or 5.0),
        ))
    return clients


def flush_hub_outbox_once(
    store: BaseApprovalStore,
    hub: HubClient,
    *,
    event_key_pem: bytes,
    event_kid: str,
    peer_id: str,
    batch_size: int = 25,
    errors: Optional[List[str]] = None,
) -> int:
    """Publish approval_events with seq > hub's acked_seq using per-hub watermark without ledger_meta CAS contention (Q3)."""
    hub_id = getattr(hub, "hub_id", "hub-a")
    hz = hub.healthz() if hasattr(hub, "healthz") else {"ok": True, "hub_instance_id": ""}
    if not hz.get("ok"):
        store.record_hub_error(hub_id=hub_id, error="health")
        if errors is not None:
            errors.append("health")
        return 0
    inst_id = str(hz.get("hub_instance_id") or "")
    if inst_id:
        store.reset_hub_instance(hub_id=hub_id, new_instance_id=inst_id)

    st = store.get_hub_delivery_state(hub_id)
    if inst_id and st["hub_instance_id"] != inst_id:
        raise RuntimeError("HUB_INSTANCE_RESET_PENDING")
    acked_seq = int(st["acked_seq"])
    rows = store._query(
        "SELECT event_id, seq, event_hash, payload_json FROM approval_events WHERE stream_id = ? AND seq > ? ORDER BY seq ASC LIMIT ?",
        (store.policy.enclave_id, acked_seq, batch_size),
    )
    sent = 0
    last_seq = acked_seq
    last_hash = str(st["acked_event_hash"])
    for r in rows:
        payload = json.loads(r["payload_json"])
        envelope = sign_event(payload, event_key_pem, event_kid)
        res = hub.publish_event(envelope)
        if not res.get("ok"):
            store.record_hub_error(hub_id=hub_id, error="publish")
            if errors is not None:
                errors.append("publish")
            break

        if payload.get("event_type") == "STAGE1_APPROVED" and store.policy.is_two_stage(str(payload.get("action", ""))):
            prows = store._query("SELECT * FROM plans WHERE plan_id = ?", (str(payload.get("plan_id", "")),))
            if prows:
                p = prows[0]
                now_ts = int(store._now())
                if p.get("state") == "PENDING_SECONDARY" and int(p.get("stage2_expires_at", 0)) > now_ts:
                    s1_ev: Any = p["stage1_evidence_hash"]
                    if p.get("stage1_receipt_json"):
                        try:
                            s1_ev = json.loads(p["stage1_receipt_json"])
                        except Exception:
                            pass
                    esc_res = hub.post_escalation({
                        "plan_id": p["plan_id"],
                        "action": p["action"],
                        "slot_id": p["slot_id"],
                        "public_hostname": p["public_hostname"],
                        "plan_generation": int(p["plan_generation"]),
                        "params_json": p["params_json"],
                        "params_sha256": p["params_sha256"],
                        "policy_digest": p["policy_digest"],
                        "registry_digest": p["registry_digest"],
                        "exposure_expires_at": int(p["exposure_expires_at"]),
                        "stage1_principal": p["stage1_principal"],
                        "stage1_at": int(p["stage1_at"]),
                        "stage1_evidence": s1_ev,
                        "expires_at": int(p["stage2_expires_at"]),
                    })
                    if not esc_res.get("ok"):
                        status_code = int(esc_res.get("_http_status") or 0)
                        err_code = str(esc_res.get("error_code") or "")
                        if errors is not None and err_code != "ESCALATION_EXPIRED":
                            errors.append("escalation")
                        if status_code not in (400, 409, 410, 413) and err_code != "ESCALATION_EXPIRED":
                            store.record_hub_error(hub_id=hub_id, error=err_code or f"HTTP_{status_code}")
                            break

        last_seq = int(r["seq"])
        last_hash = str(r["event_hash"])
        sent += 1

    if sent > 0:
        store.advance_hub_watermark(
            hub_id=hub_id,
            hub_instance_id=inst_id,
            acked_seq=last_seq,
            acked_event_hash=last_hash,
        )
    return sent


def flush_outbox_once(
    store: BaseApprovalStore,
    hub: HubClient,
    *,
    event_key_pem: bytes,
    event_kid: str,
    peer_id: str,
    batch_size: int = 25,
) -> int:
    """Backward-compatible single-hub outbox flush delegating to per-hub watermark flusher."""
    return flush_hub_outbox_once(
        store,
        hub,
        event_key_pem=event_key_pem,
        event_kid=event_kid,
        peer_id=peer_id,
        batch_size=batch_size,
    )


def flush_stage2_decisions_once(
    store: BaseApprovalStore,
    hubs: Sequence[HubClient],
    tracker_db_path: Optional[Path] = None,
    errors: Optional[List[str]] = None,
) -> int:
    """Mirror authoritative primary enclave stage2_decisions to ALL configured hubs until origin enclave confirms."""
    if not store.policy.is_primary:
        return 0
    pending = store.list_pending_stage2_decisions()
    if not pending:
        return 0
    delivered = 0
    for d in pending:
        pid = str(d["plan_id"])
        enc_id = str(d["enclave_id"])
        wanted = str(d["decision"])
        # Check verified origin enclave events in tracker.db; distinguish APPLIED_BY_ENCLAVE vs EXPIRED_OR_CANCELLED!
        if tracker_db_path and tracker_db_path.is_file():
            try:
                con = sqlite3.connect(f"file:{tracker_db_path}?mode=ro", uri=True, timeout=2.0)
                rows = con.execute(
                    "SELECT event_type FROM verified_events WHERE enclave_id=? AND plan_id=? ORDER BY seq DESC",
                    (enc_id, pid),
                ).fetchall()
                con.close()
                ev_types = [str(r[0]) for r in rows]
                if wanted == "APPROVED_READY" and any(t in {"PLAN_APPROVED_READY", "PLAN_EXECUTING", "PLAN_EXECUTED", "PLAN_FAILED", "PLAN_OUTCOME_UNKNOWN"} for t in ev_types):
                    store.update_stage2_delivery_state(pid, "APPLIED_BY_ENCLAVE", terminal=True)
                    continue
                if wanted == "DENIED" and "PLAN_DENIED" in ev_types:
                    store.update_stage2_delivery_state(pid, "APPLIED_BY_ENCLAVE", terminal=True)
                    continue
                if wanted == "CANCELLED" and "PLAN_CANCELLED" in ev_types:
                    store.update_stage2_delivery_state(pid, "APPLIED_BY_ENCLAVE", terminal=True)
                    continue
                if any(t in {"PLAN_EXPIRED", "PLAN_REVOKED", "PLAN_DENIED", "PLAN_CANCELLED", "PLAN_APPROVED_READY"} for t in ev_types):
                    store.update_stage2_delivery_state(pid, "EXPIRED_OR_CANCELLED", terminal=True)
                    continue
            except Exception:
                if errors is not None:
                    errors.append("tracker_read")
        proof = json.loads(d["proof_json"]) if d.get("proof_json") else None
        hub_ok = 0
        for hub in hubs:
            try:
                res = hub.decide_escalation(pid, wanted, stage2_assertion=proof)
                if res.get("ok"):
                    delivered += 1
                    hub_ok += 1
            except Exception:
                continue
        if not hub_ok and errors is not None:
            errors.append("stage2_publish")
        if hub_ok > 0:
            store.update_stage2_delivery_state(pid, "SUBMITTED", terminal=False)
    return delivered


def send_heartbeat_once(
    store: BaseApprovalStore,
    hub: HubClient,
    *,
    event_key_pem: bytes,
    event_kid: str,
) -> Dict[str, Any]:
    """Emit a signed standalone heartbeat upsert (does not consume signed_events cap!)."""
    meta = store._read_meta()
    last_seq, chain_head = store._stream_head(store.policy.enclave_id)
    env = sign_heartbeat(
        enclave_id=store.policy.enclave_id,
        peer_kid=event_kid,
        observed_at=int(store._now()),
        last_seq=last_seq,
        chain_head=chain_head,
        ledger_version=int(meta["version"]),
        policy_digest=store.policy.policy_digest,
        private_key_pem=event_key_pem,
    )
    return hub.publish_heartbeat(env)


def pull_peer_cert_once(
    hubs: Sequence[HubClient],
    *,
    fqdn: str,
    peer_kid: str,
    spool_path: Path,
    errors: Optional[List[str]] = None,
) -> bool:
    """Pull public leaf+chain PEM for (fqdn, peer_kid) from EVERY reachable hub so portal picks newest trusted valid chain (Q5/B1/Astra-H3)."""
    spool_path.parent.mkdir(parents=True, exist_ok=True)
    pulled = 0
    for idx, hub in enumerate(hubs):
        try:
            res = hub.fetch_peer_cert(fqdn, peer_kid)
            if not res.get("ok") and res.get("_http_status") != 404 and errors is not None:
                errors.append("certificate")
            if res.get("ok") and res.get("cert_pem"):
                pem = str(res["cert_pem"]).encode("utf-8")
                if b"PRIVATE KEY" in pem or b"BEGIN CERTIFICATE" not in pem:
                    raise ValueError("INVALID_CERTIFICATE")
                hid = "".join(c for c in str(getattr(hub, "hub_id", f"hub{idx}")) if c.isalnum() or c in "-_") or f"hub{idx}"
                cand_path = spool_path.parent / f"candidate-{hid}.crt"
                tmp = cand_path.with_suffix(".tmp")
                tmp.write_bytes(pem)
                os.chmod(tmp, 0o644)
                os.replace(tmp, cand_path)
                pulled += 1
        except Exception:
            if errors is not None:
                errors.append("certificate")
    return pulled > 0


def _lookup_secondary_webauthn_key(
    store: BaseApprovalStore,
    principal_id: str,
    credential_id: str,
) -> Optional[tuple[str, int, bool]]:
    pinned = store.policy.pinned_webauthn_pubkeys(principal_id)
    if credential_id in pinned:
        return pinned[credential_id], 0, False
    local_cred = store.get_credential(credential_id)
    if local_cred and local_cred["status"] == "ACTIVE" and local_cred["principal_id"] == principal_id:
        return str(local_cred["public_key_b64"]), int(local_cred["sign_count"]), True
    return None


def pull_stage2_decisions_once(
    store: BaseApprovalStore,
    hub: Union[HubClient, Sequence[HubClient]],
    *,
    primary_policy: Optional[EnclavePolicy] = None,
    errors: Optional[List[str]] = None,
) -> int:
    """Poll ALL hubs for decided Stage-2 escalations; verify signed denials (B-3) AND FIDO2 WebAuthn approvals (B1).

    Fail-safe precedence: if a valid signed denial AND a valid approval are observed across hubs
    for the same plan, denial wins. Unsigned hub denials are ALWAYS ignored!
    """
    if store.policy.is_primary or primary_policy is None:
        return 0
    hubs = [hub] if not isinstance(hub, (list, tuple)) else list(hub)
    pending = store._query("SELECT * FROM plans WHERE state = 'PENDING_SECONDARY'")
    if not pending:
        return 0
    applied = 0
    for p in pending:
        pid = str(p["plan_id"])
        verified_denial: Optional[tuple[str, str, str]] = None  # (decision, principal, proof_json)
        verified_approval: Optional[tuple[str, str, str, str, int, bool]] = None  # (principal, ev_hash, s2_json, cred_id, new_sc, is_local)

        # R2-2 / Astra-H1: Collect responses from ALL hubs in bounded parallel, THEN adjudicate ONCE so denial ALWAYS wins!
        def _fetch_one(h: HubClient) -> Optional[Dict[str, Any]]:
            try:
                res = h.get_escalation(pid)
                return res if isinstance(res, dict) and res.get("ok") else None
            except Exception:
                return None

        responses: List[Dict[str, Any]] = []
        if len(hubs) <= 1:
            for h in hubs:
                r = _fetch_one(h)
                if r is not None:
                    responses.append(r)
        else:
            max_wait = max(
                float(getattr(h, "timeout", 5.0)) * max(1, len(getattr(h, "endpoints", (1,))))
                for h in hubs
            ) + 1.0
            ex = concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(hubs)))
            futs = [ex.submit(_fetch_one, h) for h in hubs]
            try:
                done, _ = concurrent.futures.wait(futs, timeout=max_wait)
                for f in done:
                    try:
                        r = f.result()
                        if r is not None:
                            responses.append(r)
                    except Exception:
                        continue
            finally:
                ex.shutdown(wait=False, cancel_futures=True)

        if errors is not None and len(responses) < len(hubs):
            errors.append("stage2_pull")
        for res in responses:
            try:
                esc = res.get("escalation") or {}
                st = str(esc.get("state", ""))
                s2 = esc.get("stage2_assertion")
                if st in {"DENIED", "CANCELLED"}:
                    # B-3: Require cryptographically verified approval_denial/v1 signed by primary enclave receipt key!
                    if not isinstance(s2, dict):
                        continue
                    den_env = s2.get("denial") if isinstance(s2.get("denial"), dict) else s2
                    vp = verify_approval_denial(
                        den_env, primary_policy.peer_receipt_pubkeys, expected_enclave=store.policy.enclave_id
                    )
                    if not vp:
                        continue
                    principal = str(vp.get("principal_id") or "")
                    if (
                        vp.get("plan_id") != pid
                        or vp.get("action") != p["action"]
                        or vp.get("params_sha256") != p["params_sha256"]
                        or vp.get("policy_digest") != p["policy_digest"]
                        or int(vp.get("plan_generation", -1)) != int(p["plan_generation"])
                        or str(vp.get("decision", "")).upper() != st
                        or principal not in store.policy.secondary_principals
                    ):
                        continue
                    verified_denial = (st, principal, json.dumps(s2, sort_keys=True, separators=(",", ":")))
                    break  # Fail-safe: signed denial wins immediately!

                if st != "APPROVED_READY" or verified_approval is not None:
                    continue
                if not isinstance(s2, dict) or not isinstance(s2.get("receipt"), dict):
                    continue
                receipt_env = s2["receipt"]
                verified_payload = verify_approval_receipt(
                    receipt_env, primary_policy.peer_receipt_pubkeys, expected_enclave=store.policy.enclave_id
                )
                if not verified_payload:
                    continue
                principal = str(verified_payload.get("principal_id") or "")
                nonce_hex = str(verified_payload.get("challenge_nonce") or "").strip()
                if (
                    verified_payload.get("plan_id") != pid
                    or verified_payload.get("action") != p["action"]
                    or verified_payload.get("params_sha256") != p["params_sha256"]
                    or verified_payload.get("policy_digest") != p["policy_digest"]
                    or int(verified_payload.get("plan_generation", -1)) != int(p["plan_generation"])
                    or verified_payload.get("stage") != "secondary"
                    or principal not in store.policy.secondary_principals
                    or not nonce_hex
                ):
                    continue
                raw_wa = s2.get("webauthn_assertion")
                if not isinstance(raw_wa, dict):
                    continue
                cred_id = str(raw_wa.get("id") or raw_wa.get("rawId") or "").strip()
                if not cred_id or verified_payload.get("credential_id") not in ("", cred_id):
                    continue
                key_info = _lookup_secondary_webauthn_key(store, principal, cred_id)
                if not key_info:
                    continue
                pub_b64, cur_sc, is_local = key_info
                expected_ch = derive_stage2_challenge(
                    enclave_id=store.policy.enclave_id,
                    plan_id=pid,
                    plan_generation=int(p["plan_generation"]),
                    action=str(p["action"]),
                    plan_digest=str(p["params_sha256"]),
                    policy_digest=str(p["policy_digest"]),
                    principal_id=principal,
                    nonce_hex=nonce_hex,
                )
                new_sc = verify_authentication(
                    credential=raw_wa,
                    expected_challenge_b64=expected_ch,
                    expected_origin=f"https://{primary_policy.portal_fqdn}",
                    expected_rp_id=primary_policy.portal_fqdn,
                    public_key_b64=pub_b64,
                    current_sign_count=cur_sc,
                )
                s2_json = json.dumps(s2, sort_keys=True, separators=(",", ":"))
                ev_hash = hashlib.sha256(s2_json.encode("utf-8")).hexdigest()
                verified_approval = (principal, ev_hash, s2_json, cred_id, new_sc, is_local)
            except Exception:
                continue

        try:
            if verified_denial is not None:
                dec, principal, _ = verified_denial
                store.apply_verified_stage2_decision(
                    plan_id=pid, decision=dec, principal_id=principal, evidence_hash="", reason=f"signed_{dec.lower()}"
                )
                applied += 1
            elif verified_approval is not None:
                principal, ev_hash, s2_json, cred_id, new_sc, is_local = verified_approval
                if is_local:
                    store.update_credential_sign_count(credential_id=cred_id, new_sign_count=new_sc)
                store.apply_verified_stage2_decision(
                    plan_id=pid, decision="APPROVED_READY", principal_id=principal, evidence_hash=ev_hash, receipt_json=s2_json
                )
                applied += 1
        except Exception:
            if errors is not None:
                errors.append("stage2_apply")
            continue
    return applied


class EstateTrackerDB:
    """Multi-hub materialized read-only-for-UI tracker DB on the primary enclave (zero signing keys)."""

    def __init__(self, db_path: Path, policies_by_enclave: Dict[str, EnclavePolicy]) -> None:
        self.db_path = Path(db_path)
        self.policies = policies_by_enclave
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), isolation_level=None, timeout=5.0)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA busy_timeout=5000")
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        return con

    def _init_db(self) -> None:
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            con.execute(
                """CREATE TABLE IF NOT EXISTS tracker_hub_cursors (
                    hub_id TEXT NOT NULL,
                    hub_instance_id TEXT NOT NULL,
                    last_cursor INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (hub_id, hub_instance_id)
                )"""
            )
            # Migrate old cursor_id-PK or global event_id UNIQUE verified_events cleanly AND reset cursors/heartbeats/pending (G4/G6/Astra-M2)
            ve_cols = {r[1]: r for r in con.execute("PRAGMA table_info(verified_events)").fetchall()}
            needs_rebuild = False
            if ve_cols:
                if int(ve_cols.get("cursor_id", (0, "", "", 0, None, 0))[5]) == 1:
                    needs_rebuild = True
                else:
                    # Detect legacy global UNIQUE(event_id) instead of UNIQUE(enclave_id, event_id)
                    for idx in con.execute("PRAGMA index_list(verified_events)").fetchall():
                        if int(idx[2]) == 1:
                            icols = [c[2] for c in con.execute(f"PRAGMA index_info('{idx[1]}')").fetchall()]
                            if icols == ["event_id"]:
                                needs_rebuild = True
                                break
            if needs_rebuild:
                con.execute("DROP TABLE IF EXISTS verified_events")
                con.execute("DROP TABLE IF EXISTS pending_events")
                con.execute("DROP TABLE IF EXISTS enclave_heartbeats")
                con.execute("DROP TABLE IF EXISTS tracker_hub_cursors")
                con.execute(
                    """CREATE TABLE IF NOT EXISTS tracker_hub_cursors (
                        hub_id TEXT NOT NULL,
                        hub_instance_id TEXT NOT NULL,
                        last_cursor INTEGER NOT NULL DEFAULT 0,
                        PRIMARY KEY (hub_id, hub_instance_id)
                    )"""
                )
            con.execute(
                """CREATE TABLE IF NOT EXISTS verified_events (
                    enclave_id TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    cursor_id INTEGER NOT NULL DEFAULT 0,
                    event_id TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL,
                    plan_id TEXT NOT NULL,
                    plan_generation INTEGER NOT NULL DEFAULT 1,
                    action TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    params_sha256 TEXT NOT NULL DEFAULT '',
                    policy_digest TEXT NOT NULL DEFAULT '',
                    expires_at INTEGER NOT NULL DEFAULT 0,
                    author_kid TEXT NOT NULL DEFAULT '',
                    signer_kid TEXT NOT NULL DEFAULT '',
                    occurred_at INTEGER NOT NULL,
                    chain_status TEXT NOT NULL,
                    PRIMARY KEY (enclave_id, seq),
                    UNIQUE (enclave_id, event_id)
                )"""
            )
            con.execute(
                """CREATE TABLE IF NOT EXISTS pending_events (
                    enclave_id TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    event_id TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL,
                    plan_id TEXT NOT NULL,
                    plan_generation INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    params_sha256 TEXT NOT NULL,
                    policy_digest TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    author_kid TEXT NOT NULL,
                    signer_kid TEXT NOT NULL,
                    occurred_at INTEGER NOT NULL,
                    PRIMARY KEY (enclave_id, seq)
                )"""
            )
            con.execute(
                """CREATE TABLE IF NOT EXISTS enclave_heartbeats (
                    enclave_id TEXT PRIMARY KEY,
                    last_seen_at INTEGER NOT NULL,
                    last_seq INTEGER NOT NULL,
                    chain_head TEXT NOT NULL,
                    gap_detected INTEGER NOT NULL DEFAULT 0
                )"""
            )
            con.execute(
                """CREATE TABLE IF NOT EXISTS tracked_escalations (
                    plan_id TEXT PRIMARY KEY,
                    enclave_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    slot_id TEXT NOT NULL,
                    public_hostname TEXT NOT NULL,
                    plan_generation INTEGER NOT NULL DEFAULT 1,
                    params_json TEXT NOT NULL DEFAULT '{}',
                    params_sha256 TEXT NOT NULL DEFAULT '',
                    policy_digest TEXT NOT NULL DEFAULT '',
                    registry_digest TEXT NOT NULL DEFAULT '',
                    exposure_expires_at INTEGER NOT NULL DEFAULT 0,
                    stage1_principal TEXT NOT NULL,
                    stage1_at INTEGER NOT NULL,
                    state TEXT NOT NULL,
                    verified_against_chain INTEGER NOT NULL DEFAULT 0,
                    expires_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                )"""
            )
            con.execute("COMMIT")
        finally:
            con.close()

    def _drain_pending_for_enclave(self, con: sqlite3.Connection, enc: str) -> int:
        """Advance contiguous verified chain head from out-of-order pending_events buffer."""
        drained = 0
        while True:
            hb = con.execute("SELECT last_seq, chain_head FROM enclave_heartbeats WHERE enclave_id=?", (enc,)).fetchone()
            expected_seq = (int(hb["last_seq"]) + 1) if hb else 1
            expected_prev = str(hb["chain_head"]) if hb else GENESIS_HASH
            nxt = con.execute("SELECT * FROM pending_events WHERE enclave_id=? AND seq=?", (enc, expected_seq)).fetchone()
            if not nxt:
                break
            gap = 0 if str(nxt["prev_hash"]) == expected_prev else 1
            con.execute(
                """INSERT OR IGNORE INTO verified_events
                   (enclave_id, seq, cursor_id, event_id, prev_hash, event_hash, plan_id, plan_generation,
                    action, event_type, stage, principal_id, params_sha256, policy_digest, expires_at,
                    author_kid, signer_kid, occurred_at, chain_status)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    enc, int(nxt["seq"]), int(nxt["seq"]), nxt["event_id"], nxt["prev_hash"], nxt["event_hash"],
                    nxt["plan_id"], int(nxt["plan_generation"]), nxt["action"], nxt["event_type"], nxt["stage"],
                    nxt["principal_id"], nxt["params_sha256"], nxt["policy_digest"], int(nxt["expires_at"]),
                    nxt["author_kid"], nxt["signer_kid"], int(nxt["occurred_at"]), ("OK" if gap == 0 else "CHAIN_GAP"),
                ),
            )
            con.execute("DELETE FROM pending_events WHERE enclave_id=? AND seq=?", (enc, expected_seq))
            con.execute(
                """INSERT INTO enclave_heartbeats (enclave_id, last_seen_at, last_seq, chain_head, gap_detected)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(enclave_id) DO UPDATE SET
                       last_seen_at=MAX(enclave_heartbeats.last_seen_at, excluded.last_seen_at),
                       last_seq=excluded.last_seq,
                       chain_head=excluded.chain_head,
                       gap_detected=MAX(enclave_heartbeats.gap_detected, excluded.gap_detected)""",
                (enc, int(nxt["occurred_at"]), int(nxt["seq"]), nxt["event_hash"], gap),
            )
            drained += 1
        return drained

    def poll_once(self, hub: HubClient, *, now_ts: Optional[int] = None) -> Dict[str, Any]:
        hub_id = getattr(hub, "hub_id", "hub-a")
        hz = hub.healthz() if hasattr(hub, "healthz") else {"ok": True, "hub_instance_id": "default"}
        if not hz.get("ok"):
            return {"hub_ok": False, "verified": 0, "rejected": 0, "escalations": 0, "forks": 0}
        inst_id = str(hz.get("hub_instance_id") or "default")

        con = self._connect()
        try:
            row_cur = con.execute(
                "SELECT last_cursor FROM tracker_hub_cursors WHERE hub_id=? AND hub_instance_id=?",
                (hub_id, inst_id),
            ).fetchone()
            last_cursor = int(row_cur["last_cursor"]) if row_cur else 0
        finally:
            con.close()

        # Perform ALL network calls BEFORE opening BEGIN IMMEDIATE, paginating events AND per-enclave escalations (Astra-H2)!
        all_events: List[Dict[str, Any]] = []
        all_heartbeats: List[Dict[str, Any]] = []
        page_cursor = last_cursor
        for _ in range(25):
            resp = hub.fetch_events(since_cursor=page_cursor, limit=200)
            if not resp.get("ok"):
                return {"hub_ok": False, "verified": 0, "rejected": 0, "escalations": 0, "forks": 0}
            resp_inst = str(resp.get("hub_instance_id") or inst_id)
            if resp_inst != inst_id:
                inst_id = resp_inst
                last_cursor = 0
                page_cursor = 0
                all_events.clear()
                resp = hub.fetch_events(since_cursor=0, limit=200)
                if not resp.get("ok"):
                    return {"hub_ok": False, "verified": 0, "rejected": 0, "escalations": 0, "forks": 0}
            batch = list(resp.get("events", []))
            all_events.extend(batch)
            all_heartbeats = list(resp.get("heartbeats", []))
            # R2-1: Follow hub has_more flag when byte-capped pagination returns < 200 rows!
            has_more_ev = resp.get("has_more")
            if has_more_ev is None:
                has_more_ev = len(batch) >= 200
            if not has_more_ev or not batch:
                break
            nxt_c = int(resp.get("next_cursor") or max((int(e.get("cursor_id", 0)) for e in batch), default=page_cursor))
            if nxt_c <= page_cursor:
                break
            page_cursor = nxt_c

        all_escalations: List[Dict[str, Any]] = []
        seen_esc_pids = set()
        esc_fetch_ok = True
        legacy_all_done = False
        for enc_name in sorted(self.policies.keys()):
            if legacy_all_done:
                break
            offset = 0
            for _ in range(25):
                try:
                    er = hub.fetch_escalations(state="PENDING_SECONDARY", enclave=enc_name, limit=200, offset=offset)
                except TypeError:
                    try:
                        er = hub.fetch_escalations(state="ALL", enclave=enc_name)
                    except TypeError:
                        er = hub.fetch_escalations(state="ALL")
                        legacy_all_done = True
                    if not er.get("ok"):
                        esc_fetch_ok = False
                    else:
                        for item_e in er.get("escalations", []):
                            pid_k = str(item_e.get("plan_id", ""))
                            if pid_k not in seen_esc_pids:
                                seen_esc_pids.add(pid_k)
                                all_escalations.append(item_e)
                    break
                except Exception:
                    esc_fetch_ok = False
                    break
                if not er.get("ok"):
                    esc_fetch_ok = False
                    break
                ebatch = list(er.get("escalations", []))
                for item_e in ebatch:
                    pid_k = str(item_e.get("plan_id", ""))
                    if pid_k not in seen_esc_pids:
                        seen_esc_pids.add(pid_k)
                        all_escalations.append(item_e)
                if not er.get("has_more") or not ebatch:
                    break
                offset = int(er.get("next_offset") or (offset + len(ebatch)))
            # R2-1: NEVER break outer enclave loop on one enclave's error — continue polling remaining enclaves!

        now_val = int(time.time()) if now_ts is None else int(now_ts)
        verified = 0
        rejected = 0
        forks = 0
        new_cursor = last_cursor
        touched_enclaves = set()

        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            for item in all_events:
                try:
                    cid = int(item["cursor_id"])
                except Exception:
                    rejected += 1
                    continue
                try:
                    enc = str(item["enclave_id"])
                    env = item["envelope"]
                    pol = self.policies.get(enc)
                    if not pol or not isinstance(env, dict):
                        rejected += 1
                        new_cursor = max(new_cursor, cid)
                        continue
                    if not verify_event(env, pol.peer_event_pubkeys, expected_enclave=enc):
                        rejected += 1
                        new_cursor = max(new_cursor, cid)
                        continue
                    p = env["payload"]
                    ev_seq = int(p["seq"])
                    ev_occ = int(p["occurred_at"])
                    ev_prev = str(p["prev_hash"])
                    ev_hash = str(env["event_hash"])
                    ev_id = str(p["event_id"])
                    ev_plan_id = str(p["plan_id"])
                    ev_gen = int(p.get("plan_generation", 1))
                    ev_exp = int(p.get("expires_at", 0))
                    ev_action = str(p["action"])
                    ev_type = str(p["event_type"])
                    ev_stage = str(p["stage"])
                    ev_principal = str(p["principal_id"])
                    ev_params_sha = str(p.get("params_sha256", ""))
                    ev_pol_dig = str(p.get("policy_digest", ""))
                    ev_author = str(p.get("issuer_kid", ""))
                    ev_signer = str(env.get("kid", ""))
                except Exception:
                    rejected += 1
                    new_cursor = max(new_cursor, cid)
                    continue

                # B-2 fix: Check (enclave_id, seq) BEFORE modifying chain head!
                existing = con.execute(
                    "SELECT event_hash FROM verified_events WHERE enclave_id=? AND seq=?",
                    (enc, ev_seq),
                ).fetchone()
                if existing:
                    if str(existing["event_hash"]) != ev_hash:
                        # Equivocation / FORK detected!
                        forks += 1
                        con.execute("UPDATE verified_events SET chain_status='FORK' WHERE enclave_id=? AND seq=?", (enc, ev_seq))
                        con.execute("UPDATE enclave_heartbeats SET gap_detected=1 WHERE enclave_id=?", (enc,))
                    # Idempotent duplicate -> DO NOT touch chain head!
                    new_cursor = max(new_cursor, cid)
                    continue

                hb = con.execute("SELECT last_seq, chain_head FROM enclave_heartbeats WHERE enclave_id=?", (enc,)).fetchone()
                expected_seq = (int(hb["last_seq"]) + 1) if hb else 1
                expected_prev = str(hb["chain_head"]) if hb else GENESIS_HASH
                if ev_seq > expected_seq:
                    # Out-of-order event from multi-hub arrival -> check for FORK in pending_events BEFORE buffering! (G5)
                    ex_pend = con.execute(
                        "SELECT event_hash FROM pending_events WHERE enclave_id=? AND seq=?",
                        (enc, ev_seq),
                    ).fetchone()
                    if ex_pend:
                        if str(ex_pend["event_hash"]) != ev_hash:
                            forks += 1
                            con.execute(
                                """INSERT INTO enclave_heartbeats (enclave_id, last_seen_at, last_seq, chain_head, gap_detected)
                                   VALUES (?, ?, 0, ?, 1)
                                   ON CONFLICT(enclave_id) DO UPDATE SET gap_detected=1""",
                                (enc, ev_occ, GENESIS_HASH),
                            )
                        new_cursor = max(new_cursor, cid)
                        continue
                    con.execute(
                        """INSERT OR IGNORE INTO pending_events
                           (enclave_id, seq, event_id, prev_hash, event_hash, plan_id, plan_generation,
                            action, event_type, stage, principal_id, params_sha256, policy_digest, expires_at,
                            author_kid, signer_kid, occurred_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (
                            enc, ev_seq, ev_id, ev_prev, ev_hash, ev_plan_id, ev_gen,
                            ev_action, ev_type, ev_stage, ev_principal, ev_params_sha, ev_pol_dig,
                            ev_exp, ev_author, ev_signer, ev_occ,
                        ),
                    )
                    new_cursor = max(new_cursor, cid)
                    touched_enclaves.add(enc)
                    continue

                gap = 0 if (ev_seq == expected_seq and ev_prev == expected_prev) else 1
                con.execute(
                    """INSERT OR IGNORE INTO verified_events
                       (enclave_id, seq, cursor_id, event_id, prev_hash, event_hash, plan_id, plan_generation,
                        action, event_type, stage, principal_id, params_sha256, policy_digest, expires_at,
                        author_kid, signer_kid, occurred_at, chain_status)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        enc, ev_seq, cid, ev_id, ev_prev, ev_hash, ev_plan_id, ev_gen,
                        ev_action, ev_type, ev_stage, ev_principal, ev_params_sha, ev_pol_dig, ev_exp,
                        ev_author, ev_signer, ev_occ, ("OK" if gap == 0 else "CHAIN_GAP"),
                    ),
                )
                con.execute(
                    """INSERT INTO enclave_heartbeats (enclave_id, last_seen_at, last_seq, chain_head, gap_detected)
                       VALUES (?, ?, ?, ?, ?)
                       ON CONFLICT(enclave_id) DO UPDATE SET
                           last_seen_at=MAX(enclave_heartbeats.last_seen_at, excluded.last_seen_at),
                           last_seq=excluded.last_seq,
                           chain_head=excluded.chain_head,
                           gap_detected=MAX(enclave_heartbeats.gap_detected, excluded.gap_detected)""",
                    (enc, ev_occ, ev_seq, ev_hash, gap),
                )
                verified += 1
                verified += self._drain_pending_for_enclave(con, enc)
                new_cursor = max(new_cursor, cid)
                touched_enclaves.add(enc)

            # Signed heartbeat verification + strict exact chain-head match + monotonic freshness
            for hb_row in all_heartbeats:
                try:
                    enc = str(hb_row.get("enclave_id", ""))
                    pol = self.policies.get(enc)
                    hb_env = hb_row.get("envelope")
                    if not pol or not isinstance(hb_env, dict):
                        continue
                    if not verify_heartbeat(hb_env, pol.peer_event_pubkeys, expected_enclave=enc):
                        continue
                    hb_payload = hb_env["payload"]
                    seen = int(hb_payload.get("observed_at", 0))
                    hb_seq = int(hb_payload.get("last_seq", 0))
                    hb_head = str(hb_payload.get("chain_head", ""))
                except Exception:
                    continue
                existing_hb = con.execute("SELECT last_seen_at, last_seq, chain_head, gap_detected FROM enclave_heartbeats WHERE enclave_id=?", (enc,)).fetchone()
                has_bad = con.execute(
                    "SELECT 1 FROM verified_events WHERE enclave_id=? AND chain_status IN ('CHAIN_GAP','FORK') LIMIT 1",
                    (enc,),
                ).fetchone() is not None
                has_pending = con.execute("SELECT 1 FROM pending_events WHERE enclave_id=? LIMIT 1", (enc,)).fetchone() is not None
                if existing_hb:
                    prev_seen = int(existing_hb["last_seen_at"])
                    tracked_seq = int(existing_hb["last_seq"])
                    tracked_head = str(existing_hb["chain_head"])
                    prev_gap = int(existing_hb["gap_detected"])
                    if seen < prev_seen:
                        tail_gap = prev_gap
                    elif has_bad or has_pending or hb_seq > tracked_seq or (hb_seq == tracked_seq and hb_head != tracked_head):
                        tail_gap = 1
                    elif hb_seq == tracked_seq and hb_head == tracked_head:
                        tail_gap = 0
                    else:
                        tail_gap = prev_gap
                    new_seen = max(prev_seen, seen)
                    con.execute(
                        "UPDATE enclave_heartbeats SET last_seen_at=?, gap_detected=? WHERE enclave_id=?",
                        (new_seen, tail_gap, enc),
                    )
                else:
                    tail_gap = 1 if hb_seq > 0 else 0
                    con.execute(
                        "INSERT INTO enclave_heartbeats (enclave_id, last_seen_at, last_seq, chain_head, gap_detected) VALUES (?, ?, 0, ?, ?)",
                        (enc, seen, GENESIS_HASH, tail_gap),
                    )

            con.execute(
                """INSERT INTO tracker_hub_cursors (hub_id, hub_instance_id, last_cursor)
                   VALUES (?, ?, ?)
                   ON CONFLICT(hub_id, hub_instance_id) DO UPDATE SET last_cursor=MAX(tracker_hub_cursors.last_cursor, excluded.last_cursor)""",
                (hub_id, inst_id, new_cursor),
            )

            # B3 + Round-2 N2: Escalation verification with ADVISORY-ONLY hub state!
            esc_cnt = 0
            for e in all_escalations:
                try:
                    pid = str(e["plan_id"])
                    enc = str(e["enclave_id"])
                    s1_p = str(e["stage1_principal"])
                except Exception:
                    continue
                ev_match = con.execute(
                    """SELECT action, plan_generation, params_sha256, policy_digest, principal_id, expires_at
                       FROM verified_events
                       WHERE plan_id=? AND enclave_id=? AND event_type='STAGE1_APPROVED' AND principal_id=?""",
                    (pid, enc, s1_p),
                ).fetchone()
                if not ev_match:
                    continue
                if (
                    str(e.get("action", "")) != str(ev_match["action"])
                    or int(e.get("plan_generation", -1)) != int(ev_match["plan_generation"])
                    or str(e.get("params_sha256", "")) != str(ev_match["params_sha256"])
                    or str(e.get("policy_digest", "")) != str(ev_match["policy_digest"])
                ):
                    continue
                try:
                    parsed_params = json.loads(str(e.get("params_json") or "{}"))
                    if not isinstance(parsed_params, dict):
                        continue
                except Exception:
                    continue
                recomputed_digest = compute_plan_digest(
                    enclave_id=enc,
                    action=str(ev_match["action"]),
                    slot_id=str(e.get("slot_id", "")),
                    public_hostname=str(e.get("public_hostname", "")),
                    plan_generation=int(ev_match["plan_generation"]),
                    params=parsed_params,
                    registry_digest=str(e.get("registry_digest", "")),
                    policy_digest=str(ev_match["policy_digest"]),
                    exposure_expires_at=int(e.get("exposure_expires_at", 0)),
                )
                if recomputed_digest != str(ev_match["params_sha256"]):
                    continue

                # Derive authoritative state strictly from verified signed origin events or signed expires_at (NEVER untrusted hub state!)
                term_ev = con.execute(
                    """SELECT event_type, occurred_at FROM verified_events
                       WHERE enclave_id=? AND plan_id=? AND event_type IN
                       ('PLAN_APPROVED_READY','PLAN_EXECUTING','PLAN_EXECUTED','PLAN_FAILED','PLAN_OUTCOME_UNKNOWN','PLAN_DENIED','PLAN_CANCELLED','PLAN_REVOKED','PLAN_EXPIRED')
                       ORDER BY seq DESC LIMIT 1""",
                    (enc, pid),
                ).fetchone()
                signed_exp = int(ev_match["expires_at"] or 0)
                if term_ev:
                    auth_state = TERMINAL_EVENT_TO_STATE.get(str(term_ev["event_type"]), "PENDING_SECONDARY")
                    upd_at = int(term_ev["occurred_at"])
                elif signed_exp > 0 and now_val >= signed_exp:
                    auth_state = "EXPIRED"
                    upd_at = signed_exp
                else:
                    auth_state = "PENDING_SECONDARY"
                    upd_at = int(e.get("stage1_at", now_val))

                con.execute(
                    """INSERT INTO tracked_escalations
                       (plan_id, enclave_id, action, slot_id, public_hostname, plan_generation,
                        params_json, params_sha256, policy_digest, registry_digest, exposure_expires_at,
                        stage1_principal, stage1_at, state, verified_against_chain, expires_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                       ON CONFLICT(plan_id) DO UPDATE SET
                           state=excluded.state,
                           verified_against_chain=1,
                           updated_at=MAX(tracked_escalations.updated_at, excluded.updated_at)""",
                    (
                        pid, enc, str(ev_match["action"]), str(e.get("slot_id", "")),
                        str(e.get("public_hostname", "")), int(ev_match["plan_generation"]),
                        str(e.get("params_json") or "{}"), str(ev_match["params_sha256"]),
                        str(ev_match["policy_digest"]), str(e.get("registry_digest", "")),
                        int(e.get("exposure_expires_at", 0)),
                        str(ev_match["principal_id"]), int(e["stage1_at"]), auth_state,
                        signed_exp or int(e.get("expires_at", 0)), upd_at,
                    ),
                )
                esc_cnt += 1

            # Also refresh existing tracked_escalations against any newly arrived verified origin terminal events!
            for row_te in con.execute("SELECT plan_id, enclave_id, expires_at FROM tracked_escalations WHERE state='PENDING_SECONDARY'").fetchall():
                term_ev = con.execute(
                    """SELECT event_type, occurred_at FROM verified_events
                       WHERE enclave_id=? AND plan_id=? AND event_type IN
                       ('PLAN_APPROVED_READY','PLAN_EXECUTING','PLAN_EXECUTED','PLAN_FAILED','PLAN_OUTCOME_UNKNOWN','PLAN_DENIED','PLAN_CANCELLED','PLAN_REVOKED','PLAN_EXPIRED')
                       ORDER BY seq DESC LIMIT 1""",
                    (row_te["enclave_id"], row_te["plan_id"]),
                ).fetchone()
                if term_ev:
                    con.execute(
                        "UPDATE tracked_escalations SET state=?, updated_at=? WHERE plan_id=?",
                        (TERMINAL_EVENT_TO_STATE[str(term_ev["event_type"])], int(term_ev["occurred_at"]), row_te["plan_id"]),
                    )
                elif int(row_te["expires_at"]) > 0 and now_val >= int(row_te["expires_at"]):
                    con.execute(
                        "UPDATE tracked_escalations SET state='EXPIRED', updated_at=? WHERE plan_id=?",
                        (int(row_te["expires_at"]), row_te["plan_id"]),
                    )

            con.execute("COMMIT")
            return {"hub_ok": esc_fetch_ok, "verified": verified, "rejected": rejected, "escalations": esc_cnt, "forks": forks}
        except Exception:
            con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def poll_all_hubs(self, hubs: Sequence[HubClient], *, now_ts: Optional[int] = None) -> Dict[str, Any]:
        """Poll every configured hub independently with per-hub error isolation & truthful hubs_ok accounting (Q3/Astra-M1)."""
        totals = {"verified": 0, "rejected": 0, "escalations": 0, "forks": 0, "hubs_ok": 0, "hubs_err": 0}
        for h in hubs:
            try:
                r = self.poll_once(h, now_ts=now_ts)
                totals["verified"] += int(r.get("verified", 0))
                totals["rejected"] += int(r.get("rejected", 0))
                totals["escalations"] += int(r.get("escalations", 0))
                totals["forks"] += int(r.get("forks", 0))
                if r.get("hub_ok", True):
                    totals["hubs_ok"] += 1
                else:
                    totals["hubs_err"] += 1
            except Exception:
                totals["hubs_err"] += 1
        return totals
