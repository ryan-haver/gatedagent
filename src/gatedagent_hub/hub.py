#!/usr/bin/env python3
"""GatedAgent Zero-Signing-Key Multi-Enclave Approval Hub (mTLS Mailbox & Signed Event Feed).

Security model:
  - Runs as an isolated OS user (`gatedagent-hub`) with its own SQLite WAL database.
  - Holds ZERO signing keys — it is an authenticated durable mailbox/index only.
  - Enforces strict mTLS client-certificate CN -> enclave/role mapping:
      * Enclave peers (`broker-<enclave>`, `<enclave>-p1..p9`) may publish & read ONLY their own enclave.
      * Primary Estate Tracker (`broker-<primary>`, `<primary>-p1..p9`, `<admin-cn>`) may read ALL enclaves'
        signed status events & pending Stage-2 escalations, and primary signing peers / estate admin may
        post signed Stage-2 decisions.
      * Dedicated `cert-publisher` may ONLY upload public TLS certificate chains (`POST /v1/certs/*`).
  - Deduplicates events idempotently on `(enclave_id, event_id)`, enforces bounded payload size
    and per-enclave rate/storage limits, and NEVER accepts caller-supplied `enclave` overrides.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import socket
import sqlite3
import ssl
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

MAX_BODY_BYTES = 65536
MAX_EVENT_BYTES = 16384
MAX_EVIDENCE_BYTES = 16384
MAX_PAGE_BYTES = 1_500_000  # Always well below client's 4 MiB response cap (R2-1)
MAX_EVENTS_PER_ENCLAVE = 250000
EVENT_ID_RE = re.compile(r"^[a-zA-Z0-9_.:-]{4,64}$")
PLAN_ID_RE = re.compile(r"^[a-zA-Z0-9_.:-]{4,64}$")
ENCLAVE_RE = re.compile(r"^[a-z][a-z0-9_-]{1,23}$")
FQDN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
PEER_KID_RE = re.compile(r"^[a-z][a-z0-9_-]{1,23}-p[1-9]$")


def cn_to_identity(
    cn: str,
    *,
    primary_enclave: str = "primary",
    admin_cn: str = "estate-admin",
    cert_publisher_cn: str = "cert-publisher",
) -> Tuple[Optional[str], Optional[str]]:
    """Map verified mTLS client cert CN -> (enclave_id, role).

    Accepted CN formats:
      - <admin_cn> (default `estate-admin`) -> ("admin", "estate_admin")
      - <cert_publisher_cn> (default `cert-publisher`) -> ("certs", "cert_publisher") [ONLY /v1/certs/* POST]
      - broker-<enclave> -> (<enclave>, "estate_tracker" if primary_enclave else "enclave_peer")
      - <enclave>-p[1-9] -> (<enclave>, "estate_tracker" if primary_enclave else "enclave_peer")
    """
    if cn == admin_cn:
        return "admin", "estate_admin"
    if cn == cert_publisher_cn:
        return "certs", "cert_publisher"
    m_b = re.fullmatch(r"broker-([a-z][a-z0-9_-]{1,23})", cn)
    if m_b:
        enc = m_b.group(1)
        return enc, ("estate_tracker" if enc == primary_enclave else "enclave_peer")
    m_p = re.fullmatch(r"([a-z][a-z0-9_-]{1,23})-p([1-9])", cn)
    if m_p:
        enc = m_p.group(1)
        return enc, ("estate_tracker" if enc == primary_enclave else "enclave_peer")
    return None, None


class ApprovalHubStore:
    """Thread-safe SQLite WAL durable mailbox for signed approval events & Stage-2 escalations."""

    def __init__(
        self,
        db_path: Path,
        *,
        max_events_per_enclave: int = MAX_EVENTS_PER_ENCLAVE,
        primary_enclave: str = "primary",
        admin_cn: str = "estate-admin",
        cert_publisher_cn: str = "cert-publisher",
    ) -> None:
        self.db_path = Path(db_path)
        self.max_events_per_enclave = max_events_per_enclave
        self.primary_enclave = primary_enclave
        self.admin_cn = admin_cn
        self.cert_publisher_cn = cert_publisher_cn
        self._lock = threading.Lock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), isolation_level=None)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=FULL")
        return con

    def _init_db(self) -> None:
        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                con.execute(
                    """CREATE TABLE IF NOT EXISTS hub_meta (
                        id INTEGER PRIMARY KEY CHECK(id = 1),
                        hub_instance_id TEXT NOT NULL,
                        created_at INTEGER NOT NULL
                    )"""
                )
                row_meta = con.execute("SELECT hub_instance_id FROM hub_meta WHERE id = 1").fetchone()
                if row_meta:
                    self.hub_instance_id = str(row_meta["hub_instance_id"])
                else:
                    self.hub_instance_id = f"hubi_{secrets.token_hex(12)}"
                    con.execute(
                        "INSERT INTO hub_meta (id, hub_instance_id, created_at) VALUES (1, ?, ?)",
                        (self.hub_instance_id, int(time.time())),
                    )
                con.execute(
                    """CREATE TABLE IF NOT EXISTS peer_public_certs (
                        fqdn TEXT NOT NULL,
                        peer_kid TEXT NOT NULL,
                        cert_pem TEXT NOT NULL,
                        published_by TEXT NOT NULL,
                        published_at INTEGER NOT NULL,
                        PRIMARY KEY (fqdn, peer_kid)
                    )"""
                )
                con.execute(
                    """CREATE TABLE IF NOT EXISTS signed_events (
                        cursor_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        enclave_id TEXT NOT NULL,
                        event_id TEXT NOT NULL,
                        stream_id TEXT NOT NULL,
                        seq INTEGER NOT NULL,
                        plan_id TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        occurred_at INTEGER NOT NULL,
                        received_at INTEGER NOT NULL,
                        caller_cn TEXT NOT NULL,
                        envelope_json TEXT NOT NULL,
                        UNIQUE(enclave_id, event_id)
                    )"""
                )
                con.execute(
                    """CREATE TABLE IF NOT EXISTS escalations (
                        plan_id TEXT PRIMARY KEY,
                        enclave_id TEXT NOT NULL,
                        action TEXT NOT NULL,
                        slot_id TEXT NOT NULL,
                        public_hostname TEXT NOT NULL,
                        plan_generation INTEGER NOT NULL,
                        params_json TEXT NOT NULL DEFAULT '{}',
                        params_sha256 TEXT NOT NULL,
                        policy_digest TEXT NOT NULL,
                        registry_digest TEXT NOT NULL DEFAULT '',
                        exposure_expires_at INTEGER NOT NULL DEFAULT 0,
                        stage1_principal TEXT NOT NULL,
                        stage1_at INTEGER NOT NULL,
                        stage1_evidence_json TEXT NOT NULL,
                        expires_at INTEGER NOT NULL,
                        state TEXT NOT NULL DEFAULT 'PENDING_SECONDARY',
                        stage2_assertion_json TEXT NOT NULL DEFAULT '',
                        stage2_at INTEGER NOT NULL DEFAULT 0,
                        stage2_by TEXT NOT NULL DEFAULT '',
                        updated_at INTEGER NOT NULL
                    )"""
                )
                ecols = {r[1] for r in con.execute("PRAGMA table_info(escalations)").fetchall()}
                for col, ddl in (
                    ("params_json", "TEXT NOT NULL DEFAULT '{}'"),
                    ("registry_digest", "TEXT NOT NULL DEFAULT ''"),
                    ("exposure_expires_at", "INTEGER NOT NULL DEFAULT 0"),
                ):
                    if col not in ecols:
                        con.execute(f"ALTER TABLE escalations ADD COLUMN {col} {ddl}")
                con.execute(
                    """CREATE TABLE IF NOT EXISTS heartbeats (
                        enclave_id TEXT PRIMARY KEY,
                        last_seen_at INTEGER NOT NULL,
                        caller_cn TEXT NOT NULL,
                        last_seq INTEGER NOT NULL DEFAULT 0,
                        policy_digest TEXT NOT NULL DEFAULT '',
                        envelope_json TEXT NOT NULL DEFAULT ''
                    )"""
                )
                hcols = {r[1] for r in con.execute("PRAGMA table_info(heartbeats)").fetchall()}
                if "envelope_json" not in hcols:
                    con.execute("ALTER TABLE heartbeats ADD COLUMN envelope_json TEXT NOT NULL DEFAULT ''")
                con.execute("COMMIT")
            except Exception:
                con.execute("ROLLBACK")
                raise
            finally:
                con.close()

    def health_metrics(self) -> Dict[str, Any]:
        """Return per-enclave event counts & capacity utilization for monitoring (Gate 4)."""
        with self._lock:
            con = self._connect()
            try:
                rows = con.execute(
                    """SELECT enclave_id, COUNT(*) AS cnt, SUM(received_at >= ?) AS recent
                       FROM signed_events GROUP BY enclave_id ORDER BY enclave_id""", (int(time.time()) - 86400,)
                ).fetchall()
                counts = {str(r["enclave_id"]): int(r["cnt"]) for r in rows}
            finally:
                con.close()
        cap = max(1, int(self.max_events_per_enclave))
        max_pct = round(max((100.0 * c / cap for c in counts.values()), default=0.0), 2)
        return {
            "event_counts": counts,
            "capacity_days_at_24h_rate": {
                str(r["enclave_id"]): round(max(0, cap - r["cnt"]) / r["recent"], 2) if r["recent"] else None
                for r in rows
            },
            "max_events_per_enclave": cap,
            "max_capacity_pct": max_pct,
        }

    def publish_event(self, caller_cn: str, caller_enclave: str, body: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        if "enclave" in body:
            return HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "ENCLAVE_FIELD_FORBIDDEN"}
        envelope = body.get("envelope")
        if not isinstance(envelope, dict) or not isinstance(envelope.get("payload"), dict):
            return HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "INVALID_ENVELOPE"}
        payload = envelope["payload"]
        ev_enclave = str(payload.get("enclave_id", ""))
        if caller_enclave != "admin" and ev_enclave != caller_enclave:
            return HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "CROSS_ENCLAVE_EVENT_DENIED"}
        if not ENCLAVE_RE.fullmatch(ev_enclave):
            return HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "INVALID_ENCLAVE_ID"}
        ev_id = str(payload.get("event_id", ""))
        if not EVENT_ID_RE.fullmatch(ev_id):
            return HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "INVALID_EVENT_ID"}
        stream_id = str(payload.get("stream_id", ev_enclave))
        seq = int(payload.get("seq", 0))
        plan_id = str(payload.get("plan_id", ""))
        event_type = str(payload.get("event_type", ""))
        occurred_at = int(payload.get("occurred_at", 0))
        policy_digest = str(payload.get("policy_digest", ""))
        now = int(time.time())
        env_json = json.dumps(envelope, sort_keys=True, separators=(",", ":"))
        if len(env_json.encode("utf-8")) > MAX_EVENT_BYTES:
            return HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"ok": False, "error_code": "EVENT_TOO_LARGE"}

        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                existing = con.execute(
                    "SELECT cursor_id FROM signed_events WHERE enclave_id=? AND event_id=?",
                    (ev_enclave, ev_id),
                ).fetchone()
                if existing:
                    con.execute("COMMIT")
                    return HTTPStatus.OK, {"ok": True, "deduplicated": True, "cursor_id": int(existing["cursor_id"])}
                cnt = int(con.execute("SELECT COUNT(*) FROM signed_events WHERE enclave_id=?", (ev_enclave,)).fetchone()[0])
                if cnt >= self.max_events_per_enclave:
                    con.execute("ROLLBACK")
                    return HTTPStatus.INSUFFICIENT_STORAGE, {"ok": False, "error_code": "ENCLAVE_EVENT_QUOTA_EXCEEDED"}
                cur = con.execute(
                    """INSERT INTO signed_events
                       (enclave_id, event_id, stream_id, seq, plan_id, event_type, occurred_at, received_at, caller_cn, envelope_json)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (ev_enclave, ev_id, stream_id, seq, plan_id, event_type, occurred_at, now, caller_cn, env_json),
                )
                con.execute(
                    """INSERT INTO heartbeats (enclave_id, last_seen_at, caller_cn, last_seq, policy_digest)
                       VALUES (?, ?, ?, ?, ?)
                       ON CONFLICT(enclave_id) DO UPDATE SET
                           last_seen_at=excluded.last_seen_at,
                           caller_cn=excluded.caller_cn,
                           last_seq=MAX(heartbeats.last_seq, excluded.last_seq),
                           policy_digest=CASE WHEN excluded.policy_digest != '' THEN excluded.policy_digest ELSE heartbeats.policy_digest END""",
                    (ev_enclave, now, caller_cn, seq, policy_digest),
                )
                con.execute("COMMIT")
                return HTTPStatus.OK, {"ok": True, "deduplicated": False, "cursor_id": int(cur.lastrowid)}
            except Exception:
                con.execute("ROLLBACK")
                raise
            finally:
                con.close()

    def list_events(self, caller_enclave: str, role: str, since_cursor: int = 0, limit: int = 100) -> Tuple[int, Dict[str, Any]]:
        limit = max(1, min(500, int(limit)))
        since_cursor = max(0, int(since_cursor))
        with self._lock:
            con = self._connect()
            try:
                if role in {"estate_admin", "estate_tracker"}:
                    rows = con.execute(
                        "SELECT cursor_id, enclave_id, event_id, received_at, caller_cn, envelope_json FROM signed_events WHERE cursor_id > ? ORDER BY cursor_id ASC LIMIT ?",
                        (since_cursor, limit),
                    ).fetchall()
                    hbs = con.execute("SELECT * FROM heartbeats ORDER BY enclave_id ASC").fetchall()
                else:
                    rows = con.execute(
                        "SELECT cursor_id, enclave_id, event_id, received_at, caller_cn, envelope_json FROM signed_events WHERE enclave_id = ? AND cursor_id > ? ORDER BY cursor_id ASC LIMIT ?",
                        (caller_enclave, since_cursor, limit),
                    ).fetchall()
                    hbs = con.execute("SELECT * FROM heartbeats WHERE enclave_id = ?", (caller_enclave,)).fetchall()
            finally:
                con.close()

        hb_items = []
        for h in hbs:
            hd = dict(h)
            raw_env = hd.pop("envelope_json", "") or ""
            hd["envelope"] = json.loads(raw_env) if raw_env else None
            hb_items.append(hd)
        wrapper_overhead = len(json.dumps({
            "ok": True,
            "hub_instance_id": self.hub_instance_id,
            "events": [],
            "next_cursor": since_cursor,
            "has_more": True,
            "heartbeats": hb_items,
            "observed_at": int(time.time()),
        }, sort_keys=True, separators=(",", ":")).encode("utf-8")) + 64
        items = []
        bytes_used = wrapper_overhead
        has_more = False
        for r in rows:
            item = {
                "cursor_id": int(r["cursor_id"]),
                "enclave_id": r["enclave_id"],
                "event_id": r["event_id"],
                "received_at": int(r["received_at"]),
                "caller_cn": r["caller_cn"],
                "envelope": json.loads(r["envelope_json"]),
            }
            est = len(json.dumps(item, sort_keys=True, separators=(",", ":")).encode("utf-8")) + 2
            if items and (bytes_used + est) > MAX_PAGE_BYTES:
                has_more = True
                break
            items.append(item)
            bytes_used += est
        if not has_more and len(rows) == limit:
            has_more = True
        next_cursor = items[-1]["cursor_id"] if items else since_cursor
        return HTTPStatus.OK, {
            "ok": True,
            "hub_instance_id": self.hub_instance_id,
            "events": items,
            "next_cursor": next_cursor,
            "has_more": has_more,
            "heartbeats": hb_items,
            "observed_at": int(time.time()),
        }

    def post_escalation(self, caller_cn: str, caller_enclave: str, body: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        if "enclave" in body or "approve_url" in body:
            return HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "FORBIDDEN_FIELD_IN_ESCALATION"}
        req = {"plan_id", "action", "slot_id", "public_hostname", "plan_generation", "params_sha256", "policy_digest", "stage1_principal", "stage1_at", "stage1_evidence", "expires_at"}
        opt = {"params_json", "registry_digest", "exposure_expires_at"}
        if not req.issubset(body.keys()):
            return HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "MISSING_REQUIRED_FIELDS"}
        if set(body.keys()) - req - opt:
            return HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "UNKNOWN_FIELDS_REJECTED"}
        plan_id = str(body["plan_id"])
        if not PLAN_ID_RE.fullmatch(plan_id):
            return HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "INVALID_PLAN_ID"}
        now = int(time.time())
        expires_at = int(body["expires_at"])
        ev_json = json.dumps(body["stage1_evidence"], sort_keys=True, separators=(",", ":"))
        if len(ev_json.encode("utf-8")) > MAX_EVIDENCE_BYTES:
            return HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"ok": False, "error_code": "EVIDENCE_TOO_LARGE"}

        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                # B4 fix: check duplicate BEFORE checking expires_at so lost-ack retries are idempotent!
                existing = con.execute("SELECT state, enclave_id FROM escalations WHERE plan_id=?", (plan_id,)).fetchone()
                if existing:
                    if existing["enclave_id"] != caller_enclave:
                        con.execute("ROLLBACK")
                        return HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "PLAN_ID_OWNED_BY_OTHER_ENCLAVE"}
                    con.execute("COMMIT")
                    return HTTPStatus.OK, {"ok": True, "deduplicated": True, "plan_id": plan_id, "state": existing["state"]}
                if expires_at <= now:
                    con.execute("ROLLBACK")
                    return HTTPStatus.GONE, {"ok": False, "error_code": "ESCALATION_EXPIRED"}
                if (expires_at - now) > 7200:
                    con.execute("ROLLBACK")
                    return HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "INVALID_EXPIRES_AT"}
                con.execute(
                    """INSERT INTO escalations (
                        plan_id, enclave_id, action, slot_id, public_hostname, plan_generation,
                        params_json, params_sha256, policy_digest, registry_digest, exposure_expires_at,
                        stage1_principal, stage1_at, stage1_evidence_json,
                        expires_at, state, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING_SECONDARY', ?)""",
                    (
                        plan_id, caller_enclave, str(body["action"])[:48], str(body["slot_id"])[:48],
                        str(body["public_hostname"])[:128], int(body["plan_generation"]),
                        str(body.get("params_json", "{}"))[:8192],
                        str(body["params_sha256"])[:64], str(body["policy_digest"])[:64],
                        str(body.get("registry_digest", ""))[:128], int(body.get("exposure_expires_at", 0)),
                        str(body["stage1_principal"])[:64], int(body["stage1_at"]),
                        json.dumps(body["stage1_evidence"], sort_keys=True, separators=(",", ":")),
                        expires_at, now,
                    ),
                )
                con.execute("COMMIT")
                return HTTPStatus.OK, {"ok": True, "deduplicated": False, "plan_id": plan_id, "enclave_id": caller_enclave, "state": "PENDING_SECONDARY"}
            except Exception:
                con.execute("ROLLBACK")
                raise
            finally:
                con.close()

    def upsert_heartbeat(self, caller_cn: str, caller_enclave: str, body: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        """Upsert standalone signed peer heartbeat & retain full signed envelope for tracker verification (R1-C6)."""
        env = body.get("envelope")
        if not isinstance(env, dict):
            return HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "MISSING_HEARTBEAT_ENVELOPE"}
        payload = env.get("payload")
        if not isinstance(payload, dict) or payload.get("schema") != "enclave_heartbeat/v1":
            return HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "INVALID_HEARTBEAT_SCHEMA"}
        if not str(env.get("kid", "")).strip() or not str(env.get("sig_b64", "")).strip() or not str(env.get("event_hash", "")).strip():
            return HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "UNSIGNED_HEARTBEAT_REJECTED"}
        if str(payload.get("enclave_id", "")) != caller_enclave:
            return HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "CROSS_ENCLAVE_HEARTBEAT_DENIED"}
        now = int(time.time())
        last_seq = int(payload.get("last_seq", 0))
        policy_digest = str(payload.get("policy_digest", ""))
        env_json = json.dumps(env, sort_keys=True, separators=(",", ":"))
        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                con.execute(
                    """INSERT INTO heartbeats (enclave_id, last_seen_at, caller_cn, last_seq, policy_digest, envelope_json)
                       VALUES (?, ?, ?, ?, ?, ?)
                       ON CONFLICT(enclave_id) DO UPDATE SET
                           last_seen_at=excluded.last_seen_at,
                           caller_cn=excluded.caller_cn,
                           last_seq=MAX(heartbeats.last_seq, excluded.last_seq),
                           policy_digest=CASE WHEN excluded.policy_digest != '' THEN excluded.policy_digest ELSE heartbeats.policy_digest END,
                           envelope_json=excluded.envelope_json""",
                    (caller_enclave, now, caller_cn, last_seq, policy_digest, env_json),
                )
                con.execute("COMMIT")
                return HTTPStatus.OK, {"ok": True, "enclave_id": caller_enclave, "last_seen_at": now}
            except Exception:
                con.execute("ROLLBACK")
                raise
            finally:
                con.close()

    def publish_peer_cert(self, caller_cn: str, role: str, fqdn: str, peer_kid: str, body: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        if role not in {"cert_publisher", "estate_admin"}:
            return HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "CERT_PUBLISHER_REQUIRED"}
        fqdn_l = fqdn.strip().lower()
        pk = peer_kid.strip()
        if not FQDN_RE.fullmatch(fqdn_l) or not PEER_KID_RE.fullmatch(pk):
            return HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "INVALID_CERT_TARGET"}
        cert_pem = str(body.get("cert_pem") or "").strip()
        if "BEGIN CERTIFICATE" not in cert_pem or "PRIVATE KEY" in cert_pem or len(cert_pem) > 32768:
            return HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "INVALID_PUBLIC_CERT_PEM"}
        now = int(time.time())
        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                con.execute(
                    """INSERT INTO peer_public_certs (fqdn, peer_kid, cert_pem, published_by, published_at)
                       VALUES (?, ?, ?, ?, ?)
                       ON CONFLICT(fqdn, peer_kid) DO UPDATE SET
                           cert_pem=excluded.cert_pem,
                           published_by=excluded.published_by,
                           published_at=excluded.published_at""",
                    (fqdn_l, pk, cert_pem + "\n", caller_cn, now),
                )
                con.execute("COMMIT")
                return HTTPStatus.OK, {"ok": True, "hub_instance_id": self.hub_instance_id, "fqdn": fqdn_l, "peer_kid": pk, "published_at": now}
            except Exception:
                con.execute("ROLLBACK")
                raise
            finally:
                con.close()

    def get_peer_cert(self, caller_cn: str, role: str, fqdn: str, peer_kid: str) -> Tuple[int, Dict[str, Any]]:
        fqdn_l = fqdn.strip().lower()
        pk = peer_kid.strip()
        if not FQDN_RE.fullmatch(fqdn_l) or not PEER_KID_RE.fullmatch(pk):
            return HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "INVALID_CERT_TARGET"}
        # cert_publisher is strictly write-only (POST /v1/certs/{fqdn}/{peer_kid}); peers pull ONLY their own peer_kid
        if role == "cert_publisher":
            return HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "CERT_PUBLISHER_READ_DENIED"}
        if role != "estate_admin" and caller_cn != pk:
            return HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "PEER_CERT_SCOPE_DENIED"}
        with self._lock:
            con = self._connect()
            try:
                row = con.execute(
                    "SELECT cert_pem, published_by, published_at FROM peer_public_certs WHERE fqdn=? AND peer_kid=?",
                    (fqdn_l, pk),
                ).fetchone()
            finally:
                con.close()
        if not row:
            return HTTPStatus.NOT_FOUND, {"ok": False, "error_code": "PEER_CERT_NOT_FOUND"}
        return HTTPStatus.OK, {
            "ok": True,
            "hub_instance_id": self.hub_instance_id,
            "fqdn": fqdn_l,
            "peer_kid": pk,
            "cert_pem": row["cert_pem"],
            "published_at": int(row["published_at"]),
        }

    def get_escalation(self, caller_enclave: str, role: str, plan_id: str) -> Tuple[int, Dict[str, Any]]:
        with self._lock:
            con = self._connect()
            try:
                row = con.execute("SELECT * FROM escalations WHERE plan_id=?", (plan_id,)).fetchone()
            finally:
                con.close()
        if not row:
            return HTTPStatus.NOT_FOUND, {"ok": False, "error_code": "ESCALATION_NOT_FOUND"}
        if role not in {"estate_admin", "estate_tracker"} and row["enclave_id"] != caller_enclave:
            return HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "CROSS_ENCLAVE_READ_DENIED"}
        d = dict(row)
        d["stage1_evidence"] = json.loads(d.pop("stage1_evidence_json") or "{}")
        s2 = d.pop("stage2_assertion_json") or ""
        d["stage2_assertion"] = json.loads(s2) if s2 else None
        return HTTPStatus.OK, {"ok": True, "hub_instance_id": self.hub_instance_id, "escalation": d}

    def list_escalations(
        self,
        caller_enclave: str,
        role: str,
        state_filter: str = "PENDING_SECONDARY",
        enclave_filter: str = "",
        limit: int = 200,
        offset: int = 0,
    ) -> Tuple[int, Dict[str, Any]]:
        now = int(time.time())
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                con.execute("UPDATE escalations SET state='EXPIRED', updated_at=? WHERE state='PENDING_SECONDARY' AND expires_at <= ?", (now, now))
                con.execute("COMMIT")
                target_enc = enclave_filter.strip() if role in {"estate_admin", "estate_tracker"} else caller_enclave
                order_all = "ORDER BY CASE WHEN state='PENDING_SECONDARY' THEN 0 ELSE 1 END, updated_at ASC, plan_id ASC"
                order_st = "ORDER BY updated_at ASC, plan_id ASC"
                if target_enc:
                    if state_filter == "ALL":
                        rows = con.execute(
                            f"SELECT * FROM escalations WHERE enclave_id=? {order_all} LIMIT ? OFFSET ?",
                            (target_enc, limit + 1, offset),
                        ).fetchall()
                    else:
                        rows = con.execute(
                            f"SELECT * FROM escalations WHERE enclave_id=? AND state=? {order_st} LIMIT ? OFFSET ?",
                            (target_enc, state_filter, limit + 1, offset),
                        ).fetchall()
                else:
                    if state_filter == "ALL":
                        rows = con.execute(
                            f"SELECT * FROM escalations {order_all} LIMIT ? OFFSET ?",
                            (limit + 1, offset),
                        ).fetchall()
                    else:
                        rows = con.execute(
                            f"SELECT * FROM escalations WHERE state=? {order_st} LIMIT ? OFFSET ?",
                            (state_filter, limit + 1, offset),
                        ).fetchall()
            finally:
                con.close()
        has_more = len(rows) > limit
        rows = rows[:limit]
        out = []
        bytes_used = 256  # JSON wrapper overhead
        for r in rows:
            d = dict(r)
            s1_raw = d.pop("stage1_evidence_json") or "{}"
            s2_raw = d.pop("stage2_assertion_json") or ""
            d["stage1_evidence"] = json.loads(s1_raw)
            d["stage2_assertion"] = json.loads(s2_raw) if s2_raw else None
            est = len(json.dumps(d, sort_keys=True, separators=(",", ":")).encode("utf-8")) + 2
            if out and (bytes_used + est) > MAX_PAGE_BYTES:
                has_more = True
                break
            out.append(d)
            bytes_used += est
        return HTTPStatus.OK, {
            "ok": True,
            "hub_instance_id": self.hub_instance_id,
            "escalations": out,
            "count": len(out),
            "offset": offset,
            "next_offset": offset + len(out),
            "has_more": has_more,
            "observed_at": now,
        }

    def decide_escalation(self, caller_cn: str, caller_enclave: str, role: str, plan_id: str, body: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        decision = str(body.get("decision", "")).upper()
        if decision not in {"APPROVED_READY", "DENIED", "CANCELLED"}:
            return HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "INVALID_DECISION"}
        is_primary_peer = bool(re.fullmatch(rf"{re.escape(self.primary_enclave)}-p[1-9]", caller_cn))
        now = int(time.time())
        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                row = con.execute("SELECT * FROM escalations WHERE plan_id=?", (plan_id,)).fetchone()
                if not row:
                    con.execute("ROLLBACK")
                    return HTTPStatus.NOT_FOUND, {"ok": False, "error_code": "ESCALATION_NOT_FOUND"}
                if decision == "CANCELLED":
                    if not (role == "estate_admin" or is_primary_peer) and row["enclave_id"] != caller_enclave:
                        con.execute("ROLLBACK")
                        return HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "CROSS_ENCLAVE_CANCEL_DENIED"}
                else:
                    # Strictly require primary signing peer (<primary>-pN) or estate_admin; NEVER broker-<primary>!
                    if not (role == "estate_admin" or is_primary_peer):
                        con.execute("ROLLBACK")
                        return HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "STAGE2_DECISION_REQUIRES_PRIMARY_PEER"}

                s2_json = ""
                s2 = body.get("stage2_assertion")
                if decision == "APPROVED_READY":
                    if (
                        not isinstance(s2, dict)
                        or not isinstance(s2.get("receipt"), dict)
                        or not isinstance(s2.get("webauthn_assertion"), dict)
                        or not s2["receipt"].get("sig_b64")
                        or not s2["webauthn_assertion"].get("id")
                    ):
                        con.execute("ROLLBACK")
                        return HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "INVALID_STAGE2_ASSERTION_PROOF"}
                    s2_json = json.dumps(s2, sort_keys=True, separators=(",", ":"))
                elif isinstance(s2, dict):
                    # Store signed approval_denial/v1 proof for DENIED/CANCELLED (Q3 / B-3)
                    s2_json = json.dumps(s2, sort_keys=True, separators=(",", ":"))

                # Idempotent retry when identical decision + proof already stored!
                if row["state"] != "PENDING_SECONDARY":
                    if row["state"] == decision and (row["stage2_assertion_json"] or "") == s2_json:
                        con.execute("COMMIT")
                        return HTTPStatus.OK, {"ok": True, "deduplicated": True, "plan_id": plan_id, "enclave_id": row["enclave_id"], "state": decision, "updated_at": int(row["updated_at"])}
                    con.execute("ROLLBACK")
                    return HTTPStatus.CONFLICT, {"ok": False, "error_code": f"INVALID_STATE:{row['state']}"}
                if now >= int(row["expires_at"]) and decision == "APPROVED_READY":
                    con.execute("UPDATE escalations SET state='EXPIRED', updated_at=? WHERE plan_id=?", (now, plan_id))
                    con.execute("COMMIT")
                    return HTTPStatus.CONFLICT, {"ok": False, "error_code": "ESCALATION_EXPIRED"}
                con.execute(
                    "UPDATE escalations SET state=?, stage2_assertion_json=?, stage2_at=?, stage2_by=?, updated_at=? WHERE plan_id=?",
                    (decision, s2_json, now, caller_cn, now, plan_id),
                )
                con.execute("COMMIT")
                return HTTPStatus.OK, {"ok": True, "hub_instance_id": self.hub_instance_id, "plan_id": plan_id, "enclave_id": row["enclave_id"], "state": decision, "updated_at": now}
            except Exception:
                con.execute("ROLLBACK")
                raise
            finally:
                con.close()


def _extract_client_cn(peercert: Optional[Dict[str, Any]]) -> Optional[str]:
    if not peercert:
        return None
    for rdn in peercert.get("subject", ()):
        for k, v in rdn:
            if k == "commonName":
                return str(v)
    return None


def make_handler(store: ApprovalHubStore):
    class HubHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send(self, code: int, obj: Dict[str, Any]) -> None:
            raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _caller(self) -> Tuple[Optional[str], Optional[str], Optional[str]]:
            try:
                peercert = self.connection.getpeercert()  # type: ignore[attr-defined]
            except Exception:
                peercert = None
            cn = _extract_client_cn(peercert)
            if not cn:
                return None, None, None
            enc, role = cn_to_identity(
                cn,
                primary_enclave=store.primary_enclave,
                admin_cn=store.admin_cn,
                cert_publisher_cn=store.cert_publisher_cn,
            )
            if not enc or not role:
                return None, None, None
            return cn, enc, role

        def _read_json(self) -> Optional[Dict[str, Any]]:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None
            if length < 0 or length > MAX_BODY_BYTES:
                return None
            raw = self.rfile.read(length) if length else b"{}"
            try:
                obj = json.loads(raw.decode("utf-8"))
                return obj if isinstance(obj, dict) else None
            except Exception:
                return None

        def do_GET(self) -> None:
            cn, enc, role = self._caller()
            if not cn or not enc or not role:
                self._send(HTTPStatus.UNAUTHORIZED, {"ok": False, "error_code": "MTLS_CLIENT_CERT_REQUIRED"})
                return
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path == "/healthz":
                metrics = store.health_metrics()
                self._send(HTTPStatus.OK, {
                    "ok": True,
                    "service": "approval-hub",
                    "hub_instance_id": store.hub_instance_id,
                    "signing_keys_held": 0,
                    "caller_cn": cn,
                    "enclave": enc,
                    "role": role,
                    **metrics,
                })
                return
            m_cert = re.fullmatch(r"/v1/certs/([^/]+)/([^/]+)", parsed.path)
            if m_cert:
                code, obj = store.get_peer_cert(cn, role, m_cert.group(1), m_cert.group(2))
                self._send(code, obj)
                return
            if role == "cert_publisher":
                self._send(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "CERT_PUBLISHER_SCOPE_ONLY"})
                return
            if parsed.path == "/v1/events":
                since = int((qs.get("since") or ["0"])[0])
                limit = int((qs.get("limit") or ["100"])[0])
                code, obj = store.list_events(enc, role, since_cursor=since, limit=limit)
                self._send(code, obj)
                return
            if parsed.path == "/v1/escalations":
                st = str((qs.get("state") or ["PENDING_SECONDARY"])[0])
                ef = str((qs.get("enclave") or [""])[0])
                lim = int((qs.get("limit") or ["200"])[0])
                off = int((qs.get("offset") or ["0"])[0])
                code, obj = store.list_escalations(enc, role, state_filter=st, enclave_filter=ef, limit=lim, offset=off)
                self._send(code, obj)
                return
            m_get = re.fullmatch(r"/v1/escalations/([^/]+)", parsed.path)
            if m_get:
                code, obj = store.get_escalation(enc, role, m_get.group(1))
                self._send(code, obj)
                return
            self._send(HTTPStatus.NOT_FOUND, {"ok": False, "error_code": "NOT_FOUND"})

        def do_POST(self) -> None:
            cn, enc, role = self._caller()
            if not cn or not enc or not role:
                self._send(HTTPStatus.UNAUTHORIZED, {"ok": False, "error_code": "MTLS_CLIENT_CERT_REQUIRED"})
                return
            body = self._read_json()
            if body is None:
                self._send(HTTPStatus.BAD_REQUEST, {"ok": False, "error_code": "INVALID_JSON"})
                return
            parsed = urlparse(self.path)
            m_cert = re.fullmatch(r"/v1/certs/([^/]+)/([^/]+)", parsed.path)
            if m_cert:
                code, obj = store.publish_peer_cert(cn, role, m_cert.group(1), m_cert.group(2), body)
                self._send(code, obj)
                return
            if role == "cert_publisher":
                self._send(HTTPStatus.FORBIDDEN, {"ok": False, "error_code": "CERT_PUBLISHER_SCOPE_ONLY"})
                return
            if parsed.path == "/v1/events":
                code, obj = store.publish_event(cn, enc, body)
                self._send(code, obj)
                return
            if parsed.path == "/v1/heartbeat":
                code, obj = store.upsert_heartbeat(cn, enc, body)
                self._send(code, obj)
                return
            if parsed.path == "/v1/escalations":
                code, obj = store.post_escalation(cn, enc, body)
                self._send(code, obj)
                return
            m = re.fullmatch(r"/v1/escalations/([^/]+)/decide", parsed.path)
            if m:
                code, obj = store.decide_escalation(cn, enc, role, m.group(1), body)
                self._send(code, obj)
                return
            self._send(HTTPStatus.NOT_FOUND, {"ok": False, "error_code": "NOT_FOUND"})

    return HubHandler


def build_ssl_context(server_cert: Path, server_key: Path, ca_cert: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(server_cert), keyfile=str(server_key))
    ctx.load_verify_locations(cafile=str(ca_cert))
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


class _BoundedHubTLSServer(ThreadingHTTPServer):
    """Non-blocking accept() with worker-thread TLSv1.3 handshake & bounded concurrency (R1-C3)."""
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler_cls, *, ssl_ctx: ssl.SSLContext, timeout_s: float = 10.0, max_workers: int = 64, max_per_source: int = 24, max_per_cn: int = 8) -> None:
        self._ssl_ctx = ssl_ctx
        self._timeout_s = timeout_s
        self._sem = threading.BoundedSemaphore(max_workers)
        self._max_per_source = max_per_source
        self._max_per_cn = max_per_cn
        self._src_lock = threading.Lock()
        self._src_counts: Dict[str, int] = {}
        self._cn_counts: Dict[str, int] = {}
        super().__init__(addr, handler_cls)

    def process_request(self, request, client_address) -> None:
        src = str(client_address[0]) if client_address else "unknown"
        if not self._sem.acquire(blocking=False):
            self.close_request(request)
            return
        with self._src_lock:
            if self._src_counts.get(src, 0) >= self._max_per_source:
                self._sem.release()
                self.close_request(request)
                return
            self._src_counts[src] = self._src_counts.get(src, 0) + 1
        threading.Thread(target=self._serve_conn, args=(request, client_address, src), daemon=True).start()

    def _serve_conn(self, raw_sock, client_address, src: str) -> None:
        conn = raw_sock
        authed_cn = ""

        def _hard_close() -> None:
            for s in (conn, raw_sock):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except Exception:
                    pass
                try:
                    s.close()
                except Exception:
                    pass

        watchdog = threading.Timer(self._timeout_s, _hard_close)
        watchdog.daemon = True
        watchdog.start()
        try:
            raw_sock.settimeout(self._timeout_s)
            tls_sock = self._ssl_ctx.wrap_socket(raw_sock, server_side=True, do_handshake_on_connect=False)
            conn = tls_sock
            tls_sock.settimeout(self._timeout_s)
            tls_sock.do_handshake()
            authed_cn = _extract_client_cn(tls_sock.getpeercert()) or ""
            if authed_cn:
                with self._src_lock:
                    if self._cn_counts.get(authed_cn, 0) >= self._max_per_cn:
                        authed_cn = ""
                        return
                    self._cn_counts[authed_cn] = self._cn_counts.get(authed_cn, 0) + 1
            tls_sock.settimeout(self._timeout_s)
            self.finish_request(tls_sock, client_address)
        except Exception:
            pass
        finally:
            watchdog.cancel()
            try:
                self.shutdown_request(conn)
            except Exception:
                try:
                    conn.close()
                except Exception:
                    pass
            with self._src_lock:
                c = self._src_counts.get(src, 1) - 1
                if c <= 0:
                    self._src_counts.pop(src, None)
                else:
                    self._src_counts[src] = c
                if authed_cn:
                    cc = self._cn_counts.get(authed_cn, 1) - 1
                    if cc <= 0:
                        self._cn_counts.pop(authed_cn, None)
                    else:
                        self._cn_counts[authed_cn] = cc
            self._sem.release()


def main() -> int:
    ap = argparse.ArgumentParser(description="GatedAgent Zero-Signing-Key Multi-Enclave Approval Hub")
    ap.add_argument("--bind", default=os.environ.get("APPROVAL_HUB_BIND", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("APPROVAL_HUB_PORT", "8446")))
    ap.add_argument("--db", default=os.environ.get("APPROVAL_HUB_DB", "/var/lib/gatedagent-hub/hub.db"))
    ap.add_argument("--server-cert", default=os.environ.get("APPROVAL_HUB_CERT", "/etc/gatedagent-hub/tls/server.crt"))
    ap.add_argument("--server-key", default=os.environ.get("APPROVAL_HUB_KEY", "/etc/gatedagent-hub/tls/server.key"))
    ap.add_argument("--ca-cert", default=os.environ.get("APPROVAL_HUB_CA", "/etc/gatedagent-hub/tls/ca.crt"))
    ap.add_argument("--primary-enclave", default=os.environ.get("APPROVAL_HUB_PRIMARY_ENCLAVE", "primary"))
    ap.add_argument("--admin-cn", default=os.environ.get("APPROVAL_HUB_ADMIN_CN", "estate-admin"))
    ap.add_argument("--cert-publisher-cn", default=os.environ.get("APPROVAL_HUB_CERT_PUBLISHER_CN", "cert-publisher"))
    ap.add_argument(
        "--allow-wildcard",
        action="store_true",
        default=os.environ.get("APPROVAL_HUB_ALLOW_WILDCARD", "").lower() in {"1", "true", "yes"},
        help="Explicitly allow binding 0.0.0.0 / :: (intended for isolated container networks only)",
    )
    args = ap.parse_args()

    if args.bind in {"0.0.0.0", "::", ""} and not args.allow_wildcard:
        raise SystemExit("REFUSING_TO_BIND_WILDCARD_INTERFACE (pass --allow-wildcard for container bridges)")

    store = ApprovalHubStore(
        Path(args.db),
        primary_enclave=args.primary_enclave,
        admin_cn=args.admin_cn,
        cert_publisher_cn=args.cert_publisher_cn,
    )
    ssl_ctx = build_ssl_context(Path(args.server_cert), Path(args.server_key), Path(args.ca_cert))
    httpd = _BoundedHubTLSServer((args.bind, args.port), make_handler(store), ssl_ctx=ssl_ctx)
    print(f"gatedagent-hub listening on https://{args.bind}:{args.port} (mTLS TLSv1.3, 0 signing keys, primary={args.primary_enclave})", flush=True)
    httpd.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
