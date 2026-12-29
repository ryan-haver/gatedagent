#!/usr/bin/env python3
"""Network-less HITL Change-Session Ledger Daemon (runs strictly as UID broker-ledger).

Listens on the configured local socket with per-method SO_PEERCRED UID ACLs.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any, Dict

from hitl_core.crypto import load_ed25519_private
from hitl_core.trust import load_trust_bundle
from hitl_ledger.ipc import serve_unix_rpc
from hitl_ledger.store import LedgerStore

SOCK_PATH = os.environ.get("HITL_LEDGER_SOCK", "/run/gatedagent/ledger.sock")
DB_PATH = os.environ.get("HITL_LEDGER_DB", "/var/lib/gatedagent/sessions/ledger.db")
TRUST_PATH = os.environ.get("HITL_TRUST_PATH", "/etc/gatedagent/trust.json")
LEDGER_KEY_PATH = os.environ.get("HITL_LEDGER_KEY", "/etc/gatedagent/keys/ledger.key")

WORKERS = ("broker-pve", "broker-fleet", "broker-edge", "broker-unifi")
WORKER_USER_TO_DOMAIN = {
    "broker-pve": "pve",
    "broker-fleet": "fleet",
    "broker-edge": "edge",
    "broker-unifi": "unifi",
}

METHOD_ACL = {
    # Agent-facing (gateway)
    "propose_session": ("broker-gw",),
    "propose_amendment": ("broker-gw",),
    "cancel_session": ("broker-gw",),
    "get_session": ("broker-gw", "broker-approval"),
    "list_sessions": ("broker-gw", "broker-approval"),
    "get_settings": ("broker-gw", "broker-approval"),
    # Portal-only (human decisions, settings, revoke, exports)
    "activate_grant": ("broker-approval",),
    "deny_pending": ("broker-approval",),
    "force_revoke": ("broker-approval",),
    "update_settings": ("broker-approval",),
    "clear_principal_quarantine": ("broker-approval",),
    "export_evidence_bundle": ("broker-approval",),
    # Worker-only (claim, mark_started, complete)
    "claim_step": WORKERS,
    "mark_started": WORKERS,
    "complete_step": WORKERS,
    # Worker-only: record an outcome established by independent readback (never re-executes)
    "reconcile_step": WORKERS,
    # Notifier & observability
    "pull_notify_outbox": ("broker-notify",),
    "ack_notify_outbox": ("broker-notify",),
    "get_metrics_snapshot": ("broker-notify", "broker-approval", "broker-gw"),
}


def make_handler(store: LedgerStore):
    """The RPC dispatch for one store (the socket server adds peer credentials and METHOD_ACL)."""

    def handle(method: str, params: Dict[str, Any], peer_user: str) -> Dict[str, Any]:
        if method == "propose_session":
            return store.propose_session(
                principal_id=str(params["principal_id"]),
                title=str(params.get("title", "")),
                rationale=str(params.get("rationale", "")),
                steps=params.get("steps") or [],
                requested_ttl_s=params.get("requested_ttl_s"),
            )
        if method == "activate_grant":
            return store.activate_grant(
                cs_id=str(params.get("cs_id", "")),
                epoch=int(params.get("epoch", 0)),
                grant=params.get("grant") or {},
            )
        if method == "deny_pending":
            return store.deny_pending(
                cs_id=str(params.get("cs_id", "")),
                epoch=int(params.get("epoch", 0)),
                denied_by=str(params.get("denied_by", "admin")),
                reason_code=str(params.get("reason_code", "")),
                reason_text=str(params.get("reason_text", "")),
                force_revoke=bool(params.get("force_revoke", False)),
                quarantine_principal=bool(params.get("quarantine_principal", False)),
            )
        if method == "propose_amendment":
            return store.propose_amendment(
                cs_id=str(params.get("cs_id", "")),
                principal_id=str(params["principal_id"]),
                from_step=int(params.get("from_step", 0)),
                new_tail_steps=params.get("new_tail_steps") or [],
                reason=str(params.get("reason", "")),
                requested_ttl_s=params.get("requested_ttl_s"),
            )
        if method == "cancel_session":
            return store.cancel_session(
                cs_id=str(params.get("cs_id", "")),
                principal_id=str(params["principal_id"]),
                reason=str(params.get("reason", "")),
            )
        if method == "force_revoke":
            return store.force_revoke(
                cs_id=str(params.get("cs_id", "")),
                revoked_by=str(params.get("revoked_by", "admin")),
                reason=str(params.get("reason", "operator_force_revoke")),
            )
        if method == "claim_step":
            dom = WORKER_USER_TO_DOMAIN.get(peer_user, "")
            return store.claim_step(
                cs_id=str(params.get("cs_id", "")),
                step=int(params.get("step", 0)),
                worker_domain=dom,
                principal_id=params.get("principal_id"),
                expected_epoch=params.get("expected_epoch"),
            )
        if method == "mark_started":
            dom = WORKER_USER_TO_DOMAIN.get(peer_user, "")
            return store.mark_started(
                attempt_id=str(params.get("attempt_id", "")),
                worker_domain=dom,
                expected_fence_epoch=int(params.get("expected_fence_epoch", 0)),
            )
        if method == "complete_step":
            dom = WORKER_USER_TO_DOMAIN.get(peer_user, "")
            return store.complete_step(
                attempt_id=str(params.get("attempt_id", "")),
                worker_domain=dom,
                outcome=str(params.get("outcome", "failed")),
                result=params.get("result") or {},
                attestation=params.get("attestation") or {},
            )
        if method == "reconcile_step":
            dom = WORKER_USER_TO_DOMAIN.get(peer_user, "")
            return store.reconcile_step(
                attempt_id=str(params.get("attempt_id", "")),
                worker_domain=dom,
                outcome=str(params.get("outcome", "")),
                result=params.get("result") or {},
                attestation=params.get("attestation") or {},
            )
        if method == "get_session":
            return store.get_session(
                cs_id=str(params.get("cs_id", "")),
                principal_id=params.get("principal_id"),
                extend_idle=bool(params.get("extend_idle", False)),
                include_grants=bool(params.get("include_grants", False)) and peer_user == "broker-approval",
            )
        if method == "list_sessions":
            return store.list_sessions(
                bucket=params.get("bucket"),
                principal_id=params.get("principal_id"),
                limit=int(params.get("limit", 50)),
                summary=bool(params.get("summary")),
            )
        if method == "get_settings":
            return store.get_settings()
        if method == "update_settings":
            return store.update_settings(settings_update=params.get("settings_update") or {})
        if method == "clear_principal_quarantine":
            return store.clear_principal_quarantine(
                principal_id=str(params.get("principal_id", "")),
                cleared_by=str(params.get("cleared_by", "admin")),
            )
        if method == "export_evidence_bundle":
            return store.export_evidence_bundle(cs_id=str(params.get("cs_id", "")))
        if method == "pull_notify_outbox":
            return store.pull_notify_outbox(limit=int(params.get("limit", 20)))
        if method == "ack_notify_outbox":
            return store.ack_notify_outbox(ids=params.get("ids") or [])
        if method == "get_metrics_snapshot":
            return store.get_metrics_snapshot()
        return {"ok": False, "code": f"UNKNOWN_LEDGER_METHOD:{method}"}

    return handle


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Validate ledger key and trust without starting")
    args = parser.parse_args()
    trust = load_trust_bundle(TRUST_PATH)
    priv = load_ed25519_private(LEDGER_KEY_PATH)
    if priv.public_key() != trust.ledger_pubkeys.get("ledger-v1"):
        parser.error("Ledger identity does not match trust bundle")
    if args.check:
        print(json.dumps({"identity_checked": True, "ledger_socket": SOCK_PATH, "database": DB_PATH}))
        return
    store = LedgerStore(DB_PATH, trust=trust, ledger_priv_key=priv, require_resolutions=True)
    handle = make_handler(store)

    serve_unix_rpc(
        SOCK_PATH,
        None,
        handle,
        method_acl=METHOD_ACL,
        pass_peer_user=True,
    )


if __name__ == "__main__":
    main()
