#!/usr/bin/env python3
"""Unified CLI entrypoint for `gatedagent`: init, doctor, validate, keygen, portal, hub-sync."""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import sqlite3
import sys
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from .hub_sync import (
    EstateTrackerDB,
    HubClient,
    flush_hub_outbox_once,
    flush_stage2_decisions_once,
    load_hub_clients,
    pull_peer_cert_once,
    pull_stage2_decisions_once,
    send_heartbeat_once,
)
from .oidc_client import OIDCConfig
from .policy import EnclavePolicy, validate_enclave_policy
from .portal import PortalApp, serve_portal
from .rqlite_store import RqliteApprovalStore, RqliteClient
from .storage import SQLiteApprovalStore
from .wizard import generate_deployment, run_doctor


def _load_policy(path: Path) -> EnclavePolicy:
    raw = json.loads(path.read_text(encoding="utf-8"))
    return validate_enclave_policy(raw)


def _cmd_init(args: argparse.Namespace) -> int:
    summary = generate_deployment(
        out_dir=Path(args.out),
        primary_enclave=args.enclave,
        primary_fqdn=args.domain,
        admin_principal=args.admin,
        peer_count=args.peers,
        hub_count=args.hubs,
        hub_host=args.hub_host,
        hub_base_port=args.hub_base_port,
        tenants=args.tenant or (),
        oidc_issuer=args.oidc_issuer,
        oidc_client_id=args.oidc_client_id,
        force=args.force,
    )
    print(json.dumps(summary, indent=2))
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    ok, report = run_doctor(
        deploy_dir=Path(args.dir) if args.dir else None,
        live_urls=args.live_url or (),
    )
    print(json.dumps(report, indent=2))
    return 0 if ok else 1


def _cmd_validate(args: argparse.Namespace) -> int:
    pol = _load_policy(Path(args.policy))
    print(json.dumps({
        "ok": True,
        "enclave_id": pol.enclave_id,
        "enclave_role": pol.enclave_role,
        "mode": pol.mode,
        "portal_fqdn": pol.portal_fqdn,
        "policy_digest": pol.policy_digest,
        "actions": sorted(pol.actions.keys()),
        "receipt_kids": sorted(pol.peer_receipt_pubkeys.keys()),
        "event_kids": sorted(pol.peer_event_pubkeys.keys()),
    }, indent=2))
    return 0


def _cmd_keygen(args: argparse.Namespace) -> int:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    for stem in ("receipt", "event_feed"):
        priv_path = out_dir / f"{stem}.key"
        pub_path = out_dir / f"{stem}.pub"
        if priv_path.exists() and not args.force:
            continue
        priv = Ed25519PrivateKey.generate()
        priv_pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_pem = priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        if os.name == "nt":
            priv_path.write_bytes(priv_pem)
        else:
            fd = os.open(str(priv_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o400)
            try:
                os.write(fd, priv_pem)
            finally:
                os.close(fd)
        pub_path.write_bytes(pub_pem)
        if os.name != "nt":
            os.chmod(pub_path, 0o444)
    print(json.dumps({
        "ok": True,
        "out_dir": str(out_dir),
        "receipt_pub": (out_dir / "receipt.pub").read_text(encoding="utf-8").strip(),
        "event_feed_pub": (out_dir / "event_feed.pub").read_text(encoding="utf-8").strip(),
    }, indent=2))
    return 0


def _make_store(
    args: argparse.Namespace,
    pol: EnclavePolicy,
    *,
    configured_hub_ids: Optional[Sequence[str]] = None,
):
    extra = {
        "peer_kid": args.peer_kid,
        "configured_hub_ids": tuple(configured_hub_ids or ()),
        "require_ntp_sync": bool(getattr(args, "require_ntp_sync", False)),
    }
    if args.rqlite_url:
        client = RqliteClient(
            args.rqlite_url,
            ca_cert=Path(args.rqlite_ca) if args.rqlite_ca else None,
            client_cert=Path(args.rqlite_cert) if args.rqlite_cert else None,
            client_key=Path(args.rqlite_key) if args.rqlite_key else None,
        )
        return RqliteApprovalStore(client, pol, **extra)
    return SQLiteApprovalStore(Path(args.sqlite_db), pol, **extra)


def _load_hubs_for_portal(args: argparse.Namespace) -> List[HubClient]:
    if args.hubs_config:
        return load_hub_clients(
            Path(args.hubs_config),
            default_client_cert=Path(args.hub_cert) if args.hub_cert else None,
            default_client_key=Path(args.hub_key) if args.hub_key else None,
            default_ca_cert=Path(args.hub_ca) if args.hub_ca else None,
        )
    if args.hub_url and not (args.hub_cert and args.hub_key and args.hub_ca):
        raise ValueError("HUB_MTLS_CONFIGURATION_REQUIRED")
    if args.hub_url and args.hub_cert and args.hub_key and args.hub_ca:
        return [HubClient(
            args.hub_url,
            Path(args.hub_cert),
            Path(args.hub_key),
            Path(args.hub_ca),
            hub_id="hub-1",
            tls_server_hostname=args.tls_server_hostname,
        )]
    return []


def _load_hubs_for_sync(args: argparse.Namespace) -> List[HubClient]:
    if args.hubs_config:
        return load_hub_clients(
            Path(args.hubs_config),
            default_client_cert=Path(args.client_cert) if args.client_cert else None,
            default_client_key=Path(args.client_key) if args.client_key else None,
            default_ca_cert=Path(args.ca_cert) if args.ca_cert else None,
        )
    if args.hub_url and args.client_cert and args.client_key and args.ca_cert:
        return [HubClient(
            args.hub_url,
            Path(args.client_cert),
            Path(args.client_key),
            Path(args.ca_cert),
            hub_id="hub-1",
            tls_server_hostname=args.tls_server_hostname,
        )]
    raise ValueError("HUBS_CONFIG_OR_HUB_URL_REQUIRED")


def _cmd_portal(args: argparse.Namespace) -> int:
    pol = _load_policy(Path(args.policy))
    hub_clients = _load_hubs_for_portal(args)
    store = _make_store(
        args,
        pol,
        configured_hub_ids=[h.hub_id for h in hub_clients] if hub_clients else None,
    )
    broker_tok = (
        Path(args.broker_token_file).read_text(encoding="utf-8").strip()
        if args.broker_token_file
        else os.environ.get("ENCLAVE_BROKER_TOKEN", "")
    )
    receipt_key_pem = Path(args.receipt_key).read_bytes() if args.receipt_key else None
    oidc_cfg: Optional[OIDCConfig] = None
    if args.oidc_config:
        oidc_cfg = OIDCConfig.from_dict(json.loads(Path(args.oidc_config).read_text(encoding="utf-8")))
        if oidc_cfg.redirect_uri != f"https://{pol.portal_fqdn}/auth/oidc/callback":
            raise ValueError("OIDC_REDIRECT_URI_MISMATCH")
    tls_enabled = bool(args.tls_cert and args.tls_key)
    review = None
    if args.session_socket or args.session_trust:
        from functools import partial
        from hitl_core.trust import load_trust_bundle
        from hitl_ledger.ipc import call_unix_rpc
        from .change_sessions import SessionReview

        if not (sys.platform == "linux" and args.session_socket and args.session_trust and tls_enabled):
            raise ValueError("Session review requires Linux, TLS, --session-socket and --session-trust")
        review = SessionReview(store, partial(call_unix_rpc, args.session_socket, timeout=5),
                               load_trust_bundle(args.session_trust), args.evidence_admin)
    app = PortalApp(
        pol,
        store,
        peer_kid=args.peer_kid,
        broker_token=broker_tok,
        receipt_key_pem=receipt_key_pem,
        receipt_kid=args.receipt_kid or args.peer_kid,
        oidc_config=oidc_cfg,
        session_review=review,
        hub_clients=hub_clients or None,
        tracker_db_path=Path(args.tracker_db) if args.tracker_db else None,
        expected_enclaves=args.expected_enclave,
        secure_cookies=tls_enabled,
        allow_admin_bootstrap=False,
        bootstrap_token_file=Path(args.bootstrap_token_file) if args.bootstrap_token_file else None,
        tls_cert_path=Path(args.tls_cert) if args.tls_cert else None,
        certs_dir=Path(args.hub_ca).parent if args.hub_ca else None,
    )
    srv = serve_portal(
        bind=args.bind,
        port=args.port,
        app=app,
        tls_cert=Path(args.tls_cert) if args.tls_cert else None,
        tls_key=Path(args.tls_key) if args.tls_key else None,
        cert_spool_path=Path(args.cert_spool_path) if args.cert_spool_path else None,
    )
    scheme = "https" if tls_enabled else "http"
    print(
        f"gatedagent portal ({pol.enclave_id}/{args.peer_kid}, hubs={len(hub_clients)}) listening on {scheme}://{args.bind}:{args.port}",
        flush=True,
    )
    with srv:
        srv.serve_forever()
    return 0


def _cmd_maintain(args: argparse.Namespace) -> int:
    """Run a single local maintenance pass against an existing standalone portal."""
    pol = _load_policy(Path(args.policy))
    path = Path(args.sqlite_db).resolve(strict=True)
    # Check the existing store before the writable constructor can initialize a new schema.
    db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    try:
        if not db.execute("SELECT 1 FROM ledger_meta").fetchone():
            raise ValueError("Expected an initialized approval database")
        if db.execute("SELECT 1 FROM plans WHERE enclave_id <> ? LIMIT 1", (pol.enclave_id,)).fetchone():
            raise ValueError("Wrong portal policy for this database")
    finally:
        db.close()
    store = SQLiteApprovalStore(path, pol, peer_kid=args.peer_kid, require_ntp_sync=args.require_ntp_sync)
    store._check_ntp_sync()
    store._check_clock(store._read_meta(), store._now())
    expired = store.expire_stale_plans()
    pruned = store.prune_expired_ephemeral()
    print(json.dumps({"expired": expired, "pruned": pruned}))
    return 0


def _cmd_hub_sync(args: argparse.Namespace) -> int:
    pol = _load_policy(Path(args.policy))
    hubs = _load_hubs_for_sync(args)
    store = _make_store(args, pol, configured_hub_ids=[h.hub_id for h in hubs])
    ev_key = Path(args.event_key).read_bytes()
    primary_pol: Optional[EnclavePolicy] = None
    if args.primary_policy:
        primary_pol = _load_policy(Path(args.primary_policy))
    if not hubs or len({h.hub_id for h in hubs}) != len(hubs):
        raise ValueError("UNIQUE_HUBS_REQUIRED")
    if not pol.is_primary and any(pol.is_two_stage(a) for a in pol.actions):
        if not primary_pol or not primary_pol.is_primary:
            raise ValueError("PRIMARY_POLICY_REQUIRED_FOR_TWO_STAGE")
    if bool(args.tracker_db) != bool(args.policies_dir):
        raise ValueError("TRACKER_DB_AND_POLICIES_DIR_REQUIRED_TOGETHER")
    tracker_db_path = Path(args.tracker_db) if args.tracker_db else None
    tracker = None
    if tracker_db_path and args.policies_dir:
        pols: Dict[str, EnclavePolicy] = {}
        for pfile in sorted(Path(args.policies_dir).glob("*.json")):
            ep = _load_policy(pfile)
            pols[ep.enclave_id] = ep
        if not pols or not pol.is_primary:
            raise ValueError("PRIMARY_TRACKER_POLICIES_REQUIRED")
        tracker = EstateTrackerDB(tracker_db_path, pols)
    cert_spool_path = Path(args.cert_spool_path) if args.cert_spool_path else None

    def _sync_single_hub(hub: HubClient, *, do_hb: bool, do_cert: bool) -> Dict[str, object]:
        hid = hub.hub_id
        res: Dict[str, object] = {
            "hub_id": hid, "sent": 0, "hb": None, "s2_flushed": 0,
            "s2_applied": 0, "tracker": None, "cert_pulled": False, "error": "",
        }
        errors: List[str] = []
        try:
            res["sent"] = flush_hub_outbox_once(
                store, hub, event_key_pem=ev_key, event_kid=args.event_kid, peer_id=args.peer_kid, errors=errors
            )
        except Exception:
            errors.append("outbox")
        if do_hb:
            try:
                res["hb"] = {"ok": bool(send_heartbeat_once(
                    store, hub, event_key_pem=ev_key, event_kid=args.event_kid).get("ok"))}
            except Exception:
                res["hb"] = {"ok": False}
            if not res["hb"]["ok"]:
                errors.append("heartbeat")
        if pol.is_primary:
            try:
                res["s2_flushed"] = flush_stage2_decisions_once(
                    store, [hub], tracker_db_path=tracker_db_path, errors=errors)
            except Exception:
                errors.append("stage2_publish")
            if tracker is not None:
                try:
                    tr = tracker.poll_once(hub)
                except Exception:
                    tr = {"hub_ok": False}
                res["tracker"] = tr
                if not tr.get("hub_ok") or tr.get("forks") or tr.get("rejected"):
                    errors.append("tracker")
        if do_cert and cert_spool_path:
            try:
                res["cert_pulled"] = pull_peer_cert_once(
                    [hub], fqdn=pol.portal_fqdn, peer_kid=args.peer_kid, spool_path=cert_spool_path, errors=errors
                )
            except Exception:
                errors.append("certificate")
        res["last_success_at"] = None
        try:
            if errors:
                store.record_hub_error(hub_id=hid, error=",".join(sorted(set(errors))))
            else:
                store.record_sync_success(hid)
            res["last_success_at"] = store.get_hub_delivery_state(hid)["last_success_at"] or None
        except Exception:
            errors.append("watermark")
        res["error"] = ",".join(sorted(set(errors)))
        return res

    if args.once:
        expired = 0
        try:
            expired = store.expire_stale_plans()
            store.prune_expired_ephemeral()
        except Exception as exc:
            print(json.dumps({"ok": False, "status": "failed", "error": type(exc).__name__}))
            return 1
        last_success = {}
        sent_by_hub: Dict[str, int] = {}
        hb_by_hub: Dict[str, object] = {}
        hub_errors: Dict[str, str] = {}
        s2_flushed = 0
        s2_applied = 0
        cert_pulled = False
        t_totals = {"verified": 0, "rejected": 0, "escalations": 0, "forks": 0, "hubs_ok": 0, "hubs_err": 0} if tracker else None

        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(hubs))) as ex:
            fmap = {ex.submit(_sync_single_hub, h, do_hb=True, do_cert=bool(cert_spool_path)): h.hub_id for h in hubs}
            for fut in concurrent.futures.as_completed(fmap):
                r = fut.result()
                hid = str(r["hub_id"])
                last_success[hid] = r["last_success_at"]
                sent_by_hub[hid] = int(r["sent"])
                hb_by_hub[hid] = r["hb"]
                if r["error"]:
                    hub_errors[hid] = str(r["error"])
                s2_flushed += int(r["s2_flushed"])
                cert_pulled = cert_pulled or bool(r["cert_pulled"])
                if t_totals is not None and isinstance(r["tracker"], dict):
                    tr = r["tracker"]
                    t_totals["verified"] += int(tr.get("verified", 0))
                    t_totals["rejected"] += int(tr.get("rejected", 0))
                    t_totals["escalations"] += int(tr.get("escalations", 0))
                    t_totals["forks"] += int(tr.get("forks", 0))
                    if tr.get("hub_ok", False):
                        t_totals["hubs_ok"] += 1
                    else:
                        t_totals["hubs_err"] += 1
        pull_errors: List[str] = []
        if not pol.is_primary:
            try:
                s2_applied = pull_stage2_decisions_once(store, hubs, primary_policy=primary_pol, errors=pull_errors)
            except Exception:
                pull_errors.append("stage2_pull")
        status = "failed" if len(hub_errors) == len(hubs) else (
            "degraded" if hub_errors or pull_errors else "healthy")
        print(json.dumps({
            "ok": status == "healthy", "status": status,
            "last_success_at_by_hub": last_success,
            "pull_errors": sorted(set(pull_errors)),
            "expired": expired,
            "outbox_sent": sum(sent_by_hub.values()),
            "outbox_sent_by_hub": sent_by_hub,
            "stage2_flushed": s2_flushed,
            "stage2_applied": s2_applied,
            "heartbeats": hb_by_hub,
            "tracker": t_totals,
            "cert_pulled": cert_pulled,
            "hub_errors": hub_errors,
        }))
        return {"healthy": 0, "degraded": 2, "failed": 1}[status]

    def _hub_worker(hub: HubClient) -> None:
        last_hb = last_cert = float("-inf")
        while True:
            try:
                now_m = time.monotonic()
                do_hb = (now_m - last_hb) >= float(args.heartbeat_interval)
                do_cert = bool(cert_spool_path) and (now_m - last_cert) >= float(args.cert_pull_interval)
                r = _sync_single_hub(hub, do_hb=do_hb, do_cert=do_cert)
                if r["error"] or do_hb:
                    print(json.dumps(r), file=sys.stderr, flush=True)
                if do_hb and isinstance(r.get("hb"), dict) and r["hb"].get("ok"):
                    last_hb = now_m
                if do_cert and r.get("cert_pulled"):
                    last_cert = now_m
            except Exception as exc:
                print(f"hub-sync[{hub.hub_id}] warning: {exc}", file=sys.stderr, flush=True)
            time.sleep(args.interval)

    for h in hubs:
        threading.Thread(target=_hub_worker, args=(h,), name=f"hub-sync-{h.hub_id}", daemon=True).start()

    while True:
        try:
            store.expire_stale_plans()
            store.prune_expired_ephemeral()
            if not pol.is_primary:
                errors = []
                pull_stage2_decisions_once(store, hubs, primary_policy=primary_pol, errors=errors)
                if errors:
                    print(json.dumps({"status": "degraded", "errors": sorted(set(errors))}), file=sys.stderr, flush=True)
        except Exception as exc:
            print(f"hub-sync[local-sweeper] warning: {exc}", file=sys.stderr, flush=True)
        time.sleep(args.interval)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="gatedagent",
        description="GatedAgent — Zero-trust multi-enclave FIDO2 passkey approval plane",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Generate complete PKI, Ed25519 keys, policies, and tokens")
    p_init.add_argument("--out", default="./gatedagent-deploy", help="Output deployment directory")
    p_init.add_argument("--enclave", default="primary", help="Primary enclave ID (default: primary)")
    p_init.add_argument("--domain", default="approve.example.com", help="Primary portal FQDN")
    p_init.add_argument("--admin", default="admin", help="Primary administrator principal ID")
    p_init.add_argument("--peers", type=int, default=1, help="Signing peers per enclave (1 for quickstart, 3 for HA)")
    p_init.add_argument("--hubs", type=int, default=1, help="Number of zero-signing-key hubs (1..5)")
    p_init.add_argument("--hub-host", default="127.0.0.1", help="Hub hostname or IP")
    p_init.add_argument("--hub-base-port", type=int, default=8446, help="Base hub port")
    p_init.add_argument("--tenant", action="append", help="Optional two-stage tenant enclave: enclave_id:fqdn:owner_id")
    p_init.add_argument("--oidc-issuer", default="", help="Optional OIDC issuer URL (e.g. Pocket ID / Keycloak)")
    p_init.add_argument("--oidc-client-id", default="", help="Optional OIDC client ID")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing output directory")
    p_init.set_defaults(fn=_cmd_init)

    p_doc = sub.add_parser("doctor", help="Validate environment, policies, PKI certs, and live /healthz")
    p_doc.add_argument("--dir", default="", help="Generated deployment directory to inspect")
    p_doc.add_argument("--live-url", action="append", help="Optional live /healthz URL to probe")
    p_doc.set_defaults(fn=_cmd_doctor)

    p_val = sub.add_parser("validate", help="Validate an enclave-policy/v1 JSON manifest")
    p_val.add_argument("--policy", required=True)
    p_val.set_defaults(fn=_cmd_validate)

    p_kg = sub.add_parser("keygen", help="Generate per-peer Ed25519 receipt and event keypairs")
    p_kg.add_argument("--out-dir", required=True)
    p_kg.add_argument("--force", action="store_true")
    p_kg.set_defaults(fn=_cmd_keygen)

    maintenance = sub.add_parser("maintain", help="Expire stale plans and prune expired login records on standalone SQLite")
    maintenance.add_argument("--policy", required=True)
    maintenance.add_argument("--peer-kid", required=True)
    maintenance.add_argument("--sqlite-db", required=True)
    maintenance.add_argument("--require-ntp-sync", action="store_true")
    maintenance.set_defaults(fn=_cmd_maintain)

    for name, fn in (("portal", _cmd_portal), ("hub-sync", _cmd_hub_sync)):
        p = sub.add_parser(name, help=f"Run the GatedAgent {name} service")
        p.add_argument("--policy", required=True)
        p.add_argument("--peer-kid", required=True)
        p.add_argument("--rqlite-url", default="")
        p.add_argument("--rqlite-ca", default="")
        p.add_argument("--rqlite-cert", default="")
        p.add_argument("--rqlite-key", default="")
        p.add_argument("--sqlite-db", default="/var/lib/gatedagent/ledger.db")
        p.add_argument("--hubs-config", default="")
        p.add_argument("--cert-spool-path", default="")
        p.add_argument("--require-ntp-sync", action="store_true")
        if name == "portal":
            p.add_argument("--bind", default="0.0.0.0")
            p.add_argument("--port", type=int, default=443)
            p.add_argument("--tls-cert", default="")
            p.add_argument("--tls-key", default="")
            p.add_argument("--broker-token-file", default="")
            p.add_argument("--receipt-key", default="")
            p.add_argument("--receipt-kid", default="")
            p.add_argument("--oidc-config", default=os.environ.get("GATEDAGENT_OIDC_CONFIG", ""))
            p.add_argument("--session-socket", default="")
            p.add_argument("--session-trust", default="")
            p.add_argument("--evidence-admin", action="append", default=[])
            p.add_argument("--expected-enclave", action="append", default=[])
            p.add_argument("--hub-url", default="")
            p.add_argument("--hub-cert", default="")
            p.add_argument("--hub-key", default="")
            p.add_argument("--hub-ca", default="")
            p.add_argument("--tls-server-hostname", default="127.0.0.1")
            p.add_argument("--tracker-db", default="")
            p.add_argument("--bootstrap-token-file", default="")
        else:
            p.add_argument("--hub-url", default="")
            p.add_argument("--client-cert", default="")
            p.add_argument("--client-key", default="")
            p.add_argument("--ca-cert", default="")
            p.add_argument("--tls-server-hostname", default="127.0.0.1")
            p.add_argument("--event-key", required=True)
            p.add_argument("--event-kid", required=True)
            p.add_argument("--primary-policy", default="")
            p.add_argument("--tracker-db", default="")
            p.add_argument("--policies-dir", default="")
            p.add_argument("--interval", type=int, default=12)
            p.add_argument("--heartbeat-interval", type=int, default=300)
            p.add_argument("--cert-pull-interval", type=int, default=3600)
            p.add_argument("--once", action="store_true")
        p.set_defaults(fn=fn)

    args = ap.parse_args(argv)
    return int(args.fn(args))


if __name__ == "__main__":
    raise SystemExit(main())
