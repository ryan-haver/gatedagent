"""Tests for automated `gatedagent init`, `gatedagent doctor`, live TLS portal smoke, and HITL Core/Tiers/Agent client."""

from __future__ import annotations

import json
import threading
from pathlib import Path

from enclave_approval.cli import main as gatedagent_main
from enclave_approval.policy import validate_enclave_policy
from enclave_approval.portal import PortalApp, serve_portal
from enclave_approval.storage import SQLiteApprovalStore
from enclave_approval.wizard import generate_deployment, run_doctor
from hermes_oob_approvals.client import OOBApprovalClient
from hitl_core.bounds import DEFAULT_SETTINGS, validate_operator_overrides
from hitl_core.canonical import canonical_json, sha256_hex
from hitl_core.tiers import TargetRing, TierPolicy, classify_target_vmid, validate_pve_destructive_policy


def test_wizard_init_and_doctor_with_live_tls_portal(tmp_path: Path):
    out_dir = tmp_path / "eg-deploy"
    rc = gatedagent_main([
        "init",
        "--out", str(out_dir),
        "--enclave", "primary",
        "--domain", "approve.example.com",
        "--admin", "alice",
        "--tenant", "team-a:approve.team-a.example.com:bob",
        "--peers", "3",
        "--hubs", "2",
        "--hub-host", "127.0.0.1",
    ])
    assert rc == 0
    assert (out_dir / "pki" / "ca.crt").is_file()
    assert (out_dir / "policies" / "primary.json").is_file()
    assert (out_dir / "policies" / "team-a.json").is_file()
    assert (out_dir / "csrs" / "manifest.sha256").is_file()

    # Boot a real Direct-TLS portal using generated certs & policy and run `gatedagent doctor --live-url`
    pol = validate_enclave_policy(json.loads((out_dir / "policies" / "primary.json").read_text(encoding="utf-8")))
    store = SQLiteApprovalStore(tmp_path / "portal.db", pol, peer_kid="primary-p1")
    app = PortalApp(
        pol,
        store,
        peer_kid="primary-p1",
        broker_token=(out_dir / "tokens" / "primary" / "broker.token").read_text(encoding="utf-8").strip(),
        receipt_key_pem=(out_dir / "peers" / "primary-p1" / "receipt.key").read_bytes(),
    )
    srv = serve_portal(
        bind="127.0.0.1",
        port=0,
        app=app,
        tls_cert=out_dir / "peers" / "primary-p1" / "portal.crt",
        tls_key=out_dir / "peers" / "primary-p1" / "portal.key",
    )
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        ok, report = run_doctor(deploy_dir=out_dir, live_urls=[f"https://127.0.0.1:{port}/healthz"])
        assert ok is True, report
        assert any(c["check"].startswith("live:") and c["ok"] for c in report["checks"])
    finally:
        srv.shutdown()
        srv.server_close()


def test_hitl_core_declarative_tier_policy_and_bounds(tmp_path: Path):
    tier_cfg = {
        "tier0_vmids": [100, 101],
        "prod_data_vmids": [200],
        "managed_vmid_min": 300,
        "managed_vmid_max": 350,
        "managed_ip_cidr": "203.0.113.0/24",
        "managed_octet_min": 10,
        "managed_octet_max": 50,
        "managed_pool_name": "sandbox-pool",
        "provisioned_tag": "agent-created",
    }
    p = tmp_path / "tiers.json"
    p.write_text(json.dumps(tier_cfg), encoding="utf-8")
    pol = TierPolicy.from_file(p)

    assert classify_target_vmid(100, policy=pol) == TargetRing.NEVER
    assert classify_target_vmid(200, policy=pol) == TargetRing.PROD_DATA
    assert classify_target_vmid(310, live_pool="sandbox-pool", policy=pol) == TargetRing.MANAGED

    # Tier-0 hard denied
    ok, reason = validate_pve_destructive_policy(action="reboot_single", vmid=100, policy=pol)
    assert (ok, reason) == (False, "TIER0_OR_SELF_TARGET_HARD_DENIED")

    # 5-gate lxc_destroy conjunction passes only when all gates hold
    ok, reason = validate_pve_destructive_policy(
        action="lxc_destroy",
        vmid=310,
        live_facts={
            "guest_type": "lxc",
            "pool": "sandbox-pool",
            "ip": "203.0.113.25",
            "tags": "agent-created;ephemeral",
            "protected": False,
            "status": "stopped",
            "independent_backup_verified_24h": True,
        },
        is_standalone_single_step=True,
        policy=pol,
    )
    assert (ok, reason) == (True, "OK")

    # Canonical hashing & operator bounds
    assert len(sha256_hex(canonical_json({"b": 2, "a": 1}))) == 64
    ok_terms, code, terms = validate_operator_overrides(
        {
            "granted_session_ttl_s": 600,
            "granted_idle_timeout_s": 300,
            "granted_max_amendments": 2,
            "granted_idle_renewals_per_gap": 1,
        },
        active_settings=DEFAULT_SETTINGS,
        requested_session_ttl_s=600,
    )
    assert ok_terms is True, code
    assert terms["granted_session_ttl_s"] == 600


def test_hermes_oob_client_instantiation():
    client = OOBApprovalClient("https://broker.example.com:8086", bearer_token="test-token")
    assert client.broker_url == "https://broker.example.com:8086/mcp"
