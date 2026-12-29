"""Core security-invariant tests for GatedAgent policy floors, storage ledger, clock gate, and epoch fencing."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from enclave_approval.policy import PolicyError, validate_enclave_policy
from enclave_approval.storage import (
    ApprovalStoreError,
    ClockSkewError,
    EpochFencedError,
    SQLiteApprovalStore,
)


def _gen_pub() -> str:
    return (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )


def _sample_policy(
    *,
    enclave_id: str = "team-a",
    enclave_role: str = "enclave",
    fqdn: str = "approve.team-a.example.com",
    owner: str = "bob",
    secondary: str = "alice",
) -> dict:
    principals = {"owner": [{"id": owner, "credentials": ["webauthn_uv"]}]}
    if secondary:
        principals["secondary"] = [{"id": secondary, "credentials": ["webauthn_uv"]}]
    two_stage = ["owner"] if enclave_role == "primary" else ["owner", "secondary"]
    return {
        "schema": "enclave-policy/v1",
        "enclave_id": enclave_id,
        "enclave_role": enclave_role,
        "display_name": f"{enclave_id} Enclave",
        "mode": "dedicated",
        "policy_revision": 1,
        "portal": {"fqdn": fqdn},
        "principals": principals,
        "limits": {"stage1_ttl_s": 900, "stage2_ttl_s": 1800, "ready_ttl_s": 600},
        "actions": {
            "vm_power": {"class": "D", "stages": ["owner"], "executor": "enclave-local", "execute": "explicit_claim"},
            "custom.db_cutover": {
                "class": "D",
                "stages": two_stage,
                "executor": "enclave-local",
                "execute": "explicit_claim",
                "require_two_stage_enclave": True,
            },
            "public_exposure_open": {
                "class": "D",
                "stages": two_stage,
                "executor": "edge-controller",
                "execute": "on_final_approval",
                "idle_timeout_s": 86400,
                "max_lease_s": 604800,
            },
            "public_exposure_disable": {"class": "C", "stages": []},
        },
        "keys": {
            "peer_receipt_pubkeys": {f"{enclave_id}-p1": _gen_pub(), f"{enclave_id}-p2": _gen_pub()},
            "peer_event_pubkeys": {f"{enclave_id}-p1": _gen_pub(), f"{enclave_id}-p2": _gen_pub()},
        },
    }


def test_policy_accepts_custom_actions_and_primary_role():
    doc = _sample_policy(enclave_id="hq", enclave_role="primary", fqdn="approve.hq.example.com", owner="alice", secondary="")
    pol = validate_enclave_policy(doc)
    assert pol.is_primary is True
    assert "custom.db_cutover" in pol.actions
    assert pol.stages_for("public_exposure_open") == ("owner",)


def test_policy_rejects_non_primary_downgrade_to_single_stage():
    doc = _sample_policy(enclave_id="team-a", enclave_role="enclave")
    doc["actions"]["public_exposure_open"]["stages"] = ["owner"]
    with pytest.raises(PolicyError, match="FLOOR_VIOLATION_TWO_STAGE_REQUIRED"):
        validate_enclave_policy(doc)


def test_policy_rejects_overlapping_owner_and_secondary():
    doc = _sample_policy(enclave_id="team-a", enclave_role="enclave", owner="alice", secondary="alice")
    with pytest.raises(PolicyError, match="FLOOR_VIOLATION_OWNER_SECONDARY_OVERLAP"):
        validate_enclave_policy(doc)


def test_policy_rejects_shared_peer_signing_keys():
    doc = _sample_policy()
    same_key = _gen_pub()
    doc["keys"]["peer_receipt_pubkeys"]["team-a-p1"] = same_key
    doc["keys"]["peer_receipt_pubkeys"]["team-a-p2"] = same_key
    with pytest.raises(PolicyError, match="SHARED_RECEIPT_KEY_DETECTED"):
        validate_enclave_policy(doc)


def test_policy_rejects_auto_execute_on_non_public_edge_action():
    doc = _sample_policy()
    doc["actions"]["vm_power"]["execute"] = "on_final_approval"
    with pytest.raises(PolicyError, match="FLOOR_VIOLATION_AUTO_EXECUTE_FORBIDDEN"):
        validate_enclave_policy(doc)


def test_storage_plan_lifecycle_clock_gate_and_denial_exemption(tmp_path: Path):
    pol = validate_enclave_policy(
        _sample_policy(enclave_id="primary", enclave_role="primary", fqdn="approve.example.com", owner="alice", secondary="")
    )
    now = [1_800_000_000]
    ntp_ok = [True]
    store = SQLiteApprovalStore(
        tmp_path / "ledger.db",
        pol,
        peer_kid="primary-p1",
        require_ntp_sync=True,
        ntp_check_fn=lambda: ntp_ok[0],
        clock_fn=lambda: now[0],
    )

    plan = store.stage_plan(
        action="vm_power",
        params={"vmid": 155, "operation": "start"},
        registry_digest="a" * 64,
        actor="broker:primary",
    )
    assert plan["state"] == "PENDING_PRIMARY"

    # When NTP sync drops, new staging fails closed, but emergency DENY remains exempt!
    ntp_ok[0] = False
    with pytest.raises(ClockSkewError):
        store.stage_plan(action="vm_power", params={"vmid": 156}, registry_digest="b" * 64)

    denied = store.cancel_or_deny_plan(
        plan_id=plan["plan_id"],
        new_state="DENIED",
        principal_id="alice",
        reason="emergency_halt_during_clock_drift",
    )
    assert denied["state"] == "DENIED"


def test_local_maintenance_is_idempotent(tmp_path, capsys):
    from enclave_approval.cli import main
    policy = _sample_policy(enclave_id="primary", enclave_role="primary", owner="alice", secondary="")
    manifest = tmp_path / "policy.json"
    manifest.write_text(json.dumps(policy))
    path = tmp_path / "portal.db"
    store = SQLiteApprovalStore(path, validate_enclave_policy(policy), peer_kid="primary-p1")
    ids = [store.stage_plan(action="vm_power", params={"vmid": vm}, registry_digest="a" * 64)["plan_id"]
           for vm in range(101, 105)]
    store.create_session(principal_id="alice", auth_method="oidc")
    store._execute_batch([
        ("UPDATE plans SET stage1_expires_at=1 WHERE plan_id=?", (ids[0],)),
        ("UPDATE plans SET state='APPROVED_READY', ready_expires_at=1 WHERE plan_id=?", (ids[1],)),
        ("UPDATE plans SET state='EXECUTING', ready_expires_at=1 WHERE plan_id=?", (ids[2],)),
        ("UPDATE portal_sessions SET expires_at=1", ()),
    ])
    args = ["maintain", "--sqlite-db", str(path), "--policy", str(manifest), "--peer-kid", "primary-p1"]
    for expected in [{"expired": 2, "pruned": 1}, {"expired": 0, "pruned": 0}]:
        assert main(args) == 0
        assert json.loads(capsys.readouterr().out) == expected
        assert [store.get_plan(pid)["state"] for pid in ids] == [
            "EXPIRED", "EXPIRED", "EXECUTING", "PENDING_PRIMARY"]


def test_recovery_epoch_bump_fences_prior_plans(tmp_path: Path):
    pol = validate_enclave_policy(
        _sample_policy(enclave_id="primary", enclave_role="primary", fqdn="approve.example.com", owner="alice", secondary="")
    )
    store = SQLiteApprovalStore(tmp_path / "ledger.db", pol, peer_kid="primary-p1")
    plan = store.stage_plan(action="vm_power", params={"vmid": 160}, registry_digest="c" * 64)
    new_epoch = store.bump_recovery_epoch_and_freeze(principal_id="alice", freeze=False)
    assert new_epoch == 2
    assert store.get_plan(plan["plan_id"])["state"] == "REVOKED"
    with pytest.raises(EpochFencedError):
        store.create_webauthn_ceremony(
            plan_id=plan["plan_id"],
            stage="primary",
            principal_id="alice",
            origin="https://approve.example.com",
        )
