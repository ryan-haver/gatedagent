"""End-to-end tests for gatedagent-hub mTLS CN mapping, multi-hub Stage-2 sync, and fail-safe denial precedence."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
import cbor2
import pytest

from enclave_approval.events import sign_approval_denial, sign_approval_receipt
from enclave_approval.hub_sync import (
    EstateTrackerDB,
    HubClient,
    flush_hub_outbox_once,
    flush_stage2_decisions_once,
    pull_stage2_decisions_once,
)
from enclave_approval.policy import validate_enclave_policy
from enclave_approval.storage import SQLiteApprovalStore, derive_stage2_challenge
from enclave_approval.wizard import generate_deployment
from gatedagent_hub.hub import (
    ApprovalHubStore,
    _BoundedHubTLSServer,
    build_ssl_context,
    cn_to_identity,
    make_handler,
)


class _SoftwarePasskey:
    """Minimal software FIDO2 ECDSA-P256 authenticator for offline WebAuthn UV tests."""

    def __init__(self, rp_id: str, origin: str) -> None:
        self.rp_id = rp_id
        self.origin = origin
        self.cred_id = os.urandom(32)
        self.cred_id_b64 = base64.urlsafe_b64encode(self.cred_id).decode("ascii").rstrip("=")
        self.priv = ec.generate_private_key(ec.SECP256R1())
        self.sign_count = 0

    def cose_pubkey_b64(self) -> str:
        nums = self.priv.public_key().public_numbers()
        cose = {
            1: 2,  # EC2
            3: -7,  # ES256
            -1: 1,  # P-256
            -2: nums.x.to_bytes(32, "big"),
            -3: nums.y.to_bytes(32, "big"),
        }
        return base64.b64encode(cbor2.dumps(cose)).decode("ascii")

    def assert_challenge(self, challenge_b64: str) -> dict:
        self.sign_count += 1
        client_data = json.dumps({
            "type": "webauthn.get",
            "challenge": challenge_b64,
            "origin": self.origin,
            "crossOrigin": False,
        }).encode("utf-8")
        rp_hash = hashlib.sha256(self.rp_id.encode("utf-8")).digest()
        flags = 0x05  # UP | UV
        auth_data = rp_hash + struct.pack(">BI", flags, self.sign_count)
        sig = self.priv.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
        b64u = lambda b: base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")
        return {
            "id": self.cred_id_b64,
            "rawId": self.cred_id_b64,
            "type": "public-key",
            "response": {
                "clientDataJSON": b64u(client_data),
                "authenticatorData": b64u(auth_data),
                "signature": b64u(sig),
            },
        }


def test_hub_cn_identity_is_fully_configurable():
    assert cn_to_identity("hq-p1", primary_enclave="hq") == ("hq", "estate_tracker")
    assert cn_to_identity("broker-hq", primary_enclave="hq") == ("hq", "estate_tracker")
    assert cn_to_identity("team-a-p2", primary_enclave="hq") == ("team-a", "enclave_peer")
    assert cn_to_identity("ops-root", primary_enclave="hq", admin_cn="ops-root") == ("admin", "estate_admin")
    assert cn_to_identity("cert-publisher", primary_enclave="hq") == ("certs", "cert_publisher")
    assert cn_to_identity("rogue-cn", primary_enclave="hq") == (None, None)


@pytest.mark.parametrize("deny", [False, True])
def test_two_stage_multi_hub_sync_and_denial_precedence(tmp_path: Path, deny):
    deploy = tmp_path / "deploy"
    generate_deployment(
        out_dir=deploy,
        primary_enclave="hq",
        primary_fqdn="approve.hq.example.com",
        admin_principal="alice",
        peer_count=1,
        hub_count=2,
        hub_host="127.0.0.1",
        hub_base_port=18446,
        tenants=["team-a:approve.team-a.example.com:bob"],
    )

    # Pin Alice's software FIDO2 passkey into team-a policy so team-a verifies Stage-2 offline!
    alice_pk = _SoftwarePasskey("approve.hq.example.com", "https://approve.hq.example.com")
    team_doc = json.loads((deploy / "policies" / "team-a.json").read_text(encoding="utf-8"))
    team_doc["principals"]["secondary"][0]["webauthn_keys"] = [
        {"credential_id": alice_pk.cred_id_b64, "public_key_b64": alice_pk.cose_pubkey_b64()}
    ]
    team_pol = validate_enclave_policy(team_doc)
    hq_pol = validate_enclave_policy(json.loads((deploy / "policies" / "hq.json").read_text(encoding="utf-8")))

    # Spin up 2 live independent zero-signing-key mTLS hubs on loopback!
    servers = []
    hub_urls = []
    for idx in (1, 2):
        hdir = deploy / "hubs" / f"hub-{idx}"
        hstore = ApprovalHubStore(tmp_path / f"hub-{idx}.db", primary_enclave="hq")
        ctx = build_ssl_context(hdir / "server.crt", hdir / "server.key", hdir / "ca.crt")
        srv = _BoundedHubTLSServer(("127.0.0.1", 0), make_handler(hstore), ssl_ctx=ctx)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        servers.append(srv)
        hub_urls.append(f"https://127.0.0.1:{port}")

    try:
        team_hubs = [
            HubClient(
                url,
                deploy / "peers" / "team-a-p1" / "hub-client.crt",
                deploy / "peers" / "team-a-p1" / "hub-client.key",
                deploy / "pki" / "ca.crt",
                hub_id=f"hub-{i + 1}",
                tls_server_hostname="127.0.0.1",
            )
            for i, url in enumerate(hub_urls)
        ]
        hq_hubs = [
            HubClient(
                url,
                deploy / "peers" / "hq-p1" / "hub-client.crt",
                deploy / "peers" / "hq-p1" / "hub-client.key",
                deploy / "pki" / "ca.crt",
                hub_id=f"hub-{i + 1}",
                tls_server_hostname="127.0.0.1",
            )
            for i, url in enumerate(hub_urls)
        ]

        team_store = SQLiteApprovalStore(
            tmp_path / "team-a.db", team_pol, peer_kid="team-a-p1", configured_hub_ids=["hub-1", "hub-2"]
        )
        team_ev_key = (deploy / "peers" / "team-a-p1" / "event.key").read_bytes()
        hq_rcpt_key = (deploy / "peers" / "hq-p1" / "receipt.key").read_bytes()

        # 1. Stage a two-stage public exposure plan on team-a and complete Stage-1 locally
        plan = team_store.stage_plan(
            action="public_exposure_open",
            params={"service": "demo", "port": 25565},
            registry_digest="d" * 64,
            slot_id="demo-slot",
            public_hostname="demo.example.com",
            actor="broker:team-a",
        )
        cer = team_store.create_webauthn_ceremony(
            plan_id=plan["plan_id"], stage="primary", principal_id="bob", origin="https://approve.team-a.example.com"
        )
        team_store.finish_webauthn_approval(
            challenge_b64=cer["challenge_b64"], verified_ok=True, evidence_hash="e" * 64
        )
        assert team_store.get_plan(plan["plan_id"])["state"] == "PENDING_SECONDARY"

        # 2. Flush team-a outbox to BOTH independent hubs
        for h in team_hubs:
            assert flush_hub_outbox_once(team_store, h, event_key_pem=team_ev_key, event_kid="team-a-p1", peer_id="team-a-p1") > 0

        # 3. Primary HQ EstateTrackerDB verifies signed chain from both hubs
        tracker = EstateTrackerDB(tmp_path / "tracker.db", {"hq": hq_pol, "team-a": team_pol})
        status = tracker.poll_all_hubs(hq_hubs)
        assert status["hubs_ok"] == 2
        assert status["forks"] == 0

        # 4. Hub-1 gets a valid signed Stage-2 WebAuthn APPROVAL; Hub-2 gets a valid signed Stage-2 DENIAL.
        #    Fail-safe invariant: DENIAL MUST WIN when team-a pulls across both hubs!
        nonce_hex = os.urandom(16).hex()
        s2_ch = derive_stage2_challenge(
            enclave_id="team-a",
            plan_id=plan["plan_id"],
            plan_generation=int(plan["plan_generation"]),
            action=plan["action"],
            plan_digest=plan["params_sha256"],
            policy_digest=plan["policy_digest"],
            principal_id="alice",
            nonce_hex=nonce_hex,
        )
        wa = alice_pk.assert_challenge(s2_ch)
        rcpt = sign_approval_receipt(
            {
                "enclave_id": "team-a",
                "plan_id": plan["plan_id"],
                "plan_generation": int(plan["plan_generation"]),
                "action": plan["action"],
                "stage": "secondary",
                "principal_id": "alice",
                "params_sha256": plan["params_sha256"],
                "policy_digest": plan["policy_digest"],
                "credential_id": alice_pk.cred_id_b64,
                "challenge_b64": s2_ch,
                "challenge_nonce": nonce_hex,
                "occurred_at": int(time.time()),
            },
            hq_rcpt_key,
            "hq-p1",
        )
        denial = sign_approval_denial(
            {
                "enclave_id": "team-a",
                "plan_id": plan["plan_id"],
                "plan_generation": int(plan["plan_generation"]),
                "action": plan["action"],
                "principal_id": "alice",
                "params_sha256": plan["params_sha256"],
                "policy_digest": plan["policy_digest"],
                "decision": "DENIED",
                "reason": "operator_denied_on_hub2",
                "occurred_at": int(time.time()),
            },
            hq_rcpt_key,
            "hq-p1",
        )
        # Persist at the primary, restart both sides, and only then relay the decision.
        decision = {"receipt": rcpt, "webauthn_assertion": wa}
        primary_store = SQLiteApprovalStore(tmp_path / "hq.db", hq_pol, peer_kid="hq-p1")
        primary_store.record_stage2_decision(plan_id=plan["plan_id"], enclave_id="team-a",
            plan_generation=plan["plan_generation"], decision="APPROVED_READY", proof_json=json.dumps(decision))
        primary_store = SQLiteApprovalStore(tmp_path / "hq.db", hq_pol, peer_kid="hq-p1")
        team_store = SQLiteApprovalStore(tmp_path / "team-a.db", team_pol, peer_kid="team-a-p1",
                                         configured_hub_ids=["hub-1", "hub-2"])
        assert flush_stage2_decisions_once(primary_store, hq_hubs[:1]) == 1
        if deny:
            hq_hubs[1].decide_escalation(plan["plan_id"], "DENIED", {"denial": denial})
        assert pull_stage2_decisions_once(team_store, team_hubs, primary_policy=hq_pol) == 1
        assert pull_stage2_decisions_once(team_store, team_hubs, primary_policy=hq_pol) == 0
        assert team_store.get_plan(plan["plan_id"])["state"] == ("DENIED" if deny else "APPROVED_READY")
        assert hstore.health_metrics()["capacity_days_at_24h_rate"]["team-a"] > 0
    finally:
        for srv in servers:
            srv.shutdown()
            srv.server_close()
