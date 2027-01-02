"""Agent to reviewer to real worker and ledger, with a simulated release tool."""
import hashlib
import http.client
import json
import secrets
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from enclave_approval.change_sessions import SessionReview
from enclave_approval.oidc_client import OIDCConfig, _verified_claims, resolve_oidc_principal
from enclave_approval.tls_server import BoundedTLSThreadingHTTPServer
from hermes_oob_approvals import on_transform_tool_result
from hitl_core.cli import main as hitl
from hitl_core.crypto import verify_evidence_bundle
from hitl_core.trust import load_trust_bundle
from hitl_ledger.service import make_handler
from hitl_ledger.store import LedgerStore
from hitl_mcp_proxy.gateway import Gateway, handler
from hitl_mcp_proxy.proxy import DownstreamMCPProxyWorker, load_adapter_manifests
from hitl_mcp_proxy.worker import make_worker
from hitl_worker_sdk.verifier import WorkerVerifier
from test_hub_and_stage2 import _SoftwarePasskey
from test_portal_ui import portal


def test_provider_keys_and_identity():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cfg = OIDCConfig.from_dict(dict(issuer="https://id.example.com", client_id="pilot", client_secret="sample",
        redirect_uri="https://approve.example.com/auth/oidc/callback", sub_map={"subject": "alex"}))
    now = int(time.time())
    claims = dict(iss=cfg.issuer, sub="subject", nonce="demo", aud="pilot", iat=now, exp=now+60)
    token = jwt.encode(claims, key, algorithm="RS256", headers={"kid": "local"})
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    docs = {cfg.issuer + "/.well-known/openid-configuration": {"issuer": cfg.issuer, "jwks_uri": cfg.issuer+"/keys"},
            cfg.issuer+"/keys": {"keys": [dict(jwk, kid="local")]}}
    known = _verified_claims(cfg, token, docs.__getitem__)
    assert resolve_oidc_principal(cfg, id_claims=known, userinfo={"sub": "subject"}, expected_nonce="demo")["principal_id"] == "alex"
    assert resolve_oidc_principal(cfg, id_claims=known, userinfo={"sub": "other"}, expected_nonce="demo") is None
    with pytest.raises(jwt.InvalidAudienceError):
        _verified_claims(replace(cfg, client_id="other"), token, docs.__getitem__)


@pytest.fixture
def pilot_with_ledger(portal, tmp_path, monkeypatch):
    app, get = portal
    host = app.policy.portal_fqdn
    origin = "https://" + host
    auth = _SoftwarePasskey(host, origin)
    app.store.enroll_passkey(credential_id=auth.cred_id_b64, principal_id="alex", role="owner", label="lab",
                             public_key_b64=auth.cose_pubkey_b64(), sign_count=0, allow_initial_bootstrap=True)
    worker_key, ledger_key = [ed25519.Ed25519PrivateKey.generate() for _ in range(2)]
    for name, key in (("fleet", worker_key), ("ledger", ledger_key)):
        (tmp_path / name).write_bytes(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        (tmp_path / (name + ".key")).write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    trust_path = tmp_path / "trust.json"
    assert hitl(["export-trust", "--credentials-db", str(tmp_path / "local.db"), "--owner", "alex",
                 "--rp-id", host, "--ledger-pub", str(tmp_path / "ledger"),
                 "--worker-pub", "fleet=" + str(tmp_path / "fleet"), "--output", str(trust_path)]) == 0
    trust = load_trust_bundle(trust_path)
    ledger = LedgerStore(tmp_path / "changes.db", trust=trust, ledger_priv_key=ledger_key,
                         require_resolutions=True, freeze_file=tmp_path / "FREEZE")
    rpc = make_handler(ledger)
    def peer(user):
        return lambda method, params: rpc(method, params, user)
    app.session_review = SessionReview(app.store, peer("broker-approval"), trust, ["alex"])
    assert app.deep_health()[1]["session_ledger"] == "available"
    with monkeypatch.context() as patch:
        def offline(*args):
            raise ConnectionError()
        patch.setattr(app.session_review, "call", offline)
        healthy, state = app.deep_health()
        assert not healthy and state["session_ledger"] == "unavailable"
    manifests = load_adapter_manifests(Path(__file__).resolve().parents[1] / "deploy/examples")
    verifier = WorkerVerifier(domain="fleet", trust=trust, attest_priv_key=worker_key,
                              state_db_path=tmp_path / "worker.db", freeze_file=tmp_path / "FREEZE")
    proxy = DownstreamMCPProxyWorker(domain="fleet", downstream_mcp_url="https://example.com/mcp",
                                     downstream_bearer_token="", manifests=manifests, verifier=verifier)
    operations = []
    def execute(tool, params):
        operations.append((tool, params))
        return {"ok": True, "state": "reconciled"}
    monkeypatch.setattr(proxy, "_call_downstream_mcp", execute)
    worker = make_worker(proxy, peer("broker-fleet"))
    gateway = Gateway(peer("broker-gw"), {"fleet": worker}, origin)
    token = secrets.token_hex(32)
    client = dict(principal="build-agent", tools=["fleet/promote_build", "fleet/critical"],
                  token_sha256=hashlib.sha256(token.encode()).hexdigest())
    server = BoundedTLSThreadingHTTPServer(("127.0.0.1", 0), handler(gateway, [client]))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    from hermes_oob_approvals.client import OOBApprovalClient
    host, port = server.server_address
    assert OOBApprovalClient(f"http://{host}:{port}", token).call_tool("change_catalog")["ok"]

    def agent(name, **args):
        conn = http.client.HTTPConnection(*server.server_address, timeout=5)
        try:
            conn.request("POST", "/mcp", json.dumps(dict(jsonrpc="2.0", id=1, method="tools/call",
                params=dict(name="change_" + name, arguments=args))),
                {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
            resp = conn.getresponse()
            data = resp.read()
            assert resp.status == 200, data
            return json.loads(data)["result"]["structuredContent"]
        finally:
            conn.close()

    def decide(action, row, expect=200, **kw):
        status, reply = get("/api/changes/" + action, body={k: row[k] for k in
                            ("cs_id", "epoch", "bundle_digest")} | kw)
        assert status == expect, reply
        return reply

    def review(cs_id):
        return get("/api/changes?cs="+cs_id)[1]["session"]

    def approve(row):
        options = decide("begin", row, terms=row["prefilled_terms"])["options"]
        return decide("finish", row, assertion=auth.assert_challenge(options["challenge"]))

    try:
        yield (agent, review, approve, decide, proxy, operations, trust_path, get), ledger
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture
def pilot(pilot_with_ledger):
    return pilot_with_ledger[0]


def step(build):
    return {"domain": "fleet", "tool": "promote_build", "params": {"build": build, "service": "api"}}


@pytest.mark.parametrize("interruption", ["before", "after", "rejected"])
def test_interrupted_start_never_runs(pilot, monkeypatch, interruption):
    agent, read, approve, _, proxy, calls, _, _ = pilot
    cs = agent("propose", title="Start", rationale="Check", steps=[step(1)])["cs_id"]
    approve(read(cs))
    execute = proxy.execute_session_step

    def interrupted(**kwargs):
        rpc = kwargs.pop("ledger_call")
        def fail(method, params):
            if method == "mark_started":
                if interruption == "rejected":
                    return {"ok": False, "code": "UNAVAILABLE"}
                if interruption == "after":
                    assert rpc(method, params)["ok"]
                raise TimeoutError()
            if method == "complete_step":
                raise ConnectionError()
            return rpc(method, params)
        return execute(ledger_call=fail, **kwargs)

    monkeypatch.setattr(proxy, "execute_session_step", interrupted)
    result = agent("run_step", cs_id=cs, step=1)
    assert result["completion_pending"] and result["next_action"] == "reconcile_step"
    if interruption == "before":
        # Simulate a competing claim with no local execution record.
        other = agent("run_step", cs_id=cs, step=1)
        assert other["code"] == "WORKER_STEP_NONCE_REPLAY_BLOCKED"
    for _ in range(2):
        report = agent("reconcile_step", cs_id=cs, step=1)
        assert report["attempt_id"] == result["attempt_id"]
        assert not report["ok"] and report["code"] == "STEP_FAILED", report
        assert report["state"] == "HALTED" and report["next_action"] == "amend_or_cancel"
    assert len(read(cs)["attempts"]) == (2 if interruption == "before" else 1) and not calls
    assert not proxy.verifier.pending_completions(cs)


def test_reconcile_late_completion(pilot, monkeypatch):
    agent, read, approve, decide, proxy, calls, _, _ = pilot
    cs = agent("propose", title="Revoke", rationale="Check", steps=[step(1)])["cs_id"]
    approve(read(cs))
    def late(*args):
        calls.append(1)
        decide("revoke", read(cs))
        return {"ok": True, "state": "reconciled"}
    monkeypatch.setattr(proxy, "_call_downstream_mcp", late)
    agent("run_step", cs_id=cs, step=1)
    report = agent("reconcile_step", cs_id=cs, step=1)
    assert report["after_revoke"] and report["state"] == "REVOKED"
    assert report["outcome"] == "succeeded" and calls == [1]


def test_reconciliation_waits_for_delivery(pilot, monkeypatch):
    agent, read, approve, _, proxy, calls, _, _ = pilot
    cs = agent("propose", title="Delivery", rationale="Check", steps=[step(1)])["cs_id"]
    approve(read(cs))
    with monkeypatch.context() as patch:
        patch.setattr(proxy.verifier, "_deliver_one", lambda *a: {"ok": False})
        result = agent("run_step", cs_id=cs, step=1)
        assert result["completion_pending"]
        for bucket, code in [("pending", "LEDGER_COMPLETION_PENDING"), ("deferred", "DELIVERY_DEFERRED")]:
            delivery = {bucket: [{"attempt_id": result["attempt_id"]}]}
            patch.setattr(proxy.verifier, "deliver_pending_completions", lambda *a, **kw: delivery)
            report = agent("reconcile_step", cs_id=cs, step=1)
            assert report["code"] == code and report["next_action"] == "reconcile_step"
    assert agent("reconcile_step", cs_id=cs, step=1)["ok"] and len(calls) == 1


def test_full_ordered_release_and_export(pilot, tmp_path, monkeypatch):
    agent, read, approve, decide, proxy, calls, trust_path, get = pilot
    assert agent("catalog")["tools"][0]["tool"] == "promote_build"
    assert get("/api/changes", False)[0] == 403
    proposed = agent("propose", title="Release", rationale="Pilot", steps=[step(1), step(2)])
    assert proposed["ok"], proposed
    cs = proposed["cs_id"]
    assert get("/api/changes")[1]["sessions"][0]["cs_id"] == cs
    monkeypatch.setenv("OOB_CHANGE_SESSION_BASE_URL", proposed["approval_url"].split("/?")[0])
    assert "change_wait" in on_transform_tool_result(tool_name="change_propose", result=json.dumps(proposed))
    first = read(cs)
    assert first["can_approve"] and not calls
    assert not agent("run_step", cs_id=cs, step=1)["ok"]
    approve(first)
    assert agent("wait", cs_id=cs, timeout_seconds=1)["state"] == "ACTIVE"
    assert not agent("run_step", cs_id=cs, step=2)["ok"]
    result = agent("run_step", cs_id=cs, step=1)
    assert result["ok"], result
    assert agent("reconcile_step", cs_id=cs, step=1)["ok"]
    assert agent("reconcile_step", cs_id=cs, step=2)["code"] == "NO_ATTEMPT"
    oversized = agent("amend", cs_id=cs, from_step=3, steps=[step(b) for b in range(3, 11)], reason="Tail")
    assert oversized["code"].startswith("TAIL_EXCEEDS_MAX_BUNDLE"), oversized
    amended = agent("amend", cs_id=cs, from_step=2, steps=[step(3), step(4)], reason="Revised builds")
    assert amended["ok"], amended
    assert amended["total_steps"] == 3 and amended["epoch"] == 2
    assert decide("begin", first, expect=409, terms=first["prefilled_terms"])["error_code"] == "SESSION_CHANGED"
    approve(read(cs))
    for index in (2, 3):
        run = agent("run_step", cs_id=cs, step=index, epoch=2)
        assert run["ok"], run
    assert [params["build"] for tool, params in calls] == [1, 3, 4]
    assert agent("status", cs_id=cs)["state"] == "COMPLETED"
    exported = decide("export", read(cs))
    file = tmp_path / "session.hitl.json"
    file.write_text(json.dumps(exported))
    assert hitl(["verify", str(file), "--trust", str(trust_path)]) == 0
    exported["bundle"]["grants"].pop()
    assert not verify_evidence_bundle(exported["bundle"], load_trust_bundle(trust_path))[0]


def test_mixed_tier_denial_revocation_and_cancellation(pilot):
    agent, read, approve, decide, proxy, calls, _, _ = pilot
    normal = proxy.manifests["promote_build"]
    proxy.manifests["extra"] = replace(normal, tool="extra", min_tier="H2")
    assert agent("propose", title="Test", rationale="test", steps=[dict(step(1), tool="extra")])["code"] == "TOOL_OUT_OF_SCOPE"
    assert agent("propose", title="Test", rationale="test", steps=[step("invalid")])["code"].startswith("ARG_PATTERN")
    proxy.manifests["critical"] = replace(normal, tool="critical", min_tier="H2")
    mixed = agent("propose", title="Mixed", rationale="Pilot", steps=[step(1), dict(step(2), tool="critical")])
    row = read(mixed["cs_id"])
    assert not row["can_approve"]
    decide("begin", row, expect=409, terms=row["prefilled_terms"])
    decide("deny", row, reason_code="wrong_target")
    def propose():
        return agent("propose", title="Test", rationale="test", steps=[step(1)])["cs_id"]
    cs = propose()
    decide("deny", read(cs), reason_code="wrong_target")
    assert agent("status", cs_id=cs)["state"] == "DENIED"
    cs = propose()
    assert agent("cancel", cs_id=cs)["state"] == "CANCELLED"
    cs = propose()
    approve(read(cs))
    decide("revoke", read(cs))
    assert not agent("run_step", cs_id=cs, step=1)["ok"]
    assert not calls


def test_worker_mapping_change_requires_review(pilot):
    agent, read, approve, decide, proxy, calls, _, _ = pilot
    cs = agent("propose", title="Test", rationale="test", steps=[step(1)])["cs_id"]
    approve(read(cs))
    proxy.manifests["promote_build"] = replace(proxy.manifests["promote_build"], downstream_tool="renamed")
    assert not agent("run_step", cs_id=cs, step=1)["ok"]
    assert read(cs)["state"] == "HALTED"
    assert not calls


def test_cli_readback_after_uncertain_submission(pilot, tmp_path, monkeypatch):
    from hitl_core.crypto import load_ed25519_private
    from hitl_ledger import service
    from hitl_mcp_proxy import worker

    agent, read, approve, decide, proxy, calls, trust_path, _ = pilot
    monkeypatch.setattr(service, "TRUST_PATH", trust_path)
    monkeypatch.setattr(service, "LEDGER_KEY_PATH", tmp_path / "ledger.key")
    monkeypatch.setattr(sys, "argv", ["gatedagent-ledger", "--check"])
    service.main()
    examples = Path(__file__).resolve().parents[1] / "deploy/examples"
    cfg = json.loads((examples / "worker-fleet.json").read_text())
    token = tmp_path / "test.token"
    token.write_text(secrets.token_hex(32))
    cfg.update(trust=str(trust_path), key=str(tmp_path / "fleet.key"), state_db=str(tmp_path / "worker.db"),
               manifests=str(examples), token_file=str(token))
    path = tmp_path / "worker.json"
    path.write_text(json.dumps(cfg))
    cli = ["gatedagent-worker", "--config", str(path)]
    monkeypatch.setattr(sys, "argv", cli + ["--check"])
    assert worker.main() == 0

    def submit(tool, params):
        calls.append(tool)
        return {"ok": True, "state": "submitted"}
    monkeypatch.setattr(proxy, "_call_downstream_mcp", submit)
    cs = agent("propose", title="Test", rationale="Readback", steps=[step(1)])["cs_id"]
    approve(read(cs))
    reply = agent("run_step", cs_id=cs, step=1)
    assert reply["outcome"] == "outcome_unknown"
    assert agent("status", cs_id=cs)["next_action"] == "reconcile_step"
    assert agent("reconcile_step", cs_id=cs, step=1)["code"] == "READBACK_REQUIRED"
    row = read(cs)
    assert row["state"] == "HALTED"
    obs = tmp_path / "readback.json"
    obs.write_text(json.dumps(dict(cs_id=cs, epoch=1, step=1, attempt_id=reply["attempt_id"],
        step_digest=row["steps"][0]["step_digest"], observed_target="test/api", outcome="succeeded",
        result={"evidence_ref": "fixture-1"})))
    ledger = LedgerStore(tmp_path / "changes.db", trust=load_trust_bundle(trust_path),
                         ledger_priv_key=load_ed25519_private(tmp_path / "ledger.key"), require_resolutions=True,
                         freeze_file=tmp_path / "FREEZE")
    dispatch = make_handler(ledger)
    monkeypatch.setattr(worker, "call_unix_rpc", lambda path, m, args: dispatch(m, args, "broker-fleet"))
    monkeypatch.setattr(sys, "argv", cli + ["--readback", str(obs)])
    assert worker.main() == 0
    assert agent("reconcile_step", cs_id=cs, step=1)["state"] == "COMPLETED"
    assert calls == ["promote_test_build"]
    assert verify_evidence_bundle(decide("export", read(cs))["bundle"], load_trust_bundle(trust_path))[0]
