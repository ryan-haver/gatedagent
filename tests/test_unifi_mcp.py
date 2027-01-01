"""Existing MCP gateway, ledger, portal and verified worker with synthetic observations."""
import hashlib
import http.client
import json
import secrets
import ssl
import threading
import time
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding

from enclave_approval.change_sessions import SessionReview
from enclave_approval.tls_server import BoundedTLSThreadingHTTPServer
from enclave_approval.wizard import _gen_ca, _issue_cert
from hitl_core.crypto import verify_evidence_bundle
from hitl_core.trust import HumanCredentialTrust, TrustBundle
from hitl_ledger.service import make_handler
from hitl_ledger.store import LedgerStore
from hitl_mcp_proxy.gateway import Gateway, handler
from hitl_mcp_proxy.unifi_plan import Hold, TOOL
from hitl_mcp_proxy.unifi_worker import Qualification, SCOPES, configuration
from hitl_worker_sdk.verifier import WorkerVerifier
from software_passkey import _SoftwarePasskey
from test_portal_ui import portal
from test_unifi_fixture import sample


@pytest.fixture
def lab(portal, tmp_path, monkeypatch):
    app, get = portal
    rp = app.policy.portal_fqdn
    origin = "https://" + rp
    auth = _SoftwarePasskey(rp, origin)
    cid = auth.cred_id_b64
    app.store.enroll_passkey(credential_id=cid, principal_id="alex", role="owner", label="fixture",
                             public_key_b64=auth.cose_pubkey_b64(), sign_count=0, allow_initial_bootstrap=True)
    lk, wk = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    cred = HumanCredentialTrust(cid, "fixture", "alex", "H1", auth.cose_pubkey_b64())
    trust = TrustBundle(2, "primary", rp, (origin,), {cid: cred}, {}, {"ledger-v1": lk.public_key()},
                        {"unifi": wk.public_key()})
    now = [int(time.time())]
    # Keep the portal's grant timestamp on the same simulated clock as the
    # ledger and worker, even across a real second boundary during review.
    monkeypatch.setattr("enclave_approval.change_sessions.time", SimpleNamespace(time=lambda: now[0]))
    freeze = tmp_path / "FREEZE"
    store = LedgerStore(tmp_path / "ledger.db", trust=trust, ledger_priv_key=lk,
                        require_resolutions=True, freeze_file=freeze, clock=lambda: now[0])
    rpc = make_handler(store)
    def peer(name):
        return lambda op, args: rpc(op, args, "broker-" + name)
    app.session_review = SessionReview(app.store, peer("approval"), trust, ["alex"])
    profile, obs = sample(now[0])

    def worker():
        verifier = WorkerVerifier(domain="unifi", trust=trust, attest_priv_key=wk,
                                  state_db_path=tmp_path / "worker.db", freeze_file=freeze, clock=lambda: now[0])
        return Qualification(verifier, profile, lambda: obs).handler(peer("unifi"))

    gateway = Gateway(peer("gw"), {"unifi": worker()}, origin)
    allowed = ["unifi/" + TOOL, *SCOPES.values()]
    def call(name, args=None, principal="planner", scopes=None):
        return gateway.invoke(principal, allowed if scopes is None else scopes, "change_" + name, args or {})

    def propose(op="install", principal="planner"):
        plan = call("unifi_preview", {"operation": op})["plan"]
        step = dict(domain="unifi", tool=TOOL, params=dict(operation=op, plan_digest=plan["plan_digest"]))
        reply = call("propose", dict(title="Fixture", rationale="Qualification", steps=[step],
                                     session_minutes=5), principal)
        assert reply["ok"], reply
        return reply["cs_id"], step

    def read(cs):
        return get("/api/changes?cs=" + cs)[1]["session"]

    def decide(action, cs, **kw):
        row = read(cs)
        status, reply = get("/api/changes/" + action,
                            body={k: row[k] for k in ("cs_id", "epoch", "bundle_digest")} | kw)
        assert status == 200, reply
        return reply

    def approve(cs):
        row = read(cs)
        challenge = decide("begin", cs, terms=row["prefilled_terms"])["options"]["challenge"]
        decide("finish", cs, assertion=auth.assert_challenge(challenge))

    return SimpleNamespace(**locals())


def test_end_to_end(lab):
    cs, step = lab.propose()
    assert lab.propose()[0] == cs
    args = dict(cs_id=cs, step=1, epoch=1)
    row = lab.read(cs)
    assert row["can_approve"] and row["steps"][0]["display"].startswith("SIMULATION ONLY")
    assert row["approval_deadline"] < row["steps"][0]["params"]["valid_before"]
    assert row["steps"][0]["params"]["plan_digest"] == step["params"]["plan_digest"]
    assert lab.call("run_step", args)["code"] == "STEP_NOT_READY"
    assert lab.call("unifi_evidence", {"cs_id": cs})["code"] == "NO_STARTED_ATTEMPT"
    lab.now[0] += 10
    lab.approve(cs)
    assert lab.read(cs)["first_issued_at"] == lab.now[0]
    assert lab.call("wait", {"cs_id": cs, "timeout_seconds": 1})["state"] == "ACTIVE"
    assert not lab.call("amend", dict(cs_id=cs, steps=[step], from_step=1, reason="replace"))["ok"]
    lab.gateway.workers["unifi"] = lab.worker()
    run = lab.call("run_step", args)
    assert run["ok"] and run["state"] == "COMPLETED", run
    assert not lab.call("run_step", args)["ok"]
    assert lab.call("reconcile_step", dict(cs_id=cs, step=1))["outcome"] == "succeeded"
    assert lab.call("unifi_inventory")["state"]["generation"] == 2
    assert not lab.call("unifi_evidence", {"cs_id": cs}, principal="second")["ok"]
    assert not lab.call("unifi_evidence", {"cs_id": cs}, scopes=[])["ok"]
    evidence = lab.call("unifi_evidence", {"cs_id": cs})["evidence"]
    assert evidence["verification"] and evidence["recovery"] == "VERIFIED"
    assert "inventory" not in evidence and "result" not in lab.read(cs)["attempts"][0]
    bundle = lab.decide("export", cs)["bundle"]
    valid, errors = verify_evidence_bundle(bundle, lab.trust)
    assert valid, errors
    bundle["session"]["attempts"][0]["result"]["verification"] = "changed"
    assert not verify_evidence_bundle(bundle, lab.trust)[0]


@pytest.mark.parametrize("case", ["denial", "expiry", "drift", "self", "higher_tier", "revoked"])
def test_holds(lab, case):
    if case == "higher_tier":
        # Dedicated fresh state for a stricter operator profile.
        lab.profile["min_tier"] = "H2"
        verifier = WorkerVerifier(domain="unifi", trust=lab.trust, attest_priv_key=lab.wk,
            state_db_path=lab.tmp_path / "stricter.db", freeze_file=lab.freeze, clock=lambda: lab.now[0])
        lab.gateway.workers["unifi"] = Qualification(verifier, lab.profile, lambda: lab.obs).handler(lab.peer("unifi"))
    caller = "alex" if case == "self" else "planner"
    cs, _ = lab.propose(principal=caller)
    if case == "denial":
        lab.decide("deny", cs, reason_code="wrong_target")
    elif case in ("self", "higher_tier"):
        assert not lab.read(cs)["can_approve"]
    else:
        lab.approve(cs)
        if case == "expiry":
            lab.now[0] += 86401
        elif case == "drift":
            lab.obs["policies"].reverse()
        else:
            lab.decide("revoke", cs)
    result = lab.call("run_step", dict(cs_id=cs, step=1, epoch=1), principal=caller)
    assert not result["ok"], result
    if case == "drift":
        assert "DRIFT" in result["code"]
    lab.obs["observed_at"] = lab.now[0]
    assert lab.call("unifi_inventory")["state"]["generation"] == 0


def test_lost_worker_receipt_cannot_override_unknown(lab, monkeypatch):
    from hitl_mcp_proxy.unifi_fixture import Fixture
    cs, _ = lab.propose()
    lab.approve(cs)
    def crash(*args):
        raise SystemExit()
    monkeypatch.setattr(Fixture, "_verify", crash)
    with pytest.raises(SystemExit):
        lab.call("run_step", dict(cs_id=cs, step=1, epoch=1))
    lab.now[0] += 600
    lab.obs["observed_at"] = lab.now[0]
    observer = Fixture(lab.tmp_path / "worker.db", lab.profile, lambda: lab.obs, clock=lambda: lab.now[0])
    assert observer.supervise() == "RECOVERED"
    lab.now[0] += 301
    lab.gateway.workers["unifi"] = lab.worker()
    assert lab.call("reconcile_step", dict(cs_id=cs, step=1))["code"] == "READBACK_REQUIRED"
    report = lab.call("unifi_evidence", {"cs_id": cs})
    assert report["evidence_source"] == "local_only" and report["operator_review"]
    assert report["attempt_status"] == "OUTCOME_UNKNOWN"
    assert report["evidence"]["recovery"] == "RECOVERED"
    assert not lab.call("run_step", dict(cs_id=cs, step=1, epoch=1))["ok"]


def test_scope_and_plan_binding(lab):
    assert lab.call("catalog")["tools"][0]["inputSchema"]["additionalProperties"] is False
    assert lab.call("unifi_inventory", scopes=[])["code"] == "UNKNOWN_TOOL"
    assert not lab.call("unifi_preview", {"operation": "create_vlan"})["ok"]
    _, step = lab.propose()
    data = dict(steps=[step], title="Only", rationale="One")
    assert not lab.call("propose", dict(data, steps=[step, step]))["ok"]
    assert not lab.call("propose", data, scopes=list(SCOPES.values()))["ok"]
    step["params"]["vlan"] = 76
    assert not lab.call("propose", data)["ok"]
    del step["params"]["vlan"]
    lab.obs["revision"] = "changed"
    assert lab.call("propose", data)["code"] == "PLAN_DRIFT"


def test_management_path_is_pinned(lab):
    lab.obs["host"]["management"] = 91
    assert lab.call("unifi_inventory")["code"] == "HOST_GUARD"
    lab.obs["host"]["management"] = 90
    lab.obs["trunks"]["leaf-3"]["tagged"] = [85]
    assert lab.call("unifi_preview", {"operation": "install"})["code"] == "TRUNK_NOT_VERIFIED"


def test_https_mcp(lab):
    root, ca = _gen_ca()
    key, cert = _issue_cert(ca_key=root, ca_cert=ca, common_name="localhost", ip_sans=["127.0.0.1"], is_server=True)
    crt, priv = lab.tmp_path / "gateway.crt", lab.tmp_path / "gateway.key"
    crt.write_bytes(cert)
    priv.write_bytes(key)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(crt, priv)
    trust = ssl.create_default_context(cadata=ca.public_bytes(Encoding.PEM).decode())
    tokens = [secrets.token_hex(32), secrets.token_hex(32)]
    clients = [dict(principal="client-" + str(i), token_sha256=hashlib.sha256(t.encode()).hexdigest(),
                    tools=lab.allowed if not i else ["unifi/fixture_inventory"]) for i, t in enumerate(tokens)]
    server = BoundedTLSThreadingHTTPServer(("127.0.0.1", 0), handler(lab.gateway, clients), ssl_context=ctx)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    def rpc(method, index=0, **params):
        conn = http.client.HTTPSConnection(*server.server_address, context=trust, timeout=5)
        try:
            conn.request("POST", "/mcp", json.dumps(dict(jsonrpc="2.0", id=4, method=method, params=params)),
                         {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                          "MCP-Protocol-Version": "2025-06-18", "Authorization": "Bearer " + tokens[index]})
            response = conn.getresponse()
            assert response.status == 200
            return json.loads(response.read())["result"]
        finally:
            conn.close()
    try:
        assert rpc("initialize", protocolVersion="2025-06-18")["protocolVersion"] == "2025-06-18"
        assert set(SCOPES) <= {s["name"] for s in rpc("tools/list")["tools"]}
        assert "change_unifi_preview" not in {s["name"] for s in rpc("tools/list", 1)["tools"]}
        args = dict(name="change_unifi_preview", arguments=dict(operation="install"))
        assert rpc("tools/call", 1, **args)["isError"]
        preview = rpc("tools/call", **args)
        assert json.loads(preview["content"][0]["text"]) == preview["structuredContent"]
        assert preview["structuredContent"]["plan"]["mode"] == "fixture"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_config(tmp_path):
    path = tmp_path / "fixture.json"
    profile, observation = sample(int(time.time()))
    path.write_text(json.dumps(dict(profile=profile, observation=observation)))
    cfg = dict(domain="unifi", trust="trust", key="key", state_db="db", worker_socket="w",
               ledger_socket="l", unifi_fixture=str(path))
    assert configuration(cfg)[1]() == observation
    for extra in [{"token_file": "no"}, {"downstream_url": "no"}, {"domain": "fleet"}, {"manifests": "no"}]:
        with pytest.raises(Hold):
            configuration(dict(cfg, **extra))
