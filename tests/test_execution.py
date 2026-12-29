"""Offline, typed MCP outcomes through a real approval ledger and domain worker."""
import base64
import hashlib
import io
import json
import secrets
import time

import cbor2
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from enclave_approval.broker_claim import BrokerClaimJournal, BrokerClaimError
from hermes_oob_approvals.client import _OPENER, OOBApprovalClient
from hitl_core.crypto import compute_approval_challenge, compute_grant_digest, verify_evidence_bundle
from hitl_core.trust import HumanCredentialTrust, TrustBundle
from hitl_ledger.store import LedgerStore
from hitl_mcp_proxy.proxy import AdapterManifest, DownstreamMCPProxyWorker
from hitl_worker_sdk.verifier import WorkerVerifier, classify_execution_outcome


def reply(data, stream=False):
    response = io.BytesIO(data if stream else json.dumps(data).encode())
    response.headers = {"Content-Type": "text/event-stream" if stream else "application/json"}
    return response


def rpc(result):
    return {"jsonrpc": "2.0", "id": 1, "result": result}


@pytest.mark.parametrize("value,expected", [
    ({"ok": True, "state": "submitted"}, "outcome_unknown"),
    ({"ok": True, "state": "unknown"}, "outcome_unknown"),
    ({"ok": True, "state": "reconciled"}, "succeeded"),
    ({"ok": False}, "failed"), ({}, "outcome_unknown"),
])
def test_both_mcp_transports(monkeypatch, value, expected):
    body = rpc({"structuredContent": value})
    stream = (b": keepalive\r\n\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"progress\"}\n\n"
              b'data: {"jsonrpc":"2.0","id":2,"result":{}}\n\n'
              b'data: {"jsonrpc":"2.0",\r\ndata: "id":1,"result":' +
              json.dumps({"content": [{"text": json.dumps(value)}]}).encode() + b"}\r\n\r\n")
    proxy = DownstreamMCPProxyWorker(domain="lab", downstream_mcp_url="https://example.com",
                                     downstream_bearer_token="", manifests={}, verifier=None)
    for data, is_stream in [(body, False), (stream, True)]:
        monkeypatch.setattr(_OPENER, "open", lambda *a, **k: reply(data, is_stream))
        client = OOBApprovalClient("https://example.com", "")
        assert classify_execution_outcome(client.call_tool("test")) == expected
        assert classify_execution_outcome(proxy._call_downstream_mcp("test", {})) == expected


@pytest.mark.parametrize("data,stream", [(b"data: {}\n\n", True), (rpc(None), False),
                                         ({"jsonrpc": "2.0", "id": 1, "error": {}}, False),
                                         ({"jsonrpc": "2.0", "id": 5, "result": {}}, False)])
def test_no_matching_result(monkeypatch, data, stream):
    monkeypatch.setattr(_OPENER, "open", lambda *a, **k: reply(data, stream))
    result = OOBApprovalClient("https://example.com", "").apply_plan("sample")
    assert not result["ok"] and result["state"] == "unknown"


@pytest.mark.parametrize("tool,state", [("change_propose", "PENDING_APPROVAL"), ("change_amend", "DENIED"),
                                        ("change_propose", "ACTIVE")])
def test_client_waits_without_executing_ordered_steps(tool, state, monkeypatch):
    client = OOBApprovalClient("https://example.com", "")
    calls = []
    def call(name, args, **kwargs):
        calls.append(name)
        if name == tool:
            return {"ok": True, "plan_ready": True, "cs_id": "cs_0123456789abcdef"}
        assert args == {"cs_id": "cs_0123456789abcdef", "timeout_seconds": 240}
        return {"ok": True, "state": state}
    monkeypatch.setattr(client, "call_tool", call)
    assert client.stage_and_wait(tool, {}, timeout_seconds=300)["state"] == state
    assert calls == [tool, "change_wait"]


def test_ambiguous_error_is_not_a_known_failure(monkeypatch):
    client = OOBApprovalClient("https://example.com", "")
    for content, expected in [({"text": "interrupted"}, "outcome_unknown"), ({"ok": False}, "failed")]:
        body = rpc({"isError": True, "structuredContent": content})
        monkeypatch.setattr(_OPENER, "open", lambda *a, **k: reply(body))
        assert classify_execution_outcome(client.call_tool("test")) == expected
        client = OOBApprovalClient("https://example.com", "")


class VIP:
    state = "APPROVED_READY"
    fail_claim = False
    fail_report = False

    def get_plan(self, plan_id):
        return {"state": self.state, "claim_id": getattr(self, "claim_id", "")}

    def claim_plan(self, plan_id, claim_id):
        if self.fail_claim:
            raise BrokerClaimError("unavailable")
        self.state = "EXECUTING"
        self.claim_id = claim_id
        return self.get_plan(plan_id)

    def complete_plan(self, **kw):
        if self.fail_report:
            raise BrokerClaimError("no reply")
        self.state = kw["outcome"]


@pytest.mark.parametrize("result", ["EXECUTED", "FAILED", "timeout", "pending"])
def test_journal_exactly_one_invocation(tmp_path, result):
    path, vip, calls = tmp_path / "journal.db", VIP(), []

    def execute(*args):
        calls.append(args)
        if result == "timeout":
            raise TimeoutError()
        return result, "", {}

    answer = BrokerClaimJournal(path).claim_and_execute(vip, plan_id="p", executor=execute)
    assert answer["reported"] and answer["ok"] == (result == "EXECUTED")
    assert answer["requires_readback"] == (result in {"timeout", "pending"})
    if result == "pending":
        assert "pending" in answer["reason"]
    with pytest.raises(BrokerClaimError):
        BrokerClaimJournal(path).claim_and_execute(vip, plan_id="p", executor=execute)
    assert len(calls) == 1


def test_interrupted_claim_and_report(tmp_path):
    path, vip = tmp_path / "journal.db", VIP()
    vip.fail_claim = True
    for _ in range(2):
        with pytest.raises(BrokerClaimError, match="REPROPOSE"):
            BrokerClaimJournal(path).claim_and_execute(vip, plan_id="p", executor=pytest.fail)
    vip.fail_claim, vip.fail_report = False, True
    with pytest.raises(BrokerClaimError):
        BrokerClaimJournal(path).claim_and_execute(vip, plan_id="new", executor=lambda *_: ("EXECUTED", "", {}))
    vip.fail_report = False
    assert not BrokerClaimJournal(path).reconcile_in_flight(vip)["errors"]
    assert vip.state == "EXECUTED"


def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def test_granted_session_readback_and_amendment(tmp_path, monkeypatch):
    # Ephemeral software authenticator for this fixture only. Exercise the actual UV verifier.
    user, worker, signer = [Ed25519PrivateKey.generate() for _ in range(3)]
    cose = cbor2.dumps({1: 1, 3: -8, -1: 6, -2: user.public_key().public_bytes_raw()})
    cid = b64(secrets.token_bytes(16))
    credential = HumanCredentialTrust(cid, "test", "alex", "H2", base64.b64encode(cose).decode())
    trust = TrustBundle(2, "lab", "approvals.test", ("https://approvals.test",),
                        {cid: credential}, {}, {"ledger": signer.public_key()}, {"lab": worker.public_key()})
    freeze = tmp_path / "FREEZE"
    store = LedgerStore(tmp_path / "ledger.db", trust=trust, ledger_priv_key=signer, freeze_file=freeze)

    def verifier():
        return WorkerVerifier(domain="lab", trust=trust, attest_priv_key=worker,
                              state_db_path=tmp_path / "worker.db", freeze_file=freeze)

    manifest = AdapterManifest("lab", "change", "apply", "D", "H1", frozenset({"job"}),
                               frozenset({"job"}), {}, "job-{job}", "Apply job {job}")
    proxy = DownstreamMCPProxyWorker(domain="lab", downstream_mcp_url="https://example.com/mcp",
                                     downstream_bearer_token="", manifests={"change": manifest}, verifier=verifier())
    steps = [proxy.resolve_step("change", {"job": i}) for i in (1, 2)]
    proposal = store.propose_session(principal_id="agent", title="Batch", rationale="Test", steps=steps)
    session = proposal["session"]
    cs = session["cs_id"]
    now = int(time.time())
    claims = dict(realm="lab", cs_id=cs, epoch=1, bundle_digest=session["bundle_digest"],
                  prev_grant_digest=None, terms=session["prefilled_terms"], issued_at=now,
                  first_issued_at=now, session_not_after=now + session["prefilled_terms"]["granted_session_ttl_s"])
    digest = compute_grant_digest(**claims)
    nonce = secrets.token_bytes(32)
    client = json.dumps({"type": "webauthn.get", "origin": trust.allowed_origins[0],
                         "challenge": b64(compute_approval_challenge(digest, nonce))}).encode()
    auth = hashlib.sha256(trust.rp_id.encode()).digest() + b"\x05" + bytes(4)
    signature = user.sign(auth + hashlib.sha256(client).digest())
    assertion = {"id": cid, "rawId": cid, "type": "public-key", "response": {
        "clientDataJSON": b64(client), "authenticatorData": b64(auth), "signature": b64(signature)}}
    grant = {"claims": dict(claims, grant_digest=digest, steps=session["steps"]),
             "ceremony_nonce_b64": base64.b64encode(nonce).decode(), "webauthn_assertion": assertion}
    active = store.activate_grant(cs_id=cs, epoch=1, grant=grant)
    assert active["ok"], active

    def call(method, params):
        return getattr(store, method)(worker_domain="lab", **params)

    def interrupted(method, params):
        if method == "complete_step":
            raise TimeoutError()
        return call(method, params)

    calls = []

    def submit(*args, **kwargs):
        calls.append(1)
        return reply(rpc({"structuredContent": {"ok": True, "state": "submitted"}}))

    monkeypatch.setattr(_OPENER, "open", submit)
    first = proxy.execute_session_step(cs_id=cs, step=1, principal_id="agent", expected_epoch=1, ledger_call=interrupted)
    assert first["completion_pending"] and first["outcome"] == "outcome_unknown", first
    restarted = verifier()
    restarted.deliver_pending_completions(call)
    assert store.get_session(cs_id=cs)["session"]["state"] == "HALTED"
    settled = restarted.deliver_reconciliation(
        call, cs_id=cs, epoch=1, step=1, attempt_id=first["attempt_id"],
        step_digest=session["steps"][0]["step_digest"], outcome="succeeded",
        result={"state": "reconciled"}, observed_target=steps[0]["target_key"])
    assert settled["ok"] and len(calls) == 1, settled
    amendment = store.propose_amendment(cs_id=cs, principal_id="agent", from_step=2,
                                        new_tail_steps=[proxy.resolve_step("change", {"job": 3})], reason="Reschedule")
    assert amendment["ok"], amendment
    assert store.cancel_session(cs_id=cs, principal_id="agent")["ok"]
    assert store.propose_session(principal_id="other", title="Second", rationale="Test", steps=steps)["ok"]
    evidence = store.export_evidence_bundle(cs_id=cs)
    assert evidence["event_scope"] == "ledger_wide"
    assert evidence["event_count"] > evidence["session_event_count"]
    valid, errors = verify_evidence_bundle(evidence["bundle"], trust)
    assert valid, errors
