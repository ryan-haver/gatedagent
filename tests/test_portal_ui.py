"""Exercise the browser read model through an isolated loopback portal."""
import ast
import base64
import hashlib
import http.client
import inspect
import time
from urllib.parse import urlencode, urlparse, parse_qs

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from enclave_approval.oidc_client import OIDCConfig
from enclave_approval import portal as portal_module
from enclave_approval.rqlite_store import RqliteApprovalStore
from enclave_approval.webauthn_verify import b64url_encode
from test_hub_and_stage2 import _SoftwarePasskey
import json
import threading

import pytest

from enclave_approval.hub_sync import EstateTrackerDB
from enclave_approval.policy import validate_enclave_policy
from enclave_approval.portal import PortalApp, SESSION_COOKIE, serve_portal
from enclave_approval.storage import SQLiteApprovalStore
from test_policy_and_storage import _sample_policy


@pytest.fixture
def portal(tmp_path):
    spec = _sample_policy(enclave_id="primary", enclave_role="primary", owner="alex", secondary="")
    spec["display_name"] = "Primary & Lab"
    policy = validate_enclave_policy(spec)
    db = SQLiteApprovalStore(tmp_path / "local.db", policy, peer_kid="primary-p1")
    app = PortalApp(policy, db, peer_kid="primary-p1", broker_token="example",
                    tracker_db_path=tmp_path / "tracker.db")
    server = serve_portal(bind="127.0.0.1", port=0, app=app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    app.test_address = server.server_address
    token = db.create_session(principal_id="alex", auth_method="oidc")

    def request(path, user=True, body=None):
        conn = http.client.HTTPConnection(*server.server_address, timeout=5)
        try:
            headers = {"Cookie": f"{SESSION_COOKIE}={token}"} if user else {}
            if body is not None:
                headers.update({"Origin": "https://" + policy.portal_fqdn, "Content-Type": "application/json"})
                conn.request("POST", path, body=json.dumps(body), headers=headers)
            else:
                conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
            data = resp.read().decode("utf-8")
            assert "no-store" in resp.getheader("Cache-Control")
            assert "script-src 'self'" in resp.getheader("Content-Security-Policy")
            return resp.status, json.loads(data) if path.startswith("/api/") else data
        finally:
            conn.close()

    try:
        yield app, request
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_portal_assets_and_authenticated_views(portal):
    app, get = portal
    status, html = get("/", False)
    assert status == 200 and "Primary &amp; Lab" in html and "3-Voter" not in html
    for asset in ("app.css", "app.js"):
        assert get("/static/" + asset, False)[0] == 200
    assert get("/api/audit", False)[0] == 401
    assert get("/api/plans", False)[0] == 401
    assert "policy_digest" not in get("/api/me", False)[1]
    me = get("/api/me")[1]
    assert me["storage_backend"] == "SQLite"
    assert me["can_review_estate"] and me["can_review_primary"]
    assert not me["tracker_configured"] and not me["can_review_secondary"]
    assert me["policy_digest"] == app.policy.policy_digest


def test_active_plans_survive_history_limit_and_local_audit_is_bounded(portal):
    app, get = portal
    db = app.store
    keep = db.stage_plan(action="vm_power", params={"vmid": 100}, registry_digest="a" * 64)
    for i in range(51):
        row = db.stage_plan(action="vm_power", params={"vmid": 200 + i}, registry_digest="b" * 64)
        db.cancel_or_deny_plan(plan_id=row["plan_id"], principal_id="alex", new_state="DENIED", reason="test")
    status, result = get("/api/plans")
    assert status == 200 and len(result["plans"]) == 51
    pending = [p for p in result["plans"] if p["state"] == "PENDING_PRIMARY"]
    assert len(pending) == 1 and pending[0]["plan_id"] == keep["plan_id"]
    assert pending[0]["execution_mode"] == "explicit_claim"
    status, data = get("/api/audit")
    assert status == 200 and len(data["events"]) == 100
    assert data["events"][0]["plan_id"] == row["plan_id"]
    assert data["events"][0]["event_hash"] and data["events"][0]["prev_hash"]


def test_tracker_delivery_lookup_failure_marks_pending_decisions_unavailable(portal, monkeypatch):
    app, get = portal
    tracker = EstateTrackerDB(app.tracker_db_path, {})
    conn = tracker._connect()
    try:
        conn.execute("""INSERT INTO tracked_escalations
            (plan_id,enclave_id,action,slot_id,public_hostname,stage1_principal,stage1_at,
             state,verified_against_chain,expires_at,updated_at)
            VALUES ('pln_0000000000000001','studio','vm_power','','','maya',1,
                    'PENDING_SECONDARY',1,2000000000,2)""")
    finally:
        conn.close()
    assert get("/api/me")[1]["tracker_configured"]
    assert "delivery_status" not in get("/api/tracker")[1]["escalations"][0]

    def unavailable(_):
        raise RuntimeError("test outage")

    monkeypatch.setattr(app.store, "get_stage2_decisions_for_plans", unavailable)
    result = get("/api/tracker")[1]
    assert result["escalations"][0]["delivery_status"] == "STATUS_UNAVAILABLE"


def test_readiness_tracks_clock_and_heartbeat(portal):
    app, _ = portal
    assert "tracker_missing" in app.deep_health()[1]["failures"]
    path, app.tracker_db_path = app.tracker_db_path, None
    assert app.deep_health()[0]
    app.store.require_ntp_sync = True
    app.store._ntp_check_fn = lambda: False
    assert "ntp_not_synchronized" in app.deep_health()[1]["failures"]
    app.store._ntp_check_fn = lambda: True
    app.tracker_db_path = path
    tracker = EstateTrackerDB(path, {})
    assert "tracker_unobserved" in app.deep_health()[1]["failures"]
    con = tracker._connect()
    try:
        con.execute("INSERT INTO enclave_heartbeats VALUES ('lab',1,1,'',0)")
        assert any("stale" in s for s in app.deep_health()[1]["failures"])
        con.execute("UPDATE enclave_heartbeats SET last_seen_at=?", (int(time.time()),))
        assert app.deep_health()[0]
        app.expected_enclaves = ("lab", "remote")
        assert "tracker_incomplete" in app.deep_health()[1]["failures"]
    finally:
        con.close()


def test_plan_versions_and_store_interface(portal):
    app, get = portal
    row = app.store.stage_plan(action="vm_power", params={"vmid": 42, "note": "example"}, registry_digest="a" * 64)
    summary = get("/api/plans?view=summary")[1]["plans"][0]
    assert "params_json" not in summary and "note" not in summary["preview"]
    query = "/api/review?" + urlencode(dict(plan=row["plan_id"], enclave="primary", source="local",
                                             version=summary["version"]))
    assert get(query, False)[0] == 401
    assert get(query)[1]["plan"]["params_json"] == row["params_json"]
    app.store.cancel_or_deny_plan(plan_id=row["plan_id"], principal_id="alex", new_state="DENIED", reason="test")
    assert get(query)[0] == 409
    tree = ast.parse(inspect.getsource(portal_module))
    for call in (node.func for node in ast.walk(tree) if isinstance(node, ast.Call)):
        if isinstance(call, ast.Attribute) and isinstance(call.value, ast.Attribute) and call.value.attr == "store":
            for cls in (SQLiteApprovalStore, RqliteApprovalStore):
                assert callable(getattr(cls, call.attr, None)), call.attr


def test_first_enrollment_sign_out_passkey_and_approve(portal, tmp_path, monkeypatch):
    app, _ = portal
    rp = app.policy.portal_fqdn
    origin = "https://" + rp
    app.bootstrap_token_file = tmp_path / "setup"
    app.bootstrap_token_file.write_text("test-only", encoding="utf8")
    app.receipt_key_pem = Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    app.oidc_config = OIDCConfig.from_dict({"issuer": "https://id.example.com", "client_id": "sample",
                                            "client_secret": "fixture", "redirect_uri": origin + "/auth/oidc/callback"})
    monkeypatch.setattr(portal_module, "exchange_code_and_get_principal", lambda *a, **k: {"principal_id": "alex"})
    headers = {"Origin": origin, "Content-Type": "application/json", "Sec-Fetch-Site": "same-origin"}

    def visit(path, body=None):
        conn = http.client.HTTPConnection(*app.test_address, timeout=5)
        try:
            conn.request("GET" if body is None else "POST", path, None if body is None else json.dumps(body), headers)
            resp = conn.getresponse()
            data = resp.read()
            assert resp.status in (200, 302), data
            if resp.getheader("Set-Cookie"):
                headers["Cookie"] = resp.getheader("Set-Cookie").split(";")[0]
            return json.loads(data) if data else resp.getheader("Location")
        finally:
            conn.close()

    state = parse_qs(urlparse(visit("/auth/oidc/login")).query)["state"][0]
    assert visit("/auth/oidc/callback?code=sample&state=" + state) == "/#oidc-return"
    assert visit("/api/me")["bootstrap_available"]
    pk = _SoftwarePasskey(rp, origin)
    challenge = visit("/api/passkeys/register/begin", {})["options"]["challenge"]
    client = json.dumps({"type": "webauthn.create", "origin": origin, "challenge": challenge}).encode()
    auth = (hashlib.sha256(rp.encode()).digest() + bytes([0x45]) + bytes(20)
            + len(pk.cred_id).to_bytes(2, "big") + pk.cred_id + base64.b64decode(pk.cose_pubkey_b64()))
    att = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth})
    enrolled = visit("/api/passkeys/register/finish", {
        "id": pk.cred_id_b64, "rawId": pk.cred_id_b64, "type": "public-key", "label": "Lab",
        "bootstrap_token": "test-only",
        "response": {"clientDataJSON": b64url_encode(client), "attestationObject": b64url_encode(att)}})
    assert enrolled["credential"]["status"] == "ACTIVE"
    assert app.store.is_bootstrap_completed() and not app._bootstrap_token_ready()
    visit("/api/auth/logout", {})
    assert not visit("/api/me")["authenticated"]
    login = visit("/api/auth/passkey/begin", {"principal_id": "alex"})
    assert visit("/api/auth/passkey/finish", pk.assert_challenge(login["options"]["challenge"]))["ok"]
    row = app.store.stage_plan(action="vm_power", params={"vmid": 42}, registry_digest="a" * 64)
    approval = visit("/api/approve/begin", {"plan_id": row["plan_id"], "params_sha256": row["params_sha256"]})
    done = visit("/api/approve/finish", pk.assert_challenge(approval["options"]["challenge"]))
    assert done["plan"]["state"] == "APPROVED_READY"
