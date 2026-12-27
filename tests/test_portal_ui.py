"""Exercise the browser read model through an isolated loopback portal."""
import http.client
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
    token = db.create_session(principal_id="alex", auth_method="oidc")

    def request(path, user=True):
        conn = http.client.HTTPConnection(*server.server_address, timeout=5)
        try:
            headers = {"Cookie": f"{SESSION_COOKIE}={token}"} if user else {}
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
