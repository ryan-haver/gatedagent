"""Service boundary checks use only fixture data and local processes."""
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from enclave_approval import cert_renew, rqlite_store
from hitl_gatekeeper.shadow import ShadowGatekeeperEvaluator
from hitl_ledger.ipc import call_unix_rpc


def test_pilot_units_and_examples_share_paths():
    root = Path(__file__).resolve().parents[1]
    units = root / "deploy/systemd"
    ledger = (units / "gatedagent-ledger.service").read_text()
    worker = (units / "gatedagent-worker@.service").read_text().replace("%i", "fleet")
    portal = (units / "gatedagent-session-portal.service").read_text()
    gateway_cfg = json.loads((root / "deploy/examples/gateway.json").read_text())
    worker_cfg = json.loads((root / "deploy/examples/worker-fleet.json").read_text())
    docs = (root / "docs/SESSION_PILOT.md").read_text(encoding="utf8")
    env = dict(line.removeprefix("Environment=").split("=", 1)
               for line in ledger.splitlines() if line.startswith("Environment="))
    sock = env["HITL_LEDGER_SOCK"]
    assert sock == worker_cfg["ledger_socket"] == gateway_cfg["ledger_socket"]
    assert f"--session-socket {sock}" in docs and "$SESSION_ARGS" in portal
    assert env["HITL_LEDGER_DB"] in docs and env["HITL_LEDGER_DB"] not in portal
    assert worker_cfg["worker_socket"] == gateway_cfg["workers"]["fleet"]
    assert "RuntimeDirectory=" + Path(worker_cfg["worker_socket"]).parent.name in worker
    assert "StateDirectory=" + Path(worker_cfg["state_db"]).parent.name in worker


def test_key_provisioning_preserves_identity(tmp_path):
    from hitl_core.crypto import generate_ed25519_keypair, load_ed25519_private
    key, public = tmp_path / "signing.key", tmp_path / "signing.pub"
    _, expected = generate_ed25519_keypair(key, public)
    with pytest.raises(FileExistsError):
        generate_ed25519_keypair(key, tmp_path / "new.pub")
    with pytest.raises(FileExistsError):
        generate_ed25519_keypair(tmp_path / "new.key", public)
    assert load_ed25519_private(key).public_key() == expected


def test_shadow_is_observational(tmp_path):
    log = tmp_path / "shadow.jsonl"
    evaluator = ShadowGatekeeperEvaluator(gatekeeper_id="reviewer", own_aliases={"alias"}, shadow_log_path=log)
    session = {"principal_id": "agent", "steps": [{"tool": "promote_build"}]}
    result = evaluator.evaluate_shadow(session, {})
    assert result["shadow_only"] and result["decision"] == "human_only_required"
    assert json.loads(log.read_text()) == result
    assert evaluator.evaluate_shadow(dict(session, principal_id="alias"), {})["decision"] == "would_deny"


def test_quorum_adapter_contract(monkeypatch):
    client = rqlite_store.RqliteClient("http://localhost")
    calls = []
    responses = iter([[{"rows": [{"value": 3}]}], [{}, {}], [], [{"error": "CHECK constraint failed"}]])
    def post(path, data):
        calls.append((path, data))
        return {"results": next(responses)}
    monkeypatch.setattr(client, "_post", post)
    assert client.query_linearizable("SELECT ?", [3]) == [{"value": 3}]
    assert "level=linearizable" in calls[0][0]
    statements = [("SELECT ?", [3]), ("SELECT 1", [])]
    client.execute_transaction(statements)
    assert calls[1] == ("/db/execute?transaction=true", [["SELECT ?", 3], ["SELECT 1"]])
    with pytest.raises(rqlite_store.QuorumUnavailableError):
        client.execute_transaction(statements)
    with pytest.raises(rqlite_store.CASConflictError):
        client.execute_transaction(statements)


def test_renewal_publishes_only_reviewed_csrs(tmp_path, monkeypatch):
    csr = tmp_path / "test.csr"
    csr.write_text("sample")
    manifest = tmp_path / "manifest.sha256"
    manifest.write_text("# test\n" + cert_renew.sha256_file(csr) + "  test.csr\n")
    assert cert_renew.load_manifest(manifest)["test.csr"] == cert_renew.sha256_file(csr)
    if sys.platform != "linux":
        with pytest.raises(RuntimeError, match="Linux"):
            cert_renew.renew_from_config({})
        return
    cfg = dict(shared_dir=str(tmp_path), csr_dir=str(tmp_path), dns_provider="test", email="test@example.com",
               peers=[{"peer_kid": "test", "fqdn": "test.example.com"}], hubs=[{}],
               publisher_cert="unused", publisher_key="unused", ca_cert="unused", lego_bin="mock")
    sent = []
    def issue(command, **kwargs):
        assert command[-3:] == ["--csr", str(csr), "run"]
        out = tmp_path / "lego/certificates/test.example.com.crt"
        out.parent.mkdir(parents=True)
        out.write_text("SIMULATED")
        return SimpleNamespace(returncode=0)
    def publish(hub, **kwargs):
        sent.append(kwargs["cert_pem"])
        return True, "OK"
    monkeypatch.setattr(cert_renew.subprocess, "run", issue)
    monkeypatch.setattr(cert_renew, "push_cert_to_hub", publish)
    assert cert_renew.renew_from_config(cfg) == 0
    csr.write_text("rotated")
    assert cert_renew.renew_from_config(cfg) == 1
    assert sent == ["SIMULATED"]


@pytest.mark.skipif(sys.platform != "linux", reason="Linux SO_PEERCRED")
def test_linux_peer_identity_and_method_scope(tmp_path, monkeypatch):
    import pwd
    monkeypatch.chdir(tmp_path)
    daemon = """
import os, pwd
from hitl_ledger.ipc import serve_unix_rpc
user = pwd.getpwuid(os.getuid()).pw_name
serve_unix_rpc("test.sock", None, lambda method, args, peer: {"ok": True, "user": peer},
               method_acl={"ping": [user]}, pass_peer_user=True)
"""
    process = subprocess.Popen([sys.executable, "-B", "-c", daemon])
    try:
        for _ in range(100):
            assert process.poll() is None
            if Path("test.sock").is_socket():
                try:
                    reply = call_unix_rpc("test.sock", "ping")
                    break
                except ConnectionRefusedError:
                    pass
            time.sleep(0.05)
        else:
            pytest.fail("RPC service failed to start")
        assert reply == {"ok": True, "user": pwd.getpwuid(os.getuid()).pw_name}
        assert call_unix_rpc("test.sock", "other")["code"] == "PEERCRED_METHOD_DENIED"
    finally:
        process.terminate()
        process.wait(timeout=5)
