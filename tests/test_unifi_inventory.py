"""Exercise the isolated reader through the real worker dispatch and gateway."""
from dataclasses import asdict
import hashlib
import json
import sys
import time

import pytest

from hitl_mcp_proxy import worker
from hitl_mcp_proxy.gateway import Gateway
from hitl_mcp_proxy.unifi_inventory import inventory_handler
from hitl_mcp_proxy.unifi_plan import Hold
from test_unifi_replay import encode, transcript


def denied(*args, **kwargs):
    pytest.fail("inventory-only code reached a forbidden service")


@pytest.fixture
def files(tmp_path, monkeypatch):
    profile, pin, data = transcript(int(time.time()))
    raw = encode(data)
    (tmp_path / "inventory.replay.json").write_bytes(raw)
    cfg = dict(domain="unifi", worker_socket=str(tmp_path / "inventory-replay.sock"),
               unifi_replay_inventory=dict(profile=profile, pin=asdict(pin),
                                           capture_sha256=hashlib.sha256(raw).hexdigest()))
    for name in ("load_ed25519_private", "load_trust_bundle", "call_unix_rpc", "WorkerVerifier",
                 "load_adapter_manifests", "serve_unix_rpc", "configuration"):
        monkeypatch.setattr(worker, name, denied)
    monkeypatch.setattr("sqlite3.connect", denied)
    monkeypatch.setattr("socket.socket", denied)

    def invoke(*args):
        path = tmp_path / "config.json"
        path.write_text(json.dumps(cfg))
        monkeypatch.setattr(sys, "argv", ["gatedagent-worker", "--config", str(path), *args])
        return worker.main()

    return cfg, invoke, data


def test_inventory_only(files, monkeypatch, tmp_path):
    cfg, run, _ = files
    assert run("--check") == 0
    calls = []
    monkeypatch.setattr(worker, "serve_unix_rpc", lambda *args, **kw: calls.append((args, kw)))
    assert run() == 0
    ((path, peer, handle), options), = calls
    assert options == {"strict_request": True}
    assert path == cfg["worker_socket"] and peer == "broker-gw"
    assert handle("catalog", {}) == {"ok": True, "tools": []}
    for method in ("run", "redeliver", "resolve", "fixture_preview", "fixture_evidence", "readback", "other"):
        assert handle(method, {})["code"] == "INVENTORY_ONLY"
    for method in ("catalog", "fixture_inventory"):
        for args in ([], None, {"site": "override"}):
            assert handle(method, args)["code"] == "INVALID_ARGUMENTS"
    gateway = Gateway(denied, {"unifi": handle}, "https://approve.example.com")
    name = "change_unifi_inventory"
    assert not gateway.invoke("reader", [], name, {})["ok"]
    scope = ["unifi/fixture_inventory"]
    assert name in gateway.available(scope) and "change_unifi_preview" not in gateway.available(scope)
    result = gateway.invoke("reader", scope, name, {})
    assert result["read_only"] and result["mode"] == "fixture" and "state" not in result
    assert "capture_sha256" not in json.dumps(result)
    assert not gateway.invoke("reader", ["unifi/fixture_preview"], "change_unifi_preview",
                              {"operation": "install"})["ok"]
    assert {p.name for p in tmp_path.iterdir()} == {"inventory.replay.json", "config.json"}


@pytest.mark.parametrize("extra", ["token_file", "trust", "state_db", "key", "manifests", "ledger_socket",
                                   "unifi_fixture", "downstream_url"])
def test_exclusive_mode(files, extra):
    cfg, run, _ = files
    cfg[extra] = "forbidden"
    with pytest.raises(SystemExit) as exc:
        run("--check")
    assert exc.value.code == 2


def test_no_override(files):
    cfg, run, _ = files
    for args in (("--readback", "no-file"), ("--fixture-supervise",)):
        with pytest.raises(SystemExit):
            run(*args)
    cfg["worker_socket"] = "existing.sock"
    with pytest.raises(SystemExit):
        run("--check")


def test_reread_and_expiry(files, tmp_path):
    cfg, run, doc = files
    now = [doc["observed_at"]]
    handler = inventory_handler(cfg, tmp_path, clock=lambda: now[0])
    now[0] += 300
    assert handler("fixture_inventory", {})["code"] == "STALE_SNAPSHOT"
    path = tmp_path / "inventory.replay.json"
    path.write_bytes(encode(doc) + b" ")
    assert handler("fixture_inventory", {})["code"] == "CAPTURE_CHANGED"
    with pytest.raises(SystemExit):
        run("--check")
    path.unlink()
    assert handler("fixture_inventory", {})["code"] == "CAPTURE_UNAVAILABLE"
    with pytest.raises(Hold):
        inventory_handler(cfg, tmp_path)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux SO_PEERCRED")
def test_strict_wire(tmp_path, monkeypatch):
    import socket
    import subprocess
    from hitl_ledger.ipc import call_unix_rpc
    monkeypatch.chdir(tmp_path)
    daemon = """
import os, pwd
from hitl_ledger.ipc import serve_unix_rpc
user = pwd.getpwuid(os.getuid()).pw_name
serve_unix_rpc("reader.sock", user, lambda method, args: {"ok": True}, strict_request=True)
"""
    process = subprocess.Popen([sys.executable, "-B", "-c", daemon])
    try:
        for _ in range(100):
            assert process.poll() is None
            try:
                assert call_unix_rpc("reader.sock", "fixture_inventory", {})["ok"]
                break
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(0.05)
        else:
            pytest.fail("Reader failed to start")
        for fields in ("", ',"params":null', ',"params":[]', ',"params":{},"params":{}', ',"params":{},"x":1'):
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(3)
                client.connect("reader.sock")
                client.sendall(('{"method":"fixture_inventory"' + fields + '}\n').encode())
                with client.makefile("rb") as stream:
                    assert not json.loads(stream.readline())["ok"]
    finally:
        process.terminate()
        process.wait(timeout=5)
