"""Proposal-only contract checks with synthetic identities on loopback."""
import hashlib
import http.client
import io
import json
import secrets
import ssl
import subprocess
import sys
import threading
import time

import pytest
from cryptography.hazmat.primitives.serialization import Encoding

from enclave_approval.wizard import _gen_ca, _issue_cert
from hitl_mcp_proxy import gateway, proposal_lab as lab


def identity(label):
    token = "gtest_" + secrets.token_hex(32)
    return token, dict(principal=label, test_token_sha256=hashlib.sha256(token.encode()).hexdigest(),
                       role="test_proposer", expires_at=int(time.time()) + 600)


def call(name="propose_test", **arguments):
    return dict(jsonrpc="2.0", id=1, method="tools/call", params=dict(name=name, arguments=arguments))


def test_isolated_configuration():
    _, c = identity("fixture")
    cfg = dict(clients=[c], tls_cert="example.crt", tls_key="example.key")
    assert isinstance(gateway.configured_gateway(cfg, True), lab.ProposalLab)
    ordinary = dict(principal=c["principal"], token_sha256=c["test_token_sha256"], tools=["fleet/create"])
    normal = dict(cfg, workers={"fleet": "worker.sock"}, portal="https://example.org", ledger_socket="ledger.sock")
    assert isinstance(gateway.configured_gateway(dict(normal, clients=[ordinary]), False), gateway.Gateway)
    for extra in [normal, {"bind": "localhost"}, {"portal": normal["portal"]}, {"workers": {}},
                  {"ledger_socket": ""}, {"port": True}, {"port": 65536}, {"port": "8087"}, {"tls_key": ""}]:
        with pytest.raises(ValueError):
            gateway.configured_gateway(dict(cfg, **extra), True)
    for clients in [[], [c, c], [c, ordinary], [dict(c, role="worker")], [dict(c, expires_at=0)],
                    [dict(c, expires_at=int(time.time()) + 7200)], [dict(c, tools=[])], [ordinary]]:
        with pytest.raises(ValueError):
            gateway.configured_gateway(dict(cfg, clients=clients), True)
    for client in [c, dict(ordinary, role="test_proposer"), dict(ordinary, test_token_sha256="0" * 64)]:
        with pytest.raises(ValueError):
            gateway.configured_gateway(dict(normal, clients=[client]), False)


def test_separate_test_principals(monkeypatch, tmp_path):
    stream = io.StringIO()
    first, a = identity("fixture-a")
    second, b = identity("fixture-b")
    def no_ipc(*args, **kwargs):
        pytest.fail("test role reached IPC")
    monkeypatch.setattr(gateway, "call_unix_rpc", no_ipc)
    root, ca = _gen_ca()
    key, cert = _issue_cert(ca_key=root, ca_cert=ca, common_name="localhost",
                            ip_sans=["127.0.0.1"], is_server=True)
    crt, priv = tmp_path / "fixture.crt", tmp_path / "fixture.key"
    crt.write_bytes(cert)
    priv.write_bytes(key)
    config = tmp_path / "test-gateway.json"
    config.write_text(json.dumps(dict(tls_cert=str(crt), tls_key=str(priv), clients=[a, b])))
    monkeypatch.setattr(sys, "argv", ["gatedagent-gateway", "--test-config", str(config), "--check"])
    gateway.main()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(crt, priv)
    client_ctx = ssl.create_default_context(cadata=ca.public_bytes(Encoding.PEM).decode())
    client_ctx.verify_flags |= ssl.VERIFY_X509_STRICT
    server = gateway.BoundedTLSThreadingHTTPServer(("127.0.0.1", 0),
        gateway.handler(lab.ProposalLab(stream), [a, b]), ssl_context=ctx)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def post(token, msg):
        conn = http.client.HTTPSConnection(*server.server_address, context=client_ctx, timeout=5)
        try:
            conn.request("POST", "/mcp", json.dumps(msg),
                         {"Content-Type": "application/json", "Authorization": "Bearer " + token})
            response = conn.getresponse()
            body = response.read()
            return response.status, json.loads(body) if body else None
        finally:
            conn.close()

    try:
        msg = call(scenario="permission_review")
        assert post("", msg)[0] == 401
        assert post(identity("unregistered")[0], msg)[0] == 401
        assert post(first, dict(jsonrpc="2.0", id=1, method="tools/list"))[1]["result"]["tools"] == [lab.TOOL]
        for token, principal in [(first, "fixture-a"), (second, "fixture-b")]:
            status, result = post(token, msg)
            assert status == 200
            answer = result["result"]["structuredContent"]
            assert answer["principal"] == principal and answer["role"] == "test_proposer"
            assert answer["state"] == "SIMULATED" and answer["test_only"] and not answer["executable"]
            assert answer["proposal_id"].startswith("test_") and "approval_url" not in answer
        for name in [*gateway.TOOLS, "approve", "deny", "grant", "execute"]:
            assert post(first, call(name, scenario="provision"))[1]["result"]["isError"]
        for extra in ["target", "principal", "role", "args", "command", "callback", "steps", "approve"]:
            assert post(second, call(scenario="snapshot", **{extra: "override"}))[1]["result"]["isError"]
        monkeypatch.setattr(gateway.time, "time", lambda: a["expires_at"])
        assert post(first, msg)[0] == 401
        proposals = [json.loads(line) for line in stream.getvalue().splitlines()]
        assert [p["principal"] for p in proposals] == ["fixture-a", "fixture-b"]
        assert len({p["proposal_id"] for p in proposals}) == 2
        assert first not in stream.getvalue() and second not in stream.getvalue()
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_stdio():
    messages = [dict(jsonrpc="2.0", id=1, method="initialize"),
                dict(jsonrpc="2.0", method="notifications/initialized"),
                dict(jsonrpc="2.0", id=2, method="tools/list"),
                *[call(scenario=s) for s in lab.SCENARIOS], call("change_run_step")]
    proc = subprocess.run([sys.executable, "-I", "-B", lab.__file__],
                          input="".join(json.dumps(m) + "\n" for m in messages),
                          text=True, capture_output=True, check=True, timeout=5)
    replies = [json.loads(line)["result"] for line in proc.stdout.splitlines()]
    assert replies[0]["capabilities"] == {"tools": {}}
    assert replies[1]["tools"] == [lab.TOOL]
    assert [r["structuredContent"]["scenario"] for r in replies[2:-1]] == list(lab.SCENARIOS)
    assert replies[-1]["isError"]
    assert len(proc.stderr.splitlines()) == len(lab.SCENARIOS)


@pytest.mark.parametrize("raw,code", [('{"scenario":"provision"}', 0), ('{"scenario":"run"}', 1),
                                     ('{"scenario":"stop","scenario":"delete"}', 1),
                                     ('{"scenario":[]}', 1), ('{}', 1), ('x' * 65537, 2)])
def test_json(raw, code):
    proc = subprocess.run([sys.executable, "-I", "-B", lab.__file__, "--json"], input=raw + "\n",
                          text=True, capture_output=True, timeout=5)
    assert proc.returncode == code
    assert bool(proc.stderr) == (code == 0)


def test_per_identity_limit_and_failed_delivery(monkeypatch):
    stream = io.StringIO()
    sink = lab.ProposalLab(stream)
    def submit(principal):
        return sink.submit(principal, "propose_test", {"scenario": "reboot"})
    monkeypatch.setattr(lab.time, "monotonic", lambda: 1)
    assert all(submit("a")["ok"] for _ in range(12))
    assert submit("a")["code"] == "TEST_RATE_LIMIT" and submit("b")["ok"]
    monkeypatch.setattr(lab.time, "monotonic", lambda: 61)
    assert submit("a")["ok"]
    stream.close()
    assert submit("a")["code"] == "TEST_SINK_UNAVAILABLE"
