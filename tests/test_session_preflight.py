"""Dry-run real deployment checks on synthetic files and assert no activation."""
from dataclasses import replace
import json
import sys
from types import SimpleNamespace

import pytest

from enclave_approval import cli
from enclave_approval.wizard import _gen_ca, _issue_cert
from hitl_core.crypto import generate_ed25519_keypair
from hitl_ledger import service
from hitl_ledger.preflight import Endpoint, assess
from hitl_mcp_proxy import gateway, worker
from test_policy_and_storage import _sample_policy
from test_unifi_fixture import sample

RP = "approve.example.com"
ORIGIN = "https://" + RP
PIN = "2" * 64


def local():
    ledger = Endpoint("lab", "local", "broker-ledger", 101, "/run/ledger.sock", True, True, True, PIN,
                      state_db="/var/lib/session.db", realm="pilot")
    gw = replace(ledger, account="broker-gw", uid=102, worker_socket="/run/worker.sock",
                 state_db=None, trust_digest=None, tls=True, origin=ORIGIN)
    domain = replace(ledger, account="broker-unifi", uid=103, worker_socket=gw.worker_socket,
                     state_db="/var/lib/worker.db")
    review = replace(ledger, account="broker-approval", uid=104, state_db="/var/lib/review.db",
                     session_status="available", realm="pilot", tls=True, origin=ORIGIN)
    return dict(roster=("pilot-1",), reviewers={"pilot-1": review}, authorities=[ledger],
                gateway=gw, worker=domain, rp_id=RP, realm="pilot", trust_digest=PIN)


def test_offline_only():
    assert assess(**local()) == dict(activation_allowed=False, assessment="OFFLINE_MATCH", holds=[])


@pytest.mark.parametrize("change,code", [
    (dict(host="another"), "HOST_SPLIT"),
    (dict(namespace="different"), "IPC_NAMESPACE_UNVERIFIED"),
    (dict(uid=103), "ROLE_SEPARATION_UNVERIFIED"),
    (dict(uid=False), "SERVICE_UID_UNVERIFIED"),
    (dict(account="other"), "SERVICE_ACCOUNT_MISMATCH"),
    (dict(ledger_socket=None), "LEDGER_SOCKET_MISMATCH"),
    (dict(clock_synced=None), "CLOCK_UNVERIFIED"),
    (dict(ipc_access=None), "LOCAL_IPC_UNVERIFIED"),
    (dict(session_status="disabled"), "SESSION_LEDGER_NOT_AVAILABLE"),
    (dict(session_status="unavailable"), "SESSION_LEDGER_NOT_AVAILABLE"),
    (dict(origin=ORIGIN + "/"), "TLS_OR_ORIGIN_MISMATCH"),
    (dict(tls=False), "TLS_OR_ORIGIN_MISMATCH"),
    (dict(trust_digest="3" * 64), "TRUST_MISMATCH"),
    (dict(realm="other"), "TRUST_REALM_MISMATCH"),
    (dict(state_db=None), "PORTAL_STATE_COLLISION"),
    (dict(state_db="/var/lib/session.db"), "PORTAL_STATE_COLLISION"),
])
def test_incompatible_peer(change, code):
    doc = local()
    doc["roster"] += ("pilot-2",)
    doc["reviewers"]["pilot-2"] = replace(doc["reviewers"]["pilot-1"], **change)
    result = assess(**doc)
    assert not result["activation_allowed"] and code in result["holds"]


@pytest.mark.parametrize("patch", [
    dict(authorities=[]), dict(authorities=local()["authorities"] * 2), dict(reviewers={}),
    dict(roster=("pilot-1", "pilot-1")), dict(roster=("pilot-1", "pilot-2")), dict(trust_digest=None),
    dict(worker=replace(local()["worker"], worker_socket="relative.sock")),
    dict(worker=replace(local()["worker"], realm="other")),
    dict(worker=replace(local()["worker"], state_db="/var/lib/session.db")),
    dict(gateway=replace(local()["gateway"], worker_socket="/run/wrong.sock")),
])
def test_missing_or_ambiguous(patch):
    assert assess(**(local() | patch))["assessment"] == "HOLD"


def stop(*args, **kwargs):
    pytest.fail("an offline check attempted I/O beyond synthetic material")


@pytest.fixture
def setup(tmp_path, monkeypatch):
    import time
    def write(name, doc):
        path = tmp_path / name
        path.write_text(json.dumps(doc))
        return str(path)

    def pair(name):
        pub = tmp_path / (name + ".pub")
        generate_ed25519_keypair(tmp_path / (name + ".key"), pub)
        return pub.read_text()

    trust = write("trust.json", dict(version=2, realm="pilot", rp_id=RP, allowed_origins=[ORIGIN],
                                     ledger_pubkeys={"ledger-v1": pair("ledger")},
                                     worker_attest_pubkeys={"unifi": pair("unifi")}))
    monkeypatch.setattr(service, "TRUST_PATH", trust)
    monkeypatch.setattr(service, "LEDGER_KEY_PATH", tmp_path / "ledger.key")
    monkeypatch.setattr(service, "LedgerStore", stop)
    monkeypatch.setattr(service, "serve_unix_rpc", stop)
    monkeypatch.setattr(worker, "WorkerVerifier", stop)
    monkeypatch.setattr(worker, "serve_unix_rpc", stop)
    monkeypatch.setattr(gateway, "BoundedTLSThreadingHTTPServer", stop)
    monkeypatch.setattr(cli, "serve_portal", stop)
    monkeypatch.setattr("sqlite3.connect", stop)
    monkeypatch.setattr("socket.socket", stop)
    ca_key, ca = _gen_ca()
    key, crt = _issue_cert(ca_key=ca_key, ca_cert=ca, common_name=RP, ip_sans=[], is_server=True)
    (tmp_path / "test.crt").write_bytes(crt)
    (tmp_path / "test.key").write_bytes(key)
    profile, obs = sample(int(time.time()))
    gw = dict(portal=ORIGIN, workers={"unifi": "/run/worker.sock"}, ledger_socket=service.SOCK_PATH,
              clients=[dict(principal="lab", tools=["unifi/fixture_inventory"], token_sha256="1"*64)],
              tls_cert=str(tmp_path / "test.crt"), tls_key=str(tmp_path / "test.key"))
    cfg = dict(domain="unifi", trust=trust, key=str(tmp_path / "unifi.key"), state_db=str(tmp_path / "unused.db"),
               ledger_socket=service.SOCK_PATH, worker_socket=gw["workers"]["unifi"],
               unifi_fixture=write("fixture.json", dict(profile=profile, observation=obs)))
    return SimpleNamespace(**locals())


def test_installed_check_paths(setup, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["gatedagent-ledger", "--check"])
    service.main()
    result = json.loads(capsys.readouterr().out)
    assert result["identity_checked"] and result["ledger_socket"] == setup.gw["ledger_socket"]
    monkeypatch.setattr(service, "LEDGER_KEY_PATH", setup.cfg["key"])
    with pytest.raises(SystemExit):
        service.main()
    for name, module, cfg, invalid in [
        ("worker", worker, setup.cfg, {"key": str(setup.tmp_path / "ledger.key")}),
        ("gateway", gateway, setup.gw, {"portal": "invalid"}),
    ]:
        path = setup.write("config.json", cfg)
        monkeypatch.setattr(sys, "argv", [name, "--config", path, "--check"])
        assert module.main() in (0, None)
        setup.write("config.json", cfg | invalid)
        with pytest.raises(SystemExit):
            module.main()
    assert not (setup.tmp_path / "unused.db").exists()


def test_portal_options_without_startup(setup, monkeypatch):
    policy = _sample_policy(enclave_id="pilot", enclave_role="primary", fqdn=RP, secondary="")
    args = ["portal", "--policy", setup.write("policy.json", policy), "--peer-kid", "pilot-p1",
            "--oidc-config", ""]
    tls = ["--tls-cert", setup.gw["tls_cert"], "--tls-key", setup.gw["tls_key"]]
    sock = ["--session-socket", service.SOCK_PATH]
    pin = ["--session-trust", setup.trust]
    monkeypatch.setattr(cli, "_make_store", lambda _, pol, **kwargs: SimpleNamespace(policy=pol))
    monkeypatch.setattr(cli, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.delenv("ENCLAVE_BROKER_TOKEN", raising=False)
    class Captured(Exception):
        pass

    def intercept(*args, **kwargs):
        raise Captured(kwargs["session_review"])

    monkeypatch.setattr(cli, "PortalApp", intercept)
    for partial in (sock + pin, tls + sock, tls + pin):
        with pytest.raises(ValueError, match="Session review requires"):
            cli.main(args + partial)
    with pytest.raises(Captured) as disabled:
        cli.main(args + tls)
    assert disabled.value.args == (None,)
    with pytest.raises(Captured) as configured:
        cli.main(args + tls + sock + pin)
    assert configured.value.args[0].trust.rp_id == RP
    assert configured.value.args[0].call.args == (service.SOCK_PATH,)
    monkeypatch.setattr(cli, "sys", SimpleNamespace(platform="other"))
    with pytest.raises(ValueError, match="Session review requires"):
        cli.main(args + tls + sock + pin)
