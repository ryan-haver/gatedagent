"""Process smoke for the disposable, network-disabled CI container only."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import time


def run():
    if not Path("/.dockerenv").exists() or os.environ.get("GATEDAGENT_DISPOSABLE_TEST") != "1":
        raise RuntimeError("Use the CI container recipe")
    from hitl_core.crypto import generate_ed25519_keypair

    home = Path("/tmp/session-test")
    home.mkdir()
    os.chdir(home)
    examples = Path("/fixtures")
    subprocess.run(["groupadd", "--system", "gatedagent-ipc"], check=True)
    for name in ("ledger", "fleet", "approval", "gw"):
        user = "broker-" + name
        subprocess.run(["useradd", "-r", "-g", "gatedagent-ipc", user], check=True)
        Path(name).mkdir(mode=0o750)
        shutil.chown(name, user, "gatedagent-ipc")
    for name in ("ledger", "fleet"):
        generate_ed25519_keypair(home / name / "sign.key", home / (name + ".pub"))
        shutil.chown(name + "/sign.key", "broker-" + name)
    Path("trust.json").write_text(json.dumps(dict(version=2, realm="primary", rp_id="approve.example.com",
        allowed_origins=["https://approve.example.com"], ledger_pubkeys={"ledger-v1": Path("ledger.pub").read_text()},
        worker_attest_pubkeys={"fleet": Path("fleet.pub").read_text()})))
    os.environ.update(HITL_LEDGER_DB="ledger/db", HITL_LEDGER_KEY="ledger/sign.key",
                      HITL_LEDGER_SOCK="ledger/rpc", HITL_TRUST_PATH="trust.json")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", "gw/tls.key", "-out", "tls.crt"], check=True, stderr=subprocess.DEVNULL)
    shutil.chown("gw/tls.key", "broker-gw")
    os.environ["SSL_CERT_FILE"] = str(home / "tls.crt")
    os.environ["no_proxy"] = "127.0.0.1"
    # urllib creates its default client TLS context when the opener is built.
    # Set the disposable test CA before importing the client.
    from hermes_oob_approvals.client import OOBApprovalClient

    token = secrets.token_hex(32)
    gateway = json.loads((examples / "gateway.json").read_text())
    gateway.update(tls_cert="tls.crt", tls_key="gw/tls.key", workers={"fleet": "fleet/rpc"}, ledger_socket="ledger/rpc")
    gateway["clients"][0]["token_sha256"] = hashlib.sha256(token.encode()).hexdigest()
    Path("gateway.json").write_text(json.dumps(gateway))
    worker = json.loads((examples / "worker-fleet.json").read_text())
    worker.update(trust="trust.json", key="fleet/sign.key", state_db="fleet/db", worker_socket="fleet/rpc",
                  ledger_socket="ledger/rpc", manifests=str(examples), token_file="fleet/sample")
    Path("fleet/sample").write_text(secrets.token_hex(32))
    Path("worker.json").write_text(json.dumps(worker))

    def identity(role):
        return dict(user="broker-" + role, group="gatedagent-ipc", extra_groups=[])

    children = []
    try:
        for role, command in [
            ("ledger", ["gatedagent-ledger"]),
            ("fleet", ["gatedagent-worker", "--config", "worker.json"]),
            ("gw", ["gatedagent-gateway", "--config", "gateway.json"]),
        ]:
            subprocess.run([*command, "--check"], check=True, **identity(role))
            children.append(subprocess.Popen(command, **identity(role)))
        context = ssl.create_default_context(cafile="tls.crt")
        for _ in range(50):
            assert all(child.poll() is None for child in children)
            try:
                with socket.create_connection(("127.0.0.1", 8086), timeout=3) as conn:
                    with context.wrap_socket(conn, server_hostname="127.0.0.1") as secure:
                        assert secure.version() == "TLSv1.3"
                        break
            except ConnectionRefusedError:
                time.sleep(0.1)
        else:
            raise RuntimeError("Gateway failed to start")
        client = OOBApprovalClient("https://127.0.0.1:8086", token, default_timeout=3)
        for _ in range(60):
            assert all(child.poll() is None for child in children)
            result = client.call_tool("change_catalog")
            if result["ok"] and Path("ledger/rpc").is_socket():
                break
            time.sleep(0.2)
        else:
            raise RuntimeError(result)
        assert result["tools"][0]["tool"] == "promote_build"
        session = client.call_tool("change_propose", {"title": "Pilot", "rationale": "Test",
            "steps": [{"domain": "fleet", "tool": "promote_build", "params": {"service": "api", "build": 7}}]})
        assert session.get("state") == "PENDING_APPROVAL", session
        subprocess.run([sys.executable, "-c", """
from hitl_ledger.ipc import call_unix_rpc
import sys
assert call_unix_rpc("ledger/rpc", "deny_pending", dict(cs_id=sys.argv[1], epoch=1,
                     denied_by="reviewer", reason_code="wrong_target"))["ok"]
""", session["cs_id"]], check=True, **identity("approval"))
        assert client.call_tool("change_status", {"cs_id": session["cs_id"]})["state"] == "DENIED"
        print("Passed TLS proposal and denial with four distinct service identities")
    finally:
        for child in reversed(children):
            child.terminate()
            child.wait(timeout=5)


if __name__ == "__main__":
    run()
