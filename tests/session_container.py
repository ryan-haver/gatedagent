"""Process smoke for the disposable, network-disabled CI container only."""
import hashlib
import http.client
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
    from software_passkey import _SoftwarePasskey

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

    # Only the disposable portal process owns the local approval store.
    rp = "approve.example.com"
    key = _SoftwarePasskey(rp, "https://" + rp)
    subprocess.run([sys.executable, "-c", """
from pathlib import Path
import json, sys
from enclave_approval.wizard import generate_deployment
from enclave_approval.policy import validate_enclave_policy
from enclave_approval.storage import SQLiteApprovalStore
generate_deployment(out_dir=Path("approval/demo"), admin_principal="reviewer")
policy = validate_enclave_policy(json.loads(Path("approval/demo/policies/primary.json").read_text()))
store = SQLiteApprovalStore(Path("approval/portal.db"), policy, peer_kid="primary-p1")
store.enroll_passkey(credential_id=sys.argv[1], principal_id="reviewer", role="owner", label="fixture",
                     public_key_b64=sys.argv[2], sign_count=0, allow_initial_bootstrap=True)
""", key.cred_id_b64, key.cose_pubkey_b64()], check=True, **identity("approval"))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "60",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", "approval/tls.key", "-out", "approval/tls.crt"], check=True,
                   stderr=subprocess.DEVNULL, **identity("approval"))
    reviewer_tls = ssl.create_default_context(cafile="approval/tls.crt")
    headers = {"Content-Type": "application/json", "Origin": "https://" + rp, "Sec-Fetch-Site": "same-origin"}

    def visit(path, body=None):
        conn = http.client.HTTPSConnection("127.0.0.1", 8444, timeout=5, context=reviewer_tls)
        try:
            conn.request("GET" if body is None else "POST", path, None if body is None else json.dumps(body), headers)
            response = conn.getresponse()
            data = json.loads(response.read())
            assert response.status == 200, (path, response.status, data.get("error_code"), data.get("failures"))
            if response.getheader("Set-Cookie"):
                headers["Cookie"] = response.getheader("Set-Cookie").split(";")[0]
            return data
        finally:
            conn.close()

    children = []
    def start_portal():
        children.append(subprocess.Popen(["gatedagent", "portal", "--bind", "127.0.0.1", "--port", "8444",
            "--policy", "approval/demo/policies/primary.json", "--peer-kid", "primary-p1",
            "--sqlite-db", "approval/portal.db", "--tls-cert", "approval/tls.crt", "--tls-key", "approval/tls.key",
            "--session-socket", "ledger/rpc", "--session-trust", "trust.json"], **identity("approval")))
        for _ in range(60):
            assert children[-1].poll() is None
            try:
                assert visit("/healthz/deep")["session_ledger"] == "available"
                return
            except ConnectionRefusedError:
                time.sleep(0.2)
        raise RuntimeError("Reviewer portal did not start")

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
        start_portal()
        challenge = visit("/api/auth/passkey/begin", {"principal_id": "reviewer"})["options"]["challenge"]
        assert visit("/api/auth/passkey/finish", key.assert_challenge(challenge))["ok"]
        path = "/api/changes?cs=" + session["cs_id"]
        before = visit(path)["session"]
        assert before["state"] == "PENDING_APPROVAL" and not before["attempts"]
        children[-1].terminate()
        children[-1].wait(timeout=5)
        children.pop()
        start_portal()
        current = visit(path)["session"]
        assert current["bundle_digest"] == before["bundle_digest"]
        decision = {k: current[k] for k in ("cs_id", "epoch", "bundle_digest")}
        assert visit("/api/changes/deny", dict(decision, reason_code="wrong_target"))["ok"]
        assert not visit(path)["session"]["attempts"]
        assert client.call_tool("change_status", {"cs_id": session["cs_id"]})["state"] == "DENIED"
        print("Passed TLS proposal and denial with four distinct service identities")
    finally:
        for child in reversed(children):
            child.terminate()
            child.wait(timeout=5)


if __name__ == "__main__":
    run()
