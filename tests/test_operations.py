import datetime
import json
import socket
import ssl
import threading
from contextlib import contextmanager

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from enclave_approval.portal import PortalApp, serve_portal
from enclave_approval.wizard import _gen_ca, _issue_cert
from types import SimpleNamespace

import pytest

from enclave_approval import cli
from enclave_approval.policy import validate_enclave_policy
from enclave_approval.storage import SQLiteApprovalStore, OutboxFullError
from test_policy_and_storage import _sample_policy


def primary():
    return validate_enclave_policy(_sample_policy(enclave_id="primary", enclave_role="primary",
                                                  owner="alex", secondary=""))


def test_local_history_and_relay_backpressure(tmp_path):
    path = tmp_path / "history.db"
    policy = primary()
    args = dict(peer_kid="primary-p1", max_outbox_pending=2)
    local = SQLiteApprovalStore(path, policy, **args)
    request = dict(action="vm_power", params={"vmid": 42}, registry_digest="a" * 64)
    for _ in range(4):
        local.stage_plan(**request)
    assert local._pending_outbox_count() == 0
    assert not local._query("SELECT * FROM event_outbox")
    relayed = SQLiteApprovalStore(path, policy, configured_hub_ids=["a", "b"], **args)
    with pytest.raises(OutboxFullError):
        relayed.stage_plan(**request)
    seq, head = relayed._stream_head("primary")
    assert seq == 4
    relayed.advance_hub_watermark(hub_id="a", hub_instance_id="lab", acked_seq=seq, acked_event_hash=head)
    relayed.stage_plan(**request)
    assert relayed._pending_outbox_count() == 1
    assert len(relayed._query("SELECT * FROM approval_events")) == 5


def test_sync_exit_codes_and_recovery(tmp_path, monkeypatch, capsys):
    key = tmp_path / "event"
    key.write_bytes(b"sample")
    policy = primary()
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(_sample_policy(enclave_id="primary", enclave_role="primary",
                                                       owner="alex", secondary="")), encoding="utf8")
    down = set()
    hubs = [SimpleNamespace(hub_id=h, healthz=lambda h=h: {"ok": h not in down}) for h in ("a", "b")]
    monkeypatch.setattr(cli, "_load_hubs_for_sync", lambda args: hubs)
    monkeypatch.setattr(cli, "send_heartbeat_once", lambda *a, **kw: {"ok": True})
    monkeypatch.setattr(cli.EstateTrackerDB, "poll_once", lambda self, h: {"hub_ok": "tracker" not in down})
    args = ["hub-sync", "--once", "--policy", str(policy_path), "--event-key", str(key),
            "--event-kid", "primary-p1", "--peer-kid", "primary-p1", "--sqlite-db", str(tmp_path / "db"),
            "--tracker-db", str(tmp_path / "tracker.db"), "--policies-dir", str(tmp_path)]
    for failed, expected, rc in [({"a", "b"}, "failed", 1), ({"a"}, "degraded", 2),
                                 ({"tracker"}, "failed", 1), (set(), "healthy", 0)]:
        down.clear()
        down.update(failed)
        assert cli.main(args) == rc
        report = json.loads(capsys.readouterr().out)
        assert report["status"] == expected
        assert report["ok"] == (rc == 0)
        assert report["outbox_sent"] == 0
        if "tracker" in down:
            assert set(report["hub_errors"].values()) == {"tracker"}
    assert all(report["last_success_at_by_hub"].values())
    store = SQLiteApprovalStore(tmp_path / "db", policy, peer_kid="primary-p1")
    assert not store.get_hub_delivery_state("a")["last_error"]


def test_tls_rotation_survives_restart(tmp_path):
    policy = primary()
    host = policy.portal_fqdn
    root, ca = _gen_ca()
    key, initial = _issue_cert(ca_key=root, ca_cert=ca, common_name=host, dns_sans=[host], is_server=True, days=25)
    leaf = x509.load_pem_x509_certificate(initial)
    pem = serialization.Encoding.PEM
    renewed = (x509.CertificateBuilder().subject_name(leaf.subject).issuer_name(ca.subject)
               .serial_number(x509.random_serial_number()).public_key(leaf.public_key())
               .not_valid_before(leaf.not_valid_before_utc)
               .not_valid_after(leaf.not_valid_after_utc + datetime.timedelta(days=60)))
    authority = leaf.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    assert authority.key_identifier == ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    for ext in leaf.extensions:
        renewed = renewed.add_extension(ext.value, ext.critical)
    new = renewed.sign(root, hashes.SHA256())
    crt, priv, spool, trust = [tmp_path / n for n in ("portal.crt", "portal.key", "spool/portal.crt", "ca.pem")]
    spool.parent.mkdir()
    crt.write_bytes(initial)
    priv.write_bytes(key)
    trust.write_bytes(ca.public_bytes(pem))
    app = PortalApp(policy, SQLiteApprovalStore(tmp_path / "db", policy, peer_kid="primary-p1"),
                    peer_kid="primary-p1", broker_token="fixture", tls_cert_path=crt)

    @contextmanager
    def start():
        with serve_portal(bind="127.0.0.1", port=0, app=app, tls_cert=crt, tls_key=priv,
                          cert_spool_path=spool, cert_trust_store_path=trust) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                yield server
            finally:
                server.shutdown()
                thread.join(timeout=5)

    def serial(server):
        ctx = ssl.create_default_context(cafile=str(trust))
        with socket.create_connection(server.server_address, timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                return x509.load_der_x509_certificate(tls.getpeercert(True)).serial_number

    with start() as server:
        assert serial(server) == leaf.serial_number
        before = app.deep_health()[1]["public_cert_days_remaining"]
        spool.write_bytes(new.public_bytes(pem))
        assert server.reload_spooled_cert_once() == (True, "RELOADED")
        assert serial(server) == new.serial_number
        assert app.deep_health()[1]["public_cert_days_remaining"] > before + 59
    with start() as server:
        assert serial(server) == new.serial_number
        assert priv.read_bytes() == key
