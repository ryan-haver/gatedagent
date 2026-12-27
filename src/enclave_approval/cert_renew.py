#!/usr/bin/env python3
"""Config-driven zero-SSH per-peer CSR ACME certificate renewal & multi-hub publisher.

Each GatedAgent signing peer keeps its TLS private key strictly local and generates
a pinned CSR. One or more ingress publishers coordinate via flock, renew public leaf
certificates using `lego --csr` (DNS-01), and push ONLY the public fullchain PEM to
all configured GatedAgent Hubs using a dedicated `CN=cert-publisher` mTLS client cert.
Peers pull strictly their own `peer_kid` and hot-reload their live SSLContext atomically.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import http.client
import json
import os
import shutil
import ssl
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

from cryptography import x509


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_manifest(path: Path) -> Dict[str, str]:
    manifest: Dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            manifest[parts[1]] = parts[0]
    return manifest


def days_until_expiry(cert_path: Path) -> float:
    if not cert_path.is_file():
        return -1.0
    pem = cert_path.read_bytes()
    cert = x509.load_pem_x509_certificate(pem)
    now = datetime.datetime.now(datetime.timezone.utc)
    return (cert.not_valid_after_utc - now).total_seconds() / 86400.0


def push_cert_to_hub(
    hub_cfg: Dict[str, Any],
    *,
    client_cert: Path,
    client_key: Path,
    ca_cert: Path,
    fqdn: str,
    peer_kid: str,
    cert_pem: str,
) -> Tuple[bool, str]:
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_cert))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(client_cert), keyfile=str(client_key))
    ctx.check_hostname = True
    host = str(hub_cfg["host"])
    port = int(hub_cfg.get("port", 8446))
    sni = str(hub_cfg.get("tls_server_hostname") or host)
    hub_id = str(hub_cfg.get("hub_id") or host)

    conn = http.client.HTTPSConnection(host, port, timeout=15, context=ctx)
    try:
        conn.connect = _bind_sni_connect(conn, sni)
        body = json.dumps({"cert_pem": cert_pem}).encode("utf-8")
        conn.request("POST", f"/v1/certs/{fqdn}/{peer_kid}", body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        raw = resp.read(4096).decode("utf-8", errors="replace")
        if resp.status == 200:
            return True, f"{hub_id}:OK"
        return False, f"{hub_id}:HTTP_{resp.status}:{raw[:120]}"
    except Exception as exc:
        return False, f"{hub_id}:ERR:{exc}"
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _bind_sni_connect(conn: http.client.HTTPSConnection, sni: str):
    import socket

    def _connect():
        raw_sock = socket.create_connection((conn.host, conn.port), conn.timeout)
        conn.sock = conn._context.wrap_socket(raw_sock, server_hostname=sni)

    return _connect


def renew_from_config(cfg: Dict[str, Any], *, force: bool = False) -> int:
    if sys.platform != "linux":
        raise RuntimeError("GatedAgent ACME renewal requires a Linux host")
    import fcntl

    shared_dir = Path(cfg["shared_dir"])
    csr_dir = Path(cfg.get("csr_dir") or (shared_dir / "csrs"))
    manifest_path = Path(cfg.get("manifest_path") or (csr_dir / "manifest.sha256"))
    lego_path = Path(cfg.get("lego_path") or (shared_dir / "lego"))
    out_dir = Path(cfg.get("out_dir") or (shared_dir / "certs"))
    lock_file = Path(cfg.get("lock_file") or (shared_dir / "renew.lock"))
    lego_bin = str(cfg.get("lego_bin") or shutil.which("lego") or "/usr/local/bin/lego")
    dns_provider = str(cfg["dns_provider"])
    dns_resolvers = str(cfg.get("dns_resolvers") or "")
    propagation_wait = str(cfg.get("propagation_wait") or "20s")
    email = str(cfg["email"])
    renew_days = float(cfg.get("renew_days", 30))
    peers: List[Dict[str, str]] = list(cfg["peers"])
    hubs: List[Dict[str, Any]] = list(cfg["hubs"])
    client_cert = Path(cfg["publisher_cert"])
    client_key = Path(cfg["publisher_key"])
    ca_cert = Path(cfg["ca_cert"])
    env_file = Path(cfg["env_file"]) if cfg.get("env_file") else None

    out_dir.mkdir(parents=True, exist_ok=True)
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    manifest = load_manifest(manifest_path)

    env = dict(os.environ)
    if env_file and env_file.is_file():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip('"').strip("'")

    failures = 0
    with lock_file.open("w", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        for peer in peers:
            kid = peer["peer_kid"]
            fqdn = peer["fqdn"]
            csr_file = csr_dir / f"{kid}.csr"
            if not csr_file.is_file():
                print(f"[ERROR] Missing CSR: {csr_file}", file=sys.stderr)
                failures += 1
                continue
            expected_sha = manifest.get(f"{kid}.csr")
            actual_sha = sha256_file(csr_file)
            if not expected_sha or actual_sha != expected_sha:
                print(f"[ERROR] CSR SHA256 MISMATCH for {kid}: expected={expected_sha} actual={actual_sha}", file=sys.stderr)
                failures += 1
                continue

            dest_cert = out_dir / f"{kid}.crt"
            rem_days = days_until_expiry(dest_cert)
            if force or rem_days < renew_days:
                cmd = [
                    lego_bin, "--accept-tos", "--email", email,
                    "--path", str(lego_path), "--dns", dns_provider,
                ]
                if dns_resolvers:
                    cmd.extend(["--dns.resolvers", dns_resolvers])
                if propagation_wait:
                    cmd.extend(["--dns.propagation-wait", propagation_wait])
                cmd.extend(["--csr", str(csr_file), "run"])
                proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=180)
                if proc.returncode != 0:
                    print(f"[ERROR] lego failed for {kid}: {proc.stderr[-300:]}", file=sys.stderr)
                    failures += 1
                    continue
                issued = lego_path / "certificates" / f"{fqdn}.crt"
                if not issued.is_file():
                    print(f"[ERROR] lego output missing for {kid}: {issued}", file=sys.stderr)
                    failures += 1
                    continue
                dest_cert.write_bytes(issued.read_bytes())

            if not dest_cert.is_file():
                failures += 1
                continue
            pem = dest_cert.read_text(encoding="utf-8")
            ok_count = 0
            for hub in hubs:
                ok, msg = push_cert_to_hub(
                    hub,
                    client_cert=client_cert,
                    client_key=client_key,
                    ca_cert=ca_cert,
                    fqdn=fqdn,
                    peer_kid=kid,
                    cert_pem=pem,
                )
                print(f"  push {kid} -> {msg}")
                if ok:
                    ok_count += 1
            if ok_count == 0:
                failures += 1
    return 0 if failures == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="GatedAgent zero-SSH per-peer CSR ACME cert publisher")
    ap.add_argument("--config", required=True, help="Path to cert-renew.json configuration file")
    ap.add_argument("--force", action="store_true", help="Force renewal even if expiry > renew_days")
    args = ap.parse_args()
    if sys.platform != "linux":
        ap.error("GatedAgent ACME renewal requires a Linux host")
    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    return renew_from_config(cfg, force=args.force)


if __name__ == "__main__":
    raise SystemExit(main())
