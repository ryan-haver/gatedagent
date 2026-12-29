"""Automated GatedAgent setup wizard (`gatedagent init`) and diagnostics (`gatedagent doctor`).

Generates a complete, security-hardened deployment bundle in one command:
  - Offline mTLS Root CA (ECDSA P-256)
  - Per-peer distinct Ed25519 receipt and event signing keys (zero shared signing keys)
  - Per-peer mTLS hub-client certificates (`CN=<enclave>-pN`) & CSRs for portal TLS
  - Self-signed LAN/dev portal TLS cert + key (replaceable via ACME / `gatedagent-cert-renew`)
  - Per-hub TLS server certificates with exact IP & DNS SANs
  - Validated `enclave-policy/v1` policy manifests (primary + optional two-stage tenant enclaves)
  - `hubs.json`, `oidc.json.example`, broker & bootstrap tokens, and Docker Compose / systemd files
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import os
import secrets
import shutil
import ssl
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .policy import PolicyError, validate_enclave_policy


def _chmod_strict(path: Path, mode: int) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def _write_secret(path: Path, content: bytes | str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, str):
        path.write_text(content, encoding="utf-8", newline="\n")
    else:
        path.write_bytes(content)
    _chmod_strict(path, 0o600)


def _write_public(path: Path, content: bytes | str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, str):
        path.write_text(content, encoding="utf-8", newline="\n")
    else:
        path.write_bytes(content)
    _chmod_strict(path, 0o644)


def _gen_ed25519_keypair() -> Tuple[bytes, str]:
    priv = ed25519.Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return priv_pem, pub_pem


def _gen_ca(common_name: str = "GatedAgent Root mTLS CA", days: int = 3650) -> Tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _issue_cert(
    *,
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    common_name: str,
    dns_sans: Sequence[str] = (),
    ip_sans: Sequence[str] = (),
    is_server: bool = False,
    is_client: bool = False,
    days: int = 825,
) -> Tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=is_server,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    ekus = []
    if is_server:
        ekus.append(ExtendedKeyUsageOID.SERVER_AUTH)
    if is_client:
        ekus.append(ExtendedKeyUsageOID.CLIENT_AUTH)
    if ekus:
        builder = builder.add_extension(x509.ExtendedKeyUsage(ekus), critical=False)

    san_entries: List[x509.GeneralName] = []
    for d in dns_sans:
        if d:
            san_entries.append(x509.DNSName(d))
    for ip_str in ip_sans:
        if ip_str:
            san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_str)))
    if san_entries:
        builder = builder.add_extension(x509.SubjectAlternativeName(san_entries), critical=False)

    cert = builder.sign(ca_key, hashes.SHA256())
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    return key_pem, cert_pem


def _issue_csr(key_pem: bytes, fqdn: str) -> bytes:
    key = serialization.load_pem_private_key(key_pem, password=None)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, fqdn)]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(fqdn)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM)


def _default_actions(*, is_primary: bool) -> Dict[str, Any]:
    two_stage = ["owner"] if is_primary else ["owner", "secondary"]
    return {
        "vm_snapshot_rollback": {"class": "D", "stages": ["owner"], "executor": "enclave-local", "execute": "explicit_claim"},
        "vm_power": {"class": "D", "stages": ["owner"], "executor": "enclave-local", "execute": "explicit_claim"},
        "service_deploy": {"class": "D", "stages": ["owner"], "executor": "enclave-local", "execute": "explicit_claim"},
        "firewall_change": {"class": "D", "stages": two_stage, "executor": "enclave-local", "execute": "explicit_claim"},
        "public_exposure_open": {
            "class": "D",
            "stages": two_stage,
            "executor": "edge-controller",
            "execute": "on_final_approval",
            "idle_timeout_s": 86400,
            "max_lease_s": 604800,
        },
        "public_exposure_renew": {
            "class": "D",
            "stages": two_stage,
            "executor": "edge-controller",
            "execute": "on_final_approval",
            "idle_timeout_s": 86400,
            "max_lease_s": 604800,
        },
        "public_exposure_disable": {"class": "C", "stages": []},
    }


def _parse_tenant_spec(spec: str) -> Tuple[str, str, str]:
    """Parse `enclave_id:fqdn:owner_id`."""
    parts = [p.strip() for p in spec.split(":")]
    if len(parts) != 3 or not all(parts):
        raise ValueError(f"Invalid --tenant spec '{spec}' (expected 'enclave_id:portal_fqdn:owner_id')")
    return parts[0], parts[1], parts[2]


def generate_deployment(
    *,
    out_dir: Path,
    primary_enclave: str = "primary",
    primary_fqdn: str = "approve.example.com",
    admin_principal: str = "admin",
    peer_count: int = 1,
    hub_count: int = 1,
    hub_host: str = "127.0.0.1",
    hub_base_port: int = 8446,
    tenants: Sequence[str] = (),
    oidc_issuer: str = "",
    oidc_client_id: str = "",
    force: bool = False,
) -> Dict[str, Any]:
    """Generate a complete, validated GatedAgent deployment directory."""
    if out_dir.exists() and any(out_dir.iterdir()) and not force:
        raise FileExistsError(f"Target directory is not empty: {out_dir} (pass --force to overwrite)")
    if peer_count < 1 or peer_count > 9:
        raise ValueError("peer_count must be between 1 and 9")
    if hub_count < 1 or hub_count > 5:
        raise ValueError("hub_count must be between 1 and 5")

    out_dir.mkdir(parents=True, exist_ok=True)
    pki_dir = out_dir / "pki"
    policies_dir = out_dir / "policies"
    csrs_dir = out_dir / "csrs"
    hubs_dir = out_dir / "hubs"
    peers_dir = out_dir / "peers"

    # 1. Offline Root mTLS CA
    ca_key, ca_cert = _gen_ca("GatedAgent Root mTLS CA")
    ca_key_pem = ca_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    ca_cert_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    _write_secret(pki_dir / "ca.key", ca_key_pem)
    _write_public(pki_dir / "ca.crt", ca_cert_pem)

    # Admin & cert-publisher mTLS client certs
    for cn in ("estate-admin", "cert-publisher"):
        k_pem, c_pem = _issue_cert(ca_key=ca_key, ca_cert=ca_cert, common_name=cn, is_client=True)
        _write_secret(pki_dir / f"{cn}.key", k_pem)
        _write_public(pki_dir / f"{cn}.crt", c_pem)

    # 2. Zero-signing-key Hubs
    hub_configs: List[Dict[str, Any]] = []
    for i in range(1, hub_count + 1):
        hub_id = f"hub-{i}"
        port = hub_base_port + (i - 1)
        dns_sans = [hub_id, "localhost"]
        ip_sans: List[str] = ["127.0.0.1"]
        try:
            ipaddress.ip_address(hub_host)
            if hub_host not in ip_sans:
                ip_sans.append(hub_host)
        except ValueError:
            dns_sans.append(hub_host)

        hk_pem, hc_pem = _issue_cert(
            ca_key=ca_key,
            ca_cert=ca_cert,
            common_name=hub_id,
            dns_sans=dns_sans,
            ip_sans=ip_sans,
            is_server=True,
        )
        hdir = hubs_dir / hub_id
        _write_secret(hdir / "server.key", hk_pem)
        _write_public(hdir / "server.crt", hc_pem)
        _write_public(hdir / "ca.crt", ca_cert_pem)

        hub_configs.append({
            "hub_id": hub_id,
            "endpoints": [f"https://{hub_host}:{port}"],
            "tls_server_hostname": hub_host,
            "timeout_s": 5.0,
        })

    _write_public(out_dir / "hubs.json", json.dumps({"hubs": hub_configs}, indent=2) + "\n")

    # 3. Enclaves (Primary + Optional Two-Stage Tenants)
    enclave_specs: List[Tuple[str, str, str, bool]] = [
        (primary_enclave, primary_fqdn, admin_principal, True),
    ]
    for t_spec in tenants:
        tid, tfqdn, towner = _parse_tenant_spec(t_spec)
        enclave_specs.append((tid, tfqdn, towner, False))

    manifest_lines: List[str] = []
    generated_enclaves: Dict[str, Any] = {}

    for enc_id, fqdn, owner_id, is_primary in enclave_specs:
        receipt_pubs: Dict[str, str] = {}
        event_pubs: Dict[str, str] = {}
        peer_list: List[str] = []

        for idx in range(1, peer_count + 1):
            kid = f"{enc_id}-p{idx}"
            peer_list.append(kid)
            pdir = peers_dir / kid

            # Distinct per-peer Ed25519 keys (zero shared signing keys!)
            r_priv, r_pub = _gen_ed25519_keypair()
            e_priv, e_pub = _gen_ed25519_keypair()
            receipt_pubs[kid] = r_pub.strip()
            event_pubs[kid] = e_pub.strip()
            _write_secret(pdir / "receipt.key", r_priv)
            _write_public(pdir / "receipt.pub", r_pub)
            _write_secret(pdir / "event.key", e_priv)
            _write_public(pdir / "event.pub", e_pub)

            # Peer mTLS hub-client cert (CN = <enclave>-pN)
            hc_key, hc_crt = _issue_cert(ca_key=ca_key, ca_cert=ca_cert, common_name=kid, is_client=True)
            _write_secret(pdir / "hub-client.key", hc_key)
            _write_public(pdir / "hub-client.crt", hc_crt)

            # Peer Direct-TLS portal cert (dev/LAN self-CA) + pinned CSR for ACME renewal
            pt_key, pt_crt = _issue_cert(
                ca_key=ca_key,
                ca_cert=ca_cert,
                common_name=fqdn,
                dns_sans=[fqdn, "localhost"],
                ip_sans=["127.0.0.1"],
                is_server=True,
            )
            _write_secret(pdir / "portal.key", pt_key)
            _write_public(pdir / "portal.crt", pt_crt)
            csr_pem = _issue_csr(pt_key, fqdn)
            csr_path = csrs_dir / f"{kid}.csr"
            _write_public(csr_path, csr_pem)
            import hashlib
            manifest_lines.append(f"{hashlib.sha256(csr_pem).hexdigest()}  {kid}.csr")

            # Broker & bootstrap tokens per enclave
            _write_public(pdir / "ca.crt", ca_cert_pem)

        broker_token = secrets.token_hex(32)
        bootstrap_token = secrets.token_hex(24)
        enc_secret_dir = out_dir / "tokens" / enc_id
        _write_secret(enc_secret_dir / "broker.token", broker_token + "\n")
        _write_secret(enc_secret_dir / "bootstrap.token", bootstrap_token + "\n")

        # Broker mTLS client cert (CN = broker-<enclave>)
        bk_key, bk_crt = _issue_cert(
            ca_key=ca_key,
            ca_cert=ca_cert,
            common_name=f"broker-{enc_id}",
            is_client=True,
        )
        _write_secret(enc_secret_dir / "broker-client.key", bk_key)
        _write_public(enc_secret_dir / "broker-client.crt", bk_crt)

        principals: Dict[str, Any] = {
            "owner": [{"id": owner_id, "credentials": ["webauthn_uv"]}],
        }
        if not is_primary:
            principals["secondary"] = [{"id": admin_principal, "credentials": ["webauthn_uv"]}]

        policy_doc: Dict[str, Any] = {
            "schema": "enclave-policy/v1",
            "enclave_id": enc_id,
            "enclave_role": "primary" if is_primary else "enclave",
            "display_name": f"{enc_id.replace('-', ' ').title()} Enclave",
            "mode": "dedicated",
            "policy_revision": 1,
            "portal": {"fqdn": fqdn},
            "principals": principals,
            "limits": {
                "stage1_ttl_s": 900,
                "stage2_ttl_s": 1800,
                "ready_ttl_s": 600,
            },
            "actions": _default_actions(is_primary=is_primary),
            "keys": {
                "peer_receipt_pubkeys": receipt_pubs,
                "peer_event_pubkeys": event_pubs,
            },
        }
        # Validate against compiled security floors before writing!
        validated = validate_enclave_policy(policy_doc)
        _write_public(policies_dir / f"{enc_id}.json", json.dumps(policy_doc, indent=2) + "\n")
        generated_enclaves[enc_id] = {
            "role": validated.enclave_role,
            "fqdn": validated.portal_fqdn,
            "policy_digest": validated.policy_digest,
            "peers": peer_list,
        }

    _write_public(csrs_dir / "manifest.sha256", "\n".join(manifest_lines) + "\n")

    # 4. OIDC configuration template (works with Pocket ID, Keycloak, Authentik, Okta, etc.)
    oidc_doc = {
        "issuer": oidc_issuer or "https://id.example.com",
        "client_id": oidc_client_id or "gatedagent-portal",
        "client_secret": "REPLACE_WITH_OIDC_CLIENT_SECRET",
        "redirect_uri": f"https://{primary_fqdn}/auth/oidc/callback",
        "sub_map": {
            "REPLACE_WITH_OIDC_SUB_CLAIM": admin_principal,
        },
    }
    _write_public(out_dir / "oidc.json.example", json.dumps(oidc_doc, indent=2) + "\n")

    # 5. Summary receipt (no secrets printed!)
    summary = {
        "ok": True,
        "out_dir": str(out_dir),
        "primary_enclave": primary_enclave,
        "peer_count_per_enclave": peer_count,
        "hub_count": hub_count,
        "enclaves": generated_enclaves,
        "next_steps": [
            f"Run `gatedagent doctor --dir {out_dir}` to verify generated PKI and policies.",
            f"Copy {out_dir / 'oidc.json.example'} to oidc.json and fill in your OIDC provider credentials (required for first enrollment, optional after passkey setup).",
            "Start the hub (`gatedagent-hub`) and portal (`gatedagent portal`), or launch via `deploy/docker-compose.quickstart.yml`.",
        ],
    }
    _write_public(out_dir / "manifest.json", json.dumps(summary, indent=2) + "\n")
    return summary


def run_doctor(
    *,
    deploy_dir: Optional[Path] = None,
    live_urls: Sequence[str] = (),
) -> Tuple[bool, Dict[str, Any]]:
    """Run automated environment, policy, PKI, and optional live endpoint diagnostics."""
    checks: List[Dict[str, Any]] = []
    ok = True

    def _add(name: str, passed: bool, detail: str) -> None:
        nonlocal ok
        checks.append({"check": name, "ok": passed, "detail": detail})
        if not passed:
            ok = False

    # 1. Python version & core crypto libs
    py_ok = sys.version_info >= (3, 11)
    _add("python_version", py_ok, f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro} (requires >=3.11)")

    try:
        import cryptography  # noqa: F401
        import webauthn  # noqa: F401
        _add("crypto_dependencies", True, f"cryptography={cryptography.__version__}, webauthn={webauthn.__version__}")
    except Exception as exc:
        _add("crypto_dependencies", False, str(exc))

    # 2. Optional external tools (informational — never fails local SQLite mode)
    opt_tools = {t: bool(shutil.which(t)) for t in ("openssl", "rqlited", "docker", "lego")}
    checks.append({"check": "optional_tools", "ok": True, "detail": json.dumps(opt_tools)})

    # 3. Validate deployment directory policies & PKI if provided
    if deploy_dir is not None:
        if not deploy_dir.is_dir():
            _add("deploy_dir", False, f"Directory not found: {deploy_dir}")
        else:
            ca_path = deploy_dir / "pki" / "ca.crt"
            if ca_path.is_file():
                try:
                    ca = x509.load_pem_x509_certificate(ca_path.read_bytes())
                    _add("pki_ca_cert", True, f"CN={ca.subject.rfc4514_string()}, expires={ca.not_valid_after_utc.isoformat()}")
                except Exception as exc:
                    _add("pki_ca_cert", False, str(exc))
            else:
                _add("pki_ca_cert", False, f"Missing {ca_path}")

            policies_dir = deploy_dir / "policies"
            pol_files = sorted(policies_dir.glob("*.json")) if policies_dir.is_dir() else []
            if not pol_files:
                _add("policies", False, f"No policy manifests in {policies_dir}")
            for pf in pol_files:
                try:
                    pol = validate_enclave_policy(json.loads(pf.read_text(encoding="utf-8")))
                    _add(
                        f"policy:{pol.enclave_id}",
                        True,
                        f"role={pol.enclave_role}, fqdn={pol.portal_fqdn}, peers={len(pol.peer_receipt_pubkeys)}, digest={pol.policy_digest[:12]}",
                    )
                except (PolicyError, Exception) as exc:
                    _add(f"policy:{pf.name}", False, str(exc))

            hubs_path = deploy_dir / "hubs.json"
            if hubs_path.is_file():
                try:
                    hubs_doc = json.loads(hubs_path.read_text(encoding="utf-8"))
                    hub_list = hubs_doc.get("hubs") if isinstance(hubs_doc, dict) else hubs_doc
                    _add("hubs_config", bool(hub_list), f"{len(hub_list or [])} hub(s) configured")
                except Exception as exc:
                    _add("hubs_config", False, str(exc))

    # 4. Optional live /healthz probes
    for url in live_urls:
        try:
            ctx = ssl.create_default_context()
            if deploy_dir and (deploy_dir / "pki" / "ca.crt").is_file():
                ctx.load_verify_locations(cafile=str(deploy_dir / "pki" / "ca.crt"))
            with urllib.request.urlopen(url, timeout=5, context=ctx) as resp:
                body = json.loads(resp.read(8192).decode("utf-8"))
                _add(f"live:{url}", resp.status == 200 and bool(body.get("ok")), f"HTTP {resp.status} ok={body.get('ok')}")
        except Exception as exc:
            _add(f"live:{url}", False, str(exc))

    return ok, {"ok": ok, "checks": checks}
