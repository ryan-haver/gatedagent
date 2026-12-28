"""Root-owned /etc/gatedagent/trust.json loader, schema validator, and exporter."""

from __future__ import annotations

import base64
import json
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .tiers import APPROVER_TIER_ORDER

DEFAULT_TRUST_PATH = Path("/etc/gatedagent/trust.json")


@dataclass(frozen=True)
class HumanCredentialTrust:
    credential_id: str
    label: str
    owner: str
    tier: str  # "H1" or "H2"
    public_key_cose_b64: str  # Lossless CBOR RFC 9052 COSE_Key bytes (from py_webauthn)
    synced_passkey: bool = True

    @property
    def public_key_cose_bytes(self) -> bytes:
        return base64.b64decode(self.public_key_cose_b64)


@dataclass(frozen=True)
class TrustBundle:
    version: int
    realm: str
    rp_id: str
    allowed_origins: Tuple[str, ...]
    human_credentials: Dict[str, HumanCredentialTrust]
    portal_relay_pubkeys: Dict[str, Ed25519PublicKey]
    ledger_pubkeys: Dict[str, Ed25519PublicKey]
    worker_attest_pubkeys: Dict[str, Ed25519PublicKey]  # domain -> Ed25519PublicKey
    gatekeeper_pubkeys: Dict[str, Ed25519PublicKey] = field(default_factory=dict)
    raw_doc: Dict[str, Any] = field(default_factory=dict)

    def get_human_credential(self, credential_id: str) -> Optional[HumanCredentialTrust]:
        return self.human_credentials.get(credential_id)


def _load_ed25519_pub(pem_text: str, label: str) -> Ed25519PublicKey:
    pub = serialization.load_pem_public_key(pem_text.encode("utf-8"))
    if not isinstance(pub, Ed25519PublicKey):
        raise ValueError(f"Trust key {label} is not Ed25519")
    return pub


def parse_trust_bundle(doc: Mapping[str, Any]) -> TrustBundle:
    if not isinstance(doc, Mapping):
        raise ValueError("trust.json must be a JSON object")
    version = int(doc.get("version", 0))
    if version != 2:
        raise ValueError(f"Unsupported trust.json version: {version}")

    realm = str(doc.get("realm", "")).strip()
    rp_id = str(doc.get("rp_id", "")).strip()
    origins_raw = doc.get("allowed_origins", [])
    if not realm or not rp_id or not isinstance(origins_raw, list) or not origins_raw:
        raise ValueError("trust.json requires realm, rp_id, and non-empty allowed_origins")
    origins = tuple(str(o).strip().rstrip("/") for o in origins_raw if str(o).strip())

    humans: Dict[str, HumanCredentialTrust] = {}
    for item in doc.get("human_credentials", []):
        cid = str(item["credential_id"]).strip()
        tier = str(item.get("tier", "H1")).strip()
        if tier not in ("H1", "H2") or tier not in APPROVER_TIER_ORDER:
            raise ValueError(f"Invalid human credential tier for {cid}: {tier}")
        pk_b64 = str(item["public_key_cose_b64"]).strip()
        # Validate base64 decodes cleanly
        raw_cose = base64.b64decode(pk_b64)
        if len(raw_cose) < 32:
            raise ValueError(f"Suspiciously short COSE_Key for {cid}")
        humans[cid] = HumanCredentialTrust(
            credential_id=cid,
            label=str(item.get("label", "passkey")),
            owner=str(item.get("owner", "admin")),
            tier=tier,
            public_key_cose_b64=pk_b64,
            synced_passkey=bool(item.get("synced_passkey", True)),
        )

    portal_pubs = {
        str(k): _load_ed25519_pub(str(v), f"portal:{k}")
        for k, v in (doc.get("portal_relay_pubkeys") or {}).items()
    }
    ledger_pubs = {
        str(k): _load_ed25519_pub(str(v), f"ledger:{k}")
        for k, v in (doc.get("ledger_pubkeys") or {}).items()
    }
    worker_pubs = {
        str(k): _load_ed25519_pub(str(v), f"worker:{k}")
        for k, v in (doc.get("worker_attest_pubkeys") or {}).items()
    }
    gk_pubs = {
        str(k): _load_ed25519_pub(str(v), f"gatekeeper:{k}")
        for k, v in (doc.get("gatekeeper_pubkeys") or {}).items()
    }

    return TrustBundle(
        version=version,
        realm=realm,
        rp_id=rp_id,
        allowed_origins=origins,
        human_credentials=humans,
        portal_relay_pubkeys=portal_pubs,
        ledger_pubkeys=ledger_pubs,
        worker_attest_pubkeys=worker_pubs,
        gatekeeper_pubkeys=gk_pubs,
        raw_doc=dict(doc),
    )


def load_trust_bundle(path: Path | str = DEFAULT_TRUST_PATH) -> TrustBundle:
    p = Path(path)
    doc = json.loads(p.read_text(encoding="utf-8"))
    return parse_trust_bundle(doc)


def export_trust_json_from_credentials_db(
    *,
    credentials_db_path: Path | str,
    realm: str = "primary",
    rp_id: str = "approve.example.com",
    allowed_origins: Optional[List[str]] = None,
    portal_relay_pub_path: Optional[Path | str] = None,
    ledger_pub_path: Optional[Path | str] = None,
    worker_pub_paths: Optional[Mapping[str, Path | str]] = None,
    owner: str = "",
    default_tier: str = "H1",
) -> Dict[str, Any]:
    """Export existing enrolled Passkey COSE_Key(s) from credentials.db without re-enrollment."""
    con = sqlite3.connect(f"file:{credentials_db_path}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        rows = con.execute(
            """SELECT credential_id, principal_id, label, public_key_b64, created_at
               FROM webauthn_credentials WHERE status='ACTIVE' AND (?='' OR principal_id=?)
               ORDER BY created_at, credential_id""", (owner, owner)
        ).fetchall()
    finally:
        con.close()

    if not rows:
        raise ValueError("NO_ACTIVE_CREDENTIALS_FOR_EXPORT")
    humans: List[Dict[str, Any]] = []
    for r in rows:
        humans.append(
            {
                "credential_id": str(r["credential_id"]),
                "label": str(r["label"]),
                "owner": str(r["principal_id"]),
                "tier": default_tier,
                "public_key_cose_b64": str(r["public_key_b64"]),
                "synced_passkey": True,
                "exported_created_at": int(r["created_at"]),
            }
        )

    portal_pubs: Dict[str, str] = {}
    if portal_relay_pub_path:
        portal_pubs["portal-v1"] = Path(portal_relay_pub_path).read_text(encoding="utf-8").strip()

    ledger_pubs: Dict[str, str] = {}
    if ledger_pub_path:
        ledger_pubs["ledger-v1"] = Path(ledger_pub_path).read_text(encoding="utf-8").strip()

    worker_pubs: Dict[str, str] = {}
    for domain, ppath in (worker_pub_paths or {}).items():
        worker_pubs[str(domain)] = Path(ppath).read_text(encoding="utf-8").strip()

    return {
        "version": 2,
        "realm": realm,
        "rp_id": rp_id,
        "allowed_origins": allowed_origins or [f"https://{rp_id}"],
        "human_credentials": humans,
        "portal_relay_pubkeys": portal_pubs,
        "ledger_pubkeys": ledger_pubs,
        "worker_attest_pubkeys": worker_pubs,
        "gatekeeper_pubkeys": {},
    }
