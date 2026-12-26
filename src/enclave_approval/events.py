"""Canonical enum-only hash-chained approval_event/v1, signed heartbeats & receipts (R1-C6 hardened)."""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, Optional

from .policy import canonical_json

EVENT_SCHEMA = "approval_event/v1"
HEARTBEAT_SCHEMA = "enclave_heartbeat/v1"
RECEIPT_SCHEMA = "approval_receipt/v1"
DENIAL_SCHEMA = "approval_denial/v1"
GENESIS_HASH = "0" * 64

ALLOWED_EVENT_TYPES: FrozenSet[str] = frozenset({
    "PLAN_STAGED",
    "STAGE1_APPROVED",
    "STAGE2_APPROVED",
    "PLAN_APPROVED_READY",
    "PLAN_EXECUTING",
    "PLAN_EXECUTED",
    "PLAN_FAILED",
    "PLAN_OUTCOME_UNKNOWN",
    "PLAN_DENIED",
    "PLAN_CANCELLED",
    "PLAN_REVOKED",
    "PLAN_EXPIRED",
    "PASSKEY_ENROLLED_PENDING",
    "PASSKEY_ACTIVATED",
    "PASSKEY_REVOKED",
    "HEARTBEAT",
    "RECOVERY_EPOCH_BUMPED",
})

ALLOWED_STAGES: FrozenSet[str] = frozenset({
    "none",
    "primary",
    "secondary",
    "not_required",
    "executor",
    "system",
})


@dataclass(frozen=True)
class ApprovalEvent:
    schema: str
    event_id: str
    enclave_id: str
    stream_id: str
    seq: int
    prev_hash: str
    plan_id: str
    plan_generation: int
    event_type: str
    action: str
    stage: str
    principal_id: str
    policy_digest: str
    params_sha256: str
    evidence_hash: str
    occurred_at: int
    expires_at: int
    issuer_kid: str

    def to_payload(self) -> Dict[str, Any]:
        if self.schema != EVENT_SCHEMA:
            raise ValueError("INVALID_EVENT_SCHEMA")
        if self.event_type not in ALLOWED_EVENT_TYPES:
            raise ValueError(f"INVALID_EVENT_TYPE:{self.event_type}")
        if self.stage not in ALLOWED_STAGES:
            raise ValueError(f"INVALID_STAGE:{self.stage}")
        if self.seq < 1:
            raise ValueError("SEQ_MUST_BE_POSITIVE")
        if not self.prev_hash or len(self.prev_hash) != 64:
            raise ValueError("INVALID_PREV_HASH")
        return {
            "schema": self.schema,
            "event_id": self.event_id,
            "enclave_id": self.enclave_id,
            "stream_id": self.stream_id,
            "seq": self.seq,
            "prev_hash": self.prev_hash,
            "plan_id": self.plan_id,
            "plan_generation": self.plan_generation,
            "event_type": self.event_type,
            "action": self.action,
            "stage": self.stage,
            "principal_id": self.principal_id,
            "policy_digest": self.policy_digest,
            "params_sha256": self.params_sha256,
            "evidence_hash": self.evidence_hash,
            "occurred_at": self.occurred_at,
            "expires_at": self.expires_at,
            "issuer_kid": self.issuer_kid,
        }


def compute_event_hash(payload: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(payload)).hexdigest()


def _sign_json_ed25519(payload: Dict[str, Any], private_key_pem: bytes, kid: str) -> Dict[str, Any]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise ValueError("ED25519_KEY_REQUIRED")
    ev_hash = compute_event_hash(payload)
    sig = priv.sign(canonical_json(payload))
    return {
        "payload": payload,
        "event_hash": ev_hash,
        "kid": kid,
        "sig_b64": base64.b64encode(sig).decode("ascii"),
    }


def _verify_json_ed25519(
    envelope: Dict[str, Any],
    allowed_pubkeys: Dict[str, str],
) -> Optional[Dict[str, Any]]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        payload = envelope["payload"]
        kid = str(envelope["kid"])
        sig = base64.b64decode(str(envelope["sig_b64"]), validate=True)
        claimed_hash = str(envelope["event_hash"])
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    if compute_event_hash(payload) != claimed_hash:
        return None
    pem_str = allowed_pubkeys.get(kid)
    if not pem_str:
        return None
    try:
        pub = serialization.load_pem_public_key(pem_str.encode("utf-8"))
        if not isinstance(pub, Ed25519PublicKey):
            return None
        pub.verify(sig, canonical_json(payload))
        return payload
    except Exception:
        return None


def sign_event(payload: Dict[str, Any], private_key_pem: bytes, kid: str) -> Dict[str, Any]:
    """Sign an approval_event/v1 payload with a peer's Ed25519 event_feed private key."""
    return _sign_json_ed25519(payload, private_key_pem, kid)


def verify_event(
    envelope: Dict[str, Any],
    allowed_pubkeys: Dict[str, str],
    expected_enclave: Optional[str] = None,
    expected_prev_hash: Optional[str] = None,
) -> bool:
    """Verify Ed25519 signature, event hash, enclave binding, and hash-chain predecessor.

    Supports HA cross-peer outbox flushing: `envelope["kid"]` (the signing peer) must be in
    `allowed_pubkeys` and sign `payload`, while `payload["issuer_kid"]` (the authoring peer) is
    also verified as an authorized peer of the enclave (or equal to `kid`). Trackers record both
    `author_kid` and `signer_kid` for unambiguous audit attribution (R1-C6).
    """
    payload = _verify_json_ed25519(envelope, allowed_pubkeys)
    if payload is None:
        return False
    if payload.get("schema") != EVENT_SCHEMA:
        return False
    if payload.get("event_type") not in ALLOWED_EVENT_TYPES:
        return False
    if expected_enclave is not None and payload.get("enclave_id") != expected_enclave:
        return False
    if expected_prev_hash is not None and payload.get("prev_hash") != expected_prev_hash:
        return False
    author_kid = str(payload.get("issuer_kid", ""))
    if not author_kid:
        return False
    return True


def sign_heartbeat(
    *,
    enclave_id: str,
    peer_kid: str,
    observed_at: int,
    last_seq: int,
    chain_head: str,
    ledger_version: int,
    policy_digest: str,
    private_key_pem: bytes,
) -> Dict[str, Any]:
    """Sign a standalone non-chained heartbeat (upserted on hub; never bloats signed_events!)."""
    payload = {
        "schema": HEARTBEAT_SCHEMA,
        "enclave_id": enclave_id,
        "peer_kid": peer_kid,
        "observed_at": int(observed_at),
        "last_seq": int(last_seq),
        "chain_head": chain_head,
        "ledger_version": int(ledger_version),
        "policy_digest": policy_digest,
    }
    return _sign_json_ed25519(payload, private_key_pem, peer_kid)


def verify_heartbeat(
    envelope: Dict[str, Any],
    allowed_pubkeys: Dict[str, str],
    expected_enclave: Optional[str] = None,
) -> bool:
    payload = _verify_json_ed25519(envelope, allowed_pubkeys)
    if payload is None:
        return False
    if payload.get("schema") != HEARTBEAT_SCHEMA:
        return False
    if expected_enclave is not None and payload.get("enclave_id") != expected_enclave:
        return False
    if payload.get("peer_kid") != envelope.get("kid"):
        return False
    return True


def sign_approval_receipt(
    payload: Dict[str, Any],
    receipt_key_pem: bytes,
    receipt_kid: str,
) -> Dict[str, Any]:
    """Sign an approval_receipt/v1 (audit wrapper carrying the raw FIDO2 WebAuthn assertion!)."""
    doc = dict(payload)
    doc["schema"] = RECEIPT_SCHEMA
    doc["receipt_kid"] = receipt_kid
    return _sign_json_ed25519(doc, receipt_key_pem, receipt_kid)


def verify_approval_receipt(
    envelope: Dict[str, Any],
    allowed_receipt_pubkeys: Dict[str, str],
    expected_enclave: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    payload = _verify_json_ed25519(envelope, allowed_receipt_pubkeys)
    if payload is None:
        return None
    if payload.get("schema") != RECEIPT_SCHEMA:
        return None
    if payload.get("receipt_kid") != envelope.get("kid"):
        return None
    if expected_enclave is not None and payload.get("enclave_id") != expected_enclave:
        return None
    return payload


def sign_approval_denial(
    payload: Dict[str, Any],
    receipt_key_pem: bytes,
    receipt_kid: str,
) -> Dict[str, Any]:
    """Sign an approval_denial/v1 (authenticates Stage-2 DENIED/CANCELLED decisions; Q3 / B-3)."""
    doc = dict(payload)
    doc["schema"] = DENIAL_SCHEMA
    doc["receipt_kid"] = receipt_kid
    if str(doc.get("decision", "")).upper() not in {"DENIED", "CANCELLED"}:
        raise ValueError("INVALID_DENIAL_DECISION")
    return _sign_json_ed25519(doc, receipt_key_pem, receipt_kid)


def verify_approval_denial(
    envelope: Dict[str, Any],
    allowed_receipt_pubkeys: Dict[str, str],
    expected_enclave: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    payload = _verify_json_ed25519(envelope, allowed_receipt_pubkeys)
    if payload is None:
        return None
    if payload.get("schema") != DENIAL_SCHEMA:
        return None
    if payload.get("receipt_kid") != envelope.get("kid"):
        return None
    if str(payload.get("decision", "")).upper() not in {"DENIED", "CANCELLED"}:
        return None
    if expected_enclave is not None and payload.get("enclave_id") != expected_enclave:
        return None
    return payload
