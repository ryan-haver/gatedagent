"""Domain-separated Ed25519 + WebAuthn UV (py_webauthn COSE_Key) signing & verification."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .bounds import (
    HARD_MAX_AMENDMENTS,
    HARD_MAX_SESSION_LIFETIME_S,
    HARD_MAX_STEPS_PER_BUNDLE,
    HARD_MAX_TOTAL_STEPS,
    HARD_MIN_IDLE_TIMEOUT_S,
)
from .canonical import b64url_encode, canonical_bytes, sha256_bytes, sha256_hex
from .tiers import APPROVER_TIER_ORDER, tier_satisfies
from .trust import HumanCredentialTrust, TrustBundle

try:
    import webauthn  # type: ignore
except ImportError:  # pragma: no cover - fail-closed at verification time
    webauthn = None  # type: ignore


# Explicit domain separation prefixes (zero cross-object signature confusion)
DOM_APPROVE_V2 = b"hitl.approve.v2\x00"
DOM_SETTINGS_V2 = b"hitl.settings.v2\x00"
DOM_RESOLUTION_V1 = b"hitl.resolution.v1\x00"
DOM_STEP_ATTEST_V1 = b"hitl.step_attestation.v1\x00"
DOM_REVOKE_V1 = b"hitl.revoke.v1\x00"
DOM_LOCK_V1 = b"hitl.lock.v1\x00"
DOM_CANCEL_V1 = b"hitl.cancel_receipt.v1\x00"
DOM_PORTAL_RELAY_V2 = b"hitl.portal_relay.v2\x00"
DOM_GK_ENVELOPE_V1 = b"hitl.gatekeeper_envelope.v1\x00"
DOM_GK_APPROVAL_V1 = b"hitl.gatekeeper_approval.v1\x00"


def generate_ed25519_keypair(priv_path: Path, pub_path: Path) -> Tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Create a fresh keypair exclusively. Never replace an existing identity."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.parent.mkdir(parents=True, exist_ok=True)
    if pub_path.exists() or priv_path.resolve() == pub_path.resolve():
        raise FileExistsError(pub_path)
    fd = os.open(str(priv_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    with os.fdopen(fd, "wb") as out:
        out.write(priv_pem)
    with pub_path.open("xb") as out:
        out.write(pub_pem)
    return priv, pub


def load_ed25519_private(path: Path | str) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"Key at {path} is not Ed25519PrivateKey")
    return key


def sign_domain_object(
    domain_prefix: bytes,
    payload: Mapping[str, Any],
    priv_key: Ed25519PrivateKey,
    *,
    key_id: str,
) -> Dict[str, Any]:
    msg = domain_prefix + canonical_bytes(dict(payload))
    sig = priv_key.sign(msg)
    return {
        "payload": dict(payload),
        "key_id": str(key_id),
        "sig_b64": base64.b64encode(sig).decode("ascii"),
    }


def verify_domain_object(
    domain_prefix: bytes,
    envelope: Any,
    keyring: Mapping[str, Ed25519PublicKey],
) -> Tuple[bool, str, Dict[str, Any]]:
    if not isinstance(envelope, Mapping):
        return False, "MALFORMED_SIGNED_OBJECT", {}
    payload = envelope.get("payload")
    key_id = str(envelope.get("key_id", "")).strip()
    sig_b64 = str(envelope.get("sig_b64", "")).strip()
    if not isinstance(payload, Mapping) or not key_id or not sig_b64:
        return False, "INCOMPLETE_SIGNED_OBJECT", {}
    pub = keyring.get(key_id)
    if pub is None:
        return False, f"UNKNOWN_SIGNING_KEY_ID:{key_id}", {}
    try:
        msg = domain_prefix + canonical_bytes(dict(payload))
        sig = base64.b64decode(sig_b64)
        pub.verify(sig, msg)
    except Exception:
        return False, "INVALID_ED25519_SIGNATURE", {}
    return True, "OK", dict(payload)


# === Deterministic Digest Builders ===


def compute_step_digest(
    *,
    domain: str,
    tool: str,
    normalized_params: Mapping[str, Any],
    resolution_digest: str,
    min_tier: str,
) -> str:
    return sha256_hex(
        canonical_bytes(
            {
                "v": 2,
                "domain": str(domain),
                "tool": str(tool),
                "params": dict(normalized_params),
                "resolution_digest": str(resolution_digest),
                "min_tier": str(min_tier),
            }
        )
    )


def compute_bundle_digest(
    *,
    cs_id: str,
    epoch: int,
    frozen_prefix_len: int,
    ordered_steps: List[Mapping[str, Any]],
) -> str:
    """Hash flat ordered list of steps (1..N) — order & parameters cryptographically locked."""
    flat = [
        {
            "step": int(s["step"]),
            "domain": str(s["domain"]),
            "tool": str(s["tool"]),
            "step_digest": str(s["step_digest"]),
            "min_tier": str(s["min_tier"]),
        }
        for s in ordered_steps
    ]
    return sha256_hex(
        canonical_bytes(
            {
                "v": 2,
                "cs_id": str(cs_id),
                "epoch": int(epoch),
                "frozen_prefix_len": int(frozen_prefix_len),
                "steps": flat,
            }
        )
    )


def compute_grant_digest(
    *,
    realm: str,
    cs_id: str,
    epoch: int,
    bundle_digest: str,
    prev_grant_digest: Optional[str],
    terms: Mapping[str, Any],
    issued_at: int,
    session_not_after: int,
    first_issued_at: int,
) -> str:
    """Hash exact bundle + operator-chosen override terms + absolute deadline."""
    return sha256_hex(
        canonical_bytes(
            {
                "v": 2,
                "type": "hitl.approval.v2",
                "realm": str(realm),
                "cs_id": str(cs_id),
                "epoch": int(epoch),
                "bundle_digest": str(bundle_digest),
                "prev_grant_digest": prev_grant_digest,
                "terms": dict(terms),
                "issued_at": int(issued_at),
                "session_not_after": int(session_not_after),
                "first_issued_at": int(first_issued_at),
            }
        )
    )


def compute_approval_challenge(grant_digest_hex: str, ceremony_nonce_bytes: bytes) -> bytes:
    """32-byte WebAuthn challenge cryptographically binding grant_digest + fresh ceremony_nonce."""
    return sha256_bytes(DOM_APPROVE_V2 + bytes.fromhex(grant_digest_hex) + ceremony_nonce_bytes)


def compute_settings_challenge(
    *,
    realm: str,
    prev_settings_sha256: str,
    new_settings: Mapping[str, int],
    ceremony_nonce_bytes: bytes,
) -> Tuple[str, bytes]:
    settings_digest = sha256_hex(
        canonical_bytes(
            {
                "v": 2,
                "type": "hitl.settings.v2",
                "realm": str(realm),
                "prev_settings_sha256": str(prev_settings_sha256),
                "values": dict(new_settings),
            }
        )
    )
    ch = sha256_bytes(DOM_SETTINGS_V2 + bytes.fromhex(settings_digest) + ceremony_nonce_bytes)
    return settings_digest, ch


def compute_step_nonce(*, cs_id: str, step: int, step_digest: str, epoch: int) -> str:
    """Deterministic per-step single-use nonce (prevents prefix replay across epochs)."""
    return sha256_hex(f"{cs_id}|{int(step)}|{step_digest}|{int(epoch)}")


# === WebAuthn UV Verification (py_webauthn + COSE_Key from root-owned trust.json) ===


def verify_webauthn_uv_assertion(
    *,
    assertion: Mapping[str, Any],
    expected_challenge: bytes,
    trust: TrustBundle,
    min_tier: str = "H1",
) -> Tuple[bool, str, Optional[HumanCredentialTrust]]:
    """Verify a raw WebAuthn authentication assertion against root-owned trust.json.

    Fail-closed: requires py_webauthn (no hand-rolled crypto fallback), requires UP & UV,
    checks credential tier >= min_tier, and supports synced 1Password passkeys (sign_count=0).
    """
    if webauthn is None:
        return False, "WEBAUTHN_LIBRARY_MISSING", None
    if not isinstance(assertion, Mapping):
        return False, "MALFORMED_WEBAUTHN_ASSERTION", None

    cred_id = str(assertion.get("id", "")).strip()
    cred = trust.get_human_credential(cred_id)
    if cred is None:
        return False, "UNTRUSTED_WEBAUTHN_CREDENTIAL", None
    if not tier_satisfies(cred.tier, min_tier):
        return False, f"CREDENTIAL_TIER_INSUFFICIENT:{cred.tier}<{min_tier}", None

    last_err = "WEBAUTHN_ORIGIN_OR_VERIFY_FAILED"
    for origin in trust.allowed_origins:
        try:
            webauthn.verify_authentication_response(
                credential=dict(assertion),
                expected_challenge=expected_challenge,
                expected_origin=origin,
                expected_rp_id=trust.rp_id,
                credential_public_key=cred.public_key_cose_bytes,
                credential_current_sign_count=0,
                require_user_verification=True,
            )
            return True, "OK", cred
        except Exception as exc:
            last_err = f"WEBAUTHN_VERIFY_FAILED:{type(exc).__name__}"
    return False, last_err, None


def verify_approval_grant(
    grant: Mapping[str, Any],
    *,
    trust: TrustBundle,
    expected_cs_id: str,
    expected_step: int,
    expected_step_digest: str,
    required_min_tier: str = "H1",
    now: int,
) -> Tuple[bool, str, Dict[str, Any]]:
    """Complete zero-trust verification of hitl.approval/v2 inside ledger, worker, or offline CLI."""
    if not isinstance(grant, Mapping):
        return False, "MISSING_APPROVAL_GRANT", {}

    claims = grant.get("claims")
    assertion = grant.get("webauthn_assertion")
    ceremony_nonce_b64 = str(grant.get("ceremony_nonce_b64", "")).strip()
    relay_env = grant.get("portal_relay")
    if not isinstance(claims, Mapping) or not isinstance(assertion, Mapping) or not ceremony_nonce_b64:
        return False, "MALFORMED_APPROVAL_GRANT", {}

    # 1. Verify portal relay Ed25519 wrapper (fast pre-filter + audit binding)
    if relay_env is not None:
        ok_r, r_code, r_payload = verify_domain_object(
            DOM_PORTAL_RELAY_V2, relay_env, trust.portal_relay_pubkeys
        )
        if not ok_r:
            return False, f"PORTAL_RELAY_{r_code}", {}
        if not secrets.compare_digest(str(r_payload.get("grant_digest", "")), str(claims.get("grant_digest", ""))):
            return False, "PORTAL_RELAY_DIGEST_MISMATCH", {}

    # 2. Validate realm, session ID, step membership, and compiled hard bounds
    if str(claims.get("realm", "")) != trust.realm:
        return False, "GRANT_REALM_MISMATCH", {}
    if str(claims.get("cs_id", "")) != expected_cs_id:
        return False, "GRANT_SESSION_MISMATCH", {}

    epoch = int(claims.get("epoch", 0))
    frozen_prefix_len = int(claims.get("frozen_prefix_len", 0))
    steps = claims.get("steps")
    terms = claims.get("terms")
    if not isinstance(steps, list) or not isinstance(terms, Mapping) or epoch < 1:
        return False, "MALFORMED_GRANT_CLAIMS", {}
    if len(steps) < 1 or len(steps) > HARD_MAX_TOTAL_STEPS:
        return False, "GRANT_STEPS_EXCEED_HARD_BOUND", {}
    if (len(steps) - frozen_prefix_len) > HARD_MAX_STEPS_PER_BUNDLE:
        return False, "GRANT_TAIL_EXCEEDS_HARD_BUNDLE_BOUND", {}

    # Check compiled hard bounds on operator terms independently inside worker!
    issued_at = int(claims.get("issued_at", 0))
    first_issued_at = int(claims.get("first_issued_at", 0))
    session_not_after = int(claims.get("session_not_after", 0))
    ttl_s = int(terms.get("granted_session_ttl_s", 0))
    idle_s = int(terms.get("granted_idle_timeout_s", 0))
    max_am = int(terms.get("granted_max_amendments", -1))

    if now > session_not_after:
        return False, "GRANT_SESSION_EXPIRED", {}
    if session_not_after - first_issued_at > HARD_MAX_SESSION_LIFETIME_S:
        return False, "GRANT_EXCEEDS_HARD_LIFETIME_120M", {}
    if ttl_s <= 0 or ttl_s > HARD_MAX_SESSION_LIFETIME_S:
        return False, "GRANT_TTL_OUT_OF_HARD_BOUNDS", {}
    if idle_s < HARD_MIN_IDLE_TIMEOUT_S or idle_s > ttl_s:
        return False, "GRANT_IDLE_OUT_OF_HARD_BOUNDS", {}
    if max_am < 0 or max_am > HARD_MAX_AMENDMENTS:
        return False, "GRANT_AMENDMENTS_OUT_OF_HARD_BOUNDS", {}
    if (epoch - 1) > max_am:
        return False, "GRANT_EPOCH_EXCEEDS_MAX_AMENDMENTS", {}

    # Check step is in unlocked tail and matches expected_step_digest
    if expected_step <= frozen_prefix_len:
        return False, "STEP_IN_FROZEN_PREFIX_REPLAY_BLOCKED", {}
    if expected_step < 1 or expected_step > len(steps):
        return False, "STEP_INDEX_OUT_OF_RANGE", {}
    step_entry = steps[expected_step - 1]
    if int(step_entry.get("step", -1)) != expected_step:
        return False, "STEP_NUMBER_MISMATCH", {}
    if not secrets.compare_digest(str(step_entry.get("step_digest", "")), expected_step_digest):
        return False, "STEP_DIGEST_MISMATCH", {}

    # 3. Independently recompute bundle_digest + grant_digest + WebAuthn challenge
    recomputed_bundle = compute_bundle_digest(
        cs_id=expected_cs_id,
        epoch=epoch,
        frozen_prefix_len=frozen_prefix_len,
        ordered_steps=steps,
    )
    if not secrets.compare_digest(recomputed_bundle, str(claims.get("bundle_digest", ""))):
        return False, "BUNDLE_DIGEST_TAMPERED", {}

    recomputed_grant = compute_grant_digest(
        realm=trust.realm,
        cs_id=expected_cs_id,
        epoch=epoch,
        bundle_digest=recomputed_bundle,
        prev_grant_digest=claims.get("prev_grant_digest"),
        terms=terms,
        issued_at=issued_at,
        session_not_after=session_not_after,
        first_issued_at=first_issued_at,
    )
    if not secrets.compare_digest(recomputed_grant, str(claims.get("grant_digest", ""))):
        return False, "GRANT_DIGEST_TAMPERED", {}

    try:
        ceremony_nonce = base64.b64decode(ceremony_nonce_b64)
        if len(ceremony_nonce) < 16:
            return False, "CEREMONY_NONCE_TOO_SHORT", {}
    except Exception:
        return False, "INVALID_CEREMONY_NONCE", {}

    expected_ch = compute_approval_challenge(recomputed_grant, ceremony_nonce)
    ok_w, w_code, cred = verify_webauthn_uv_assertion(
        assertion=assertion,
        expected_challenge=expected_ch,
        trust=trust,
        min_tier=required_min_tier,
    )
    if not ok_w or cred is None:
        return False, w_code, {}

    return True, "OK", {
        "grant_digest": recomputed_grant,
        "approver_owner": cred.owner,
        "approver_tier": cred.tier,
        "credential_id": cred.credential_id,
        "epoch": epoch,
        "terms": dict(terms),
        "session_not_after": session_not_after,
    }


def verify_predecessor_attestation(
    attestation_env: Any,
    *,
    trust: TrustBundle,
    expected_cs_id: str,
    expected_prev_step: int,
    expected_prev_domain: str,
    expected_prev_step_digest: str,
    first_issued_at: int,
) -> Tuple[bool, str]:
    """Verify worker-signed completion attestation for step k-1 (prevents cross-domain reordering)."""
    pub = trust.worker_attest_pubkeys.get(expected_prev_domain)
    if pub is None:
        return False, f"UNKNOWN_PREDECESSOR_WORKER_DOMAIN:{expected_prev_domain}"

    ok, code, payload = verify_domain_object(
        DOM_STEP_ATTEST_V1,
        attestation_env,
        {expected_prev_domain: pub, f"worker-{expected_prev_domain}": pub},
    )
    if not ok:
        return False, f"PREDECESSOR_ATTEST_{code}"
    if str(payload.get("cs_id", "")) != expected_cs_id:
        return False, "PREDECESSOR_SESSION_MISMATCH"
    if int(payload.get("step", -1)) != expected_prev_step:
        return False, "PREDECESSOR_STEP_MISMATCH"
    if str(payload.get("domain", "")) != expected_prev_domain:
        return False, "PREDECESSOR_DOMAIN_MISMATCH"
    if str(payload.get("outcome", "")) != "succeeded":
        return False, f"PREDECESSOR_NOT_SUCCEEDED:{payload.get('outcome')}"
    if not secrets.compare_digest(str(payload.get("step_digest", "")), expected_prev_step_digest):
        return False, "PREDECESSOR_DIGEST_MISMATCH"
    if int(payload.get("finished_at", 0)) < int(first_issued_at):
        return False, "PREDECESSOR_FINISHED_BEFORE_SESSION"
    return True, "OK"


def verify_settings_update(
    settings_update: Mapping[str, Any],
    *,
    trust: TrustBundle,
    expected_prev_sha256: str,
) -> Tuple[bool, str, Dict[str, Any]]:
    """Verify fresh Passkey UV assertion over a signed Settings document."""
    from .bounds import validate_settings_document

    values = settings_update.get("values")
    assertion = settings_update.get("webauthn_assertion")
    ceremony_nonce_b64 = str(settings_update.get("ceremony_nonce_b64", "")).strip()
    if not isinstance(values, Mapping) or not isinstance(assertion, Mapping) or not ceremony_nonce_b64:
        return False, "MALFORMED_SETTINGS_UPDATE", {}

    ok_v, v_code, norm_values = validate_settings_document(values)
    if not ok_v:
        return False, v_code, {}

    try:
        nonce_bytes = base64.b64decode(ceremony_nonce_b64)
        if len(nonce_bytes) < 16:
            return False, "SETTINGS_NONCE_TOO_SHORT", {}
    except Exception:
        return False, "INVALID_SETTINGS_NONCE", {}

    settings_digest, ch = compute_settings_challenge(
        realm=trust.realm,
        prev_settings_sha256=expected_prev_sha256,
        new_settings=norm_values,
        ceremony_nonce_bytes=nonce_bytes,
    )
    ok_w, w_code, cred = verify_webauthn_uv_assertion(
        assertion=assertion,
        expected_challenge=ch,
        trust=trust,
        min_tier="H1",
    )
    if not ok_w or cred is None:
        return False, w_code, {}
    return True, "OK", {
        "settings_sha256": settings_digest,
        "values": norm_values,
        "approver_owner": cred.owner,
        "credential_id": cred.credential_id,
    }


def verify_evidence_bundle(bundle: Mapping[str, Any], trust: TrustBundle) -> Tuple[bool, List[str]]:
    """Validate the v2 export and reject incomplete or malformed evidence."""
    try:
        return _verify_bundle(bundle, trust)
    except (AttributeError, KeyError, ValueError, TypeError, IndexError, OverflowError):
        return False, ["Malformed evidence"]


def _verify_bundle(bundle, trust):
    errors: List[str] = []
    if not isinstance(bundle, Mapping):
        return False, ["Bundle is not a JSON object"]

    cs_id = str(bundle.get("cs_id", ""))
    events = bundle.get("events", [])
    grants = bundle.get("grants", [])
    attestations = bundle.get("attestations", [])

    session = bundle.get("session")
    if (bundle.get("format") != "hitl.evidence.v2" or not cs_id or not isinstance(session, dict)
            or session.get("cs_id") != cs_id or session.get("realm") != trust.realm
            or not isinstance(events, list) or not isinstance(grants, list) or not isinstance(attestations, list)
            or not any(e["cs_id"] == cs_id and e["event_type"] == "PROPOSED" for e in events)):
        return False, ["Missing session or ledger history"]
    import json
    expected_grants = [json.loads(e["detail_json"])["grant_digest"] for e in events
                       if e["cs_id"] == cs_id and e["event_type"] in {"APPROVED", "DELTA_APPROVED"}]
    if expected_grants != [g["claims"]["grant_digest"] for g in grants]:
        errors.append("Grant history does not match the event log")
    attempts = {a["attempt_id"]: a for a in session["attempts"] if a["status"] in
                {"SUCCEEDED", "FAILED", "DRIFT_REJECTED", "OUTCOME_UNKNOWN"}}
    if (len(attestations) != len(attempts)
            or set(attempts) != {a["payload"]["attempt_id"] for a in attestations}):
        errors.append("Missing or unexpected attempt evidence")
    # 1. Verify hash chain across audit events
    prev_hash = "0" * 64
    for i, ev in enumerate(events):
        if ev["seq"] != i + 1 or str(ev.get("prev_hash", "")) != prev_hash:
            errors.append(f"event[{i}] prev_hash broken")
            break
        body = {k: v for k, v in ev.items() if k not in ("event_hash", "seq")}
        expected_h = sha256_hex(canonical_bytes(body))
        if not secrets.compare_digest(expected_h, str(ev.get("event_hash", ""))):
            errors.append(f"event[{i}] event_hash tampered")
            break
        prev_hash = expected_h

    # 2. Verify every grant's WebAuthn assertion (at grant.claims.issued_at)
    for g in grants:
        claims = g.get("claims", {})
        steps = claims.get("steps", [])
        if not steps:
            errors.append("grant has empty steps")
            continue
        check_step = int(claims.get("frozen_prefix_len", 0)) + 1
        if not 1 <= check_step <= len(steps):
            errors.append("Invalid grant prefix")
            continue
        for step in steps:
            actual = compute_step_digest(domain=step["domain"], tool=step["tool"], normalized_params=step["params"],
                resolution_digest=sha256_hex(canonical_bytes(step["resolution"])), min_tier=step["min_tier"])
            if actual != step["step_digest"]:
                errors.append("Step evidence does not match its digest")
        if check_step <= len(steps):
            ok_g, g_code, _ = verify_approval_grant(
                g,
                trust=trust,
                expected_cs_id=cs_id,
                expected_step=check_step,
                expected_step_digest=str(steps[check_step - 1]["step_digest"]),
                required_min_tier=max((s["min_tier"] for s in steps[check_step - 1:]), key=APPROVER_TIER_ORDER.__getitem__),
                now=int(claims.get("issued_at", 0)),
            )
            if not ok_g:
                errors.append(f"grant epoch={claims.get('epoch')} failed: {g_code}")

    # 3. Verify every worker completion attestation signature
    for a in attestations:
        payload = a.get("payload", {}) if isinstance(a, Mapping) else {}
        event = attempts.get(payload["attempt_id"], {})
        if ("result_digest" in payload
                and payload["result_digest"] != sha256_hex(canonical_bytes(event.get("result")))):
            errors.append("Worker result does not match signed evidence")
        status = {"precondition_drift": "DRIFT_REJECTED"}.get(payload["outcome"], payload["outcome"].upper())
        if (payload.get("cs_id") != cs_id or event.get("status") != status
                or any(event.get(k) != payload[k] for k in ("domain", "epoch", "step"))):
            errors.append("Attestation does not match the session attempt")
        dom = str(payload.get("domain", ""))
        pub = trust.worker_attest_pubkeys.get(dom)
        if pub is None:
            errors.append(f"attestation unknown domain {dom}")
            continue
        ok_a, a_code, _ = verify_domain_object(
            DOM_STEP_ATTEST_V1, a, {dom: pub, f"worker-{dom}": pub}
        )
        if not ok_a:
            errors.append(f"attestation step={payload.get('step')} failed: {a_code}")

    return len(errors) == 0, errors
