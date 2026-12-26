"""Maintained py_webauthn (FIDO2 / WebAuthn L3) wrapper for enclave-approval (R1-C1 / Q3).

Supports:
  - ES256, EdDSA, and RS256 (Windows Hello, TouchID, FaceID, YubiKey, synced passkeys).
  - Strict `user_verification=REQUIRED` (UV=true) on registration and authentication.
  - Exact `expected_origin`, `expected_rp_id`, and single-use `expected_challenge`.
  - W3C WebAuthn L3 zero-counter synced passkey support (signCount == 0 allowed cleanly).
"""

from __future__ import annotations

import base64
import json
from typing import Any, Dict, List, Tuple


def b64url_decode(val: str) -> bytes:
    s = str(val).strip()
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def extract_challenge_from_credential(credential: Dict[str, Any]) -> str:
    """Parse clientDataJSON.challenge from a browser WebAuthn credential response."""
    resp = credential.get("response")
    if not isinstance(resp, dict) or not resp.get("clientDataJSON"):
        raise ValueError("MISSING_CLIENT_DATA_JSON")
    cd = json.loads(b64url_decode(str(resp["clientDataJSON"])).decode("utf-8"))
    ch = str(cd.get("challenge") or "").strip()
    if not ch:
        raise ValueError("MISSING_CHALLENGE")
    return ch


def make_registration_options(
    *,
    rp_id: str,
    rp_name: str,
    principal_id: str,
    display_name: str,
    challenge_b64: str,
    exclude_credential_ids: List[str],
) -> Dict[str, Any]:
    import webauthn
    from webauthn.helpers import options_to_json
    from webauthn.helpers.structs import (
        AuthenticatorSelectionCriteria,
        PublicKeyCredentialDescriptor,
        ResidentKeyRequirement,
        UserVerificationRequirement,
    )

    opts = webauthn.generate_registration_options(
        rp_id=rp_id,
        rp_name=rp_name,
        user_id=principal_id.encode("utf-8"),
        user_name=principal_id,
        user_display_name=display_name or principal_id,
        challenge=b64url_decode(challenge_b64),
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=b64url_decode(cid)) for cid in exclude_credential_ids if cid
        ],
    )
    return json.loads(options_to_json(opts))


def verify_registration(
    *,
    credential: Dict[str, Any],
    expected_challenge_b64: str,
    expected_origin: str,
    expected_rp_id: str,
) -> Tuple[str, str, int]:
    """Verify FIDO2 registration attestation via py_webauthn; return (credential_id, pubkey_b64, sign_count)."""
    import webauthn

    v = webauthn.verify_registration_response(
        credential=credential,
        expected_challenge=b64url_decode(expected_challenge_b64),
        expected_origin=expected_origin,
        expected_rp_id=expected_rp_id,
        require_user_verification=True,
    )
    cred_id = b64url_encode(v.credential_id)
    pub_b64 = base64.b64encode(v.credential_public_key).decode("ascii")
    return cred_id, pub_b64, int(v.sign_count)


def make_authentication_options(
    *,
    rp_id: str,
    challenge_b64: str,
    allow_credential_ids: List[str],
) -> Dict[str, Any]:
    import webauthn
    from webauthn.helpers import options_to_json
    from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement

    opts = webauthn.generate_authentication_options(
        rp_id=rp_id,
        challenge=b64url_decode(challenge_b64),
        user_verification=UserVerificationRequirement.REQUIRED,
        allow_credentials=[
            PublicKeyCredentialDescriptor(id=b64url_decode(cid)) for cid in allow_credential_ids if cid
        ],
    )
    return json.loads(options_to_json(opts))


def verify_authentication(
    *,
    credential: Dict[str, Any],
    expected_challenge_b64: str,
    expected_origin: str,
    expected_rp_id: str,
    public_key_b64: str,
    current_sign_count: int,
) -> int:
    """Verify FIDO2 assertion via py_webauthn (ES256/EdDSA/RS256, UV=true, W3C L3 signCount)."""
    import webauthn

    v = webauthn.verify_authentication_response(
        credential=credential,
        expected_challenge=b64url_decode(expected_challenge_b64),
        expected_origin=expected_origin,
        expected_rp_id=expected_rp_id,
        credential_public_key=base64.b64decode(public_key_b64),
        credential_current_sign_count=int(current_sign_count),
        require_user_verification=True,
    )
    return int(v.new_sign_count)
