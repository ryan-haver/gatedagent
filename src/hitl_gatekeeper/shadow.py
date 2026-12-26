"""Shadow-First Tiered AI Gatekeeper Engine (Zero Live Class-D Authority).

Security invariants:
  - Every GatekeeperEnvelope_v1 MUST be signed by a Human Passkey (H1 WebAuthn UV assertion
    verified against root-owned trust.json). A compromised portal/ledger/gatekeeper CANNOT
    mint or widen a delegation envelope.
  - Envelopes are strictly limited to Class C (min_tier == 'A1') tools on non-Tier-0,
    non-PROD_DATA targets. Any Class-D or PROD_DATA target inside an envelope is REJECTED
    both at enrollment and at evaluation time.
  - Anti-self-approval: gatekeeper principal can never approve its own requests or aliases.
  - Ships in mandatory shadow mode (shadow_only=True) logging agreement metrics for >= 4 weeks
    before any narrow Class-C live activation.
"""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path
from typing import Any, Dict, FrozenSet, Mapping, Tuple

from hitl_core.canonical import canonical_bytes, sha256_bytes, sha256_hex
from hitl_core.crypto import DOM_GK_ENVELOPE_V1, verify_webauthn_uv_assertion
from hitl_core.tiers import PROD_DATA_VMIDS, TIER0_VMIDS, TOOL_MIN_TIER
from hitl_core.trust import TrustBundle


def compute_gatekeeper_envelope_challenge(envelope_claims: Mapping[str, Any], ceremony_nonce: bytes) -> Tuple[str, bytes]:
    env_digest = sha256_hex(canonical_bytes(dict(envelope_claims)))
    ch = sha256_bytes(DOM_GK_ENVELOPE_V1 + bytes.fromhex(env_digest) + ceremony_nonce)
    return env_digest, ch


def verify_gatekeeper_envelope(
    envelope: Mapping[str, Any],
    *,
    trust: TrustBundle,
    now: int,
) -> Tuple[bool, str, Dict[str, Any]]:
    """Verify a Human-Passkey-signed GatekeeperEnvelope_v1 strictly against compiled safety rails."""
    claims = envelope.get("claims")
    assertion = envelope.get("webauthn_assertion")
    nonce_b64 = str(envelope.get("ceremony_nonce_b64", "")).strip()
    if not isinstance(claims, Mapping) or not isinstance(assertion, Mapping) or not nonce_b64:
        return False, "MALFORMED_GATEKEEPER_ENVELOPE", {}

    if str(claims.get("realm", "")) != trust.realm:
        return False, "ENVELOPE_REALM_MISMATCH", {}
    if int(claims.get("not_after", 0)) < now:
        return False, "ENVELOPE_EXPIRED", {}

    # Reject any Class-D tool inside a Gatekeeper envelope!
    allowed_tools = claims.get("allowed_tools") or []
    if not isinstance(allowed_tools, list) or not allowed_tools:
        return False, "ENVELOPE_EMPTY_TOOLS", {}
    for t in allowed_tools:
        t_str = str(t)
        cls, min_tier = TOOL_MIN_TIER.get(t_str, ("D", "H1"))
        if cls != "C" or min_tier != "A1":
            return False, f"ENVELOPE_FORBIDS_CLASS_D_TOOL:{t_str}", {}

    # Reject any Tier-0 or PROD_DATA VMID inside allowed_vmids!
    for vmid in claims.get("allowed_vmids") or []:
        vi = int(vmid)
        if vi in TIER0_VMIDS or vi in PROD_DATA_VMIDS:
            return False, f"ENVELOPE_FORBIDS_PROTECTED_VMID:{vi}", {}

    try:
        nonce_bytes = base64.b64decode(nonce_b64)
        if len(nonce_bytes) < 16:
            return False, "ENVELOPE_NONCE_TOO_SHORT", {}
    except Exception:
        return False, "INVALID_ENVELOPE_NONCE", {}

    env_digest, ch = compute_gatekeeper_envelope_challenge(claims, nonce_bytes)
    ok_w, w_code, cred = verify_webauthn_uv_assertion(
        assertion=assertion,
        expected_challenge=ch,
        trust=trust,
        min_tier="H1",
    )
    if not ok_w or cred is None:
        return False, f"ENVELOPE_{w_code}", {}

    return True, "OK", {"envelope_digest": env_digest, "signed_by": cred.owner, "claims": dict(claims)}


class ShadowGatekeeperEvaluator:
    """Deterministic shadow-only gatekeeper (records decisions without minting live authority)."""

    def __init__(
        self,
        *,
        gatekeeper_id: str,
        own_aliases: FrozenSet[str],
        shadow_log_path: Path | str,
        shadow_only: bool = True,
    ) -> None:
        self.gatekeeper_id = gatekeeper_id
        self.own_aliases = frozenset({gatekeeper_id} | set(own_aliases))
        self.shadow_log_path = Path(shadow_log_path)
        self.shadow_only = bool(shadow_only)

    def evaluate_shadow(self, session: Mapping[str, Any], envelope_claims: Mapping[str, Any]) -> Dict[str, Any]:
        principal = str(session.get("principal_id", ""))
        steps = session.get("steps") or []
        decision = "would_approve"
        reason = "WITHIN_CLASS_C_ENVELOPE"

        if principal in self.own_aliases:
            decision = "would_deny"
            reason = "SELF_APPROVAL_FORBIDDEN"
        elif int(session.get("epoch", 1)) > 1:
            decision = "human_only_required"
            reason = "DELTA_ON_HUMAN_SESSION_REQUIRES_HUMAN"
        else:
            allowed_tools = set(str(x) for x in (envelope_claims.get("allowed_tools") or []))
            allowed_suffixes = tuple(str(x) for x in (envelope_claims.get("allowed_fqdn_suffixes") or []))
            for st in steps:
                tool = str(st.get("tool", ""))
                cls = str(st.get("action_class", "D"))
                min_tier = str(st.get("min_tier", "H1"))
                if cls != "C" or min_tier != "A1":
                    decision = "human_only_required"
                    reason = f"STEP_REQUIRES_HUMAN_TIER:{tool}:{min_tier}"
                    break
                if tool not in allowed_tools:
                    decision = "would_deny"
                    reason = f"TOOL_OUTSIDE_ENVELOPE:{tool}"
                    break
                fqdn = str((st.get("params") or {}).get("fqdn", ""))
                if allowed_suffixes and fqdn and not fqdn.endswith(allowed_suffixes):
                    decision = "would_deny"
                    reason = f"FQDN_OUTSIDE_ENVELOPE:{fqdn}"
                    break

        record = {
            "ts": int(time.time()),
            "gatekeeper_id": self.gatekeeper_id,
            "shadow_only": self.shadow_only,
            "cs_id": str(session.get("cs_id", "")),
            "principal_id": principal,
            "decision": decision,
            "reason": reason,
        }
        self.shadow_log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.shadow_log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
        return record
