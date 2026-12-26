"""Authoritative enclave-policy/v1 validator with compiled non-overridable security floors.

Security invariants:
  - Unknown top-level or action keys fail closed.
  - Non-primary public-edge opening actions (and any action marked ``require_two_stage_enclave``)
    MUST require two stages: ``["owner", "secondary"]`` with distinct, non-overlapping principals;
    an enclave manifest can NEVER downgrade itself to single-stage.
  - At most 2 stages; disable/deny/cancel/freeze never require a second approver.
  - Lease timeouts are strictly bounded:
      * ``idle_timeout_s`` in [7200, 259200] (2h..72h, default 86400s = 24h) and <= ``max_lease_s``.
      * ``max_lease_s`` in [3600, 2592000] (1h..30d, default 604800s = 7d).
  - Every signing peer holds its own Ed25519 receipt and event key (zero shared signing keys).
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, List, Tuple

POLICY_SCHEMA = "enclave-policy/v1"
ENCLAVE_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{1,23}$")
FQDN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
KEY_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{1,63}$")
ACTION_NAME_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")

PUBLIC_EDGE_OPEN_ACTIONS: FrozenSet[str] = frozenset({
    "public_exposure_open",
    "public_exposure_renew",
})
IMMEDIATE_CLASS_C_ACTIONS: FrozenSet[str] = frozenset({
    "public_exposure_disable",
})

BUILTIN_ACTIONS: FrozenSet[str] = frozenset({
    "vm_snapshot_rollback",
    "vm_power",
    "vm_purge_now",
    "service_deploy",
    "firewall_change",
    "secret_rotate",
    "db_migration",
    "agent_change_session",
    "public_exposure_open",
    "public_exposure_renew",
    "public_exposure_disable",
})
ALLOWED_ACTIONS: FrozenSet[str] = BUILTIN_ACTIONS

MIN_IDLE_TIMEOUT_S = 7200       # 2h
DEFAULT_IDLE_TIMEOUT_S = 86400  # 24h
MAX_IDLE_TIMEOUT_S = 259200     # 72h
MIN_LEASE_S = 3600              # 1h
DEFAULT_LEASE_S = 604800        # 7d
MAX_LEASE_S = 2592000           # 30d hard cap

_ALLOWED_TOP_KEYS = frozenset({
    "schema",
    "enclave_id",
    "enclave_role",
    "display_name",
    "mode",
    "portal",
    "principals",
    "limits",
    "actions",
    "keys",
    "policy_revision",
})
_ALLOWED_LIMIT_KEYS = frozenset({"stage1_ttl_s", "stage2_ttl_s", "ready_ttl_s"})
_ALLOWED_ACTION_KEYS = frozenset({
    "class",
    "stages",
    "executor",
    "execute",
    "idle_timeout_s",
    "max_lease_s",
    "require_two_stage_enclave",
})


class PolicyError(ValueError):
    """Raised when an enclave policy violates schema or compiled security floors."""


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def compute_policy_digest(raw_policy: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(raw_policy)).hexdigest()


@dataclass(frozen=True)
class EnclavePolicy:
    enclave_id: str
    enclave_role: str  # "primary" (Estate Tracker / Stage-2 authority) or "enclave"
    display_name: str
    mode: str
    portal_fqdn: str
    policy_revision: int
    policy_digest: str
    owner_principals: Tuple[str, ...]
    secondary_principals: Tuple[str, ...]
    stage1_ttl_s: int
    stage2_ttl_s: int
    ready_ttl_s: int
    actions: Dict[str, Dict[str, Any]]
    peer_receipt_pubkeys: Dict[str, str]
    peer_event_pubkeys: Dict[str, str]
    pinned_webauthn_keys: Dict[str, Dict[str, str]]  # principal_id -> {credential_id: cose_pubkey_b64}
    raw: Dict[str, Any]

    @property
    def is_primary(self) -> bool:
        return self.enclave_role == "primary"

    def stages_for(self, action: str) -> Tuple[str, ...]:
        spec = self.actions.get(action)
        if not spec:
            raise PolicyError(f"UNKNOWN_ACTION:{action}")
        return tuple(spec.get("stages", ()))

    def is_two_stage(self, action: str) -> bool:
        return len(self.stages_for(action)) == 2

    def pinned_webauthn_pubkeys(self, principal_id: str) -> Dict[str, str]:
        return dict(self.pinned_webauthn_keys.get(principal_id, {}))


def validate_enclave_policy(doc: Dict[str, Any]) -> EnclavePolicy:
    if not isinstance(doc, dict):
        raise PolicyError("POLICY_MUST_BE_OBJECT")
    extra_top = set(doc.keys()) - _ALLOWED_TOP_KEYS
    if extra_top:
        raise PolicyError(f"UNKNOWN_TOP_KEYS:{sorted(extra_top)}")

    if doc.get("schema") != POLICY_SCHEMA:
        raise PolicyError("INVALID_POLICY_SCHEMA")

    enclave_id = str(doc.get("enclave_id", "")).strip()
    if not ENCLAVE_ID_RE.fullmatch(enclave_id):
        raise PolicyError("INVALID_ENCLAVE_ID")

    enclave_role = str(doc.get("enclave_role", "primary" if enclave_id == "primary" else "enclave")).strip()
    if enclave_role not in {"primary", "enclave"}:
        raise PolicyError("INVALID_ENCLAVE_ROLE")

    display_name = str(doc.get("display_name", "")).strip()
    if not display_name or len(display_name) > 64:
        raise PolicyError("INVALID_DISPLAY_NAME")

    mode = str(doc.get("mode", "")).strip()
    if mode not in {"hosted", "dedicated"}:
        raise PolicyError("INVALID_MODE")

    policy_revision = doc.get("policy_revision", 1)
    if not isinstance(policy_revision, int) or isinstance(policy_revision, bool) or policy_revision < 1:
        raise PolicyError("INVALID_POLICY_REVISION")

    portal = doc.get("portal")
    if not isinstance(portal, dict) or set(portal.keys()) != {"fqdn"}:
        raise PolicyError("INVALID_PORTAL_SECTION")
    portal_fqdn = str(portal.get("fqdn", "")).strip().lower()
    if not FQDN_RE.fullmatch(portal_fqdn):
        raise PolicyError("INVALID_PORTAL_FQDN")

    # Principals
    principals = doc.get("principals")
    if not isinstance(principals, dict) or not set(principals.keys()).issubset({"owner", "secondary"}):
        raise PolicyError("INVALID_PRINCIPALS_SECTION")

    pinned_wa: Dict[str, Dict[str, str]] = {}

    def _extract_ids(items: Any, role: str) -> Tuple[str, ...]:
        if not isinstance(items, list) or not items:
            raise PolicyError(f"MISSING_PRINCIPALS:{role}")
        seen: List[str] = []
        for entry in items:
            if not isinstance(entry, dict):
                raise PolicyError(f"INVALID_PRINCIPAL_ENTRY:{role}")
            pid = str(entry.get("id", "")).strip()
            if not pid or len(pid) > 64:
                raise PolicyError(f"INVALID_PRINCIPAL_ID:{role}")
            if pid in seen:
                raise PolicyError(f"DUPLICATE_PRINCIPAL_ID:{role}:{pid}")
            creds = entry.get("credentials")
            if not isinstance(creds, list) or not creds or not all(isinstance(c, str) and c.strip() for c in creds):
                raise PolicyError(f"MISSING_CREDENTIALS:{role}:{pid}")
            wa_keys = entry.get("webauthn_keys")
            if wa_keys is not None:
                if not isinstance(wa_keys, list):
                    raise PolicyError(f"INVALID_WEBAUTHN_KEYS:{role}:{pid}")
                km = pinned_wa.setdefault(pid, {})
                for wk in wa_keys:
                    if (
                        not isinstance(wk, dict)
                        or not str(wk.get("credential_id", "")).strip()
                        or not str(wk.get("public_key_b64", "")).strip()
                    ):
                        raise PolicyError(f"INVALID_WEBAUTHN_KEY_ENTRY:{role}:{pid}")
                    km[str(wk["credential_id"]).strip()] = str(wk["public_key_b64"]).strip()
            seen.append(pid)
        return tuple(seen)

    owners = _extract_ids(principals.get("owner"), "owner")
    secondaries: Tuple[str, ...] = ()
    if "secondary" in principals and principals["secondary"] is not None:
        secondaries = _extract_ids(principals.get("secondary"), "secondary")

    # Limits
    limits = doc.get("limits")
    if not isinstance(limits, dict) or set(limits.keys()) - _ALLOWED_LIMIT_KEYS:
        raise PolicyError("INVALID_LIMITS_SECTION")
    s1_ttl = int(limits.get("stage1_ttl_s", 900))
    s2_ttl = int(limits.get("stage2_ttl_s", 1800))
    ready_ttl = int(limits.get("ready_ttl_s", 300))
    if not (60 <= s1_ttl <= 3600) or not (60 <= s2_ttl <= 7200) or not (30 <= ready_ttl <= 600):
        raise PolicyError("LIMITS_OUT_OF_BOUNDS")

    # Actions + Compiled Security Floors (cannot be weakened by manifest!)
    actions_raw = doc.get("actions")
    if not isinstance(actions_raw, dict) or not actions_raw:
        raise PolicyError("MISSING_ACTIONS")

    is_primary = enclave_role == "primary"
    normalized_actions: Dict[str, Dict[str, Any]] = {}
    for act_name, spec in actions_raw.items():
        if not isinstance(act_name, str) or not ACTION_NAME_RE.fullmatch(act_name):
            raise PolicyError(f"INVALID_ACTION_NAME:{act_name}")
        if not isinstance(spec, dict):
            raise PolicyError(f"INVALID_ACTION_SPEC:{act_name}")
        extra_ak = set(spec.keys()) - _ALLOWED_ACTION_KEYS
        if extra_ak:
            raise PolicyError(f"UNKNOWN_ACTION_KEYS:{act_name}:{sorted(extra_ak)}")

        act_class = str(spec.get("class", "D")).strip().upper()
        if act_name in IMMEDIATE_CLASS_C_ACTIONS or act_class == "C":
            if act_class != "C" or spec.get("stages"):
                raise PolicyError(f"CLASS_C_CANNOT_REQUIRE_STAGES:{act_name}")
            normalized_actions[act_name] = {"class": "C", "stages": []}
            continue

        if act_class != "D":
            raise PolicyError(f"INVALID_ACTION_CLASS:{act_name}:{act_class}")

        stages = spec.get("stages")
        if not isinstance(stages, list) or len(stages) not in (1, 2):
            raise PolicyError(f"INVALID_STAGES_COUNT:{act_name}")
        if len(stages) == 1 and stages != ["owner"]:
            raise PolicyError(f"INVALID_SINGLE_STAGE:{act_name}")
        if len(stages) == 2 and stages != ["owner", "secondary"]:
            raise PolicyError(f"INVALID_TWO_STAGE:{act_name}")

        two_stage_enforced = (
            act_name in PUBLIC_EDGE_OPEN_ACTIONS or bool(spec.get("require_two_stage_enclave", False))
        )

        # COMPILED FLOOR: Non-primary public-edge open/renew (or require_two_stage_enclave)
        # MUST require ["owner", "secondary"] with distinct principals.
        if two_stage_enforced and not is_primary:
            if stages != ["owner", "secondary"]:
                raise PolicyError(f"FLOOR_VIOLATION_TWO_STAGE_REQUIRED:{enclave_id}:{act_name}")
            if not secondaries:
                raise PolicyError(f"FLOOR_VIOLATION_SECONDARY_REQUIRED:{enclave_id}:{act_name}")
            if set(owners) & set(secondaries):
                raise PolicyError(f"FLOOR_VIOLATION_OWNER_SECONDARY_OVERLAP:{enclave_id}")

        if len(stages) == 2:
            if not secondaries:
                raise PolicyError(f"MISSING_SECONDARY_PRINCIPALS:{enclave_id}:{act_name}")
            if set(owners) & set(secondaries):
                raise PolicyError(f"FLOOR_VIOLATION_OWNER_SECONDARY_OVERLAP:{enclave_id}")

        if act_name in PUBLIC_EDGE_OPEN_ACTIONS:
            idle_s = int(spec.get("idle_timeout_s", DEFAULT_IDLE_TIMEOUT_S))
            lease_s = int(spec.get("max_lease_s", DEFAULT_LEASE_S))
            if not (MIN_IDLE_TIMEOUT_S <= idle_s <= MAX_IDLE_TIMEOUT_S):
                raise PolicyError(f"IDLE_TIMEOUT_OUT_OF_BOUNDS:{act_name}:{idle_s}")
            if not (MIN_LEASE_S <= lease_s <= MAX_LEASE_S):
                raise PolicyError(f"MAX_LEASE_OUT_OF_BOUNDS:{act_name}:{lease_s}")
            if idle_s > lease_s:
                raise PolicyError(f"IDLE_EXCEEDS_MAX_LEASE:{act_name}")
            exec_mode = str(spec.get("execute", "on_final_approval"))
            if exec_mode not in {"on_final_approval", "explicit_claim"}:
                raise PolicyError(f"INVALID_EXECUTE_MODE:{act_name}:{exec_mode}")
            normalized_actions[act_name] = {
                "class": "D",
                "stages": list(stages),
                "executor": str(spec.get("executor", "edge-controller")),
                "execute": exec_mode,
                "idle_timeout_s": idle_s,
                "max_lease_s": lease_s,
            }
        else:
            exec_mode = str(spec.get("execute", "explicit_claim"))
            if exec_mode != "explicit_claim":
                raise PolicyError(f"FLOOR_VIOLATION_AUTO_EXECUTE_FORBIDDEN:{act_name}")
            normalized_actions[act_name] = {
                "class": "D",
                "stages": list(stages),
                "executor": str(spec.get("executor", "enclave-local")),
                "execute": "explicit_claim",
            }
            if spec.get("require_two_stage_enclave"):
                normalized_actions[act_name]["require_two_stage_enclave"] = True

    # Peer Keys (multi-kid map — zero shared private signing keys across peers!)
    keys = doc.get("keys")
    if not isinstance(keys, dict):
        raise PolicyError("MISSING_KEYS_SECTION")
    r_keys = keys.get("peer_receipt_pubkeys")
    e_keys = keys.get("peer_event_pubkeys")
    if not isinstance(r_keys, dict) or not r_keys or not isinstance(e_keys, dict) or not e_keys:
        raise PolicyError("MISSING_PEER_PUBKEYS")
    norm_r: Dict[str, str] = {}
    norm_e: Dict[str, str] = {}
    for kid, pem in r_keys.items():
        if not KEY_ID_RE.fullmatch(str(kid)) or not isinstance(pem, str) or "BEGIN PUBLIC KEY" not in pem:
            raise PolicyError(f"INVALID_RECEIPT_PUBKEY:{kid}")
        norm_r[str(kid)] = pem.strip()
    for kid, pem in e_keys.items():
        if not KEY_ID_RE.fullmatch(str(kid)) or not isinstance(pem, str) or "BEGIN PUBLIC KEY" not in pem:
            raise PolicyError(f"INVALID_EVENT_PUBKEY:{kid}")
        norm_e[str(kid)] = pem.strip()

    if set(norm_r.keys()) != set(norm_e.keys()):
        raise PolicyError("RECEIPT_EVENT_KID_MISMATCH")

    # Enforce distinct public keys per peer (prevents accidental shared private key!)
    if len(set(norm_r.values())) != len(norm_r):
        raise PolicyError("SHARED_RECEIPT_KEY_DETECTED")
    if len(set(norm_e.values())) != len(norm_e):
        raise PolicyError("SHARED_EVENT_KEY_DETECTED")

    return EnclavePolicy(
        enclave_id=enclave_id,
        enclave_role=enclave_role,
        display_name=display_name,
        mode=mode,
        portal_fqdn=portal_fqdn,
        policy_revision=policy_revision,
        policy_digest=compute_policy_digest(doc),
        owner_principals=owners,
        secondary_principals=secondaries,
        stage1_ttl_s=s1_ttl,
        stage2_ttl_s=s2_ttl,
        ready_ttl_s=ready_ttl,
        actions=normalized_actions,
        peer_receipt_pubkeys=norm_r,
        peer_event_pubkeys=norm_e,
        pinned_webauthn_keys=pinned_wa,
        raw=doc,
    )
