"""Declarative three-ring target protection tiers and approver tier hierarchy (A1 < H1 < H2).

Protection rings are loaded from a root-owned JSON policy file (or explicit ``TierPolicy``
instance) rather than hardcoding private infrastructure IDs in source code.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, FrozenSet, Mapping, Optional, Tuple


class TargetRing(str, Enum):
    NEVER = "NEVER"             # Tier-0 infra, self-targets, external enclaves
    PROD_DATA = "PROD_DATA"     # Production stateful workloads (no destroy; rollback same-session only)
    MANAGED = "MANAGED"         # Ephemeral agent-managed pool
    UNCLASSIFIED = "UNCLASSIFIED"


APPROVER_TIER_ORDER: Dict[str, int] = {
    "A1": 10,  # Trained AI Gatekeeper Agent (Class C bounded envelopes only)
    "H1": 20,  # Human WebAuthn UV Passkey (platform or synced)
    "H2": 30,  # Human WebAuthn UV Hardware Security Key (step-up for critical verbs)
}

# Compiled minimum approver tier & class per tool (never loosenable in UI)
TOOL_MIN_TIER: Dict[str, Tuple[str, str]] = {
    "dns_upsert_lab": ("C", "A1"),
    "dns_upsert": ("D", "H1"),
    "dns_delete": ("D", "H1"),
    "caddy_validate_and_route": ("D", "H1"),
    "caddy_remove": ("D", "H1"),
    "updates_apply": ("D", "H1"),
    "reboot_single": ("D", "H1"),
    "snapshot_create": ("D", "H1"),
    "snapshot_delete": ("D", "H1"),
    "snapshot_rollback": ("D", "H1"),
    "resize_disk": ("D", "H1"),
    "guest_start": ("D", "H1"),
    "guest_stop": ("D", "H1"),
    "provision_lxc": ("D", "H1"),
    "lxc_destroy": ("D", "H1"),
    "container_restart": ("D", "H1"),
    "unifi_action": ("D", "H1"),
    "qualify_network": ("D", "H1"),
}

_AUTO_SNAP_RE = re.compile(r"^(?:agent|hitl|hermes)-auto-[a-z0-9][a-z0-9_-]{1,36}$")


@dataclass(frozen=True)
class TierPolicy:
    """Declarative three-ring infrastructure classification policy."""

    tier0_vmids: FrozenSet[int] = field(default_factory=lambda: frozenset({100, 101, 102, 999}))
    prod_data_vmids: FrozenSet[int] = field(default_factory=lambda: frozenset({112, 113}))
    managed_vmid_min: int = 150
    managed_vmid_max: int = 197
    managed_ip_cidr: str = "198.51.100.0/24"
    managed_octet_min: int = 150
    managed_octet_max: int = 199
    managed_pool_name: str = "enclave-managed"
    provisioned_tag: str = "hitl-provisioned"

    @property
    def managed_network(self) -> ipaddress.IPv4Network:
        return ipaddress.ip_network(self.managed_ip_cidr, strict=False)

    @classmethod
    def from_dict(cls, doc: Mapping[str, Any]) -> "TierPolicy":
        return cls(
            tier0_vmids=frozenset(int(x) for x in doc.get("tier0_vmids", (100, 101, 102, 999))),
            prod_data_vmids=frozenset(int(x) for x in doc.get("prod_data_vmids", (112, 113))),
            managed_vmid_min=int(doc.get("managed_vmid_min", 150)),
            managed_vmid_max=int(doc.get("managed_vmid_max", 197)),
            managed_ip_cidr=str(doc.get("managed_ip_cidr", "198.51.100.0/24")),
            managed_octet_min=int(doc.get("managed_octet_min", 150)),
            managed_octet_max=int(doc.get("managed_octet_max", 199)),
            managed_pool_name=str(doc.get("managed_pool_name", "enclave-managed")),
            provisioned_tag=str(doc.get("provisioned_tag", "hitl-provisioned")),
        )

    @classmethod
    def from_file(cls, path: str | Path) -> "TierPolicy":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


DEFAULT_TIER_POLICY = TierPolicy()


def load_active_tier_policy(policy: Optional[TierPolicy] = None) -> TierPolicy:
    if policy is not None:
        return policy
    env_path = os.environ.get("GATEDAGENT_TIER_POLICY", "").strip()
    if env_path and Path(env_path).is_file():
        return TierPolicy.from_file(env_path)
    return DEFAULT_TIER_POLICY


TIER0_VMIDS = DEFAULT_TIER_POLICY.tier0_vmids
PROD_DATA_VMIDS = DEFAULT_TIER_POLICY.prod_data_vmids
MANAGED_VMID_MIN = DEFAULT_TIER_POLICY.managed_vmid_min
MANAGED_VMID_MAX = DEFAULT_TIER_POLICY.managed_vmid_max
MANAGED_IP_NET = DEFAULT_TIER_POLICY.managed_network
MANAGED_OCTET_MIN = DEFAULT_TIER_POLICY.managed_octet_min
MANAGED_OCTET_MAX = DEFAULT_TIER_POLICY.managed_octet_max
MANAGED_POOL_NAME = DEFAULT_TIER_POLICY.managed_pool_name
PROVISIONED_TAG = DEFAULT_TIER_POLICY.provisioned_tag


def tier_satisfies(actual_tier: str, required_tier: str) -> bool:
    return APPROVER_TIER_ORDER.get(actual_tier, -1) >= APPROVER_TIER_ORDER.get(required_tier, 999)


def classify_target_vmid(
    vmid: int,
    live_pool: Optional[str] = None,
    *,
    policy: Optional[TierPolicy] = None,
) -> TargetRing:
    pol = load_active_tier_policy(policy)
    if vmid in pol.tier0_vmids or vmid < 100 or vmid >= 900:
        return TargetRing.NEVER
    if vmid in pol.prod_data_vmids:
        return TargetRing.PROD_DATA
    if pol.managed_vmid_min <= vmid <= pol.managed_vmid_max:
        if live_pool is None or live_pool == pol.managed_pool_name:
            return TargetRing.MANAGED
        return TargetRing.UNCLASSIFIED
    return TargetRing.UNCLASSIFIED


def _ip_in_managed_pool(ip_str: str, *, policy: Optional[TierPolicy] = None) -> bool:
    pol = load_active_tier_policy(policy)
    try:
        ip = ipaddress.ip_address((ip_str or "").strip())
    except ValueError:
        return False
    if ip.version != 4 or ip not in pol.managed_network:
        return False
    octet = int(str(ip).split(".")[-1])
    return pol.managed_octet_min <= octet <= pol.managed_octet_max


def validate_pve_destructive_policy(
    *,
    action: str,
    vmid: int,
    live_facts: Optional[Mapping[str, Any]] = None,
    snapname: str = "",
    same_session_snapshots: Optional[FrozenSet[str]] = None,
    is_standalone_single_step: bool = False,
    policy: Optional[TierPolicy] = None,
) -> Tuple[bool, str]:
    """Enforce declarative 3-ring infrastructure protection in BOTH gateway and workers."""
    pol = load_active_tier_policy(policy)
    facts = live_facts or {}
    live_pool = facts.get("pool")
    ring = classify_target_vmid(vmid, live_pool=live_pool, policy=pol)

    if ring == TargetRing.NEVER:
        return False, "TIER0_OR_SELF_TARGET_HARD_DENIED"

    if action in {"reboot_single", "snapshot_create", "resize_disk", "guest_start", "guest_stop", "updates_apply"}:
        if ring in {TargetRing.PROD_DATA, TargetRing.MANAGED}:
            return True, "OK"
        return False, "UNCLASSIFIED_TARGET_DENIED"

    if action == "snapshot_delete":
        if ring not in {TargetRing.PROD_DATA, TargetRing.MANAGED}:
            return False, "UNCLASSIFIED_TARGET_DENIED"
        if not _AUTO_SNAP_RE.fullmatch(snapname or ""):
            return False, "SNAPSHOT_MUST_BE_AUTO_PREFIXED"
        return True, "OK"

    if action == "snapshot_rollback":
        if not _AUTO_SNAP_RE.fullmatch(snapname or ""):
            return False, "SNAPSHOT_MUST_BE_AUTO_PREFIXED"
        if ring == TargetRing.PROD_DATA:
            if not same_session_snapshots or snapname not in same_session_snapshots:
                return False, "PROD_DATA_ROLLBACK_REQUIRES_SAME_SESSION_SNAPSHOT"
            return True, "OK"
        if ring == TargetRing.MANAGED:
            return True, "OK"
        return False, "UNCLASSIFIED_TARGET_ROLLBACK_DENIED"

    if action == "lxc_destroy":
        # 5-gate conjunction: PROD_DATA is 100% NEVER!
        if ring != TargetRing.MANAGED:
            return False, "LXC_DESTROY_FORBIDDEN_OUTSIDE_MANAGED_POOL"
        if not is_standalone_single_step:
            return False, "LXC_DESTROY_MUST_BE_STANDALONE_SINGLE_STEP"
        if facts.get("guest_type") != "lxc":
            return False, "LXC_DESTROY_REQUIRES_LXC_TYPE"
        if facts.get("pool") != pol.managed_pool_name:
            return False, "LXC_DESTROY_REQUIRES_LIVE_MANAGED_POOL"
        if not _ip_in_managed_pool(str(facts.get("ip", "")), policy=pol):
            return False, "LXC_DESTROY_REQUIRES_MANAGED_IP"
        tags = {t.strip().lower() for t in str(facts.get("tags", "")).replace(",", ";").split(";") if t.strip()}
        if pol.provisioned_tag not in tags and not facts.get("broker_provisioned_marker"):
            return False, "LXC_DESTROY_REQUIRES_HITL_PROVISIONED_MARKER"
        if facts.get("protected"):
            return False, "LXC_DESTROY_PROTECTION_FLAG_SET"
        if facts.get("status") != "stopped":
            return False, "LXC_DESTROY_REQUIRES_STOPPED_GUEST"
        if not facts.get("independent_backup_verified_24h"):
            return False, "LXC_DESTROY_REQUIRES_INDEPENDENT_BACKUP_24H"
        return True, "OK"

    return False, f"UNKNOWN_PVE_ACTION:{action}"
