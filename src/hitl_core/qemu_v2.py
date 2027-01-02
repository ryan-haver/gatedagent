"""Opt-in, evidence-only checks for disposable QEMU v2. No target authority."""

import re
from types import MappingProxyType
from typing import Mapping

from .canonical import canonical_bytes, sha256_hex
from .crypto import compute_step_digest
from .review import check_resolution
from .tiers import TOOL_MIN_TIER, tier_satisfies

VERBS = (
    "clone_full", "create_seed", "stage_seed", "attach_seed", "start",
    "stop", "detach_seed", "remove_seed", "destroy",
)
_HUMAN = ("H1", "H2")
_PUBLIC_FIELDS = {"domain", "tool", "target_key", "action_class", "min_tier", "display", "params"}


def qemu_v2_minimums(namespace: str, *, min_tier: str = "H1") -> Mapping[str, tuple[str, str]]:
    """Bind a trusted domain locally. Destroy always requires a signed H2 step."""
    if (not isinstance(namespace, str) or not 1 <= len(namespace) <= 48
            or not re.fullmatch(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)*", namespace)
            or min_tier not in _HUMAN):
        raise ValueError("invalid QEMU v2 namespace or human minimum")
    result = {}
    for verb in VERBS:
        tool = f"{namespace}_qemu_v2_{verb}"
        floor = "H2" if verb == "destroy" else min_tier
        if tool in TOOL_MIN_TIER:
            action, existing = TOOL_MIN_TIER[tool]
            if action != "D" or existing not in _HUMAN:
                raise ValueError("conflicting compiled policy")
            if tier_satisfies(existing, floor):
                floor = existing
        result[tool] = ("D", floor)
    return MappingProxyType(result)


def _matches_effect(expected, resolution, trust, namespace, verb, min_tier):
    # Expected is a separately reconstructed operator view, never a slice of the step.
    minimums = qemu_v2_minimums(namespace, min_tier=min_tier)
    if (verb not in VERBS or set(expected) != _PUBLIC_FIELDS
            or expected["domain"] != namespace or expected["action_class"] != "D"
            or not isinstance(expected["params"], dict)):
        return False
    tool = expected["tool"]
    if tool != f"{namespace}_qemu_v2_{verb}" or tool not in minimums:
        return False
    tier = expected["min_tier"]
    if tier not in _HUMAN or not tier_satisfies(tier, minimums[tool][1]):
        return False
    for field in ("display", "target_key"):
        if not isinstance(expected[field], str) or not expected[field].strip():
            return False
    payload = resolution["payload"]
    timestamp = payload["resolved_at"]
    if type(timestamp) is not int or timestamp <= 0:
        return False
    facts = dict(action_class="D", min_tier=tier, display=expected["display"], downstream_tool=tool)
    signed = dict(v=1, domain=namespace, tool=tool, target_key=expected["target_key"],
                  params_sha256=sha256_hex(canonical_bytes(expected["params"])),
                  facts=facts, resolved_at=timestamp)
    return (canonical_bytes(payload) == canonical_bytes(signed)
            and check_resolution(dict(expected, resolution=resolution), trust))


def _original(epoch, count, terms):
    return (type(epoch) is int and epoch == 1 and type(count) is int and count == 1
            and all(type(terms[k]) is int and terms[k] == 0
                    for k in ("granted_max_amendments", "granted_idle_renewals_per_gap")))


def check_qemu_v2_review(claims, trust, *, namespace, verb, expected, min_tier="H1") -> bool:
    """Check complete original claims for one signed effect. Does not verify a grant."""
    try:
        steps = claims["steps"]
        prefix = claims.get("frozen_prefix_len", 0)
        if (not isinstance(steps, list) or not _original(claims["epoch"], len(steps), claims["terms"])
                or type(prefix) is not int or prefix != 0 or claims["prev_grant_digest"] is not None):
            return False
        resolution = steps[0]["resolution"]
        if not _matches_effect(expected, resolution, trust, namespace, verb, min_tier):
            return False
        digest = sha256_hex(canonical_bytes(resolution))
        step_digest = compute_step_digest(
            domain=namespace, tool=expected["tool"], normalized_params=expected["params"],
            resolution_digest=digest, min_tier=expected["min_tier"],
        )
        rebuilt = dict(expected, step=1, resolution=resolution, resolution_digest=digest,
                       step_digest=step_digest)
        return canonical_bytes(steps[0]) == canonical_bytes(rebuilt)
    except (KeyError, TypeError, ValueError, IndexError, RecursionError):
        return False


def check_qemu_v2_worker(tool, params, val_resolution, trust, *, namespace, verb, expected,
                         min_tier="H1") -> bool:
    """Additional consistency check only inside WorkerVerifier's validate_fn callback."""
    try:
        meta = val_resolution["_verified_grant_meta"]
        if (not _original(meta["epoch"], val_resolution["_verified_step_count"], meta["terms"])
                or meta["approver_tier"] not in _HUMAN
                or not tier_satisfies(meta["approver_tier"], expected["min_tier"])
                or tool != expected["tool"]
                or canonical_bytes(params) != canonical_bytes(expected["params"])):
            return False
        return _matches_effect(expected, val_resolution, trust, namespace, verb, min_tier)
    except (KeyError, TypeError, ValueError, IndexError, RecursionError):
        return False
