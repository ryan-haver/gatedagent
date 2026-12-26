"""Immutable compiled hard bounds, safe defaults, cross-field invariants, and per-approval overrides."""

from __future__ import annotations

from typing import Any, Dict, Mapping, Optional, Tuple

from .canonical import require_strict_int

# Compiled immutable rails: (hard_floor, hard_ceiling)
# Neither the UI, broker-approval, nor broker-ledger may accept settings outside these rails.
HARD_BOUNDS: Dict[str, Tuple[int, int]] = {
    "approval_request_ttl_s": (120, 1800),           # 2m .. 30m
    "amendment_request_ttl_s": (120, 1800),          # 2m .. 30m
    "session_default_ttl_s": (300, 7200),            # 5m .. 120m (also <= session_ceiling_max_s)
    "session_ceiling_max_s": (300, 7200),            # 5m .. 120m (worker-enforced!)
    "idle_timeout_s": (120, 1200),                   # 2m .. 20m (also <= session_default_ttl_s)
    "idle_timeout_max_s": (120, 1800),               # 2m .. 30m
    "idle_renewals_per_gap": (0, 4),                 # 0 = strict progress-only, max 4
    "cancel_required_window_s": (60, 900),           # 1m .. 15m
    "max_steps_per_bundle": (1, 12),                 # worker-enforced <= 12
    "max_total_steps_per_session": (1, 20),          # worker-enforced <= 20
    "max_amendments_per_session": (0, 4),            # worker-enforced <= 4
    "max_pending_requests_realm": (1, 5),            # initial + delta pending
    "max_active_sessions_principal": (1, 2),
    "max_active_sessions_global": (1, 4),
    "proposals_per_principal_per_hour": (1, 15),
    "class_d_sessions_per_hour": (1, 10),
    "class_d_step_budget_per_hour": (1, 40),         # reserved at approval!
    "denials_before_cooldown": (1, 5),
    "denial_cooldown_s": (600, 86400),               # 10m .. 24h
    "rogue_attempts_before_void": (1, 3),
    "per_target_cooldown_s": (120, 3600),            # 2m .. 60m
    "portal_cookie_ttl_s": (300, 1800),              # 5m .. 30m
}

HARD_BOUNDS_VERSION = "hitl-bounds-v2.0"

DEFAULT_SETTINGS: Dict[str, int] = {
    "approval_request_ttl_s": 600,                   # 10 min
    "amendment_request_ttl_s": 600,                  # 10 min
    "session_default_ttl_s": 1200,                   # 20 min
    "session_ceiling_max_s": 3600,                   # 60 min
    "idle_timeout_s": 300,                           # 5 min
    "idle_timeout_max_s": 1200,                      # 20 min
    "idle_renewals_per_gap": 2,
    "cancel_required_window_s": 300,                 # 5 min
    "max_steps_per_bundle": 8,
    "max_total_steps_per_session": 12,
    "max_amendments_per_session": 2,
    "max_pending_requests_realm": 3,
    "max_active_sessions_principal": 1,
    "max_active_sessions_global": 2,
    "proposals_per_principal_per_hour": 8,
    "class_d_sessions_per_hour": 5,
    "class_d_step_budget_per_hour": 20,
    "denials_before_cooldown": 3,
    "denial_cooldown_s": 1800,                       # 30 min
    "rogue_attempts_before_void": 2,
    "per_target_cooldown_s": 600,                    # 10 min
    "portal_cookie_ttl_s": 900,                      # 15 min
}

# Compiled absolute ceilings checked independently by every worker
HARD_MAX_SESSION_LIFETIME_S = HARD_BOUNDS["session_ceiling_max_s"][1]  # 7200s (120m)
HARD_MIN_SESSION_TTL_S = HARD_BOUNDS["session_ceiling_max_s"][0]       # 300s (5m)
HARD_MIN_IDLE_TIMEOUT_S = HARD_BOUNDS["idle_timeout_s"][0]             # 120s (2m)
HARD_MAX_STEPS_PER_BUNDLE = HARD_BOUNDS["max_steps_per_bundle"][1]     # 12
HARD_MAX_TOTAL_STEPS = HARD_BOUNDS["max_total_steps_per_session"][1]   # 20
HARD_MAX_AMENDMENTS = HARD_BOUNDS["max_amendments_per_session"][1]     # 4


def validate_settings_document(raw_values: Mapping[str, Any]) -> Tuple[bool, str, Dict[str, int]]:
    """Validate a complete settings document against HARD_BOUNDS and cross-field invariants.

    Strict rejection — NEVER silently clamps out-of-range values.
    """
    if not isinstance(raw_values, Mapping):
        return False, "SETTINGS_NOT_MAPPING", {}

    unknown = sorted(set(raw_values.keys()) - set(HARD_BOUNDS.keys()))
    if unknown:
        return False, f"UNKNOWN_SETTINGS_KEYS:{','.join(unknown)}", {}

    missing = sorted(set(HARD_BOUNDS.keys()) - set(raw_values.keys()))
    if missing:
        return False, f"MISSING_SETTINGS_KEYS:{','.join(missing)}", {}

    norm: Dict[str, int] = {}
    for key, (floor_v, ceil_v) in HARD_BOUNDS.items():
        try:
            v = require_strict_int(raw_values[key], key)
        except ValueError as exc:
            return False, str(exc), {}
        if v < floor_v or v > ceil_v:
            return False, f"SETTING_OUT_OF_BOUNDS:{key}:{v}:[{floor_v}..{ceil_v}]", {}
        norm[key] = v

    # Cross-field safety invariants
    if norm["class_d_step_budget_per_hour"] < norm["max_total_steps_per_session"]:
        return False, "INVARIANT_FAILED:class_d_step_budget_per_hour<max_total_steps_per_session", {}
    if norm["max_steps_per_bundle"] > norm["max_total_steps_per_session"]:
        return False, "INVARIANT_FAILED:max_steps_per_bundle>max_total_steps_per_session", {}
    if norm["idle_timeout_s"] > norm["idle_timeout_max_s"]:
        return False, "INVARIANT_FAILED:idle_timeout_s>idle_timeout_max_s", {}
    if norm["idle_timeout_s"] > norm["session_default_ttl_s"]:
        return False, "INVARIANT_FAILED:idle_timeout_s>session_default_ttl_s", {}
    if norm["session_default_ttl_s"] > norm["session_ceiling_max_s"]:
        return False, "INVARIANT_FAILED:session_default_ttl_s>session_ceiling_max_s", {}
    if norm["amendment_request_ttl_s"] > norm["session_ceiling_max_s"]:
        return False, "INVARIANT_FAILED:amendment_request_ttl_s>session_ceiling_max_s", {}
    if norm["max_active_sessions_principal"] > norm["max_active_sessions_global"]:
        return False, "INVARIANT_FAILED:max_active_sessions_principal>max_active_sessions_global", {}

    return True, "OK", norm


def classify_settings_diff(
    old_settings: Mapping[str, int],
    new_settings: Mapping[str, int],
) -> Dict[str, Any]:
    """Classify each changed setting as 'tightened' or 'loosened' (higher ceiling = loosened)."""
    # For all keys except cooldowns, higher value = looser; for cooldowns, lower value = looser.
    higher_is_tighter = {"denial_cooldown_s", "per_target_cooldown_s"}
    tightened: Dict[str, Any] = {}
    loosened: Dict[str, Any] = {}
    for k in sorted(HARD_BOUNDS.keys()):
        o = int(old_settings[k])
        n = int(new_settings[k])
        if o == n:
            continue
        if k in higher_is_tighter:
            if n > o:
                tightened[k] = [o, n]
            else:
                loosened[k] = [o, n]
        else:
            if n < o:
                tightened[k] = [o, n]
            else:
                loosened[k] = [o, n]
    return {
        "tightened": tightened,
        "loosened": loosened,
        "has_loosening": bool(loosened),
        "has_tightening": bool(tightened),
    }


def compute_prefilled_terms(
    *,
    requested_session_ttl_s: Optional[int],
    active_settings: Mapping[str, int],
) -> Dict[str, int]:
    """Compute default prefill values shown on the approval screen before operator edits."""
    ceiling = int(active_settings["session_ceiling_max_s"])
    default_ttl = int(active_settings["session_default_ttl_s"])
    req = default_ttl if requested_session_ttl_s is None else int(requested_session_ttl_s)
    prefill_ttl = max(HARD_MIN_SESSION_TTL_S, min(req, ceiling))
    prefill_idle = min(int(active_settings["idle_timeout_s"]), prefill_ttl)
    return {
        "granted_session_ttl_s": prefill_ttl,
        "granted_idle_timeout_s": max(HARD_MIN_IDLE_TIMEOUT_S, prefill_idle),
        "granted_max_amendments": int(active_settings["max_amendments_per_session"]),
        "granted_idle_renewals_per_gap": int(active_settings["idle_renewals_per_gap"]),
    }


def validate_operator_overrides(
    raw_terms: Mapping[str, Any],
    *,
    active_settings: Mapping[str, int],
    requested_session_ttl_s: Optional[int],
    is_delta: bool = False,
    prior_terms: Optional[Mapping[str, Any]] = None,
    first_issued_at: Optional[int] = None,
    now: Optional[int] = None,
) -> Tuple[bool, str, Dict[str, Any]]:
    """Validate operator-chosen per-approval overrides (User Addendum #1).

    CRITICAL WYSIWYS INVARIANT: Rejects any out-of-bounds value with an explicit error code;
    NEVER silently clamps what the operator saw on screen.
    """
    if not isinstance(raw_terms, Mapping):
        return False, "TERMS_NOT_MAPPING", {}

    required = {
        "granted_session_ttl_s",
        "granted_idle_timeout_s",
        "granted_max_amendments",
        "granted_idle_renewals_per_gap",
    }
    extra = sorted(set(raw_terms.keys()) - required)
    if extra:
        return False, f"UNEXPECTED_TERM_KEYS:{','.join(extra)}", {}
    missing = sorted(required - set(raw_terms.keys()))
    if missing:
        return False, f"MISSING_TERM_KEYS:{','.join(missing)}", {}

    try:
        ttl_s = require_strict_int(raw_terms["granted_session_ttl_s"], "granted_session_ttl_s")
        idle_s = require_strict_int(raw_terms["granted_idle_timeout_s"], "granted_idle_timeout_s")
        max_am = require_strict_int(raw_terms["granted_max_amendments"], "granted_max_amendments")
        renewals = require_strict_int(raw_terms["granted_idle_renewals_per_gap"], "granted_idle_renewals_per_gap")
    except ValueError as exc:
        return False, str(exc), {}

    ceiling = min(int(active_settings["session_ceiling_max_s"]), HARD_MAX_SESSION_LIFETIME_S)
    idle_max = min(int(active_settings["idle_timeout_max_s"]), HARD_BOUNDS["idle_timeout_max_s"][1])
    am_max = min(int(active_settings["max_amendments_per_session"]), HARD_MAX_AMENDMENTS)
    ren_max = min(int(active_settings["idle_renewals_per_gap"]), HARD_BOUNDS["idle_renewals_per_gap"][1])

    min_ttl = 120 if is_delta else HARD_MIN_SESSION_TTL_S
    if ttl_s < min_ttl or ttl_s > ceiling:
        return False, f"OVERRIDE_OUT_OF_BOUNDS:granted_session_ttl_s:{ttl_s}:[{min_ttl}..{ceiling}]", {}
    if idle_s < HARD_MIN_IDLE_TIMEOUT_S or idle_s > min(idle_max, ttl_s):
        return False, f"OVERRIDE_OUT_OF_BOUNDS:granted_idle_timeout_s:{idle_s}:[{HARD_MIN_IDLE_TIMEOUT_S}..{min(idle_max, ttl_s)}]", {}
    if max_am < 0 or max_am > am_max:
        return False, f"OVERRIDE_OUT_OF_BOUNDS:granted_max_amendments:{max_am}:[0..{am_max}]", {}
    if renewals < 0 or renewals > ren_max:
        return False, f"OVERRIDE_OUT_OF_BOUNDS:granted_idle_renewals_per_gap:{renewals}:[0..{ren_max}]", {}

    if is_delta:
        if not prior_terms or first_issued_at is None or now is None:
            return False, "DELTA_MISSING_PRIOR_CONTEXT", {}
        prior_am = int(prior_terms["granted_max_amendments"])
        if max_am > prior_am:
            return False, f"DELTA_CANNOT_INCREASE_MAX_AMENDMENTS:{max_am}>{prior_am}", {}
        prior_ren = int(prior_terms["granted_idle_renewals_per_gap"])
        if renewals > prior_ren:
            return False, f"DELTA_CANNOT_INCREASE_IDLE_RENEWALS:{renewals}>{prior_ren}", {}
        if (now + ttl_s) - int(first_issued_at) > HARD_MAX_SESSION_LIFETIME_S:
            return False, "DELTA_EXCEEDS_HARD_ABSOLUTE_LIFETIME_120M", {}

    prefill = compute_prefilled_terms(
        requested_session_ttl_s=requested_session_ttl_s,
        active_settings=active_settings,
    )
    adjusted = []
    if ttl_s != prefill["granted_session_ttl_s"]:
        adjusted.append("granted_session_ttl_s")
    if idle_s != prefill["granted_idle_timeout_s"]:
        adjusted.append("granted_idle_timeout_s")
    if max_am != prefill["granted_max_amendments"]:
        adjusted.append("granted_max_amendments")
    if renewals != prefill["granted_idle_renewals_per_gap"]:
        adjusted.append("granted_idle_renewals_per_gap")

    canonical_terms: Dict[str, Any] = {
        "requested_session_ttl_s": requested_session_ttl_s,
        "granted_session_ttl_s": ttl_s,
        "granted_idle_timeout_s": idle_s,
        "granted_max_amendments": max_am,
        "granted_idle_renewals_per_gap": renewals,
        "operator_adjusted": adjusted,
    }
    return True, "OK", canonical_terms
