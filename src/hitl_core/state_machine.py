"""Canonical Change-Session state machine, closed next_action enum, and inert denial reason scrubbing."""

from __future__ import annotations

import re
from enum import Enum
from typing import FrozenSet, Tuple


class SessionState(str, Enum):
    # Non-terminal
    PENDING_APPROVAL = "PENDING_APPROVAL"
    ACTIVE = "ACTIVE"
    STEP_RUNNING = "STEP_RUNNING"
    AMENDMENT_PENDING = "AMENDMENT_PENDING"
    HALTED = "HALTED"
    CANCEL_REQUIRED = "CANCEL_REQUIRED"
    # Terminal
    COMPLETED = "COMPLETED"
    DENIED = "DENIED"
    EXPIRED = "EXPIRED"
    CANCELLED = "CANCELLED"
    VOIDED = "VOIDED"
    REVOKED = "REVOKED"


NON_TERMINAL_STATES: FrozenSet[SessionState] = frozenset({
    SessionState.PENDING_APPROVAL,
    SessionState.ACTIVE,
    SessionState.STEP_RUNNING,
    SessionState.AMENDMENT_PENDING,
    SessionState.HALTED,
    SessionState.CANCEL_REQUIRED,
})

TERMINAL_STATES: FrozenSet[SessionState] = frozenset({
    SessionState.COMPLETED,
    SessionState.DENIED,
    SessionState.EXPIRED,
    SessionState.CANCELLED,
    SessionState.VOIDED,
    SessionState.REVOKED,
})


class NextAction(str, Enum):
    AWAIT_DECISION = "await_decision"
    RUN_STEP = "run_step"
    VERIFY_THEN_RUN_STEP = "verify_then_run_step"
    AMEND_OR_CANCEL = "amend_or_cancel"
    RECONCILE_STEP = "reconcile_step"
    CANCEL_SESSION = "cancel_session"
    SESSION_STATUS = "session_status"
    PROPOSE_CHANGE = "propose_change"
    NONE = "none"


class DenialReasonCode(str, Enum):
    WRONG_TARGET = "wrong_target"
    WRONG_ORDER = "wrong_order"
    TOO_BROAD = "too_broad"
    USE_LAB_FIRST = "use_lab_first"
    NOT_NOW = "not_now"
    UNSAFE = "unsafe"
    OTHER = "other"


ALLOWED_TRANSITIONS = {
    SessionState.PENDING_APPROVAL: {
        SessionState.ACTIVE,
        SessionState.DENIED,
        SessionState.EXPIRED,
        SessionState.CANCELLED,
        SessionState.REVOKED,
    },
    SessionState.ACTIVE: {
        SessionState.STEP_RUNNING,
        SessionState.AMENDMENT_PENDING,
        SessionState.CANCELLED,
        SessionState.EXPIRED,
        SessionState.REVOKED,
        SessionState.VOIDED,
        SessionState.COMPLETED,
    },
    SessionState.STEP_RUNNING: {
        SessionState.ACTIVE,
        SessionState.COMPLETED,
        SessionState.HALTED,
        SessionState.EXPIRED,
        SessionState.REVOKED,
        SessionState.VOIDED,
    },
    SessionState.HALTED: {
        SessionState.AMENDMENT_PENDING,
        SessionState.CANCELLED,
        SessionState.EXPIRED,
        SessionState.REVOKED,
        SessionState.VOIDED,
    },
    SessionState.AMENDMENT_PENDING: {
        SessionState.ACTIVE,
        SessionState.COMPLETED,
        SessionState.CANCEL_REQUIRED,
        SessionState.EXPIRED,
        SessionState.REVOKED,
        SessionState.VOIDED,
    },
    SessionState.CANCEL_REQUIRED: {
        SessionState.CANCELLED,
        SessionState.VOIDED,
        SessionState.REVOKED,
        SessionState.EXPIRED,
    },
}


def can_transition(src: SessionState | str, dst: SessionState | str) -> bool:
    s = SessionState(src)
    d = SessionState(dst)
    return d in ALLOWED_TRANSITIONS.get(s, set())


# Strip ASCII controls + Unicode bidi overrides (Trojan Source / prompt-injection hardening)
_UNSAFE_CTRL_BIDI_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\u200e\u200f]")
_SECRET_LIKE_RE = re.compile(
    r"(?i)(?:bearer\s+[a-z0-9._-]{16,}|sk-[a-z0-9]{16,}|-----BEGIN [A-Z ]+PRIVATE KEY-----|ghp_[a-z0-9]{20,})"
)


def scrub_denial_reason(code: str, text: str = "") -> Tuple[bool, str, str, str]:
    """Validate and sanitize an operator denial reason (typed data, never prompt prose)."""
    raw_code = str(code or "").strip().lower()
    valid_codes = {c.value for c in DenialReasonCode}
    if raw_code not in valid_codes:
        return False, f"INVALID_DENIAL_REASON_CODE:{raw_code}", "", ""
    cleaned = _UNSAFE_CTRL_BIDI_RE.sub(" ", str(text or "")).strip()
    if _SECRET_LIKE_RE.search(cleaned):
        return False, "DENIAL_REASON_CONTAINS_SECRET_PATTERN", "", ""
    if len(cleaned.encode("utf-8")) > 500:
        cleaned = cleaned.encode("utf-8")[:500].decode("utf-8", errors="ignore").strip()
    if raw_code == DenialReasonCode.OTHER.value and not cleaned:
        return False, "DENIAL_REASON_TEXT_REQUIRED_FOR_OTHER", "", ""
    return True, "OK", raw_code, cleaned
