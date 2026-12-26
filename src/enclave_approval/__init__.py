"""Reusable multi-enclave two-stage HITL approval package (v3.0 consensus)."""

from .events import GENESIS_HASH, ApprovalEvent, compute_event_hash, sign_event, verify_event
from .policy import (
    ALLOWED_ACTIONS,
    EnclavePolicy,
    PolicyError,
    canonical_json,
    compute_policy_digest,
    validate_enclave_policy,
)
from .rqlite_store import RqliteApprovalStore, RqliteClient, RqliteTransportError
from .storage import (
    ApprovalStoreError,
    CASConflictError,
    ClockSkewError,
    EpochFencedError,
    OutboxFullError,
    QuorumUnavailableError,
    SQLiteApprovalStore,
)

__all__ = [
    "ALLOWED_ACTIONS",
    "ApprovalEvent",
    "ApprovalStoreError",
    "CASConflictError",
    "ClockSkewError",
    "EnclavePolicy",
    "EpochFencedError",
    "GENESIS_HASH",
    "OutboxFullError",
    "PolicyError",
    "QuorumUnavailableError",
    "RqliteApprovalStore",
    "RqliteClient",
    "RqliteTransportError",
    "SQLiteApprovalStore",
    "canonical_json",
    "compute_event_hash",
    "compute_policy_digest",
    "sign_event",
    "validate_enclave_policy",
    "verify_event",
]
