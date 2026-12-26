"""Shadow-First Tiered AI Gatekeeper Engine & Human-Signed GatekeeperEnvelope_v1 Verifier."""

from .shadow import ShadowGatekeeperEvaluator, verify_gatekeeper_envelope

__all__ = ["ShadowGatekeeperEvaluator", "verify_gatekeeper_envelope"]
