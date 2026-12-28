"""Contract shared by the operator view, the ledger and reviewed adapter workers."""
from .canonical import canonical_bytes, sha256_hex
from .crypto import DOM_RESOLUTION_V1, verify_domain_object
from .tiers import APPROVER_TIER_ORDER, TOOL_MIN_TIER, tier_satisfies


def review_tier(steps):
    return max((s["min_tier"] for s in steps), key=lambda t: APPROVER_TIER_ORDER.get(t, 999))


def check_resolution(step, trust):
    """Only the domain worker can specify a display, target, tier and downstream mapping."""
    domain, tool = step["domain"], step["tool"]
    pub = trust.worker_attest_pubkeys.get(domain)
    if pub is None:
        return False
    ok, _, payload = verify_domain_object(DOM_RESOLUTION_V1, step["resolution"], {f"worker-{domain}": pub})
    facts = payload.get("facts") or {}
    tier = step["min_tier"]
    floor = TOOL_MIN_TIER.get(tool, ("D", "H1"))[1]
    return (ok and payload.get("domain") == domain and payload.get("tool") == tool
            and payload.get("params_sha256") == sha256_hex(canonical_bytes(step["params"]))
            and payload.get("target_key") == step["target_key"] and bool(step["target_key"])
            and facts.get("display") == step["display"] and bool(step["display"])
            and facts.get("min_tier") == tier and tier in {"H1", "H2"} and tier_satisfies(tier, floor)
            and facts.get("action_class") == step["action_class"] == "D"
            and bool(facts.get("downstream_tool")))
