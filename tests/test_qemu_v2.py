"""Offline policy compatibility only. No grant, target access or enrollment."""

from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hitl_core.canonical import canonical_bytes, sha256_hex
from hitl_core.crypto import compute_step_digest
from hitl_core.qemu_v2 import check_qemu_v2_review, check_qemu_v2_worker, qemu_v2_minimums
from hitl_core.tiers import (
    DEFAULT_TIER_POLICY, TOOL_MIN_TIER, TargetRing, TierPolicy,
    classify_target_vmid, validate_pve_destructive_policy,
)
from hitl_core.trust import TrustBundle
from hitl_gatekeeper.shadow import verify_gatekeeper_envelope
from hitl_worker_sdk.verifier import WorkerVerifier

VERBS = ("clone_full", "create_seed", "stage_seed", "attach_seed", "start",
         "stop", "detach_seed", "remove_seed", "destroy")


@pytest.fixture
def record(tmp_path):
    keys = {domain: Ed25519PrivateKey.generate() for domain in ("sample", "other")}
    trust = TrustBundle(2, "test", "example.invalid", ("https://example.invalid",), {}, {}, {},
                        {name: key.public_key() for name, key in keys.items()})

    def build(verb="start", *, domain="sample", tier="H1", action="D", downstream=None, tool=None):
        worker = WorkerVerifier(domain=domain, trust=trust, attest_priv_key=keys[domain],
                                state_db_path=tmp_path / "state.db", freeze_file=tmp_path / "freeze",
                                clock=lambda: 123)
        tool = tool or f"{domain}_qemu_v2_{verb}"
        expected = dict(domain=domain, tool=tool, action_class=action, min_tier=tier,
                        target_key=f"{domain}:slot-a", params={"generation": 1}, display=f"{verb} slot A")
        resolution = worker.sign_resolution(
            tool=tool, normalized_params=expected["params"], target_key=expected["target_key"],
            facts=dict(action_class=action, min_tier=tier, downstream_tool=downstream or tool,
                       display=expected["display"]),
        )
        digest = sha256_hex(canonical_bytes(resolution))
        step = dict(expected, step=1, resolution=resolution, resolution_digest=digest,
                    step_digest=compute_step_digest(domain=domain, tool=tool, min_tier=tier,
                        normalized_params=expected["params"], resolution_digest=digest))
        terms = dict(granted_max_amendments=0, granted_idle_renewals_per_gap=0)
        claims = dict(steps=[step], epoch=1, prev_grant_digest=None, frozen_prefix_len=0, terms=terms)
        return claims, trust, dict(namespace="sample", verb=verb, expected=expected)
    return build


def callback(claims):
    step = claims["steps"][0]
    return dict(step["resolution"], _verified_step_count=len(claims["steps"]),
                _verified_grant_meta=dict(epoch=claims["epoch"], terms=claims["terms"],
                                          approver_tier=step["min_tier"]))


def test_exact_local_map():
    before = TOOL_MIN_TIER.copy()
    table = qemu_v2_minimums("site_42")
    expected = {f"site_42_qemu_v2_{verb}": ("D", "H1") for verb in VERBS}
    expected["site_42_qemu_v2_destroy"] = ("D", "H2")
    assert table == expected
    assert qemu_v2_minimums("site_42", min_tier="H2") == dict.fromkeys(expected, ("D", "H2"))
    with pytest.raises(TypeError):
        table["extra"] = ("D", "H1")
    assert TOOL_MIN_TIER == before


@pytest.mark.parametrize("name", [None, 1, "", "X", "*", "site_", "site__x", "a\n", "a ", "a" * 49])
def test_invalid_namespace(name):
    with pytest.raises(ValueError):
        qemu_v2_minimums(name)


@pytest.mark.parametrize("verb", VERBS)
def test_one_human_effect_only(record, verb):
    claims, trust, pins = record(verb, tier="H2" if verb == "destroy" else "H1")
    public = pins["expected"]
    tool = public["tool"]
    assert check_qemu_v2_review(claims, trust, **pins)
    assert check_qemu_v2_worker(tool, public["params"], callback(claims), trust, **pins)
    envelope = dict(claims=dict(allowed_tools=[tool], realm=trust.realm, not_after=200),
                    webauthn_assertion={}, ceremony_nonce_b64="unused")
    assert verify_gatekeeper_envelope(envelope, trust=trust, now=100)[:2] == (
        False, f"ENVELOPE_FORBIDS_CLASS_D_TOOL:{tool}")
    assert not validate_pve_destructive_policy(
        action=tool, vmid=160, policy=DEFAULT_TIER_POLICY)[0]


@pytest.mark.parametrize("changes", [
    dict(verb="restart"), dict(domain="other"), dict(tool="guest_start"), dict(action="C"),
    dict(tool="sample_qemu_v2_stop"), dict(tool="other_qemu_v2_start"),
    dict(downstream="sample_qemu_v2_stop"), dict(tier="A1"), dict(tier="H3"),
])
def test_reject_even_when_worker_signed(record, changes):
    claims, trust, pins = record(**changes)
    public = pins["expected"]
    assert not check_qemu_v2_review(claims, trust, **pins)
    assert not check_qemu_v2_worker(public["tool"], public["params"], callback(claims), trust, **pins)


@pytest.mark.parametrize("signed,approver", [("H1", "H1"), ("H1", "H2"), ("H2", "H1")])
def test_destroy_requires_both_signed_step_and_approver_at_h2(record, signed, approver):
    claims, trust, pins = record("destroy", tier=signed)
    public = pins["expected"]
    tool = public["tool"]
    context = callback(claims)
    context["_verified_grant_meta"]["approver_tier"] = approver
    with patch.dict(TOOL_MIN_TIER, {tool: ("D", "H1")}):
        assert qemu_v2_minimums("sample", min_tier="H1")[tool] == ("D", "H2")
        assert check_qemu_v2_review(claims, trust, **pins) is (signed == "H2")
        assert not check_qemu_v2_worker(tool, public["params"], context, trust, **pins)


def test_stronger_floor(record):
    claims, trust, pins = record()
    tool = pins["expected"]["tool"]
    assert not check_qemu_v2_review(claims, trust, **pins, min_tier="H2")
    with patch.dict(TOOL_MIN_TIER, {tool: ("D", "H2")}):
        assert qemu_v2_minimums("sample")[tool] == ("D", "H2")
        assert not check_qemu_v2_review(claims, trust, **pins)
    with patch.dict(TOOL_MIN_TIER, {tool: ("C", "A1")}):
        assert not check_qemu_v2_review(claims, trust, **pins)
    higher, trust, pins = record(tier="H2")
    assert check_qemu_v2_review(higher, trust, **pins, min_tier="H2")
    assert not check_qemu_v2_review(higher, trust, **pins, min_tier="A1")
    context = callback(higher)
    context["_verified_grant_meta"]["approver_tier"] = "H1"
    assert not check_qemu_v2_worker(tool, pins["expected"]["params"], context, trust, **pins)


@pytest.mark.parametrize("changes", [
    {"epoch": 2}, {"epoch": True}, {"prev_grant_digest": "previous"}, {"frozen_prefix_len": 1},
    {"steps": []}, {"steps": [None]}, {"terms": {}}, {"steps": "bad"}, {"frozen_prefix_len": False},
])
def test_original_claims_only(record, changes):
    claims, trust, pins = record()
    assert not check_qemu_v2_review(dict(claims, **changes), trust, **pins)


def test_ledger_implicit_zero_prefix(record):
    claims, trust, pins = record()
    del claims["frozen_prefix_len"]
    assert check_qemu_v2_review(claims, trust, **pins)
    claims["epoch"] = 2
    assert not check_qemu_v2_review(claims, trust, **pins)


def test_worker_context(record):
    claims, trust, pins = record()
    public = pins["expected"]
    tool, params = public["tool"], public["params"]
    context = callback(claims)
    for field in ("granted_max_amendments", "granted_idle_renewals_per_gap"):
        claims["terms"][field] = 1
        assert not check_qemu_v2_review(claims, trust, **pins)
        assert not check_qemu_v2_worker(tool, params, context, trust, **pins)
        claims["terms"][field] = 0
    assert not check_qemu_v2_worker(tool, params, claims["steps"][0]["resolution"], trust, **pins)
    assert not check_qemu_v2_worker("guest_start", params, context, trust, **pins)
    assert not check_qemu_v2_worker(tool, {"generation": True}, context, trust, **pins)
    for count in (True, 2, "1", None):
        assert not check_qemu_v2_worker(tool, params, dict(context, _verified_step_count=count), trust, **pins)
    context["_verified_grant_meta"]["epoch"] = 2
    assert not check_qemu_v2_worker(tool, params, context, trust, **pins)
    claims["steps"] *= 2
    assert not check_qemu_v2_review(claims, trust, **pins)


def test_independent_expectations_and_integrity(record):
    claims, trust, pins = record()
    step = claims["steps"][0]
    for change in (dict(display="other"), dict(target_key="different"), dict(params={"generation": True})):
        altered = dict(pins, expected=dict(pins["expected"], **change))
        assert not check_qemu_v2_review(claims, trust, **altered)
    for field in ("display", "step", "resolution_digest", "step_digest", "target_key"):
        with patch.dict(step, {field: "changed"}):
            assert not check_qemu_v2_review(claims, trust, **pins)
    step["resolution"]["sig_b64"] = "bad"
    assert not check_qemu_v2_review(claims, trust, **pins)
    assert not check_qemu_v2_worker(step["tool"], step["params"], callback(claims), trust, **pins)


@pytest.mark.parametrize("vmid", [99, 100, 900, 901, 9901])
def test_never_even_with_expanded_pool(vmid):
    policy = TierPolicy(managed_vmid_min=1, managed_vmid_max=10000)
    assert classify_target_vmid(vmid, policy=policy) == TargetRing.NEVER
    for tool in qemu_v2_minimums("sample"):
        assert validate_pve_destructive_policy(action=tool, vmid=vmid, policy=policy) == (
            False, "TIER0_OR_SELF_TARGET_HARD_DENIED")
