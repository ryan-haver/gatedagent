# Disposable QEMU v2 policy review

## Implementation plan

### Destroy step-up follow-up from `11a28b9`

1. Enforce Class D/H2 for the exact destroy effect in the existing immutable table. Leave the other eight at D/H1 or higher. Preserve stricter site floors and reject compiled conflicts. Leave SDK signatures, target scope and deployed policy unchanged.
2. Verify both signed review and worker comparisons reject H1 destroy evidence and accept matching H2 evidence. Cover a weaker compiled H1 declaration and the stronger site-wide H2 option. Recheck the previous adapter's all-H1 fixture as negative evidence and use a synthetic H2 transcript for the positive case.
3. Document migration and separate registration requirements. Repeat regression, hygiene and independent review before a local commit. No deployment or live operations.

### Original milestone

Base `398757e`. One local, offline milestone. The existing ordered Class D, H1 minimum and stricter human step-up policy remains in force. No policy exemptions, VMID changes, grants, enrollment, runtime activation, private records, generic command proxy, service or deployment. The site owns its namespace and separate adapter review.

1. Define nine exact operation suffixes for a trusted, explicitly bound namespace. Produce isolated, immutable minimums for the signed review path. Preserve higher minimums. Unknown tools, malformed names and unrelated namespaces cannot pass via the legacy default. No global registry mutation or wildcard registration.
2. Reuse the existing signed resolution verification. Require a single PVE effect, exact approved tool binding, Class D and human-only tier. Keep minimum classification separate from authority. The target policy and adapter checks remain mandatory and independent. No new action in the generic destructive policy helper.
3. Verify all nine synthetic resolutions, tier and class rejection, identity and effect mismatches, shadow gatekeeper refusal and unchanged target restrictions. Use public fixture data only. Demonstrate exact name coverage separately to the owning coordinator without persisting site identifiers here.
4. Document the private integration contract, enforcement points, remaining blockers and release decisions. Obtain independent design and precommit review, recheck findings, run public regression and hygiene, commit locally and report the reviewed hash. Cross-project policy changes remain outside this compatibility milestone.

### Design review decisions

Both reviewers required exact downstream binding, stricter human floors, and a check of the whole original session. The adapter signs under its own namespace, so use that exact pinned domain and the identical qualified name as downstream tool. Match an independently reconstructed display, target, parameters and step digests. Reject amendments, prefixes and additional steps. Check the SDK's verified worker metadata separately. Test the opt-in contract with the existing adapter's synthetic records. The legacy portal and ledger do not enforce this contract automatically.

## Offline adapter integration

**Disposition remains HOLD even on success.** This SDK module compares evidence. It creates no routes, grants or claims and changes no target classifications. The site owns trusted adapter code, policy and separate deployment review. Importing the module leaves `hitl_core.tiers.TOOL_MIN_TIER` unchanged. Consumers looking only there will still report missing mappings.

For a version-pinned disposable full-copy transcript, use one adapter-local map for both explicit membership and floor lookup. Keep existing policy lookup for legacy formats. Do not merge new names into a global registry. Obtain the domain, required floor, verb and expected fields independently of every submitted claim.

```python
from hitl_core.qemu_v2 import qemu_v2_minimums, check_qemu_v2_review

DOMAIN = "sample"  # deployment-owned constant
FLOOR = "H1"       # destroy always requires H2
MINIMUMS = qemu_v2_minimums(DOMAIN, min_tier=FLOOR)

def required_policy(verb):
    return MINIMUMS[f"{DOMAIN}_qemu_v2_{verb}"]  # unknown verb stops the review

def matches_record(claims, trust, verb, public):
    return check_qemu_v2_review(
        claims, trust, namespace=DOMAIN, verb=verb, expected=public, min_tier=FLOOR,
    )
```

The domain is a lowercase ASCII name of 1–48 characters starting with a letter, with digits and single interior underscores allowed. Pin its worker key in the existing trust bundle. The nine exact suffixes after `sample_qemu_v2_` are `clone_full`, `create_seed`, `stage_seed`, `attach_seed`, `start`, `stop`, `detach_seed`, `remove_seed` and `destroy`. The first eight require Class D/H1 or higher. **Destroy requires Class D/H2** on the signed step and an H2 human approver. An H2 site floor applies to every effect. Conflicting compiled classifications fail closed. The earlier unknown-name fallback cannot establish membership.

For new plans, use the class and tier from `required_policy(verb)` as the minimum before computing any binding or display. An all-H1 transcript from the previous revision fails on destroy. Preserve historical records unchanged. Require fresh, independently reviewed H2 evidence for destroy, including the signed resolution, recomputed digests and separate human decision. Changing only approver metadata cannot upgrade an H1 step. Validate the exact nine names and destroy floor when pinning an SDK release.

For each effect independently reconstruct the seven public fields from the witnessed plan. For example, a synthetic start could have `domain="sample"`, `tool="sample_qemu_v2_start"`, `target_key="sample:slot-a"`, `action_class="D"`, `min_tier="H1"`, `display="Start offline guest in slot A, generation 1"` and `params={"generation": 1}`. Real plans must bind the full identity, intent, before-state, lease, policy revision and expiry. Compare the exact signed display and plan, including ownership, offline restrictions, recovery and expected readback. Never derive expected values from the signed record being tested.

Pass the complete original claims, including steps, terms, epoch and previous grant digest. Require one session per effect, epoch one, no previous grant, zero frozen prefix, zero permitted amendments and zero idle renewals. As in the ledger, an omitted `frozen_prefix_len` means zero. The check recomputes both step and resolution digests and authenticates the worker. It does **not** authenticate a human or check a clock. Independently verify the full grant, realm, freshness, session, terms, approver identity and separation of duties through the existing SDK and adapter. Reject missing records, reused evidence, order changes and inconsistent readbacks across the transcript.

## Activation gates

Installation alone changes no service registration. A separate site review must cover the broker's exact tool allowlist and proposal roles, portal and ledger review policy, the pinned domain worker and its attestation key, independent H2 human enrollment, target eligibility and the worker's exact handlers. Keep all routes disabled pending qualification.

1. Before any adoption, review the private adapter and trust boundary separately. Require explicit target authorization for every resource, including the template and destination. A NEVER target stops the operation regardless of human tier. No QEMU action is authorized by the generic destructive policy. Never substitute a guest or container verb.
2. Before enabling any route, enforce the same exact scope at proposal, operator review and ledger acceptance. Inspect the full original session before signing or accepting. Reviewing only pending steps is insufficient. Require a fresh, single-use human decision per effect. A mismatch requires a new review.
3. Check complete claims before review and again at worker intake. The callback lacks the previous grant digest and frozen prefix length. Inside the SDK's verified `validate_fn`, call `check_qemu_v2_worker(tool, params, val_resolution, trust, namespace=DOMAIN, verb=verb, expected=public, min_tier=FLOOR)`. It checks the signed effect, verified step count, original epoch, terms and approver tier. The callback metadata has no authority outside that path. Convert a false result to `(False, "QEMU_REVIEW_MISMATCH")`. On a match continue through independent principal and owner separation, live target policy, exclusive lease, drift and expiry checks. Return the SDK's required `(ok, code)` pair only after applying all relevant checks. A match alone never permits dispatch.
4. Keep guests disconnected. Require independent proof of the stopped template, full local copy, approved storage, seed digest and ownership, absent guest agent, absent shared mounts and absence of inherited secrets. Preserve the lease and evidence on an ambiguous response. Stop, reconcile task state and read back the actual resource before considering separately approved recovery. Never retry blindly or infer permission to destroy from a prior clone.

Run `python -B -m pytest tests/test_qemu_v2.py` in the normal development environment. Regression fixtures exercise signed resolutions and synthetic callback metadata. They do not qualify a live worker, portal or hypervisor.
