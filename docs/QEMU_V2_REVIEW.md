# Disposable QEMU v2 policy review

## Implementation plan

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
FLOOR = "H1"       # choose H2 for stricter site requirements
MINIMUMS = qemu_v2_minimums(DOMAIN, min_tier=FLOOR)

def matches_record(claims, trust, verb, public):
    return check_qemu_v2_review(
        claims, trust, namespace=DOMAIN, verb=verb, expected=public, min_tier=FLOOR,
    )
```

The domain is a lowercase ASCII name of 1–48 characters starting with a letter, with digits and single interior underscores allowed. Pin its worker key in the existing trust bundle. The nine exact suffixes after `sample_qemu_v2_` are `clone_full`, `create_seed`, `stage_seed`, `attach_seed`, `start`, `stop`, `detach_seed`, `remove_seed` and `destroy`. Each entry is Class D with at least H1. H2 floors survive. Conflicting compiled classifications fail closed. The earlier unknown-name fallback cannot establish membership.

For each effect independently reconstruct the seven public fields from the witnessed plan. For example, a synthetic start could have `domain="sample"`, `tool="sample_qemu_v2_start"`, `target_key="sample:slot-a"`, `action_class="D"`, `min_tier="H1"`, `display="Start offline guest in slot A, generation 1"` and `params={"generation": 1}`. Real plans must bind the full identity, intent, before-state, lease, policy revision and expiry. Compare the exact signed display and plan, including ownership, offline restrictions, recovery and expected readback. Never derive expected values from the signed record being tested.

Pass the complete original claims, including steps, terms, epoch and previous grant digest. Require one session per effect, epoch one, no previous grant, zero frozen prefix, zero permitted amendments and zero idle renewals. As in the ledger, an omitted `frozen_prefix_len` means zero. The check recomputes both step and resolution digests and authenticates the worker. It does **not** authenticate a human or check a clock. Independently verify the full grant, realm, freshness, session, terms, approver identity and separation of duties through the existing SDK and adapter. Reject missing records, reused evidence, order changes and inconsistent readbacks across the transcript.

## Activation gates

1. Before any adoption, review the private adapter and trust boundary separately. Require explicit target authorization for every resource, including the template and destination. A NEVER target stops the operation regardless of human tier. No QEMU action is authorized by the generic destructive policy. Never substitute a guest or container verb.
2. Before enabling any route, enforce the same exact scope at proposal, operator review and ledger acceptance. Inspect the full original session before signing or accepting. Reviewing only pending steps is insufficient. Require a fresh, single-use human decision per effect. A mismatch requires a new review.
3. Check complete claims before review and again at worker intake. The callback lacks the previous grant digest and frozen prefix length. Inside the SDK's verified `validate_fn`, call `check_qemu_v2_worker(tool, params, val_resolution, trust, namespace=DOMAIN, verb=verb, expected=public, min_tier=FLOOR)`. It checks the signed effect, verified step count, original epoch, terms and approver tier. The callback metadata has no authority outside that path. Convert a false result to `(False, "QEMU_REVIEW_MISMATCH")`. On a match continue through independent principal and owner separation, live target policy, exclusive lease, drift and expiry checks. Return the SDK's required `(ok, code)` pair only after applying all relevant checks. A match alone never permits dispatch.
4. Keep guests disconnected. Require independent proof of the stopped template, full local copy, approved storage, seed digest and ownership, absent guest agent, absent shared mounts and absence of inherited secrets. Preserve the lease and evidence on an ambiguous response. Stop, reconcile task state and read back the actual resource before considering separately approved recovery. Never retry blindly or infer permission to destroy from a prior clone.

Run `python -B -m pytest tests/test_qemu_v2.py` in the normal development environment. Regression fixtures exercise signed resolutions and synthetic callback metadata. They do not qualify a live worker, portal or hypervisor.
