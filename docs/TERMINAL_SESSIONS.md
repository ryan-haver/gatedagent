# Terminal session reconciliation

**A closed session cannot authorize another step.** It may retain unresolved attempts or undecided historical epochs. There is no supported owner cleanup operation for a bare reservation or a pending epoch on a closed session. Keep the original rows and block any cutover that requires proof of settlement. Never start a step to obtain an abort, fabricate a worker result, reopen an epoch or replay a mutation.

## Existing behavior

| Evidence | Supported interpretation and action |
|---|---|
| Session state | COMPLETED, DENIED, EXPIRED, CANCELLED, VOIDED and REVOKED are terminal. HALTED, CANCEL_REQUIRED and STEP_RUNNING are not terminal. Check the state directly, even if a history list includes HALTED. |
| RESERVED with original journal evidence | The original worker can redeliver a signed precondition drift or an interrupted pre-start report through `complete_step`. An interrupted report is a failed outcome with `state=not_submitted` and `code=WORKER_INTERRUPTED_BEFORE_EXECUTION`. Respect the execution and delivery leases. Retain the original journal because a generic signed failed outcome alone does not bind those result fields. |
| RESERVED without such evidence | Keep unresolved. The ledger's `reconcile_step` rejects it with `ATTEMPT_ALREADY_SETTLED:RESERVED`. This is a rejection code, even if a delivery layer treats the message as acknowledged. The row can still be RESERVED. A gateway `READBACK_REQUIRED` response does not make it eligible for worker readback. |
| STARTED or OUTCOME_UNKNOWN | First account for original pending reports. Where authorized, follow [independent readback](SESSION_PILOT.md#recovery) for the exact attempt and reviewed step. Leave ambiguous effects unresolved. A late result may settle an attempt without reopening the terminal session. |
| Terminal session with PENDING epoch | Treat as an undecided historical revision. The pending queue selects sessions in PENDING_APPROVAL or AMENDMENT_PENDING. Grant activation also requires the matching live session and epoch. A PENDING row by itself grants nothing. |

In [the ledger](../src/hitl_ledger/store.py), `claim_step` records a reservation before the worker establishes a journal entry. Several reservations can exist for one step. The authorized execution path calls `mark_started` as its last ledger check before submission. That call can transition an eligible reservation to STARTED. A failed state or fence check may instead abort it. **Never use this execution API as a maintenance probe.**

The [gateway](../src/hitl_mcp_proxy/gateway.py) checks that an attempt exists for the requested step in the current epoch before asking the domain worker to redeliver. The [worker](../src/hitl_worker_sdk/verifier.py) processes eligible journal records for that session in its store, potentially across steps and epochs. Delivery can write the journal and ledger. It does not run the downstream operation. The gateway reports a preferred current-epoch attempt, favoring a started or settled attempt over a bare reservation. A settled report can hide a reserved sibling. `NO_ATTEMPT` can coexist with an earlier epoch's reservation. Compare all attempt IDs, outcomes and timestamps across every epoch.

Cancellation and force revocation fence the session without deciding outstanding PENDING rows. Initial approval timeout marks the epoch EXPIRED. An amendment timeout before the session ceiling marks the epoch EXPIRED and moves the session to CANCEL_REQUIRED. If the hard ceiling is reached at the reaper check, that branch takes precedence over amendment timeout. The session expires and the amendment can remain PENDING. Repeating cancellation or revocation on a terminal session does not repair either kind of residue.

## Evidence boundaries

A committed settlement and a pending worker delivery can coexist after an acknowledgement is lost. The gateway may already report the settled result. Check the original worker journal separately. A matching duplicate delivery can close that journal entry without adding another settlement event. A delivery acknowledgement alone cannot establish the outcome of a different attempt.

Status and list handlers can reap deadlines and update clock state. Worker startup can trigger delivery. Neither belongs in a passive storage inspection. Restrict [evidence exports](OPERATIONS.md) to authorized auditors. The v2 export contains ledger-wide events, a session view, approved grants and recorded attestations. It omits the full epoch table and worker journal. Bundle verification can pass with unresolved reservations. Absence of a start event, a missing journal, age, a later successful sibling or a session receipt alone cannot establish the external outcome.

## Proposed owner procedure for a future release

**Design only.** No new role, endpoint, command, storage migration or automatic disposition ships here. The current action for unresolved rows is to preserve them. Any implementation and use require separate review and authorization.

1. Quiesce proposals, approvals, execution and journal delivery under the existing maintenance controls. Confirm the authoritative ledger, worker instances and recovery generation. Preserve consistent protected backups including journal side files, clock and fence state, audit heads and verification material. Verify a restore in isolation with outbound activity disabled.
2. Prepare a read-only dry run against the isolated evidence. Bind a manifest to the realm, store identity, recovery generation, chain head, terminal state, closure evidence, fence, cursor and every affected epoch, grant, step digest, domain, target and attempt ID. Include journal versions, leases, attestation and external evidence references. Account for siblings and older epochs. Never infer an owner decision from an aggregate.
3. Require independent owner review of the exact manifest and expiry. Route a genuine undelivered completion through the existing worker procedure under a separate authorized operation, then rebuild the manifest. Route started and unknown attempts to independent readback. Hold on inconsistent history, outstanding claims, unavailable stores or ambiguous execution evidence.
4. For a verified closed and undecided epoch, propose only an annotation recording closure without a decision. For an unjournaled reservation, preserve the unresolved state. A reviewer may record the evidence gap without asserting success, failure, abort or absence of effects. An annotation cannot satisfy a settlement gate or authorize retry.
5. A future offline ledger-owner operation would acquire exclusive maintenance control, recheck worker quiescence and compare all pinned state in a single ledger write transaction. Reject changes, stale authority, expired manifests or partial sets. Append a non-executable audit disposition with reviewer identities and evidence digests. Bind idempotency to the reviewed manifest and disposition. On a lost reply check for that exact committed record before any retry. Never alter attempts, epochs, grants, receipts, cursor, fences, holds, budgets, journal records or downstream state.
6. Independently verify the extended audit chain, the unchanged operational records and all residual holds. If interrupted before commit, roll back the entire transaction. After commit, correct any mistake with a separately authorized append-only audit record. Stop on verification failure and preserve evidence. Require separate approval for resumption.

## Synthetic regression

Run `python -B -m pytest tests/test_terminal_sessions.py` in the development test environment. The tests use the disposable ordered pilot, generated test identities and a simulated downstream. They refuse entry into start and execution paths. They exercise actual ledger transitions and worker journal delivery. They do not implement or test the proposed future owner write operation.

## Review and test plan

One local, synthetic-only milestone from `36d1b6e`. No runtime changes, maintenance tool, ledger migration, service deployment, policy changes or live store access.

1. Trace claim, start, terminal transitions, session-scoped journal delivery, attempt reconciliation, epoch decisions and evidence export. Identify paths that settle existing proof and paths that leave historical records untouched.
2. Reuse the generic ordered pilot with its disposable ledger, simulated approver, worker journal and fake downstream. Exercise an unjournaled reservation after closure, a journaled pre-start interruption, sibling reservations, cancellation or revocation before approval, and an amendment closed with a pending epoch. Verify no start or downstream invocation, no replay, terminal state and evidence preservation, and idempotent redelivery. Inspect epoch rows only inside the temporary test store.
3. Document supported behavior and a proposed owner-only maintenance design. Require exact evidence and independent review, no application access changes, no start, no replay, no synthetic attestations in operation, no rewriting historical decisions or session results. Unknown and conflicting cases remain on hold.
4. Independent design and precommit review, regression suite and hygiene checks. Return the local revision, test results, limitations and evidence needs. Keep all existing candidate pins fixed.

Review amendments. Check every attempt ID independently of the gateway's selected result. Exercise a deferred journal report, lost acknowledgement, session isolation and duplicate delivery. Preserve terminal receipts and the earlier grant through amendment closure. Distinguish approval expiry, amendment timeout and hard ceiling. Require original worker evidence because a generic signature on a failed outcome does not bind the explanatory result. Keep any proposed disposition append-only and separate from operational state.
