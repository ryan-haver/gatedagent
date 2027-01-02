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

## Passive snapshot inspection

An authorized Linux snapshot custodian can run the existing `hitl` CLI against a protected standalone ledger copy. This offline command has no service route, worker, role grant, socket, credential, journal or configured database path. It never calls ledger initialization, time checks, reaping or settlement. Run it only on separately authorized evidence. There is no live collection step here.

1. Obtain an independently approved, quiescent, consistent SQLite backup in standalone rollback-journal format. Require provenance, realm and an independently recorded SHA-256 for that exact final copy. A digest from the inspected file alone cannot attest to its origin. Never copy just the main file from an active WAL database, discard sidecars, edit a header or use an untrusted database. See [SQLite deserialization](https://www.sqlite.org/c3ref/deserialize.html).
2. Use a dedicated absolute path without links or dot components. Its last directory must contain only `ledger.snapshot.sqlite`. The directory and regular single-link file must belong to the invoking real and effective OS user, with owner-only access (for example 0700 and 0400). Keep the entire location under independent administrative custody. OS file ownership is the access boundary. A portal role or an agent token confers no access. Do not run it as a service, expose it through MCP or transfer evidence to an agent. Non-POSIX environments, permissive shared mounts and builds without SQLite deserialization are unsupported.
3. Use a trusted installed build. Start with aggregate output. Only an authorized custodian should request one session's detail, and the output should stay in protected evidence storage.

```sh
hitl inspect-history --snapshot-dir "$OFFLINE_DIR" --sha256 "$APPROVED_DIGEST" --realm "$EXPECTED_REALM"
hitl inspect-history --snapshot-dir "$OFFLINE_DIR" --sha256 "$APPROVED_DIGEST" --realm "$EXPECTED_REALM" --session "$SESSION_ID"
```

The snapshot stays on disk unchanged. The inspector reads up to 64 MiB and deserializes only matched bytes into a query-only in-memory connection. It checks the schema and SQLite quick check, limits query work and reads up to 50,000 rows per query. A focused report adds at most 512 epoch and 512 attempt entries. It validates all sessions against one realm even when selecting a single session. Empty, inconsistent, unsupported, changed or oversized inputs can return a hold code without a report. Preserve the input and resolve the discrepancy independently. Never truncate history to fit.

Exit 0 means a report was produced. Exit 2 indicates an inspection or argument error. **Every report stays on HOLD**, with activation and settlement disabled. Counts describe the recorded states, regardless of deadlines. AWAITING_DECISION means the stored session and epoch are pending together. It cannot establish present eligibility. TERMINAL_PENDING identifies a closed session with an undecided epoch. OPEN and TERMINAL prefixes separate RESERVED, STARTED and OUTCOME_UNKNOWN rows. Each PRIOR_EPOCH finding counts an attempt before its session's current epoch. Each SIBLING_RESERVATION counts a reserved attempt sharing session, epoch and step with another attempt. Findings overlap.

Check the exact epoch, step and attempt ID in the focused output. START_CONFLICT, SETTLEMENT_CONFLICT, DECISION_CONFLICT, ATTEMPT_WITHOUT_APPROVAL, UNEXPECTED_PENDING and TERMINAL_RESOURCE_HOLD require owner investigation. A pre-start failure, drift or abort can lack a start time. A finished OUTCOME_UNKNOWN remains unresolved. The command checks selected structural markers only. It cannot verify the audit chain, signatures, freshness, worker delivery or actual effect. Journal status remains UNKNOWN. Reconcile with independently authorized evidence and the rules above. Neither a report nor absence of findings clears a release gate.

Test with `python -B -m pytest tests/test_history_inspection.py` using disposable data. The native file custody test requires a private POSIX temporary filesystem.

MULTIPLE_STARTS counts session, epoch and step groups with start evidence on more than one attempt. An unused sibling reservation alone does not generate that finding. PENDING_SESSION_DECIDED flags a session awaiting a decision on an epoch already recorded as decided. Stop and investigate these contradictions independently.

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

### Passive history inspection milestone

Base `e92247c` stays pinned. Add an owner-only offline inspection command to the existing `hitl` CLI. No daemon, API, MCP method, service role, new permission, worker operation, replay, disposition or settlement. The owner is the OS custodian of an isolated private snapshot. Portal, agent and worker identities carry no access through this command.

1. Require explicit snapshot directory, independently supplied SHA-256 and realm. On the supported Linux ledger platform check real and effective UID, directory and file ownership and privacy, reject path links, sidecars and shared files, and read a bounded, stable, standalone rollback-format copy through a pinned descriptor. Fail closed without the required OS checks. Never discover or open a configured live store.
2. Inspect only pinned bytes in an isolated in-memory SQLite connection with query-only mode, trusted schema disabled, bounded work and structural checks. No LedgerStore initialization, startup, clock or deadline evaluation, grant or credential loading, IPC or outbound activity.
3. Report aggregate states and ambiguity categories across all epochs and attempts. Distinguish pending terminal history, bare reservations, started or unknown results, earlier epochs, sibling reservations and conflicting markers. Optional exact-session detail exposes only bounded opaque IDs, state and positional metadata. Always HOLD. The owner must correlate external journal, audit and downstream evidence.
4. Test a synthetic ordered ledger with overdue but unreaped state, terminal rows, siblings, amendments, conflicting samples, access failures, schema and size errors and output minimization. Confirm immutable source and refusal to use live handlers. Document readiness, usage, interpretation and the remaining owner decisions for network and guest lifecycle integrations without adding a live handler.
5. Independent design and precommit reviews, findings recheck, regression, public hygiene and a local-only handoff.

Review amendments. Validate the full realm before narrowing output. Reject empty, malformed, oversized, linked, changing and sidecar-bearing sources. Pin each path component by descriptor. Keep worker journal status unknown. Group siblings by session, epoch and step. Distinguish earlier epochs and preserve legitimate pre-start failures without treating a finished unknown outcome as resolved. Verify no reaping against overdue synthetic rows.

### Original terminal regression

One local, synthetic-only milestone from `36d1b6e`. No runtime changes, maintenance tool, ledger migration, service deployment, policy changes or live store access.

1. Trace claim, start, terminal transitions, session-scoped journal delivery, attempt reconciliation, epoch decisions and evidence export. Identify paths that settle existing proof and paths that leave historical records untouched.
2. Reuse the generic ordered pilot with its disposable ledger, simulated approver, worker journal and fake downstream. Exercise an unjournaled reservation after closure, a journaled pre-start interruption, sibling reservations, cancellation or revocation before approval, and an amendment closed with a pending epoch. Verify no start or downstream invocation, no replay, terminal state and evidence preservation, and idempotent redelivery. Inspect epoch rows only inside the temporary test store.
3. Document supported behavior and a proposed owner-only maintenance design. Require exact evidence and independent review, no application access changes, no start, no replay, no synthetic attestations in operation, no rewriting historical decisions or session results. Unknown and conflicting cases remain on hold.
4. Independent design and precommit review, regression suite and hygiene checks. Return the local revision, test results, limitations and evidence needs. Keep all existing candidate pins fixed.

Review amendments. Check every attempt ID independently of the gateway's selected result. Exercise a deferred journal report, lost acknowledgement, session isolation and duplicate delivery. Preserve terminal receipts and the earlier grant through amendment closure. Distinguish approval expiry, amendment timeout and hard ceiling. Require original worker evidence because a generic signature on a failed outcome does not bind the explanatory result. Keep any proposed disposition append-only and separate from operational state.
