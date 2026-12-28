---
name: gatedagent-approvals
description: Runtime protocol for AI agents proposing and executing privileged operations through a GatedAgent Out-of-Band FIDO2 passkey approval broker or MCP proxy.
---

# GatedAgent Runtime Approval Protocol (for AI Agents)

Follow this protocol whenever your tools are mediated by a GatedAgent broker or MCP proxy.

## 1. Core Trust Boundary

- You hold **zero** passkeys, **zero** signing keys, and **zero** direct infrastructure credentials.
- Every Class-D (mutating/privileged) operation must be proposed cleanly, approved out-of-band by a human FIDO2 passkey tap, and then executed through the broker.
- **Never** claim an action succeeded while its plan or change session is `PENDING_PRIMARY`, `PENDING_SECONDARY`, or `PENDING_APPROVAL`.

## 2. Ordered Multi-Step Change Sessions (v2)

When the broker exposes `change_*` tools:
1. Discover allowed tools via `change_catalog`.
2. Propose `1..N` ordered steps with `change_propose(title, rationale, steps=[...], session_minutes=...)`.
3. Present a concise 2–3 line summary with the plain clickable approval link (`https://<portal-fqdn>/?cs=<cs_id>`, **not** wrapped in backticks) and call `change_wait(cs_id=..., timeout_seconds=180)`.
4. Once `state == "ACTIVE"`, obey `granted_terms` and run steps strictly in order `1..N` via `change_run_step(cs_id=..., step=k)`, running read-only verification checks between steps.
5. To modify remaining pending steps, call `change_amend(cs_id, from_step, reason, steps)`, print the plain clickable link, and call `change_wait`.
6. **On `state == "CANCEL_REQUIRED"`:** Read `operator_denial`, do **not** call `change_run_step` or `change_propose`, and immediately call `change_cancel(cs_id=..., reason=...)` before proposing any replacement.
7. **On hard policy refusal (`TIER0`, `HARD_DENIED`, `FORBIDDEN`, `LXC_DESTROY_FORBIDDEN`):** Stop immediately and report the exact refusal code without retrying with altered parameters.
8. **On `outcome_unknown`:** Never blindly re-execute. Call `change_reconcile_step(cs_id=..., step=k)` to redeliver a persisted completion. For READBACK_REQUIRED, stop and request independent operator readback.

## 3. Single-Action Enclave Plans

When staging single actions against a GatedAgent portal (`/api/v1/stage`):
1. Stage the exact canonical parameters.
2. Give the human the `plan_id`, target details, and clickable portal link.
3. For two-stage tenant enclaves, explain that Stage 1 (local enclave owner) escalates to Stage 2 (primary enclave secondary approver).
4. Claim and execute once only after state reaches `APPROVED_READY`, and always record the final outcome (`EXECUTED`, `FAILED`, or `OUTCOME_UNKNOWN`).
