# MVP release review and work plan

Baseline `11d33348f94a6cdbf3286ac0826e745ebc67112b` on feature/portal-redesign. The inventory covers 86 tracked files, including the Python packages, static portal, service units, installers, Compose files, packaging, CI, agent skills, examples, tests and operator documentation. This is a functional and deployment review. Inventory and coverage do not establish line-by-line assurance or production certification.

## Definition of a usable pilot

An operator can install the package, enroll a passkey and configure reviewed tools. A scoped agent can discover and request one or more changes. A different human can inspect exact inputs, set limits and approve or deny with the intended identity. No proposal runs automatically. Each ordered step is authorized separately by the worker against the grant. Operators can stop outstanding work, understand ambiguous outcomes and verify evidence. Existing single-plan and multi-enclave installations must continue working without enabling the new services.

## Findings and execution order

| ID | Priority | Baseline gap and code path | Work and acceptance |
|---|---|---|---|
| 01 | P0 | OIDC exchange in `oidc_client.py` decodes the ID token payload directly | Verify provider signatures and required claims with pinned algorithms and issuer metadata. Test locally generated provider responses. |
| 02 | P0 | `hitl export-trust` assigns one owner across the credential database | Export active credentials with the actual owner, reject missing keys and test enrollment-to-trust round trip. |
| 03 | P0 | `activate_grant` focuses on a single step | Match the full current immutable revision, previous grant, strongest tier, requester separation, and signed time limits before activation. Test a mixed-tier proposal and an amendment. |
| 04 | P0 | `propose_amendment` checks the replacement list separately from kept unexecuted steps | Count the entire remaining tail and preserve the completed prefix. |
| 05 | P0 | `hitl_ledger.service` and the portal share a default database filename and use different service identities | Separate database paths. Supply explicit ACL, service names, socket permissions and entry points. |
| 06 | P0 | No supplied operator workflow for session links | Integrate optional authenticated session review, pending list, limits, fresh passkey verification, typed denial and revocation into the existing portal. Test linked, unavailable, amended and decided views. |
| 07 | P0 | Agent protocol describes tools without a gateway | Provide a bounded agent-facing MCP endpoint with server-assigned identity and tool scope. Exercise discovery, proposal, status, wait, amendment, cancellation and explicit ordered execution. |
| 08 | P0 | Adapter manifests and the worker SDK require a custom host | Add a runnable worker with reviewed manifests, signed resolution, independent verification and configured domain routing. Refuse drift before applying changes. |
| 09 | P0 | No operator path for interrupted worker delivery | Redeliver persisted completions independently from execution. Keep independent readback authority outside the agent. Demonstrate restart recovery. |
| 10 | P1 | Unix RPC uses unbounded buffers and threads | Bound request size, time and concurrency. Exercise real Linux peer credentials in CI. |
| 11 | P1 | Offline verification and user-facing export have different shapes | Validate evidence type, completeness and session association, expose a restricted export and test the CLI against actual ledger data. |
| 12 | P1 | Separate session URL and documentation assume missing software | Align Hermes configuration, runtime skill and installation guide with the shipped workflow. Supply a reviewed sample tool. |
| 13 | P1 | Readiness only reflects the single-plan dependencies | Report configured session ledger readiness and fail explicitly when unavailable. Keep disabled installations independent. |
| 14 | P1 | Existing tests pass without running significant modules | Add end-to-end functional tests, package checks, Linux process and browser checks and record the exact acceptance evidence. |
| 15 | Release | Smoke tests alone cannot establish production readiness | Separate repeatable checks from supervised identity, authenticator, failover, restore, service account and downstream acceptance. Retain existing release gates. |

## Baseline evidence

38 passing Python tests with 56% statement coverage (4,314 of 7,733 statements). Zero executed statements in the ACME publisher, offline CLI, shadow gatekeeper, ledger RPC and service. Hermes plugin coverage was 14% and rqlite adapter coverage was 21%. The existing single-plan enrollment, two-stage mTLS relay, role-aware inbox, journal, TLS reload and recovery tests are regression requirements. The gatekeeper remains shadow-only. The replicated database lab remains a separate reference topology.

## Verification log

The implementation and automated checks are on the feature branch. Production acceptance remains open. Use the [pilot runbook](SESSION_PILOT.md) with the existing [operations release gates](OPERATIONS.md).

| Work | Implementation and repeatable checks |
|---|---|
| 01–02 | Provider discovery and signature checks, owner-filtered trust export and non-overwriting identity provisioning. Local signed ID token, audience, subject, software authenticator and key preservation tests. |
| 03–04 | Exact grant matching, strongest pending tier and full remaining-step limits. Mixed H1/H2 refusal, oversized appended tail, fresh passkey after revision, stale revision refusal and completed-prefix preservation. |
| 05, 10 | Independent databases, restricted service sockets, Linux units and distinct runtime identities. CI runs a peer identity test and a Docker TLS proposal and denial with four service UIDs. |
| 06–08 | Scoped gateway, optional integrated review UI and runnable worker. Exercise catalog, proposal, wait, denial, amendment, cancellation, revocation, wrong order, changed mapping and completion. The downstream operation is simulated. |
| 09, 11 | Persist and redeliver completions, use independent operator readback, export evidence and verify using the offline CLI. Simulate uncertain submission and confirm a single call, then test missing grant evidence. |
| 12–13 | Sample manifest, operator and agent procedures, explicit configuration checks and optional ledger readiness. Verify both reachable and unavailable ledger states. |
| 14 | Clean wheel and installer entry point checks in CI. Local portal browser checks through 5,000 requests at sizes down to 320 pixels. Session form values survive refresh. The full 100-event view renders. |
| 15 | Release gates below require deployment evidence. The code changes do not activate a production service or grant permissions to a workload. |

Two additional defects surfaced during implementation. The audit UI referenced an unavailable pagination variable above 50 events. A signed drift report before execution left the session active. The UI now shows the bounded event feed and the ledger halts the applicable active revision without settling a competing started attempt. The key provisioning helper also refuses to overwrite existing files.

### Reproduce

Install the development extra on Python 3.11 or 3.12. Run the following in a clean checkout. Use the pinned Playwright and Chromium versions in the CI workflow.

```sh
python -m coverage run --source=src -m pytest
python -m coverage report --skip-empty
node tests/portal_browser.cjs
python -B scripts/check_public_hygiene.py
```

Local Windows Python 3.12 results were 47 passing, one Linux-only skip, 5,253 of 8,301 statements covered (63%), and a WebAuthn dependency deprecation warning for DSA. Chromium and repository hygiene passed. The review exercised representative paths in all packages, including simulated rqlite and ACME contracts. Lower coverage remains in certificate publishing, Hermes hooks, replica operations and error recovery. CI separately checks Linux, the installed wheel, process boundaries, Windows installation and a clean Docker lab.

### Supervised release gates

Keep promotion on hold until an operator records the tested commit, environment, date, owner and result for every applicable item. Document reasons for any excluded topology.

- Identity owner verifies discovery, rotation, subject mappings, first enrollment and recovery with the intended provider and physical authenticators. Verify a second independent reviewer and credential retirement before expanding the pilot.
- Platform owner verifies actual systemd startup and restart, permissions, certificate chain, network restrictions, time sync, readiness alerts and backups. Restore to an isolated host and demonstrate reconciliation without repeating a change.
- Service owner demonstrates a reversible canary with the intended MCP client and downstream account. Verify the exact effect, timeout handling, deny, revoke, readback, rollback and evidence retention.
- Operations records expected load, queue limits, acceptable response time, disk growth, recovery time and recovery point objectives. Exercise relay outages and quorum loss for multi-enclave installations. Replicated execution and automated failover are outside the single-host session pilot.
- Release owner reviews the build checks and remaining test gaps, completes the organization's independent assurance process and signs the release decision. Keep the gatekeeper in shadow mode.
