# GatedAgent release review

The review starts at `be31473` on `feature/portal-redesign`. All 105 tracked paths were inventoried. The review follows the functional requirements in [MVP review](MVP_REVIEW.md) across the source tree, tests, deployment materials and operator guidance. Implementation checks concentrate on state transitions, recovery, configuration consistency and evidence. This is a functional and defensive control review. It does not establish exploitability, certify every line or authorize deployment.

## Baseline and method

Windows Python 3.12 ran 57 tests with one Linux-only skip. In-process statement coverage was 5,359 of 8,422 (64%). Use `python -m coverage run --source=src -m pytest tests` and `python -m coverage report --skip-empty`. This excludes child processes, browser code and Linux-only IPC. The lower numbers for IPC (11%), renewal (22%), agent hooks (30%) and replicated storage (44%) are reasons to require separate environment evidence. Coverage is a measurement, never a release decision.

## Remediation plan after three independent Codex reviews

The initial plan covered recovery, isolated proposals, operator experience and deployment parity. The ordered-session reviewer added both sides of the start acknowledgement and differentiated deferred delivery from readback. The portal reviewer added lost decision replies, state-specific clocks and standalone housekeeping. The installation reviewer added the installed proposal tool, reviewer process and bootstrap timing. A proposed relay accounting change was removed after confirming that the CLI already records per-hub outcomes.

| Order | Area and baseline finding | Acceptance check |
| --- | --- | --- |
| 1 | Worker and ledger record the consumed nonce separately from the pre-start report. A lost start request can leave a reservation active. | Commit both local records together. Settle a signed interrupted start before or after the ledger commit. Verify zero executions and idempotent redelivery. |
| 2 | Gateway recovery infers success from cursor progress, conflating known failure, deferred delivery and unknown effect. The ledger suggests amendment while readback is required. | Identify the exact attempt and return its status independently of session state. Exercise known failure, late completion, interrupted delivery and readback without running the operation twice. |
| 3 | The Python helper sends ordered proposals to the single-plan wait method. Unstructured errors can look like a known failure. | Preserve ambiguous outcomes and dispatch ordered waits without auto-execution. Keep single-plan behavior covered. |
| 4 | Portal decisions can hang or appear refused after a lost response. Review cards omit shorter deadlines. | Bound the request, preserve uncertainty, refresh without replay, and show effective clocks in browser tests. |
| 5 | A standalone portal lacks an explicit local expiry and pruning workflow independent of hub sync. | Exercise local maintenance twice against stale, current and executing fixtures. |
| 6 | Installer and CI omit the test-only command. Operator steps leave bootstrap aging during setup and use differing ledger defaults. | Test installed entry points, receipts, unit configuration and supported Python versions. Document exact paths and bootstrap recovery. |
| 7 | Container acceptance bypasses the portal during denial. | Use the reviewer identity and portal process over real ledger IPC, verify readiness across restart, deny a synthetic proposal and confirm zero downstream work. |
| 8 | Historical acceptance evidence predates the isolated test role. | Re-run public hygiene, full Python, portal browser, installation and container tests. Report exact results separately from supervised gates. |

## Results and release evidence

The implementation at `b9fa37e` passed the portal browser, Linux deployment, Windows installer and Docker jobs. Its first Python 3.13 run caught three TLS failures. The certificate generator now includes the issuer key identifier and the rotation fixture preserves it. A strict verification test runs on earlier Python versions too. Existing certificates are unchanged. Check them with the target runtime before upgrading and use the normal renewal process for incompatible certificates.

Final Windows checks on the revised code passed 68 tests. Only the Linux peer identity case was skipped. Statement coverage reached 5,465 of 8,480 (64% rounded). A WebAuthn dependency emitted a DSA deprecation warning. The automated checks below are reproducible in CI. Check all seven jobs on the exact release revision before merging.

| Plan | Code and test evidence | Observed behavior or limit |
| --- | --- | --- |
| 1–2 | `hitl_worker_sdk/verifier.py`, `hitl_ledger/store.py`, `hitl_core/state_machine.py`, `hitl_mcp_proxy/gateway.py` and `test_mvp.py` | Both lost start responses and explicit refusal settle without execution. A competing unused reservation cannot hide the earlier failure. Redelivery does not repeat the side effect. A late completion preserves revocation. |
| 3 | `hermes_oob_approvals/client.py`, `hitl_mcp_proxy/proxy.py` and `test_execution.py` | Test ordered and single-plan wait behavior separately. Ambiguous transport replies require readback. Software fixtures cover JSON and event streams. |
| 4 | `enclave_approval/static/app.js` and `portal_browser.cjs` | A dropped finish response followed by a failed refresh leaves an explicit warning. Retry fetches the decision and sends no second POST. Active and cancellation deadlines have separate labels. |
| 5 | `enclave_approval/cli.py`, `storage.py` and `test_policy_and_storage.py` | A second maintenance pass reports zero changes on the same fixtures. Operators run this explicitly for standalone SQLite. |
| 6 | `deploy/install.sh`, `tests/installed_commands.py`, `test_pilot_services.py` and `SESSION_PILOT.md` | Check each registered command and a synthetic proposal on wheel, prefix and Windows installations. Match ledger socket, worker and service paths. No implicit relocation of a ledger. |
| 7 | `tests/session_container.py`, `software_passkey.py` and `test_mvp.py` | Use distinct service users, authenticated HTTPS and a restart before denying the proposal. Assert zero worker attempts. A separate ordered pilot checks approved execution against a fake downstream. |
| 8 | `scripts/check_public_hygiene.py`, CI, `test_operations.py` and `test_proposal_lab.py` | Check tracked distribution inputs and installation compatibility. Strict TLS validation stays enabled. The repository pattern scan is limited to its configured identifiers. |

## Scope and remaining release gates

- Single-plan enrollment, passkey checks, policy, assertion handling, local storage, execution journal and TLS are exercised through the portal, policy, wizard, operations and execution suites.
- Relay, escalation, hub storage and transport use the multi-hub fixture. Local fixture success cannot establish a replicated production quorum.
- Ordered review, core types, trust, bounds, ledger, IPC, worker, MCP adapter and agent clients use the ordered pilot, offline verification and isolated process suites. The gatekeeper remains observational.
- The test proposal role remains intentionally disconnected from every approval ledger and worker. Its simulation receipts provide no evidence of a live approval.
- Review packaging, example settings, installers, service units, Compose, CI and user documentation with each release. Keep [supervised release evidence](OPERATIONS.md#release-evidence) open for the identity provider, hardware passkeys, independent reviewer, failover, restore, renewal, clock, capacity and downstream readback. Preserve prior databases and keys. Reconcile open attempts before reverting binaries using the [pilot recovery procedure](SESSION_PILOT.md#recovery).
