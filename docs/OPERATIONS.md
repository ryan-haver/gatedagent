# Operating an approval service

## Deployment boundary

| Platform | Supported use in this repository |
| --- | --- |
| Linux | Control plane, portal, hub, sync, systemd units, ledger IPC and ACME publisher. Production acceptance requires the checks below. |
| Windows and macOS | Python client, development, deployment generation and doctor. Use Linux for the Unix peer identity and ACME services. |
| Compose | Local smoke test and replication lab. A live identity provider and trusted browser origin are separate prerequisites for enrollment. |

Use an isolated broker identity for each calling workload. Bind the requester to a known principal at the gateway. Restrict each worker to the intended environment, tool allowlist and downstream account. Treat permission changes, credential access, destructive operations and public exposure as explicit approval operations. Present the target, requested privileges, duration, exact parameters, rollback and affected environment before the operator signs. For two-stage operations, designate distinct owners and secondary reviewers. Verify the second reviewer's public credential in the tenant policy before enabling traffic. Disable direct agent access to the underlying privileged tools.

## Linux role configuration

Install the templates under `deploy/systemd` after provisioning the identities, certificates, policies and databases. Set the common values in both root-managed environment files, including the local peer ID and mTLS rqlite URL. The portal also needs `PORTAL_BIND`. Each role argument variable expands as separate systemd arguments. Use literal paths without whitespace.

| Host | /etc/gatedagent/portal.env | /etc/gatedagent/sync.env |
| --- | --- | --- |
| Primary | `PORTAL_ROLE_ARGS="--tracker-db /var/lib/gatedagent/tracker/tracker.db --expected-enclave team-a"` | `SYNC_ROLE_ARGS="--tracker-db /var/lib/gatedagent/tracker/tracker.db --policies-dir /etc/gatedagent/policies"` |
| Tenant | `PORTAL_ROLE_ARGS=""` | `SYNC_ROLE_ARGS="--primary-policy /etc/gatedagent/policies/primary.json"` |

Repeat `--expected-enclave` for each required tenant. The primary policies directory contains the primary and all tracked tenant policies. Keep the peer's own policy at `/etc/gatedagent/policy.json` consistent with that set. Use separate service users and root-controlled directories. Provision these permissions before starting either service.

- Give `enclave-sync` write access to `/var/lib/gatedagent/tracker` and `/var/lib/enclave-cert-spool`. Give `enclave-portal` read and traverse access, including newly created tracker database, WAL, shared memory and public certificate files. Use a shared read group, setgid directories and inherited permissions. Create the tracker directory on tenants too for the service sandbox.
- Give `enclave-portal` exclusive write access to `/var/lib/gatedagent/tls` and `/var/lib/gatedagent/bootstrap`. Seed `tls/portal.crt` with the current public chain and provision `bootstrap/bootstrap.token` privately for first enrollment. Preserve the setup window. Never overwrite a newer installed chain on restart.
- Keep the matching private key at `/etc/gatedagent/portal/portal.key`, and protect the receipt, event, broker and OIDC material with service-specific read permissions. Only the sync user needs the event key. Give each service access to the rqlite client material required by its unit. The portal validates candidate certificates against its trust store before atomic replacement.
- On a clean primary, configure SSO and follow [onboarding](ONBOARDING_AND_RECOVERY.md). Start sync with a valid policy set before routing users to a portal requiring tracker observations. Check both units and deep health on each peer.

## Alerts and capacity

`/healthz` checks process/store availability. Use `/healthz/deep` for readiness. Investigate HTTP 503 before accepting new work. Enabled NTP checks use the host's clock service. A configured tracker requires an observation. A disabled tracker does not participate. The default hub and tracker freshness threshold is 900 seconds. A stale or failed hub can make readiness red even when a second hub still delivers. Preserve access to recovery, denial and cancellation during incidents.

`hub-sync --once` returns JSON. Exit **0** means healthy, including a quiet cycle. **2** means degraded. **1** means failed. Alert on either nonzero result. Inspect `hub_errors`, `pull_errors`, `last_success_at_by_hub`, tracker totals and acknowledged sequence progress. A successful sync does not establish downstream execution. Verify the terminal event separately.

With no configured hubs the approval ledger retains events locally without creating an undeliverable queue. With hubs, the best configured acknowledgment controls backpressure. Keep all writers on identical hub configuration. Enabling a new hub requires enough capacity to replay retained history. Historical legacy outbox rows are preserved. Alert at 70% utilization, on stalled watermarks and when remaining days fall below the team's change lead time. Hub health reports remaining slots divided by the last 24 hours of arrivals per enclave. A null forecast means no recent arrivals. For disk-backed stores sample bytes daily including WAL, then divide usable free bytes above the recovery reserve by average positive daily growth. Recalculate after traffic changes.

## Evidence, backup and rollover

1. Assign an evidence owner and retention period. Pause new proposals for maintenance and drain or reconcile every active attempt. Record store identity, policy versions, recovery epoch, per-stream sequence, chain head, outstanding journal states, watermarks and a timestamp. Keep the original stores intact.
2. Use a consistent SQLite backup or a quiesced snapshot including WAL state for each hub, tracker, broker journal, worker state and local ledger. Use a quorum-consistent backup for rqlite. Include the ordered-session ledger and notification state. Encrypt, checksum and restrict the archive, with recovery keys managed separately.
3. Restore into an isolated environment with execution and outbound delivery disabled. Compare counts, identities, terminal states, chain heads, grants and attempts. Verify exported evidence with the matching trust bundle. Rebuild the tracker only from retained signed history. Reconcile all in-flight work against the original downstream system before resuming.
4. For storage growth, migrate the complete verified store onto larger storage. An empty hub will replay history and can hit the same cap. Before an event cap is reached, provision reviewed additional capacity or schedule a new enclave identity with fresh policies, credentials and operator approvals. Archive the previous identity read-only with a recorded old-to-new boundary. Never truncate a chain, clear nonces, reuse an old authorization or drop journal rows to create space. Restoring an older approval state requires the recovery epoch and freeze procedure.
5. With operator approval, switch one failure domain at a time. Compare heads, verify health and run a synthetic request. Keep the old store fenced. If cutover fails, stop new work and reconcile differences before directing traffic back. Restore testing and explicit retention approval precede any retirement.

`export_evidence_bundle` returns session-specific grants and attestations with **ledger-wide event history**. Its wrapper reports `event_scope`, `event_count` and `session_event_count`. Protect the entire export as cross-session evidence. Use only the nested `bundle` for the existing offline verifier. A tenant-only export would require a separately verifiable proof format.

## Execution recovery and compatibility

For ordered-session history, use the [owner's passive inspection procedure](TERMINAL_SESSIONS.md#passive-snapshot-inspection) on an approved offline snapshot. Status and list handlers can reap deadlines. The inspection report is always on hold and cannot settle an attempt.

### Separate infrastructure readiness decisions

| Path | Public capability | Evidence and owner decisions before activation |
|---|---|---|
| Network inventory and qualification | [Synthetic diagnostics and fixture qualification](UNIFI.md). The injected reader has no HTTP implementation. Legacy list and detail observations cannot establish effective rule ordering or complete references. | Approve a site-bound read route and independently verify every directed pair, references, effective isolation and actual network coverage. Resolve unsupported shapes and role mappings. Separately approve exact effects and supervised recovery before any change. |
| Disposable guest lifecycle | The ledger recognizes a virtualization worker identity. The shared policy helper includes start and stop checks and container-specific destruction checks. These provide no qualified virtual machine lifecycle or seed media handler. | Review a separate isolated handler for the exact stopped source, independent clone, constrained local storage, sanitized state, no inherited connectivity or credentials, exclusive durable target lease and ownership proof. Bind each lifecycle operation and each media stage, attachment and removal to a separate reviewed effect and readback. Verify stopped state before destruction. Retain the lease and hold on ambiguous outcomes. |

For both paths, keep the existing authority and worker scope unchanged. Require independent review of the handler and its failure recovery, explicit authorization for trust changes, and the applicable human approval tier for each action. Rehearse interruption and lost replies without retrying a mutation. A passive history report cannot substitute for handler evidence.

For journal clients, migrate checks of the old reporting-only `ok` to `reported`. The new `ok` requires confirmed execution. Compare `execution_outcome` with the server's `outcome`. A known failure may be fully reported. If `requires_readback` is true, freeze dependent steps and have the service owner establish the actual effect independently.

Run `gatedagent-claim` with the original protected journal, VIP, TLS name and token file. Use `status` for inspection and `reconcile` to resolve outstanding reports. A confirmed `ABORTED_BEFORE_EXEC` requires checking all broker records and the original plan, then retiring the original before proposing a new ID for fresh approval. Never re-execute an ambiguous or started attempt. Follow the [ordered worker recovery procedure](SESSION_PILOT.md#recovery). Ordered workers should first redeliver persisted completions. Only `STARTED` and `OUTCOME_UNKNOWN` attempts qualify for independent outcome readback via `deliver_reconciliation`. Preserve [unresolved reservations and undecided epochs](TERMINAL_SESSIONS.md) for owner review.

## Standalone housekeeping

On a standalone SQLite portal without hub sync, run this foreground command from the portal account during routine maintenance. Use the same policy, peer, time checks and existing database as the running portal. Hub sync already performs this work for connected deployments.

```sh
gatedagent maintain --policy /etc/gatedagent/policy.json --peer-kid primary-p1 \
  --sqlite-db /var/lib/gatedagent-review/portal.db --require-ntp-sync
```

The command reports the number of expired pending and ready plans and pruned ephemeral sign-in records. It leaves executing work untouched. A second pass should report zeros when no further deadlines have passed. The command installs no scheduled service.

## Release evidence

Record the exact Git commit, environment, versions, owner, timestamps, outcome and redacted artifacts for each check. Require the Python, browser, deployment, Windows and image jobs before merge. Configure required checks in repository settings. Track these additional supervised tests separately.

- Fresh provider login, enrollment, second device, logout, passkey login, approval and denial using a real authenticator.
- Tenant escalation, independent second reviewer and confirmed origin outcome, including restart after persistence and before relay.
- Loss of a voter endpoint, a portal and a hub in separate production-like drills. Measure recovery time, compare chain heads and verify one final outcome with no repeated effect.
- Linux unit sandbox, certificate renewal, expiry observation, new handshake and restart. Verify the original private key stayed read-only.
- Isolated restore, clock loss and recovery, capacity alarms, interrupted reporting and readback under peak representative load.

Keep deployment gated until the owners sign off on these results.
