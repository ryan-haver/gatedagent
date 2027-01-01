# UniFi isolated qualification

**Simulation only.** This worker mutates a disposable controller model inside its own test worker state database. It cannot contact a controller, attach guests or deploy firewall rules. There is no production enable switch. [Design, assessment and sources](UNIFI_PLAN.md) describe why. Keep any production site outside this exercise.

## Capability boundaries

| Operation | Input and constraints | Effect and recovery |
| --- | --- | --- |
| Inspect and plan | Server-selected fixture only. Complete normalized networks, prefixes, routes, reservations, clients, zones, policy order, trunk tags and dependencies. | Refuse stale observations, occupied addresses, overlaps, altered path or missing proof. No free-form queries. |
| install | One absent site/VLAN, empty host path, owner, approved private IPv4 prefix and verified upstream tags | Create an empty isolated zone then the dedicated network in the fixture. No DHCP, IPv6 routing, advertisements, discovery, internet or new connections. Remove only the matched owned delta on failure. |
| open_test | Isolated network, dedicated empty test guest only, verified tagged path and guest controls | Only the listed device /32s to the guest /32 on TCP 443 with established replies. Remove automatically on a **simulated supervisor check** at or after 300 seconds. A missing supervisor means no live qualification. |
| close_test | Exact owned temporary exception before its deadline | Remove that exception. Recovery can finish closing it. It can never restore access. |
| retire | Owned closed network without guests, dependencies or target host tag | Remove only the owned group. Stop for reconciliation on uncertain retirement. Never automatically recreate it. |

A profile pins the site, name, owner, VLAN, subnet, first usable gateway, empty guest, one to three named device addresses, ordered path, protected VLANs, host, management tag and H1 or H2 minimum. Profiles and observations are supplied by the operator, never in tool arguments. The narrow fixture models an already assessed private address space. It rejects unsupported data, including public addresses and aggregate default routes. Normalization is the operator's responsibility. Device labels and boolean readiness checks simulate previously verified facts. They do not prove physical identity or actual connectivity.

**Unavailable** — DHCP writes, custom firewall editing, policy reordering, unmanaged zone changes, switch or trunk writes, network updates, arbitrary restore, exposure, host administration and offsite use. The existing firewall classification does not change these limits.

## Integrate with the ordered pilot

Use a disposable, isolated [ordered pilot](SESSION_PILOT.md) including separate test trust, local databases, a test reviewer and the existing broker-unifi identity. Never share real sockets, keys, downstream credentials or the proposal-only role with this fixture. Use a reviewed checkout. The test suite constructs ephemeral identities and demonstrates the full flow without installing a service.

1. Run `python -B -m pytest tests/test_unifi_fixture.py tests/test_unifi_mcp.py` in the development environment. See `sample()` in the first test for the complete synthetic profile and observation. Set the timestamp when taking a new fixture observation. Do not relabel old inventory as fresh.
2. An isolated worker config uses exactly six nonempty string fields, `domain` set to `unifi`, `trust`, `key`, `state_db`, `ledger_socket`, `worker_socket`, plus a seventh `unifi_fixture` path to JSON containing only `profile` and `observation`. Check with `gatedagent-worker --config worker.json --check`. The standard worker command uses the same config without `--check`. Token files, endpoint URLs, generic manifests and outcome overrides are forbidden here. Use one test database for this one profile and keep the observation fixed for each preview through verification.
3. In the **test** gateway point the unifi domain at that worker's local socket. Grant only the necessary named scopes below to a dedicated test principal. Test using the existing stateless MCP gateway over TLS, Streamable HTTP POST to /mcp, JSON-RPC 2.0, negotiated revision 2025-06-18. Use a separately authorized client with its own test bearer token. Never include credentials in a proposal. Use tools/list and change_catalog to discover the current contract.

| MCP tools/call name | Closed arguments | Required scope |
| --- | --- | --- |
| change_unifi_inventory | `{}` | `unifi/fixture_inventory` |
| change_unifi_preview | `{"operation":"install"}` or another operation above | `unifi/fixture_preview` |
| change_propose | Standard title, rationale, one step below, optional session_minutes | `unifi/qualify_network` |
| change_status, change_wait, change_cancel | Original cs_id, optional timeout_seconds for wait or reason for cancel | Session owner using existing gateway checks |
| change_run_step, change_reconcile_step | Original cs_id and step 1. Include epoch 1 for run. | Session owner with `unifi/qualify_network` |
| change_unifi_evidence | Original cs_id only | Session owner with `unifi/fixture_evidence` |

The fixture step accepts exactly `operation` and `plan_digest`, a lowercase 64-hex SHA-256 copied from the preview. JSON Schemas are returned at runtime. The qualification scope includes **explicit execution after a human grant**. Never assign it to a proposal-only principal. For example, construct the arguments for change_propose as follows.

```python
preview = client.call_tool("change_unifi_preview", {"operation": "install"})
assert preview["ok"] and preview["plan"]["mode"] == "fixture"
request = {"title": "Review isolated installation", "rationale": "Empty network exercise",
           "session_minutes": 5, "steps": [{"domain": "unifi", "tool": "qualify_network",
           "params": {"operation": "install", "plan_digest": preview["plan"]["plan_digest"]}}]}
```

4. Review exact profile, before, after, affected paths, observation time, inverse and deadlines. A separate human must approve with a user-verified passkey at the required tier, Class D, H1 minimum. Existing stricter controls prevail. Deny the first trial and verify zero attempts. No amendments or mixed bundles. Duplicate pending proposals reuse the original session without extending time. Never infer approval from a preview or submit a step automatically.
5. For a fresh approved trial inspect status and request the one explicit step once. The worker independently checks the grant, nonce, signed resolution, identity and snapshot. Check the result and scoped evidence. Export the full event chain under the existing auditor role and run `hitl verify` with the corresponding trust snapshot. Final fixture results are digest-bound to worker attestations. Recovery after that result is separate local evidence. Keep original and recovery receipts together.

## Recovery drill

The existing worker commits the checkpoint and deadline before the first simulated write. The separate fixture supervisor entry point is `gatedagent-worker --config worker.json --fixture-supervise`. This is **one local check**, never a background scheduler or a real dead-man timer. The operator must provide fresh independent observations before the deadline check. The clock for an incomplete install is ten minutes. An open rule has the shorter five-minute deadline even if the approval expires earlier. Reopening the same state after a lost process preserves the outstanding lease. Exercise recovery with a separate instance as in the tests. Check console, management, isolation, original ordering and the absence of temporary access before closing.

- Stale inventory, missing guards or PLAN_DRIFT require new observations and a fresh proposal. Check the existing session before resubmitting.
- On interrupted submission, inspect change_status and change_reconcile_step. Redeliver the signed completion only. Do not retry a mutation. A confirmed rollback remains a failed attempt.
- If a worker dies before final reporting, an exact attempt and plan match can yield local_only evidence. This records the supervisor observation only. The ledger remains OUTCOME_UNKNOWN and requires operator review even if recovery is visible. For ledger_matched evidence the original verification and checkpoint must match the recorded outcome. Later recovery status is always local.
- HOLD, an unreadable checkpoint or unknown effects require operator review. Preserve the worker database and ledger. Do not force a restore, regenerate a receipt, declare success or change trust. Never overwrite external changes. The fixture exercises a subset of failure modes. Live supervision, recovery connectivity, exact API schemas and authority remain separate release gates.
