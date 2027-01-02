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

## Offline replay acceptance

From a clean development checkout run `python -B -m pytest tests/test_unifi_replay.py`, then `python -B -m pytest tests`. The synthetic example in `transcript()` is the input contract. It models these official resources using a restricted local projection.

- [Application info](https://developer.ui.com/network/v10.5.67/getinfo), [network overview](https://developer.ui.com/network/v10.6.106/getnetworksoverviewpage) and [network details](https://developer.ui.com/network/v10.5.67/getnetworkdetails) inform version, VLAN and zone correlation. The fixture supplies already normalized subnets and independent build evidence.
- [Firewall zones](https://developer.ui.com/network/v10.5.67/getfirewallzones), [policies](https://developer.ui.com/network/v10.6.109/getfirewallpolicies) and [per-pair ordering](https://developer.ui.com/network/v11.0.97/getfirewallpolicyordering) inform the membership and direction checks. Only a synthetic subset of user policies is represented. Full system rules, condition evaluation and enforced order still need independent verification.

These references span different releases. No claim of compatibility with any deployed build follows from them. No raw exports, private data, API keys or transport URLs belong in this project.

1. Create a disposable worker database. In the trusted Python test harness construct `Pin(site, version, build, digest(profile))` with a synthetic canonical site UUID also used for the profile site. Use one reviewed `unifi-replay-v1` shape. Bind a `Replay(pin, profile, read, clock)` instance as the observation source to `Qualification`. The operator's read function returns one immutable UTF-8 JSON capture of at most four MiB. Use a common test clock. There is no configurable production entry point.
2. Keep all evidence synthetic. The read projection requires nonempty paginated networks, zones and user policies, exact offsets, stable revision, distinct IDs and an order for every directed pair, even empty pairs. It checks both directions of membership. Its explicit assumptions include one private subnet and one zone per network. It rejects empty policy inventories and controls it cannot represent. Supply IPAM, reservations, topology, guards and host facts separately in the same capture. The digest binds that entire capture, including timing and reader fields, into the existing signed preview. The typed capture identifies consistent data, without proving authenticity or completeness of an upstream export.
3. Use the existing preview and single-step approval flow above. Preserve one exact capture during the rehearsal. Replacing even a rule's enabled flag invalidates the plan. The modeled owned delta remains in SQLite, separate from the background replay. Successful readback describes only this model. A changed pin or normalized-only reader cannot reopen the same database.
4. Reopen that database independently with the same pin and a separate `Replay(..., supervisor=True)` reader. `Fixture.wait_for_recovery()` performs a single foreground wait outside the transaction. It installs no service. The operator must invoke it for the current lease. The deadline covers the simulated change, including close handoff. Supply two independently sampled supervisor captures, first at or after the deadline, then a higher sequence and a later timestamp after the inverse. Their background must agree. Reusing worker data, backdating evidence or merely advancing a timestamp is invalid. Capture identity and separation are simulated. No runtime isolation is claimed.
5. A waiting replay observer can follow only a linked close with the original deadline, exact previous attempt, target and generation. Direct checks reject stale tickets. For `STALE_TICKET` stop and check the active lease. An unrelated successor needs its own supervisor invocation. For `TIMER_UNCONFIRMED`, missing reads, uncertain completion or `HOLD`, preserve the database and stop for owner reconciliation. Replay failures can leave the transaction pending until a separate supervisor check.

### Network 11.1.69 synthetic response rehearsal

Run `python -B -m pytest tests/test_unifi_network.py`. The executable example `responses()` in that file builds a complete synthetic capture. This opt-in alternative to `transcript()` uses the 11.1.69 OpenAPI definitions linked below. It exercises a closed subset of GET response shapes. It cannot read or change a controller.

Use the existing inventory-only worker or the isolated Python rehearsal above with a new disposable database. Set the operator pin's `contract` to `unifi-network-11.1.69-offline-v1` and `version` to `11.1.69`. Keep the independent site UUID, build and profile digest. The worker still requires a byte digest for the whole file. The original contract remains the default. Neither parser falls back to the other. No new MCP method, scope or credential is needed.

The top-level object has exactly `pin reader sequence observed_at revision evidence zoneRoles info networks networkDetails networkReferences zones policies ordering`. Each response frame contains `siteId revision body` plus the request keys below. Only `body` models the documented JSON. The site, exercise revision, path and query context belong to the harness. They cannot prove authentic origin, simultaneous reads, absence of filtering or an API revision fence. Keep a single frame for `info` and an array of frames for each other response set. Lists use consecutive pages of `offset limit count totalCount data`. Include every page and every ID exactly once per collection.

| Official 11.1.69 read | Available in the body | Translation and independent requirements |
|---|---|---|
| [Info](https://developer.ui.com/network/v11.1.69/getinfo) | `applicationVersion` | Require exact version. Supply build, site binding, reader identity and freshness separately. |
| [Networks](https://developer.ui.com/network/v11.1.69/getnetworksoverviewpage) | ID, name, management, default, enabled, VLAN, metadata origin and optional gateway `zoneId` | Require GATEWAY and a zone. VLAN 1 only for the default network. Upper bound 4009. Check protected VLANs. |
| [Network details](https://developer.ui.com/network/v11.1.69/getnetworkdetails) | Shared fields, gateway flags and IPv4 host address, prefix length and auto-scaling flag | One frame per `networkId`. Match every shared field. Derive the private subnet from a usable static host and /8 through /30. Require cellular backup, Internet, isolation and mDNS booleans. Reject aliases, DHCP, NAT, IPv6 and other additional fields. Omission cannot establish that a service is disabled. |
| [Network references](https://developer.ui.com/network/v11.1.69/getnetworkreferences) | `referenceResources` with resource type, positive count and optional reference IDs | One frame per `networkId`. Only an explicit empty array passes. Any row blocks this rehearsal even without IDs. Never remove rows to make a capture pass. Independent dependency checks still apply. |
| [Zones](https://developer.ui.com/network/v11.1.69/getfirewallzones) | ID, name, metadata origin and `networkIds` | Cross-check membership in both directions. Supply `zoneRoles` as one distinct zone UUID for each of management, internal, gateway, external, vpn and other. Exactly six zones. Check raw names and management VLAN placement. |
| [Policies](https://developer.ui.com/network/v11.1.69/getfirewallpolicies) | ID, name, index, enabled, logging and flow flags, metadata, action, IP scope and nested zone IDs | Only user-defined IPv4 zone pairs, BLOCK or ALLOW with explicit false `allowReturnTraffic`. Reject filters, schedules, system and derived rules. Index cannot substitute for ordering. |
| [Ordering](https://developer.ui.com/network/v11.1.69/getfirewallpolicyordering) | `orderedFirewallPolicyIds` with before and after system-defined arrays | Require both query keys `sourceFirewallZoneId` and `destinationFirewallZoneId` per frame. Cover all 36 directed pairs including self and empty pairs. Account for every rule exactly once, including disabled rules. |

Use fixture labels and canonical UUIDs. Retain the existing independent `evidence` fields for prefixes, routes, reservations, clients, trunks, host, dependencies, endpoints and checks. Neither boundary roles nor effective isolation, applied rule order, connectivity, L2 and IPv6 guards or recovery readiness can be inferred from these bodies. Both approval and recovery digests include original response content and grouping, even for flags absent from the normalized view. Only the recovery background omits reader, observation time and sequence.

On a context, coverage, field or version error, inspect the synthetic producer against the pinned contract. Hold on missing evidence, dependencies or unsupported shapes. Preserve original inputs, approvals and recovery receipts. A new exercise needs a fresh complete capture, updated inventory digest and new review. Never reuse approvals across changes. Live compatibility, conditional writes, empty-zone behavior, independent recovery and adoption of any expanded privilege need separate qualification.

### Read-only diagnostics for Network 11.1.69

Use `hitl_mcp_proxy.unifi_replay.diagnose(raw, site=synthetic_uuid)` in an isolated Python test harness. It accepts bytes only. It has no worker configuration, MCP tool, network connection, credential or grant path. Even an empty finding set has `mode="diagnostic_only"` and `grantable=False`. A diagnostic cannot establish a complete site inventory, effective policy, device identity, safe rollback or permission to proceed.

The exact envelope has `contract` set to `unifi-network-11.1.69-diagnostic-v1`, plus `revision info networks networkReferences zones policies ordering`. Use the same response frames as the rehearsal above, with synthetic UUIDs and fixture labels. Exclude worker pins, network details, independent evidence and role bindings. The example builders in `tests/test_unifi_diagnostic.py` create both a clean case and a larger case.

- Supply one report for every gateway overview, even when `referenceResources` is empty. The result groups references by network UUID and resource type. Count-only entries have `ids=None`. A supplied list requires exactly the reported number of distinct canonical UUIDs. Positive counts fit signed 32-bit integers. The local limit per list is 4,096 IDs. A positive count remains a dependency, regardless of ID availability.
- Supply every zone and its members. Gateway overviews still require matching zone IDs. Each member may occur once across all zones. Unmatched IDs appear in `unresolved_members` by zone. They can indicate missing networks or other membership types. Do not infer a WAN, VPN, trust role or access path. Resolve independently before assessing a change.
- The `policies_by_origin` maps separate USER_DEFINED, SYSTEM_DEFINED and DERIVED. Only user rules occur in `user_order`. Supply both groups for every directed pair, including self, empty pairs and disabled rules. Missing, repeated or misplaced user IDs and any system or derived ID in these lists stop the read. Map iteration and policy index cannot establish system or derived ordering. A policy-free capture requires one explicit page with zero offset, total and count, empty data and a positive limit.
- Keep the entire capture within four MiB, with 1–256 networks, 1–32 zones, up to 4,096 total memberships and 0–1,024 policies. Each page limit is 1–256. These are local ceilings. Pair count grows with the square of zone count. The byte ceiling can apply first. The large regression case uses 12 zones, 144 pairs, 22 networks and 450 policies across nine pages.

Only the simple IPv4 actions above are represented. Unsupported management types, additional fields, nested scopes, schedules and unsupported actions stop the read. Preserve the input and record the hold code. Do not filter out offending records to get a result. The qualification reader still requires its original six roles, empty references, user policies only and all independent evidence.

From the checkout with the package and test dependencies available, run `python -B -m pytest tests/test_unifi_diagnostic.py`. For a minimal worker rejection example, run this from the checkout in the same isolated test environment.

```python
import sys
sys.path.insert(0, "tests")
from test_unifi_diagnostic import example, inspect
from test_unifi_network import responses
from test_unifi_replay import encode
from hitl_mcp_proxy.unifi_plan import Hold
from hitl_mcp_proxy.unifi_replay import Replay

profile, pin, _ = responses()
report = inspect(example())
assert report["grantable"] is False
try:
    Replay(pin, profile, lambda: encode(report), lambda: 1000)()
except Hold as exc:
    assert str(exc) == "INVALID_FIELDS"
else:
    raise AssertionError("diagnostic reached the replay worker")
```

The automated worker test also supplies the correct file digest to the inventory handler, wraps each payload as a normalized observation and checks the qualification worker's inventory, preview and resolution methods. The rejection depends on the closed contracts and remains in force for both clean and occupied examples.

### Injected site inventory for Network 11.1.69

Use the public Python reader for an **offline diagnostic review**. No HTTP implementation, credentials, service configuration, broker route or MCP tool is supplied. The caller is a trusted test harness. Supply synthetic data only. Run `python -B -m pytest tests/test_unifi_site.py` or try this from the checkout with the test dependencies available.

```python
import sys
sys.path.insert(0, "tests")
from hitl_mcp_proxy.unifi_site import read_site
from test_unifi_site import SyntheticGet, SITE

review = read_site(SyntheticGet(scale=True), site=SITE, page_size=50)
assert review["status"] == "HOLD" and review["grantable"] is False
assert review["coverage"]["directed_pairs"] == 144
assert review["coverage"]["policies"] == 447
print(review["coverage"], review["holds"])
```

The callback signature is `get(request: Request) -> Reply`. The frozen request has `method="GET"`, a relative `path` beginning with `/v1/` and a `query` tuple of name/value pairs. Return `Reply(request, 200, body_bytes)` with that exact request instance and UTF-8 JSON. The callback owns response correlation, bounded reading and timeouts. The library validates the returned bytes. Object identity detects swapped envelopes only. It cannot authenticate a body or enforce the behavior of arbitrary injected Python code.

On each of two passes, the reader requires matching [application info](https://developer.ui.com/network/v11.1.69/getinfo) at `/v1/info`. All other paths are relative to `/v1/sites/{siteId}/` for the supplied canonical UUID.

| GET path | Coverage |
|---|---|
| [networks](https://developer.ui.com/network/v11.1.69/getnetworksoverviewpage), [firewall/zones](https://developer.ui.com/network/v11.1.69/getfirewallzones), [firewall/policies](https://developer.ui.com/network/v11.1.69/getfirewallpolicies) | Unfiltered pages with integer offset and limit. Local page size 1–200, default 50. Require full intermediate pages, a correctly sized last page, consistent totals and unique IDs. |
| [networks/{networkId}](https://developer.ui.com/network/v11.1.69/getnetworkdetails) and [networks/{networkId}/references](https://developer.ui.com/network/v11.1.69/getnetworkreferences) | One matching gateway detail and one reference report per overview. Require disjoint private IPv4 prefixes. Preserve count-only and ID-bearing dependencies. |
| [firewall/policies/ordering](https://developer.ui.com/network/v11.1.69/getfirewallpolicyordering) | Every directed pair via sourceFirewallZoneId and destinationFirewallZoneId, including self and empty groups. Check user-defined order only. |

Use the shape and collection limits above. Additional local ceilings are one MiB per reply, four MiB of raw replies per pass, four MiB for the assembled diagnostic envelope and 2,849 calls per pass. No retries. The 12-zone sample has 22 networks, 447 policies, nine policy pages and 144 pairs. At page size 50 it makes 200 calls per pass, 400 total. These counts describe the synthetic example only.

**Review contract.** The dict contains mode, grantable, status, holds, version, sample_digest, coverage, networks, zones and diagnostic. Coverage counts networks, details, reference_reports, zones, policies, directed_pairs, network_pages, zone_pages, policy_pages and requests_per_pass. Networks are keyed by UUID with id, name, vlanId, subnet, firewallZoneId, enabled, gateway and flags. Zones retain their validated rows by UUID. The nested diagnostic is the existing `diagnose` result with a synthetic `sample` grouping label. The sample digest covers the ordered GET paths, queries, statuses and complete canonical bodies, including flags outside the summary. Different JSON object key order is immaterial. Equal reads cannot prove an atomic snapshot, authenticity or freshness.

All reviews carry UNQUALIFIED_SITE and EFFECTIVE_POLICY_UNVERIFIED. Additional holds flag unresolved members, active dependencies and a zone count outside the six qualification roles. Six zones alone cannot prove role bindings. Compare network and membership coverage with independent allocation, device binding and trunk evidence in the owning integration. Never treat missing evidence or a clean review as permission.

**Failed reads.** A raised `Hold` returns no partial review. For SITE_TRANSPORT, SITE_STATUS or SITE_CORRELATION check the synthetic callback and request identity. For PAGE_CONTEXT, INCOMPLETE_PAGE or SITE_READ_LIMIT inspect pagination and size limits. For VERSION_MISMATCH, shape errors or unknown fields preserve the input and stop. For SITE_DRIFT reconcile the two samples before repeating the entire exercise. Never drop a row, substitute an empty response, combine partial passes or convert the report into worker evidence.

### Advisory for a legacy list and detail catalog

Use `hitl_mcp_proxy.unifi_advisory.classify(raw)` to count **invented feature summaries only**. This is a local vocabulary for studying gaps when separate ordering and dependency methods are absent. It makes no claim about the wire format or behavior of any provider. There is no collector, converter, site input, MCP route, grant or worker configuration. Never include live records, names, addresses, group identifiers, URLs, credentials or site topology.

Run `python -B -m pytest tests/test_unifi_advisory.py`. From a checkout with test dependencies available, the synthetic builder demonstrates the distinction between explicit empty, unknown and missing self-pairs.

```python
import json
import sys
sys.path.insert(0, "tests")
from hitl_mcp_proxy.unifi_advisory import classify
from test_unifi_advisory import exercise

result = classify(json.dumps(exercise()).encode())
assert result["mode"] == "advisory_only"
assert result["status"] == "HOLD" and result["grantable"] is False
assert result["address_occupancy"] == "UNKNOWN"
assert result["pairs"]["self"] == dict(expected=3, empty=1, unknown=1, unobserved=1, nonempty=0)
print(result["coverage"], result["gaps"])
```

The input is one UTF-8 JSON object of at most four MiB with exactly these fields.

| Field | Invented shape |
|---|---|
| contract | `synthetic-list-detail-advisory-1` |
| capabilities | Distinct offered operations from `network_list network_detail zone_list pair_list policy_list policy_detail`. Pair observations describe coverage only. |
| evidence | One state per operation above, plus `effective_order` and `references`. An unavailable method requires UNAVAILABLE and zero sampled records. For an offered method use OBSERVED or PARTIAL with records, otherwise MISSING, UNKNOWN or OBSERVED_EMPTY. For effective order and references use UNAVAILABLE, UNKNOWN, MISSING, PARTIAL or OBSERVED_EMPTY. All leave the respective evidence incomplete. |
| zones | Number of observed synthetic zone slots, 0–32. Zone numbers range from 1 through this count. Zero slots cannot establish full coverage. |
| pairs | Unique directed records with `source destination state`. Both slots are required. EMPTY means an explicit empty observation for this pair. NONEMPTY and UNKNOWN are distinct. Omission is unobserved. No rule, list index or missing observation counts as an empty pair. |
| networks | Up to 256 records with `slot listed detailed kind default zone`. Kind is LAN, VLAN_ONLY, WAN, VPN, OTHER or UNKNOWN. Default is a separate boolean or UNKNOWN. Zone is a slot, NONE or UNKNOWN. |
| policies | Up to 1,024 records with `slot listed detailed source destination enabled family action selectors`. Source and destination are zone slots or UNKNOWN. Enabled is boolean or UNKNOWN. Family is IPV4, IPV6, BOTH or UNKNOWN. Action is ALLOW, BLOCK, REJECT, OTHER or UNKNOWN. |

Use a unique positive integer slot per network or policy within the respective bound. The booleans listed and detailed identify which samples contained that slot. At least one must be true. Missing or extra detail records are counted independently. Policies, including disabled policies, cannot contradict an explicitly empty directed pair.

Each policy has 0–32 selector occurrences. An empty list describes an observed zone-only shape. Use an explicit UNKNOWN item when the scope is unknown. Each item has only `kind` from GROUP, NETWORK, ANY, PORT, PROTOCOL, STATE, OTHER or UNKNOWN. A CIDR item instead has `kind="CIDR"`, family IPV4 or IPV6 and an integer prefix within that family's width. A single-family rule must match its prefixes. No address is accepted. The /32 and /128 lengths count as host selectors. Shorter prefixes, including /0, count as broader scope. Neither host selectors nor broader scopes or group references establish address occupation or group contents.

The aggregate report returns sorted capabilities, evidence, coverage counts, self and cross pair totals, network and policy counts, selector occurrences, distinct policies per selector feature and gap codes. Absent histogram keys have zero occurrences. NON_SIMPLE counts policies with at least one selector feature. For example, two GROUP occurrences on one rule contribute two occurrences and one affected policy. No row, slot identifier or address is returned. Unknown categories, extra fields, duplicate keys or slots, inconsistent declarations and out-of-range inputs raise `Hold` without a partial result. An explicitly empty matrix still leaves order, dependencies and address occupancy unresolved. Neither input nor output is accepted as a replay or observation.

### Interrupted replay recovery

Run `python -B -m pytest tests/test_unifi_recovery.py` in the isolated development environment. This is a library-only rehearsal using synthetic time. The normalized fixture CLI remains a separate single check. The replay test uses independent processes, a disposable SQLite model and synthetic controller captures. The observer opens an existing store only. It has no ledger client, signing key, RPC method or controller connection.

1. Before expiry, a worker commits a checkpoint that includes the background digest. An expired grant cannot start another change. It cannot extend or cancel an existing recovery deadline. The observer waits outside the transaction and checks the original lease again. Preserve the original worker and ledger records.
2. At expiry the observer checks a fresh supervisor capture and reads the committed target over a separate read-only connection. It requires the exact allowed preimage, partial zone or postimage and generation. New references or changed ownership stop rollback. Zone membership, rule order and enabled-state changes block automatic network removal. An untouched retirement remains on hold. Never recreate a retired network.
3. The observer commits only the covered inverse and a checksum-bound `VERIFY_PENDING` marker together. If the observer stops, reopen with the same pin and resume verification with a fresh sample. No second inverse is allowed. Do not reset the database, edit the lease or advance timestamps by hand.
4. A separate read-only connection checks the committed result while the observer holds the writer lock. The final background capture must have a higher sequence and match the checkpoint and first capture. Its timestamp must be later than preparation and at least as recent as the start of postcommit verification, including after restart. A conflicting target, reference, generation, zone or policy produces `HOLD`. For a valid owned temporary rule, the only permitted direction is closure. Loss of management can still allow that closure when independent console evidence is intact. Any management disagreement, even restoration between samples, requires owner review. A hold after the commit can mean the exception is already closed.
5. `RECOVERED` is local model evidence only. It never signs an execution outcome, retries a mutation or clears `OUTCOME_UNKNOWN`. A missing signed completion still requires independent operator readback. Review the original attempt and both systems of record. Do not infer production timing, controller support or access from these tests.

The replay background and owned target are simulated separately. The read-only connections observe the same durable fixture database. This exercise demonstrates process interruption and commit ordering only. The operator must separately qualify an independent live recovery path, controller semantics and connectivity before relying on them.

### Inventory-only worker rehearsal

This optional worker reads one operator-selected **synthetic** capture. It never contacts a controller. Use a dedicated test directory and identity with the existing test gateway. Keep real infrastructure and credentials outside the exercise. No other worker configuration selects this mode.

Run `python -B -m pytest tests/test_unifi_inventory.py` for a complete example using the synthetic transcript generator. The worker config accepts exactly `domain` set to `unifi`, `worker_socket` set to a dedicated absolute path ending in `inventory-replay.sock`, and `unifi_replay_inventory`. That object contains only the full `profile`, a `pin` object with site, version, build, profile digest and contract identifier, and `capture_sha256` over the exact UTF-8 file bytes. Store the capture beside the config as `inventory.replay.json`. Require administrator-controlled directories. Check the configuration with `gatedagent-worker --config inventory.json --check`. This mode accepts no key, token, ledger, state, arbitrary destination or outcome override.

The only data call is the existing scoped `change_unifi_inventory` with an empty object. The worker allows only the local gateway peer. Its catalog advertises no mutation tools. It returns the normalized fixture observation with `read_only=true`, without a modeled owned state. It checks the file digest and freshness on every call. Replace expired synthetic data and the operator pin together for a new exercise. Stop for investigation on unexpected drift.

This is a worker boundary. The gateway can still offer its ordinary session tools. Never infer a new agent role, give this to the proposal-only test principal, share production credentials or treat this as a live inventory path.

### Separate policy proposal for persistent private consoles

**For independent owner review only.** The temporary listener authorization ends at teardown. It conveys no ongoing access. Any application phase needs a separately approved isolated substrate, exact endpoint ownership, an effective rule-order review and proven peer isolation including IPv6. Qualify each console independently after the empty guest has been removed and the original baseline verified.

Each proposed entry must bind one verified device identity and current source /32 to one authenticated private TLS endpoint /32 on TCP 443 with established replies only. Require a separate Class D, H1 or higher decision per entry with a named owner, purpose, absolute expiration, revocation procedure and tested inverse. Require a new review before renewal. No automatic renewal, offsite routing, shared default-subnet grant or raw backend access. Preserve application authentication, loopback backend binding, certificate validation and independently revocable device sessions. Verify private on-site connectivity, streaming, restricted mobile roles, peer isolation and rejection of unassigned devices. Confirm revocation ends active and future access without disrupting other devices.

Keep mobile access closed unless supervision can be separated from terminal access and file editing. Never route the approval portal through a console proxy. Preserve an independent management path.

Stop on binding drift, loss of independent management, failed isolation or unsupported clients. Preauthorize exactly which sessions and rules can be removed on failure or expiry. Prove timely enforcement without the broker before adoption. No permanent exception or associated execution tool is provided.
