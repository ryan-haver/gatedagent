# Ordered approvals on a single Linux host

Use a dedicated test host, a private network and a reversible test resource. This is an opt-in pilot for one estate with one reviewer in the sample trust snapshot. The existing Compose lab and rqlite portal do not start these services. The session ledger and each worker use separate local SQLite databases. There is no automatic session failover. Keep ordinary single-plan traffic on its existing broker.

## Validate without activation

Run `python -B -m pytest tests/test_session_preflight.py tests/test_pilot_services.py` with development dependencies. These tests generate disposable material. The preflight tests invoke the actual ledger, worker and gateway check paths and intercept portal construction with a synthetic store. Do not use the portal startup command for a dry run. It can open a store before it checks the session flags.

Use `hitl_ledger.preflight.assess` with a separately confirmed reviewer roster and sanitized operator records. The `local()` example in the preflight test defines the typed inputs. Include each possible reviewer, even a standby. Supply one authoritative ledger endpoint, the ordered gateway and the ordered UniFi worker. The inventory-only fixture worker cannot fill this role. Host means one OS execution environment. Namespace means a common local socket view and peer identity domain. Record unknown evidence as `None`. Never substitute a matching number or path on another machine. Supply the exact expected RP hostname, realm and independently pinned trust file SHA-256. Keep deployment records in the private integration.

The evaluator checks for a single local layout. It cannot inspect real identities, files, links, kernel permissions, running processes, cryptographic keys or enrollment. Every result has `activation_allowed=false`. A HOLD lists the missing or conflicting evidence. OFFLINE_MATCH means the supplied metadata agrees. Record separately how each assertion was established and preserve the source revision. Always verify the following before an owner decision.

- The existing service environment determines the ledger database and socket. The sample unit overrides the executable defaults. Compare effective `HITL_LEDGER_SOCK`, `HITL_LEDGER_DB`, `HITL_TRUST_PATH` and `HITL_LEDGER_KEY` with all clients. Keep portal state, durable worker attempts and ledger state distinct. Never provision another authority to work around a missing socket.
- Require synchronized clocks, Linux peer credentials, local socket reachability and distinct service identities. Verify actual method permissions and parent directory traversal. Group write access alone does not authorize ledger calls. A remote reviewer needs independently reviewed architecture. Do not forward or expose the socket.
- Check the exact ledger signing key against ledger-v1, worker attestations against the registered domain, resolution enforcement, matching trust manifests, configured realm, RP, allowed HTTPS origin and active reviewer key, tier and owner. Confirm authenticated reviewer login, non-self approval, freeze behavior, signed evidence, recovery and backups. The check commands below each cover only part of this list.
- Portal session review requires Linux, TLS, both session options and matching trust. Both options absent leaves review disabled. The deep health check uses get_settings when enabled. A successful read alone establishes neither operational readiness nor agreement across peers. Test denial, expiration, replay protection, lost replies and failover in isolation.

The offline match covers explicit local database paths only. Unknown or external reviewer storage stays on hold for separate verification. The state and socket collision codes also flag missing path evidence.

## Prepare the host

1. Install from a reviewed checkout with `./deploy/install.sh --prefix /opt/gatedagent`. Use a host with systemd, Linux peer credentials and synchronized time. Verify `timedatectl show -p NTPSynchronized --value` reports yes.
2. Create non-login accounts with distinct UIDs for `broker-approval`, `broker-ledger`, `broker-fleet` and `broker-gw`. Give them access to the `gatedagent-ipc` group. Only these services need IPC access. Never run an agent as one of them. Copy the ledger, worker@, gateway and session-portal units from [deploy/systemd](../deploy/systemd) into the system unit directory and reload systemd. Leave the standard portal unit off on this host.
3. Keep /etc/gatedagent and its config files under administrator control. Allow directory traversal and read access to each service only as needed. The shared IPC group can read trust.json. It must never give all processes access to private keys or tokens. Use service-specific read ACLs and a root-only provisioning directory. Retain encrypted backups. The units create private state directories and group-accessible runtime directories.
4. Prepare the identity provider, redirect URI, DNS and browser-trusted TLS before generating a deployment. Configure /etc/gatedagent/oidc.json using the provider settings. Pin the exact issuer, client, HTTPS endpoints, callback `https://approve.example.com/auth/oidc/callback` and `sub_map` mapping the reviewer's provider subject to alice. The default `signing_alg` is RS256. ES256 and EdDSA can be selected explicitly. Supply the provider's HTTPS `jwks_uri` or allow discovery from the issuer. Check discovery and key rotation on the private network. The exchange uses [OIDC ID token validation](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) and [PyJWT](https://pyjwt.readthedocs.io/en/stable/api.html). There is no unsigned fallback.
5. Use `gatedagent init --out /root/pilot --domain approve.example.com --admin alice` in a fresh directory and run `gatedagent doctor --dir /root/pilot`. Use the actual review FQDN throughout. Install policies/primary.json as /etc/gatedagent/policy.json. Supply browser-trusted portal TLS material as keys/portal.crt and keys/portal.key. Restrict inbound 443 to reviewers. Complete oidc.json using the generated example. The first enrollment code expires 30 minutes after creation.
6. Immediately before enrollment install tokens/primary/bootstrap.token as /var/lib/gatedagent-review/bootstrap.token, private to broker-approval with the directory writable by that user. Keep the original secret out of agent storage. Set `SESSION_ARGS=` in /etc/gatedagent/review.env initially. Start gatedagent-session-portal.service, sign in and enroll the first passkey with the one-use token. Confirm it is active. This pilot unit assumes a single primary peer named primary-p1. Do not start it alongside an existing listener on 443. If the window closes, follow [first sign-in recovery](QUICKSTART.md#first-sign-in) on the unbootstrapped store. Never reset an enrolled database to reopen bootstrap.

## Provision and start

Use separate Ed25519 keys for the ledger and each worker. In a fresh, private directory, run the following once for each identity. Refuse existing names and preserve any incomplete pair for review.

```sh
umask 077
for name in ledger fleet; do
  test ! -e "$name.key" && test ! -e "$name.pub" || exit 1
  openssl genpkey -algorithm Ed25519 -out "$name.key" || exit 1
  openssl pkey -in "$name.key" -pubout -out "$name.pub" || exit 1
done
/opt/gatedagent/bin/hitl export-trust \
  --credentials-db /var/lib/gatedagent-review/portal.db \
  --owner alice --realm primary --rp-id approve.example.com \
  --ledger-pub ledger.pub --worker-pub fleet=fleet.pub --output trust.json
```

Install keys/ledger.key for broker-ledger, keys/fleet.key for broker-fleet and the reviewed trust.json in /etc/gatedagent. The export filters active credentials by owner and assigns H1. H2 requires independent hardware assurance and explicit trust administration. Never relabel ordinary passkeys as H2. Review existing sessions before credential retirement, revoke remaining authority, rebuild trust, restart all consumers and retain historical public snapshots for evidence verification.

Copy [worker-fleet.json](../deploy/examples/worker-fleet.json) and [gateway.json](../deploy/examples/gateway.json) into /etc/gatedagent. Install [release.adapter.json](../deploy/examples/release.adapter.json) in manifests/fleet. Review the endpoint, downstream verb, display, required fields, patterns, target, tier and recovery instruction. The sample assumes a test-only downstream MCP service implementing promote_test_build. Its account must be limited to that operation and test targets. Only broker-fleet reads keys/fleet.token. Use an HTTPS endpoint without embedded credentials, query or fragment. This worker checks mapping drift. Resource-level checks and authoritative readback belong to the downstream integration.

Set keys/gateway.crt and keys/gateway.key for the internal gateway hostname. The sample binds loopback. Expose only on an approved private interface. Give each workload an independent, high-entropy bearer token of at least 32 random bytes encoded as hex. Store only the lowercase SHA-256 hex digest of the exact encoded token without a trailing newline in token_sha256. Use a unique principal distinct from human identities and an explicit domain/tool list. Never send a downstream credential to the agent. The sample placeholder deliberately fails startup.

Run the checks as the respective service identities with /opt/gatedagent/bin on PATH. Start the ledger before the worker and gateway.

```sh
gatedagent-ledger --check
gatedagent-worker --config /etc/gatedagent/worker-fleet.json --check
gatedagent-gateway --config /etc/gatedagent/gateway.json --check
```

Set the following line in review.env. Omit the evidence flag unless this reviewer can see all ledger events.

```
SESSION_ARGS=--session-socket /run/gatedagent-ledger/ledger.sock --session-trust /etc/gatedagent/trust.json --evidence-admin alice
```

Start gatedagent-ledger.service and gatedagent-worker@fleet.service, restart gatedagent-session-portal.service and start gatedagent-gateway.service. Check that /healthz/deep reports session_ledger available, then check change_catalog separately. Readiness measures ledger access. It does not establish downstream availability. The session daemon uses /var/lib/gatedagent-sessions/ledger.db. Never point it at the portal database. Quiesce and archive any pre-pilot session installation before switching paths. Finish or cancel legacy unsigned proposals first.

## Agent acceptance

The gateway implements stateless tools-only JSON responses over [MCP HTTP transport](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports) for provisioned service clients. Use HTTPS POST /mcp. Browser-origin calls, streaming subscriptions and automatic client registration are outside this pilot.

```python
from hermes_oob_approvals.client import OOBApprovalClient

def propose(token):
    client = OOBApprovalClient("https://broker.example.com:8086", token)
    catalog = client.call_tool("change_catalog")
    if not catalog["ok"]:
        return catalog
    return client.call_tool("change_propose", {
        "title": "Promote API build 17 in test",
        "rationale": "Check the pilot deployment",
        "session_minutes": 15,
        "steps": [{"domain": "fleet", "tool": "promote_build",
                   "params": {"service": "api", "build": 17}}],
    })
```

Show the returned approval_url only after confirming its origin and exact cs_id. Use `client.call_tool("change_wait", {"cs_id": cs, "timeout_seconds": 180}, timeout=195)`. A wait can end while approval is pending. Check status again. A separate reviewer should inspect the target, destination, parameter JSON, order and limits before using the passkey. Deny the first trial and confirm zero downstream calls.

For a fresh, explicitly approved trial in ACTIVE state, request only the current cursor with `client.call_tool("change_run_step", {"cs_id": cs, "step": cursor, "epoch": revision}, timeout=75)`. Confirm the operation independently and inspect change_status. A changed tail requires change_amend with cs_id, from_step, steps and reason and another human decision. CANCEL_REQUIRED requires change_cancel. Revoke stops remaining steps. A started operation can still finish.

## Check the running configuration

The pilot unit sets `HITL_LEDGER_SOCK=/run/gatedagent-ledger/ledger.sock` and `HITL_LEDGER_DB=/var/lib/gatedagent-sessions/ledger.db`. A manually launched ledger without those variables still uses the legacy paths `/run/gatedagent/ledger.sock` and `/var/lib/gatedagent/sessions/ledger.db`. Check the service environment before maintenance. The ledger's `--check` validates key identity and reports its resolved paths. Verify runtime reachability through deep readiness and the agent catalog.

## Recovery

Check the exact attempt status before following a readback prompt. For `RESERVED` with no deliverable journal record, preserve the hold. The worker readback procedure below applies only to `STARTED` or `OUTCOME_UNKNOWN`. See [terminal sessions and unresolved reservations](TERMINAL_SESSIONS.md).

Use the attempt status and outcome alongside the session state. A successful late operation can coexist with a revoked session. For `DELIVERY_DEFERRED` wait until the indicated Unix time before asking for reconciliation. For `LEDGER_COMPLETION_PENDING` restore connectivity and reconcile. Neither outcome permits a second run. A confirmed failure or drift can require a fresh amendment and review. An unknown effect requires independent observation. Never infer success or failure solely from the cursor.

- On transport interruption or unknown effect, stop. Inspect change_status. Use change_reconcile_step with cs_id and step to redeliver stored completions. Restarting a worker with its original database also attempts redelivery. Neither action repeats a mutation.
- For READBACK_REQUIRED, reconcile the downstream system of record with the exact attempt. If the result cannot be established, leave it unresolved. An authorized operator can run `gatedagent-worker --config /etc/gatedagent/worker-fleet.json --readback /path/to/observation.json` as the worker account with its IPC group. Use the original state directory. Provide cs_id, epoch, step, attempt_id, step_digest, observed_target, outcome (succeeded or failed) and a result object with evidence_ref. Obtain identifiers from the reviewed revision and attempt. Do not accept an agent's account as evidence. Read status again.
- Authorized reviewers can export a .hitl.json file from the linked session. It includes the full ledger event chain across sessions. Treat it as restricted. Run `hitl verify session.hitl.json --trust trust.json` against the corresponding trusted snapshot. Separately preserve the current ledger head and correlate the worker result with external records. Offline verification alone cannot establish freshness or the physical effect.
- To pause, place /etc/gatedagent/FREEZE under administrator control, stop new gateway traffic and account for every started operation. For rollback, archive all original databases and key versions, turn off the pilot gateway and workers after reconciliation, clear SESSION_ARGS, restart the portal and stop the session ledger. Preserve the deployment's original single-plan configuration. Follow [operations](OPERATIONS.md) for restore and release gates.
