# AI Agent & MCP Integration Guide

GatedAgent is built from the ground up to put a cryptographic FIDO2 passkey boundary between AI agents and privileged infrastructure.

## Deployment responsibilities

For a first integration check, use the isolated [test_proposer role](TEST_PROPOSER.md). It accepts a fixed synthetic scenario and returns a simulation receipt. No access to a portal or worker is needed.

| Component | Owner | Responsibility |
| --- | --- | --- |
| Agent and Hermes plugin | Agent team | Propose a specific operation, show the pinned link, wait and report the result. Keep infrastructure credentials outside the agent. |
| MCP gateway | Platform team | Configure the supplied ordered gateway with per-client scopes. Supply a separate broker for single-plan stage/status/wait/apply tools. |
| Single-plan portal and broker | Operations team | Deploy the supplied portal and integrate the durable claim journal with the isolated executor. The portal serves HTTP approval APIs. |
| Ordered-session portal | Operations team, opt-in portal mode | Show the session ID, revision, exact ordered operations, prior completed steps and operator limits. Collect the session grant and deliver it to the ledger. |
| Ledger and domain worker | Infrastructure team | Run the ledger IPC service and configure the supplied worker under separate Linux identities. Resolve reviewed tools, verify grants, record outcomes and reconcile with independent readback. |
| Downstream MCP service | Service owner | Implement the approved tool, enforce scoped credentials and provide operation identifiers and reliable completion evidence. |

The Compose lab provides the single-plan portal, storage and relay components. The [Linux pilot](SESSION_PILOT.md) runs the ordered services. Pin the session link to the configured portal origin, for example https://approve.example.com/?cs=cs_1234567890abcdef. The Python example below requires a single-plan broker.

## 1. Framework-Agnostic Python Client (`OOBApprovalClient`)

Any Python agent (LangGraph, CrewAI, AutoGen, custom automation) can stage actions and await out-of-band human approval without holding any signing keys:

```python
from hermes_oob_approvals.client import OOBApprovalClient

broker = OOBApprovalClient("https://broker.internal:8086", bearer_token="...")
result = broker.stage_and_wait(
    "stage_service_deploy",
    {"service": "api", "image_tag": "v1.4.2"},
    timeout_seconds=180,
    auto_apply=True,
)
print(result)
```

## 2. Hermes Agent Native Plugin (`hermes_oob_approvals`)

Install the read-only plugin into your Hermes plugins directory:
```bash
./src/hermes_oob_approvals/install.sh /var/lib/hermes/plugins
```

Configure in `config.yaml`:
```yaml
plugins:
  enabled:
    - hermes-oob-approvals
  entries:
    hermes-oob-approvals:
      config:
        estate: primary
        profile_role: admin
        approve_base_url: https://approve.example.com
        change_session_base_url: https://approve.example.com
        trusted_broker_servers:
          - ops_broker
        auto_wait_enabled: true
        auto_wait_timeout: 180
        taint_lock_enabled: true
        block_skill_manage: true
```

## 3. Universal HITL Change Sessions & MCP Proxy

For ordered multi-step change workflows (`change_propose` → human passkey tap → `change_run_step` `1..N` → `change_amend` / `change_cancel`):
- **`hitl_core`**: Cryptographic verification, canonical JSON, hard bounds, state machine, declarative 3-ring `TierPolicy` (`GATEDAGENT_TIER_POLICY=/etc/gatedagent/tier-policy.json`), and offline `.hitl.json` verification (`hitl verify bundle.hitl.json --trust /etc/gatedagent/trust.json`).
- **`hitl_ledger`**: Network-less Unix-socket (`SO_PEERCRED`) ledger service separating gateway, approval portal, notifier, and domain worker UIDs.
- **`hitl_mcp_proxy`**: Python worker adapter library for calling downstream tools after ledger and worker checks.
- **`hitl_worker_sdk`**: Worker-side verifier that independently checks `/etc/gatedagent/FREEZE`, raw WebAuthn UV assertions, predecessor attestations, and single-use execution nonces.

### Runnable offline example

Run `python -m pytest -q tests/test_execution.py -k granted_session` after installing `.[dev]`. The [fixture](../tests/test_execution.py) registers a synthetic domain, resolves two operations, signs a test grant, submits one simulated change, interrupts reporting, restores the worker journal, reconciles by readback, amends and cancels the remaining work and verifies the evidence. Use the real portal for human approval and independent downstream observations for recovery.

Both clients accept a matching integer JSON-RPC ID over JSON or SSE, capped at 2 MiB per reply. Prefer `structuredContent` with a boolean `ok` and an explicit `state`. JSON object text is also supported. Return `{"ok":true,"state":"reconciled"}` only after confirming the effect. A synchronous legacy adapter may omit the state if it returns only after completion. Explicit failure halts execution. Submitted, ambiguous, missing or malformed outcomes require readback. An accepted submission may have `ok=true` at the tool level. Inspect the worker outcome and ledger acknowledgment before announcing completion.

## 4. Portable Agent Skills

Copy or point your agent at:
- `skills/gatedagent-setup/SKILL.md` — Automated install, PKI generation, and `gatedagent doctor` verification.
- `skills/gatedagent-approvals/SKILL.md` — Runtime protocol for safely proposing and executing approved operations.
