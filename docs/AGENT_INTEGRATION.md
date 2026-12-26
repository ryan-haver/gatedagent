# AI Agent & MCP Integration Guide

GatedAgent is built from the ground up to put a cryptographic FIDO2 passkey boundary between AI agents and privileged infrastructure.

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
- **`hitl_mcp_proxy`**: Transparent MCP proxy that enforces HITL policies in front of upstream MCP servers.
- **`hitl_worker_sdk`**: Worker-side verifier that independently checks `/etc/gatedagent/FREEZE`, raw WebAuthn UV assertions, predecessor attestations, and single-use execution nonces.

## 4. Portable Agent Skills

Copy or point your agent at:
- `skills/gatedagent-setup/SKILL.md` — Automated install, PKI generation, and `gatedagent doctor` verification.
- `skills/gatedagent-approvals/SKILL.md` — Runtime protocol for safely proposing and executing approved operations.
