<div align="center">

# GatedAgent

**Put a physical FIDO2 passkey tap between AI agents and privileged actions.**

Zero-trust, multi-enclave Human-in-the-Loop (HITL) approval plane, zero-signing-key relay hub, and ordered change-session framework for AI agents, MCP servers, and critical infrastructure.

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](https://www.python.org/)
[![Auth: FIDO2 WebAuthn UV](https://img.shields.io/badge/Auth-FIDO2%20WebAuthn%20UV-2ea44f.svg)](./docs/ARCHITECTURE.md)
[![CI](https://github.com/ryan-haver/gatedagent/actions/workflows/ci.yml/badge.svg)](https://github.com/ryan-haver/gatedagent/actions/workflows/ci.yml)

[Quickstart (60s)](#60-second-quickstart-docker-compose) ·
[Install with an AI Agent](#let-your-ai-agent-install--configure-it) ·
[Architecture](#architecture) ·
[Security Guarantees](#cryptographic-security-invariants) ·
[Docs](#documentation)

</div>

---

## The Problem

AI agents connected to MCP servers, cloud APIs, firewalls, databases, or Proxmox/Kubernetes clusters are one prompt injection—or one bad tool call—away from executing destructive operations silently.

Typical "approval" bolt-ons fall short:
- **In-process prompts** live inside the agent's own runtime and can be bypassed if the agent or prompt is compromised.
- **Slack / chat buttons** rely on bearer tokens and chat webhooks—no cryptographic binding between what the human saw and what the worker executes.
- **SSO / OIDC alone** conflates session authentication with hardware authorization.
- **Single-host approval servers** create a single point of failure and a single compromise blast radius.

## How GatedAgent Solves It

**GatedAgent** enforces a strict cryptographic boundary between *proposing* work, *authorizing* it, *relaying* signed state, and *executing* it:

| Capability | What GatedAgent Provides |
| :--- | :--- |
| **True Out-of-Band FIDO2 Passkeys** | Every privileged approval requires a fresh, User-Verified (`UV=true`) WebAuthn passkey assertion cryptographically bound to the exact canonical action digest (`plan_id`, `params_sha256`, `policy_digest`, `stage`, `nonce`). OIDC (Pocket ID, Keycloak, Authentik, Okta, etc.) handles session login **only** and can never sign an approval. |
| **Zero Keys Inside AI Agents** | Agent plugins and Python clients use a scoped broker credential. Only isolated workers hold downstream credentials and worker signing keys. |
| **Multi-Enclave Two-Stage Sovereignty** | Run one enclave or many isolated enclaves. Tenant enclaves enforce compiled, non-overridable two-stage floors (local owner Stage-1 tap → primary enclave Stage-2 tap) and **independently verify raw Stage-2 WebAuthn assertions** against pinned COSE keys—never blindly trusting a hub or relay. |
| **Zero-Signing-Key Multi-Hub HA** | 3-voter `rqlite` Raft consensus per enclave + multiple independent shared-nothing mTLS hubs (`gatedagent-hub`) holding **zero** signing keys + optional dual blind TCP relays + zero-SSH per-peer CSR ACME certificate hot-reload. |
| **Ordered AI Change Sessions (v2)** | Agents propose multi-step `1..N` bundles (`change_propose`), pause cleanly (`change_wait`), execute step-by-step (`change_run_step`) with read-only checks between steps, amend safely (`change_amend`), and emit offline-verifiable `.hitl.json` audit bundles (`hitl verify`). |
| **Automated Setup & Agent Skills** | One-command `gatedagent init` PKI/mTLS/policy generator, `gatedagent doctor` verifier, Docker Compose Quickstart & 3-voter replication labs, Linux/macOS/Windows installers, and portable `SKILL.md` Agent Skills. |

---

## Architecture

```mermaid
flowchart TB
    subgraph Humans["Human Approvers"]
        OIDC["OIDC Identity Provider<br/>(Pocket ID / Keycloak / Authentik / Okta)<br/>Session Login Only — Cannot Sign"]
        FIDO["FIDO2 / WebAuthn Passkeys<br/>User-Verified (UV=true) Hardware/Platform Tap"]
    end

    subgraph Primary["Primary Enclave (Stage-1 & Estate Tracker)"]
        Agent1["AI Agent / MCP Client<br/>(0 Signing Keys)"] -->|"Stage / Propose"| Broker1["Isolated Broker / MCP Proxy"]
        Broker1 -->|"Bearer / mTLS"| Peers1["Signing Peers (SQLite or 3-Voter rqlite Raft)<br/>Direct-TLS Portal + EstateTrackerDB"]
    end

    subgraph Hubs["Independent Zero-Signing-Key Hubs (No Shared State / No Hub VIP)"]
        H1["Hub 1 (mTLS TLSv1.3)<br/>SQLite WAL Mailbox · 0 Keys"]
        H2["Hub 2 (mTLS TLSv1.3)<br/>SQLite WAL Mailbox · 0 Keys"]
    end

    subgraph Tenant["Isolated Tenant Enclave (Two-Stage Sovereign)"]
        Agent2["Tenant AI Agent / Broker"] --> Peers2["Signing Peers (3-Voter rqlite Raft)<br/>Verifies Raw Stage-2 WebAuthn Locally"]
    end

    OIDC -.->|"OIDC PKCE Session"| Peers1
    FIDO ==>|"Direct-TLS Passkey Tap"| Peers1
    FIDO ==>|"Stage-1 Passkey Tap"| Peers2
    Peers1 <-->|"Outbound mTLS"| H1
    Peers1 <-->|"Outbound mTLS"| H2
    Peers2 <-->|"Outbound mTLS / Blind Relays"| H1
    Peers2 <-->|"Outbound mTLS / Blind Relays"| H2
```

---

## 60-Second Quickstart (Docker Compose)

Spin up a fully initialized, non-root GatedAgent stack (auto-generates offline mTLS Root CA, per-peer Ed25519 keys, validated policy, zero-signing-key hub, Direct-TLS portal, and mTLS hub-sync):

```bash
git clone https://github.com/ryan-haver/gatedagent.git
cd gatedagent
docker compose -f deploy/docker-compose.quickstart.yml up --build -d

# Verify basic and deep health (quorum, hub mTLS probe, certs, tracker)
curl -sk https://127.0.0.1:8443/healthz
curl -sk https://127.0.0.1:8443/healthz/deep
```

This checks service startup only. For a first sign-in, use the [OIDC lab configuration](./docs/QUICKSTART.md#first-sign-in) on the configured HTTPS hostname and port 443. See the [operator guide](./docs/PORTAL.md) for request review, activity, audit events and passkey management.

To evaluate the **3-voter `rqlite` Raft + 2-hub replication lab** locally:
```bash
docker compose -f deploy/docker-compose.ha.yml up --build -d
```

---

## Automated Native Install

### Linux & macOS
```bash
# Quickstart local SQLite install + automated PKI & policy generation + doctor check:
./deploy/install.sh --init ./gatedagent-deploy --domain approve.example.com --admin alice

# Production HA install (also downloads official MIT-licensed rqlite & lego binaries):
./deploy/install.sh --with-rqlite --with-lego \
  --init ./gatedagent-deploy \
  --domain approve.example.com --admin alice --peers 3 --hubs 2
```

### Windows (PowerShell)
```powershell
.\deploy\install.ps1 -InitDir .\gatedagent-deploy -Domain approve.example.com -Admin alice
```

### Multi-Enclave Two-Stage Provisioning (Single Command)
```bash
gatedagent init \
  --out ./my-estate \
  --enclave primary --domain approve.example.com --admin alice \
  --tenant team-a:approve.team-a.example.com:bob \
  --peers 3 --hubs 2 --hub-host 198.51.100.10

gatedagent doctor --dir ./my-estate
```

---

## Let Your AI Agent Install & Configure It

GatedAgent ships portable **Agent Skills** compatible with **Claude Code, Codex, Antigravity, Hermes Agent, Cursor**, and any `SKILL.md`-aware agent:

- **Automated Setup Skill:** [`skills/gatedagent-setup/SKILL.md`](./skills/gatedagent-setup/SKILL.md)
  > *"Read `skills/gatedagent-setup/SKILL.md` and install, configure, bootstrap PKI, and run `gatedagent doctor` to verify GatedAgent for my environment."*
- **Runtime Agent Protocol Skill:** [`skills/gatedagent-approvals/SKILL.md`](./skills/gatedagent-approvals/SKILL.md)
  > Teaches your operational AI agents how to propose plans, wait cleanly for passkey approval, obey `CANCEL_REQUIRED` locks, and reconcile `outcome_unknown` safely without blind retries.

---

## Integrate a Python agent

For ordered operations, the [Linux session pilot](docs/SESSION_PILOT.md) supplies a gateway, reviewer UI, ledger and worker. See the [MVP release checklist](docs/MVP_REVIEW.md). The single-plan example below uses a separate platform-supplied MCP broker. For an offline example and the boundaries between agent, gateway, portal and worker, see [Agent integration](./docs/AGENT_INTEGRATION.md).

```python
from hermes_oob_approvals.client import OOBApprovalClient

# Agent holds ONLY a scoped broker bearer token — zero passkeys or infra keys.
broker = OOBApprovalClient("https://broker.internal:8086", bearer_token="...")

result = broker.stage_and_wait(
    "stage_service_deploy",
    {"service": "payments-api", "image_tag": "v2.4.1"},
    timeout_seconds=180,
    auto_apply=True,
)
print(result)
```

For multi-step agent workflows (`change_propose` → human passkey tap → `change_run_step` `1..N` → `change_amend` / `change_cancel`), use `hitl_core`, `hitl_ledger`, `hitl_mcp_proxy`, and `hitl_worker_sdk` — see [docs/AGENT_INTEGRATION.md](./docs/AGENT_INTEGRATION.md).

---

## Cryptographic Security Invariants

1. **Zero Shared Signing Keys:** Every signing peer in a quorum generates and holds its own Ed25519 receipt/event keys and TLS private key locally; policy validation rejects shared keys at load time.
2. **Compiled Non-Overridable Floors:** Unknown manifest fields fail closed; non-primary enclaves cannot downgrade public-exposure or `require_two_stage_enclave` actions to single-stage approval, and owner/secondary principals must be strictly disjoint.
3. **WYSIWYS Passkey Binding:** WebAuthn challenges hash the canonical `plan_id`, `params_sha256`, `policy_digest`, `stage`, `principal_id`, and a single-use server nonce.
4. **Fail-Safe Denial Precedence:** Unsigned hub denials are always ignored; if both a valid signed denial and a valid approval appear across hubs for the same plan, **denial always wins**.
5. **Advisory-Only Hubs & Fork Detection:** Hubs hold zero signing keys and enforce strict mTLS `CN → (enclave_id, role)` scoping. `EstateTrackerDB` verifies Ed25519 signatures before deduplicating on `(enclave_id, seq)` and raises `FORK` (`gap_detected=1`) on any hash conflict.
6. **Dripping-Hub Isolation & Bounded Pagination:** Per-hub worker threads enforce a hard wall-clock `read1(16384)` streaming watchdog + `4 MiB` cap; hubs paginate at `1.5 MiB` JSON per page.
7. **Fail-Closed Clock Gate with Denial Exemption:** `--require-ntp-sync` enforces kernel NTP sync and monotonic `clock_hwm` for staging/approving/claiming, while `DENY`, `CANCEL`, `EXPIRE`, execution outcomes, and `FREEZE` remain exempt so clock drift can never block revocation.
8. **Zero-SSH Per-Peer CSR Cert Hot-Reload:** Ingress publishers renew pinned CSRs via `lego` DNS-01 and upload only public fullchains (`CN=cert-publisher`); peers pull strictly their own `peer_kid` and atomically swap `SSLContext` after verifying key match, SAN, CA chain, and monotonic `not_after`.

---

## Repository Map

| Path | Description |
| :--- | :--- |
| [`src/enclave_approval/`](./src/enclave_approval) | Core multi-enclave FIDO2 approval plane, Direct-TLS portal, SQLite/`rqlite` Raft store, multi-hub sync, broker claim SDK, zero-SSH CSR cert publisher, and `gatedagent` CLI (`init`, `doctor`, `portal`, `hub-sync`, `validate`, `keygen`) |
| [`src/gatedagent_hub/`](./src/gatedagent_hub) | Zero-signing-key mTLS approval hub (`gatedagent-hub`) |
| [`src/hitl_core/`](./src/hitl_core) | Universal HITL cryptographic core, canonical JSON, hard bounds, state machine, declarative 3-ring `TierPolicy`, and offline `.hitl.json` verifier (`hitl verify`) |
| [`src/hitl_ledger/`](./src/hitl_ledger) | Multi-step change-session ledger and `SO_PEERCRED` Unix-socket RPC daemon |
| [`src/hitl_gatekeeper/`](./src/hitl_gatekeeper) | Shadow policy evaluator for bounded Class-C envelopes |
| [`src/hitl_mcp_proxy/`](./src/hitl_mcp_proxy) | Downstream MCP adapter library for isolated workers |
| [`src/hitl_worker_sdk/`](./src/hitl_worker_sdk) | Offline worker cryptographic receipt & WebAuthn verifier SDK |
| [`src/hermes_oob_approvals/`](./src/hermes_oob_approvals) | Native Hermes Agent plugin + framework-agnostic Python `OOBApprovalClient` |
| [`deploy/`](./deploy) | Hardened non-root Dockerfile, Quickstart & 3-voter Docker Compose labs, `install.sh`, `install.ps1`, systemd unit templates, and example configs |
| [`skills/`](./skills) | Portable AI Agent Skills (`gatedagent-setup` and `gatedagent-approvals`) |
| [`scripts/check_public_hygiene.py`](./scripts/check_public_hygiene.py) | Automated leak, secret, and hygiene scanner enforced in CI |

---

## Documentation

- [Quickstart Guide](./docs/QUICKSTART.md)
- [Enterprise operations, recovery and release criteria](./docs/OPERATIONS.md)
- [Architecture & Cryptographic Invariants](./docs/ARCHITECTURE.md)
- [Production HA deployment and acceptance guide](./docs/PRODUCTION_HA.md)
- [AI Agent & MCP Integration Guide](./docs/AGENT_INTEGRATION.md)
- [Test-only proposal role for any agent](./docs/TEST_PROPOSER.md)
- [UniFi network qualification and recovery drills](./docs/UNIFI.md)
- [Release review and remediation evidence](./docs/RELEASE_REVIEW.md)
- [Zero-CLI Passkey Onboarding & Recovery](./docs/ONBOARDING_AND_RECOVERY.md)
- [Security Policy](./SECURITY.md) · [Contributing](./CONTRIBUTING.md) · [Changelog](./CHANGELOG.md)

---

## Third-Party Attributions & Licensing

**GatedAgent** is licensed under the **[Apache License, Version 2.0](./LICENSE)** (see [`NOTICE`](./NOTICE)).

GatedAgent is built upon and optionally orchestrates open-source libraries and infrastructure projects created by their respective maintainers—including `cryptography` (Apache-2.0 / BSD-3), `py_webauthn` (BSD-3), `rqlite` (MIT), `lego` (MIT), `Pocket ID` (BSD-2) or any standard OIDC provider, `Keepalived` (GPLv2, optional OS service), `HAProxy` (GPLv2, optional OS service), and `NetBird` (optional overlay). GatedAgent never vendors GPL/AGPL binaries into its codebase.

See **[`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md)** for full upstream attributions, URLs, and license boundaries.
