# Changelog

All notable changes to GatedAgent will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Ordered session pilot
- Add an optional Linux MCP gateway, worker service, ledger and integrated passkey review. See the [pilot runbook](docs/SESSION_PILOT.md) and [MVP review](docs/MVP_REVIEW.md) before rollout.
- Require an explicit reviewer in trust exports and signed ID tokens with a configured provider algorithm. Rebuild existing trust snapshots before enabling the new services.
- Show all 100 recent audit events and keep incomplete worker outcomes separate from completed operations.

### Operational changes
- Resolve exact approval links, separate session links, group decisions by viewer eligibility and load versioned details on selection.
- Distinguish execution, reporting and readback. Broker callers that tracked reporting with `ok` must migrate to `reported`.
- Add clock, relay and tracker readiness, hub capacity forecasts and nonzero sync exits for degraded or failed cycles.
- Support local-only event retention and describe ledger-wide evidence scope.
- Add an OIDC enrollment overlay, role-specific systemd configuration, Linux-only command diagnostics, and CI for browser, Windows and deployment paths.
- Remove the unsupported game observation route. See [operations](docs/OPERATIONS.md) for migration and recovery.

### Added
- Responsive approval inbox with expandable phone reviews, a separate activity view, enclave health, searchable audit events, guided passkey management and browser appearance settings.
- Session-only `GET /api/audit` for the 100 most recent local events. Authenticated portal metadata now describes the deployed store and reviewer capabilities.

### Fixed
- Pending Stage 2 escalations render without the missing game-specific helper. Unknown delivery status suppresses duplicate decision controls.
- The browser queue includes all active local plans alongside recent history. Refresh preserves the selected request, keyboard focus and expanded details.

## [1.0.0] - 2026-12-25

### Added
- **Multi-Enclave FIDO2 Passkey Approval Plane (`enclave_approval`):**
  - Sovereign 3-voter `rqlite` Raft consensus backend and single-node SQLite quickstart mode.
  - Direct-TLS WebAuthn User-Verified (`UV=true`) passkey portal with OIDC PKCE session login and zero-downtime `SSLContext` hot-reload.
  - Compiled non-overridable policy security floors (`enclave-policy/v1`) supporting primary single-stage and isolated two-stage enclaves with custom action registries.
  - Multi-hub async/threaded synchronization (`hub_sync`), dripping-hub `read1` watchdog, `EstateTrackerDB` fork detection, fail-safe denial precedence, and clock-gate with denial exemption.
  - Broker claim & idempotent execution SDK (`broker_claim`) and config-driven zero-SSH per-peer CSR ACME certificate publisher (`cert_renew`).
- **Zero-Signing-Key Multi-Enclave Relay Hub (`gatedagent_hub`):**
  - Strict mTLS CN-bound SQLite WAL durable mailbox holding zero signing keys, with configurable primary enclave ID, admin CN, and bounded 1.5 MiB pagination.
- **Universal HITL Change Sessions (`hitl_core`, `hitl_ledger`, `hitl_gatekeeper`, `hitl_mcp_proxy`, `hitl_worker_sdk`):**
  - Ordered multi-step change sessions (`change_propose`, `change_run_step`, `change_amend`, `change_cancel`), config-driven 3-ring target protection tiers, standalone `SO_PEERCRED` Unix-socket ledger RPC service, MCP proxy, and offline worker verifier SDK.
- **AI Agent Integrations & Skills:**
  - Hermes Agent OOB approval plugin and framework-agnostic `OOBApprovalClient` (`hermes_oob_approvals`).
  - Portable Agent Skills (`skills/gatedagent-setup/SKILL.md` and `skills/gatedagent-approvals/SKILL.md`) enabling AI agents to install, configure, verify, and operate GatedAgent automatically.
- **Automated Provisioning & Deployment:**
  - `gatedagent init` PKI/mTLS/policy/compose/systemd generator and `gatedagent doctor` health/security verifier.
  - Automated Linux/macOS (`deploy/install.sh`), Windows (`deploy/install.ps1`), Docker Compose quickstart & HA stacks, and hardened systemd unit templates.
  - Public hygiene & leak scanner (`scripts/check_public_hygiene.py`) and GitHub Actions CI.
