# Security Policy

## Threat Model Summary

GatedAgent is designed for **zero-trust Human-in-the-Loop (HITL)** authorization of privileged infrastructure and AI-agent operations. Core security invariants include:

1. **No Shared Signing Keys:** Every enclave voter generates and holds its own Ed25519 receipt/event keys and TLS private key locally. Hubs and relays hold **zero** signing keys.
2. **OIDC Cannot Sign Approvals:** OIDC login authenticates browser sessions only. Every approval requires a fresh, User-Verified (`UV=true`) FIDO2/WebAuthn passkey assertion cryptographically bound to the canonical plan digest (`plan_id`, `params_sha256`, `stage`, `principal_id`, and a single-use server nonce).
3. **Sovereign Two-Stage Verification:** In multi-enclave deployments, origin enclaves independently verify the secondary approver's raw WebAuthn assertion against pinned COSE public keys—never blindly trusting a hub or relay.
4. **Fail-Safe Denial Precedence:** Unsigned hub denials are ignored. If both a valid signed denial and an approval exist across hubs, **denial always wins**.
5. **Fail-Closed Clock Gate with Denial Exemption:** Staging, approving, and claiming enforce monotonic `clock_hwm` and optional kernel/NTP synchronization (`--require-ntp-sync`), while emergency `DENY`, `CANCEL`, `EXPIRE`, and `FREEZE` actions remain exempt so clock drift can never block revocation.
6. **Prompt-Injection Containment:** AI agent plugins (`hermes_oob_approvals`) and MCP proxies hold zero signing keys or broker execution credentials.

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.x` | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report security issues privately via **GitHub Security Advisories** ("Report a vulnerability" under the Security tab of this repository). Include:

- A clear description of the vulnerability and affected component(s)
- Minimal reproduction steps or a failing test case
- Potential impact and any suggested remediation

We aim to acknowledge reports within 48 hours and provide a coordinated remediation timeline.
