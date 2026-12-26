# GatedAgent Architecture & Cryptographic Invariants

## 1. Design Philosophy

GatedAgent separates **requesting** an action, **authenticating** a human session, **authorizing** a canonical plan, **relaying** signed state across isolated networks, and **executing** the approved change so that no single compromised host, AI agent, broker, OIDC provider, or hub can forge an approval.

```mermaid
flowchart LR
    Agent["AI Agent / Automation<br/>(0 Signing Keys)"] -->|"Stage / Propose"| Broker["Isolated Broker<br/>(Bearer / mTLS)"]
    Broker -->|"POST /api/v1/stage"| Portal["Enclave Portal Peer<br/>(Direct-TLS WebAuthn UV)"]
    Human["Human + FIDO2 Passkey"] ==>|"UV=true WebAuthn Tap"| Portal
    Portal <-->|"CAS / Raft"| Ledger["SQLite or 3-Voter rqlite"]
    Sync["Hub Sync Daemon"] <-->|"mTLS TLSv1.3"| Hubs["Independent Zero-Signing-Key Hubs"]
    Broker -->|"Claim & Execute Once"| Target["Target Infrastructure"]
```

## 2. Core Security Invariants

1. **OS Privilege Separation:** The portal process (`enclave-portal`) owns `0400` `portal.key` and `receipt.key`; the hub-sync process (`enclave-sync`) owns `0400` `hub-client.key` and `event.key`, writing renewed public certificates only to an unprivileged spool directory.
2. **Compiled Non-Overridable Policy Floors (`policy.py`):**
   - Unknown manifest or action keys fail closed.
   - Non-primary enclaves cannot downgrade `public_exposure_open` / `public_exposure_renew` (or any action with `require_two_stage_enclave: true`) to single-stage approval.
   - Owners and secondary approvers must be strictly disjoint.
   - Every signing peer in a quorum must have distinct receipt and event Ed25519 keys—shared keys are rejected at load time.
3. **WYSIWYS Challenge Binding:** Every WebAuthn challenge is `SHA-256(plan_id | params_sha256 | stage | principal_id | random_nonce)`, binding the hardware passkey signature directly to the exact canonical plan parameters, registry digest, policy digest, and expiry.
4. **Authoritative Stage-2 & Fail-Safe Denial Precedence:**
   - The primary enclave persists signed Stage-2 decisions (`stage2_decisions`) into its Raft ledger **before** fanning out to hubs (`QUEUED_LOCAL` → `SUBMITTED` → `APPLIED_BY_ENCLAVE`).
   - Origin enclaves independently verify the secondary approver's raw WebAuthn assertion against pinned COSE public keys and signed `approval_denial/v1` payloads.
   - **Unsigned hub denials are ignored**, and when both a valid signed denial and approval are observed across hubs, **denial always wins**.
5. **Advisory-Only Hubs & Fork Detection:**
   - Hubs hold **zero** signing keys and enforce strict mTLS client-certificate `CN` → `(enclave_id, role)` access control.
   - `EstateTrackerDB` verifies every Ed25519 signature before deduplicating on `(enclave_id, seq)` and raises `FORK` (`gap_detected=1`) if conflicting hashes ever appear for the same sequence number.
6. **Dripping-Hub Isolation & Bounded Pagination:**
   - `HubClient` enforces a hard wall-clock `threading.Timer` watchdog over unbuffered `read1(16384)` with a `4 MiB` response cap, while `hub-sync` isolates each hub on its own worker thread.
   - `gatedagent-hub` paginates per enclave with pending-first ordering and a `1.5 MiB` JSON page budget.
7. **Fail-Closed Clock Gate with Denial Exemption:**
   - With `--require-ntp-sync`, staging, approving, and claiming require kernel NTP sync and monotonic `clock_hwm`.
   - `DENY`, `CANCEL`, `EXPIRE`, execution outcomes, and `FREEZE` remain clock-exempt so clock drift can never block emergency revocation.
8. **Zero-SSH Per-Peer CSR Certificate Hot-Reload:**
   - Each peer keeps its TLS private key locally forever and generates a pinned CSR (`manifest.sha256`).
   - Certificate publishers (`gatedagent-cert-renew`) renew leaf certificates via `lego` DNS-01 and upload public chains using `CN=cert-publisher`.
   - Peers pull only their own `peer_kid` and validate key match, exact SAN, CA trust chain, and monotonic `not_after` before atomically swapping the live `SSLContext`.
