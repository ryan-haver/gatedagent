# Zero-CLI Passkey Onboarding & Recovery Runbook

## 1. Initial Administrator Bootstrap (Zero CLI Required After Install)

1. Follow the [first sign-in checklist](QUICKSTART.md#first-sign-in). The setup code expires 30 minutes after creation. Configure OIDC (`oidc.json`) and navigate to `https://<portal-fqdn>/`.
2. Sign in via your OIDC / SSO provider (Pocket ID, Keycloak, Authentik, Okta, etc.) as the configured primary admin principal. *(Once your first passkey is enrolled, offline LAN passkey-only login works even if your OIDC provider is unreachable.)*
3. Open **Passkeys**, name your device, enter the one-time setup code from `tokens/<enclave>/bootstrap.token`, and click **Add passkey**.
4. Tap your hardware security key or synced platform passkey (User Verification required).
5. **Immediately enroll a second independent backup passkey** (requires tapping your first active passkey).
6. Delete the one-time `bootstrap.token` file once bootstrap is complete (`bootstrap_completed = 1` permanently closes the bootstrap window in the ledger).

## 2. Onboarding Additional Enclave Owners

1. The new enclave owner signs in to their enclave portal (`https://<tenant-fqdn>/`) via OIDC.
2. Under **Passkeys**, they name the device, click **Add passkey** and register their FIDO2 passkey. Because an active admin passkey already exists, the new credential enters **`PENDING_ACTIVATION`** (anti-rogue-passkey gate).
3. The estate administrator signs in to the same enclave portal, inspects the pending credential, and clicks **Activate**—performing a fresh FIDO2 passkey UV step-up tap.
4. For two-stage enclaves, pin the primary secondary approver's COSE public key into the tenant enclave policy (`principals.secondary[].webauthn_keys`) so the origin enclave can verify Stage-2 WebAuthn assertions offline without trusting hubs.

## 3. Emergency Freeze & Recovery Epoch

- **Immediate Freeze (HITL Change Sessions):** Create `/etc/gatedagent/FREEZE` (0-byte file) on broker/worker hosts to halt all new claims and step executions immediately while keeping denials and cancellations operational.
- **Cluster Restore / Compromise Recovery:** Bump `recovery_epoch` and freeze via `store.bump_recovery_epoch_and_freeze(...)`, which atomically voids all non-terminal plans and ceremonies from prior epochs and emits a signed `RECOVERY_EPOCH_BUMPED` event to the audit chain.
