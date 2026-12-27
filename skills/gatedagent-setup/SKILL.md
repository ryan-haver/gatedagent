---
name: gatedagent-setup
description: Automated installation, PKI bootstrapping, configuration, and end-to-end verification of the GatedAgent zero-trust FIDO2 passkey approval platform.
---

# GatedAgent Automated Setup & Configuration Skill

Use this skill when a user asks you to install, configure, bootstrap, or verify **GatedAgent** on a workstation, Docker host, Linux server, or multi-node HA cluster.

## 1. Gather Deployment Parameters (Ask Only What Isn't Known)

Determine:
1. **Deployment mode:**
   - `quickstart` (Docker Compose — fastest, single primary enclave + 1 hub)
   - `docker-ha` (Docker Compose — 3-voter `rqlite` Raft quorum + 2 independent hubs)
   - `native` (Linux/macOS virtualenv via `deploy/install.sh` or Windows via `deploy/install.ps1`)
   - `production-ha` (3 separate Linux hosts/VMs per enclave with `rqlite`, Direct-TLS Keepalived VIP, 2–3 independent hubs, and `lego` zero-SSH CSR cert renewal)
2. **Primary enclave ID** (default: `primary`), **portal FQDN** (e.g., `approve.example.com`), and **admin principal ID** (e.g., `alice`).
3. **Optional tenant enclaves** (for two-stage escalation): `enclave_id:portal_fqdn:owner_id` (repeatable).
4. **First-enrollment OIDC provider** (Pocket ID, Keycloak, Authentik, Okta, Auth0, etc.): issuer URL, client ID, client secret, and `sub` → `principal_id` mapping. Use SSO for first enrollment. Passkey-only sign-in requires an active credential.

## 2. Automated Installation Steps

### Option A — Docker Compose service smoke test

For first access follow `docs/QUICKSTART.md#first-sign-in`. Match the hostname and callback on HTTPS port 443. Hand off the setup code privately within 30 minutes.
```bash
GATEDAGENT_DOMAIN="<portal-fqdn>" GATEDAGENT_ADMIN="<admin>" \
  docker compose -f deploy/docker-compose.quickstart.yml up --build -d
```
Verify:
```bash
curl -sk https://127.0.0.1:8443/healthz
```
Confirm JSON returns `"ok": true, "quorum_ok": true, "frozen": false`.

### Option B — Native Linux/macOS Install + Automated PKI Generation
```bash
./deploy/install.sh \
  --init "<deploy-dir>" \
  --domain "<portal-fqdn>" \
  --admin "<admin>" \
  --peers <1-or-3> \
  --hubs <1-to-3>
```
Add `--with-rqlite` for 3-voter Raft HA and `--with-lego` for zero-SSH ACME DNS-01 certificate publishing.

For Windows:
```powershell
.\deploy\install.ps1 -InitDir "<deploy-dir>" -Domain "<portal-fqdn>" -Admin "<admin>" -Peers 1 -Hubs 1
```

### Option C — Multi-Enclave Two-Stage Setup
Pass repeatable `--tenant` flags to `gatedagent init`:
```bash
gatedagent init \
  --out ./gatedagent-deploy \
  --enclave primary --domain approve.example.com --admin alice \
  --tenant team-a:approve.team-a.example.com:bob \
  --peers 3 --hubs 2 --hub-host hub-1.example.com
```
Every peer receives its own distinct Ed25519 receipt and event signing keys (zero shared signing keys), mTLS client certificate (`CN=<enclave>-pN`), and pinned CSR (`csrs/manifest.sha256`).

## 3. Configure OIDC (Optional)

1. Copy `<deploy-dir>/oidc.json.example` to `<deploy-dir>/oidc.json`.
2. Set `issuer`, `client_id`, `client_secret`, `redirect_uri` (`https://<portal-fqdn>/auth/oidc/callback`), and `sub_map`.
3. Restrict file permissions to `0600` (portal user only). Never commit `oidc.json` or any `*.key` / `*.token` file to Git.

## 4. Mandatory Verification Gate (`gatedagent doctor`)

Always run `gatedagent doctor` after generating or modifying any deployment:
```bash
gatedagent doctor --dir "<deploy-dir>" --live-url "https://<portal-host>:<port>/healthz"
```
Confirm:
- `"ok": true`
- Every policy validates cleanly with zero floor violations.
- Root mTLS CA certificate is valid and unexpired.
- Live `/healthz` responds HTTP 200 with `"ok": true`.

## 5. First Human Passkey Bootstrap (Hand Off to User)

Never attempt to bypass WebAuthn or fabricate passkeys in production. Give the user:
1. The portal URL (`https://<portal-fqdn>/`).
2. The path to the one-time `bootstrap.token` file (never print secret tokens into chat logs unless explicitly requested).
3. Instructions to sign in as `<admin>`, enroll their primary FIDO2 passkey, immediately add a second backup passkey, and then invite enclave owners to self-enroll and click **Activate** in the web UI.

## 6. Security Guardrails for the Setup Agent

- **Never** share Ed25519 signing keys across peers or enclaves.
- **Never** place signing keys on a `gatedagent-hub` node.
- **Never** bind `gatedagent-hub` to `0.0.0.0` on an untrusted public network (`--allow-wildcard` is strictly for isolated container bridges).
- **Never** weaken compiled policy floors in `policy.py`.
- Attribute third-party dependencies properly (`THIRD_PARTY_NOTICES.md`) and install external GPL/AGPL OS services (`keepalived`, `haproxy`) via the host package manager rather than vendoring them.
