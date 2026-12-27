# GatedAgent Quickstart Guide

## Docker Compose smoke test

Prerequisites: Docker Engine + Docker Compose v2.

```bash
git clone https://github.com/ryan-haver/gatedagent.git
cd gatedagent
docker compose -f deploy/docker-compose.quickstart.yml up --build -d
```

Check health:
```bash
curl -sk https://127.0.0.1:8443/healthz
```

Expected response:
```json
{
  "ok": true,
  "enclave_id": "primary",
  "peer_kid": "primary-p1",
  "quorum_ok": true,
  "frozen": false
}
```

Inspect logs or stop the containers while retaining volumes.
```bash
docker compose -f deploy/docker-compose.quickstart.yml logs -f
docker compose -f deploy/docker-compose.quickstart.yml down
```

## First sign-in

The default lab at port 8443 checks startup. A fresh store needs SSO to identify its first administrator. Use an isolated browser profile, a dedicated lab hostname and a fresh Compose project. Keep the lab off production networks. Its services share a generated configuration volume containing private test material.

1. Resolve `approve.example.test` to loopback on the test workstation. Register a confidential authorization-code client with PKCE and the exact callback `https://approve.example.test/auth/oidc/callback`. Use a provider reachable by the browser and the portal container.
2. Outside the repository, prepare a private JSON file readable by container UID 10001. Supply the real HTTPS endpoints from the provider, the client credentials from your secret manager and the immutable subject of the initial operator. Match the mapped principal to `GATEDAGENT_ADMIN`.

```json
{
  "issuer": "https://id.example.com",
  "auth_url": "https://id.example.com/authorize",
  "token_url": "https://id.example.com/token",
  "userinfo_url": "https://id.example.com/userinfo",
  "client_id": "gatedagent-lab",
  "client_secret": "<from secret manager>",
  "redirect_uri": "https://approve.example.test/auth/oidc/callback",
  "sub_map": {"<operator subject>": "alice"}
}
```

3. Start the lab once the provider is ready. The hostname, port, callback and policy must agree. Existing configuration volumes keep their original identities.

```bash
export GATEDAGENT_DOMAIN=approve.example.test GATEDAGENT_ADMIN=alice GATEDAGENT_PORT=443
export GATEDAGENT_OIDC_FILE=/absolute/private/path/oidc.json
lab() {
  docker compose -p ga-enrollment -f deploy/docker-compose.quickstart.yml \
    -f deploy/docker-compose.oidc.yml "$@"
}
lab up --build -d
lab cp portal:/config/pki/ca.crt ./lab-ca.crt
curl --cacert ./lab-ca.crt https://approve.example.test/healthz/deep
```

4. Verify the public lab CA against your own deployment and trust it only in the isolated profile. Allow the first hub heartbeat and tracker poll to complete. The administrator obtains `/config/tokens/primary/bootstrap.token` from the initializer volume via an approved private handoff. Keep it out of logs, agent context and shared terminals.
5. Within **30 minutes of token creation**, visit `https://approve.example.test/`, choose **Continue with SSO**, then **Passkeys**. Enter the setup code and add the first passkey. Enroll an independent backup, sign out, sign in with the passkey and review a synthetic request from an isolated broker. Verify the exact parameters, expected execution mode and audit outcome. The ledger closes bootstrap after activation even when the file is mounted read-only. Retire the setup material. A missed window requires a fresh authorized setup code on an unbootstrapped store.
6. Stop the project with `lab down`. Protect retained volumes and remove the lab trust from the test profile. See [operations](OPERATIONS.md) before adapting this to a shared environment.

## Option 2: Automated Native Install

### Linux / macOS
```bash
./deploy/install.sh \
  --init ./my-gatedagent \
  --domain approve.example.com \
  --admin alice \
  --peers 1 \
  --hubs 1
```

### Windows (PowerShell)
```powershell
.\deploy\install.ps1 -InitDir .\my-gatedagent -Domain approve.example.com -Admin alice
```

## Option 3: Automated Multi-Enclave Setup via CLI

Generate a primary enclave (`primary`) plus a two-stage isolated tenant enclave (`team-a`):
```bash
gatedagent init \
  --out ./my-estate \
  --enclave primary \
  --domain approve.example.com \
  --admin alice \
  --tenant team-a:approve.team-a.example.com:bob \
  --peers 3 \
  --hubs 2 \
  --hub-host 198.51.100.10

gatedagent doctor --dir ./my-estate
```

## Option 4: AI-Agent-Driven Setup

Point any coding/ops agent (Claude Code, Codex, Antigravity, Hermes, Cursor) at this repository and ask:
> *"Follow `skills/gatedagent-setup/SKILL.md` to install, initialize, and verify GatedAgent for `<your-domain>` with admin `<your-username>`."*
