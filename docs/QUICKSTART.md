# GatedAgent Quickstart Guide

## Option 1: Docker Compose (60 Seconds)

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

Inspect logs or tear down:
```bash
docker compose -f deploy/docker-compose.quickstart.yml logs -f
docker compose -f deploy/docker-compose.quickstart.yml down -v
```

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
