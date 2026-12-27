# Production HA deployment and acceptance guide

Use the [service roles and acceptance drills](OPERATIONS.md) before approving a rollout.

For production environments requiring zero single points of failure across both the approval plane and multi-enclave escalation path, deploy:

1. **3-Voter `rqlite` Raft Quorum per Enclave:**
   - Provision 3 isolated hosts/VMs per enclave (each with `>= 16 GiB` local storage, `policy_in/out: DROP`, dual NTP sources, and bounded systemd restart delays from `deploy/systemd/rqlite-retry.conf` and `deploy/systemd/journald-capacity.conf`).
   - Run `rqlited` (MIT, installed via `./deploy/install.sh --with-rqlite` or official release) with mTLS between Raft peers and local loopback/mTLS client access.
2. **Direct-TLS VIP Failover (`Keepalived`, optional OS package):**
   - Install `keepalived` from your Linux distribution's package manager (never vendored by GatedAgent) and bind the enclave's Direct-TLS VIP (e.g., `198.51.100.40/24`) across the 3 voters.
   - Each voter terminates TLSv1.3 directly on port `443` with its own unique local `portal.key`—no reverse proxy ever terminates your WebAuthn portal TLS.
3. **2–3 Independent Shared-Nothing Hubs (`gatedagent-hub`):**
   - Run `gatedagent-hub` on separate failure domains (e.g., 1 cloud/edge host + 2 on-prem hosts).
   - **Never** put a VIP or shared SQLite database across hubs. Each hub maintains its own SQLite WAL mailbox with a unique `hub_instance_id`.
4. **Dual Host-Separated Blind TCP Relays (for Isolated Tenant VLANs):**
   - For isolated enclaves without direct routing to hubs, run two host-separated blind TCP passthrough relays (e.g., `haproxy` installed via OS packages) over an overlay mesh (e.g., WireGuard / NetBird) and list both relay endpoints per hub in `hubs.json`. End-to-end mTLS terminates strictly on the target hub.
5. **Zero-SSH Per-Peer CSR ACME Renewal:**
   - Copy `csrs/<peer_kid>.csr` and `csrs/manifest.sha256` from `gatedagent init` to one or more ingress renewal hosts.
   - Configure `/etc/gatedagent/cert-renew.json` (see `deploy/examples/cert-renew.json`) and enable `deploy/systemd/gatedagent-cert-renew.timer`.
6. **Deep Health Monitoring:**
   - Monitor `GET https://<portal-fqdn>/healthz/deep` across all enclaves. It checks Raft quorum, local clock/NTP sync, outbox lag per hub, hub reachability/capacity, certificate expiry, and `EstateTrackerDB` fork/heartbeat freshness.

## Containerized 3-Voter Reference Stack

This lab demonstrates three database voters and two hubs. One portal and one sync worker both depend on the first voter endpoint. It has no application failover, uses lab-only shared configuration and uses HTTP for internal database traffic. Run the lab locally with Docker.
```bash
docker compose -f deploy/docker-compose.ha.yml up --build -d
curl -sk https://127.0.0.1:8443/healthz
```
