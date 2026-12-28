# Third-Party Notices & Attributions

GatedAgent is licensed under the **Apache License, Version 2.0** (see [`LICENSE`](./LICENSE)).

GatedAgent is built on top of—and optionally orchestrates—open-source libraries and external infrastructure projects developed by their respective authors. We do **not** vendor GPL/AGPL binaries or claim ownership of any upstream dependency. Each component below is installed separately from its official upstream distribution (PyPI, OS package repositories, or official container/release artifacts).

---

## 1. Python Runtime Dependencies (Installed via PyPI)

| Project | License | Role in GatedAgent | Upstream URL |
| :--- | :--- | :--- | :--- |
| **PyJWT** | MIT | Signed OIDC ID token validation | https://github.com/jpadilla/pyjwt |
| **`cryptography`** (PyCA) | Apache-2.0 OR BSD-3-Clause | Ed25519 signing/verification, X.509 certificate generation/inspection, TLS/PKI helpers | https://github.com/pyca/cryptography |
| **`webauthn` (`py_webauthn`)** (Duo Labs) | BSD-3-Clause | Strict server-side FIDO2 / WebAuthn registration and User-Verified (UV) assertion verification | https://github.com/duo-labs/py_webauthn |
| **`cbor2`** (transitive via `webauthn`) | MIT | CBOR / COSE WebAuthn key and attestation decoding | https://github.com/agronholm/cbor2 |
| **`pydantic`** (transitive via `webauthn`) | MIT | Structured WebAuthn schema validation | https://github.com/pydantic/pydantic |
| **`PyYAML`** (optional `[yaml]` extra) | MIT | Optional YAML configuration/policy loading | https://github.com/yaml/pyyaml |
| **`certifi`** (optional, used if installed) | MPL-2.0 | Optional CA bundle fallback for TLS certificate verification when system CA roots are unavailable | https://github.com/certifi/python-certifi |

## 2. Optional External Infrastructure & Orchestration Components

These components are **not** bundled or linked into GatedAgent's Python source code. GatedAgent's installers, Docker Compose templates, and documentation optionally deploy or interoperate with them over standard network protocols (HTTP/mTLS, OIDC, VRRP, TCP passthrough, ACME):

| Project | License | Role in GatedAgent | Upstream URL |
| :--- | :--- | :--- | :--- |
| **`rqlite`** | MIT | Distributed SQLite Raft consensus database for 3-voter HA enclave quorums | https://github.com/rqlite/rqlite |
| **`Pocket ID`** (or any OIDC provider) | BSD-2-Clause | Optional passkey-first OIDC identity provider for portal session login (any standards-compliant OIDC provider such as Keycloak, Authentik, Okta, or Auth0 may be substituted) | https://github.com/pocket-id/pocket-id |
| **`lego`** (Let's Encrypt Go client) | MIT | Optional ACME DNS-01 certificate renewal tool invoked by `gatedagent-cert-renew` with per-peer CSRs | https://github.com/go-acme/lego |
| **`Keepalived`** | GPL-2.0-or-later | Optional Linux VRRP failover daemon for Direct-TLS enclave VIPs (external OS package; never linked) | https://github.com/acassen/keepalived |
| **`HAProxy`** | GPL-2.0-only (with OpenSSL exception) | Optional blind TCP passthrough relay for isolated-VLAN enclaves (external OS package; never linked) | https://github.com/haproxy/haproxy |
| **`Caddy`** | Apache-2.0 | Optional reverse proxy / TLS termination helper | https://github.com/caddyserver/caddy |
| **`NetBird`** | BSD-3-Clause (client) / AGPL-3.0 (management) | Optional WireGuard overlay mesh for zero-pinhole cross-enclave hub connectivity | https://github.com/netbirdio/netbird |
| **`OpenSSL`** | Apache-2.0 | Standard system TLS / X.509 CLI & library used for certificate validation and chain verification | https://github.com/openssl/openssl |
| **`Hermes Agent`** (Nous Research) | MIT | Optional AI agent runtime supported by the `hermes_oob_approvals` plugin (GatedAgent also ships a framework-agnostic Python client and generic MCP proxy) | https://github.com/NousResearch/hermes-agent |

## 3. Development & Test Dependencies Only

| Project | License | Role | Upstream URL |
| :--- | :--- | :--- | :--- |
| **`pytest`** | MIT | Unit, integration, and security-invariant test runner | https://github.com/pytest-dev/pytest |
| **`coverage.py`** | Apache-2.0 | Branch and statement coverage verification | https://github.com/nedbat/coveragepy |
| **`playwright-core`** (optional browser E2E) | Apache-2.0 | Optional headless Chromium WebAuthn virtual-authenticator E2E testing | https://github.com/microsoft/playwright |

---

## Trademark Notice

All product names, logos, and brands mentioned above are property of their respective owners and are used strictly for identification and compatibility documentation. Use of these names does not imply endorsement.
