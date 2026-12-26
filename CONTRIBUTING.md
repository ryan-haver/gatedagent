# Contributing to GatedAgent

Thank you for your interest in contributing to **GatedAgent**!

## Development Setup

```bash
git clone https://github.com/ryan-haver/gatedagent.git
cd gatedagent
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest
python scripts/check_public_hygiene.py
```

## Contribution Guidelines

1. **Preserve Security Invariants:** Any change touching `policy.py`, `storage.py`, `events.py`, `webauthn_verify.py`, `hub_sync.py`, `gatedagent_hub`, or `hitl_core` must maintain fail-closed defaults and include explicit regression tests.
2. **Zero Private Data:** Never commit real domain names, private LAN/VPN IPs, real credentials, certificates, or personal identifiers. Use RFC 2606 domains (`example.com`, `approvals.test`) and RFC 5737 test IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Run `python scripts/check_public_hygiene.py` before opening a PR.
3. **Attribution & Licensing:** All contributions are licensed under the **Apache License, Version 2.0**. Do not introduce GPL/AGPL code into Python modules; external GPL/AGPL tools must remain optional runtime integrations documented in `THIRD_PARTY_NOTICES.md`.
4. **Tests Required:** All PRs must pass `pytest` and `scripts/check_public_hygiene.py` in CI.
