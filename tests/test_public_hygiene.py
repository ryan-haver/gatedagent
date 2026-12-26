"""Verify zero private estate identifiers, LAN/mesh IPs, or private keys exist in the repo."""

from __future__ import annotations

import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from check_public_hygiene import scan_repo


def test_zero_private_leaks_across_repository():
    findings = scan_repo(REPO_ROOT)
    assert findings == [], f"Found forbidden private data/secrets:\n" + "\n".join(findings[:20])
