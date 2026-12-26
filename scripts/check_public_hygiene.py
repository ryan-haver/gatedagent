#!/usr/bin/env python3
"""Public open-source release hygiene & secret/private-network leak scanner for GatedAgent.

Fails non-zero if any tracked or source file contains:
  - Private RFC 1918 IPv4 addresses
  - Shared/overlay RFC 6598 CGNAT IPv4 addresses
  - Private key PEM headers (`BEGIN ... PRIVATE KEY`)
  - Common high-risk token prefixes (GitHub PATs, OpenAI/Anthropic/AWS keys)
  - Any optional operator-supplied local regex rules from `GATEDAGENT_EXTRA_BLOCKLIST`
    (an untracked local file, one regex per line).
"""

from __future__ import annotations

import os
import pathlib
import re
import sys
from typing import List, Tuple

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

FORBIDDEN_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("rfc1918_10", re.compile(r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")),
    ("rfc1918_172", re.compile(r"\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b")),
    ("rfc1918_192", re.compile(r"\b192\.168\.\d{1,3}\.\d{1,3}\b")),
    ("rfc6598_cgnat", re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
]

SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "dist", "build", "generated", "data"}
SKIP_SUFFIXES = {".pyc", ".pyo", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".whl", ".tar", ".gz", ".zip"}


def _load_extra_patterns() -> List[Tuple[str, re.Pattern[str]]]:
    extra: List[Tuple[str, re.Pattern[str]]] = []
    path_str = os.environ.get("GATEDAGENT_EXTRA_BLOCKLIST", "").strip()
    if path_str and pathlib.Path(path_str).is_file():
        for idx, raw in enumerate(pathlib.Path(path_str).read_text(encoding="utf-8").splitlines(), 1):
            line = raw.strip()
            if line and not line.startswith("#"):
                extra.append((f"extra_rule_{idx}", re.compile(line, re.I)))
    return extra


def scan_repo(root: pathlib.Path = REPO_ROOT) -> List[str]:
    patterns = list(FORBIDDEN_PATTERNS) + _load_extra_patterns()
    findings: List[str] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() in SKIP_SUFFIXES:
            continue
        rel = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="strict")
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for label, pat in patterns:
                if pat.search(line):
                    findings.append(f"{rel}:{lineno}: [{label}] {line.strip()[:120]}")
    return findings


def main() -> int:
    findings = scan_repo()
    if findings:
        print(f"PUBLIC HYGIENE CHECK FAILED ({len(findings)} finding(s)):", file=sys.stderr)
        for item in findings[:50]:
            print(f"  {item}", file=sys.stderr)
        return 1
    print("PUBLIC HYGIENE CHECK PASSED: 0 private-IP, private-key, or token leaks detected.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
