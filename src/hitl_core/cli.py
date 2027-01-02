"""Offline `hitl` CLI: `hitl verify` for .hitl.json evidence bundles & `hitl export-trust`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict

from .crypto import verify_evidence_bundle
from .trust import export_trust_json_from_credentials_db, load_trust_bundle, parse_trust_bundle


def _cmd_verify(args: argparse.Namespace) -> int:
    trust = load_trust_bundle(args.trust)
    bundle = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
    if isinstance(bundle, dict) and "bundle" in bundle:
        bundle = bundle["bundle"]
    ok, errors = verify_evidence_bundle(bundle, trust)
    out = {"ok": ok, "cs_id": bundle.get("cs_id") if isinstance(bundle, dict) else None, "errors": errors}
    print(json.dumps(out, indent=2))
    return 0 if ok else 1


def _cmd_export_trust(args: argparse.Namespace) -> int:
    worker_pubs: Dict[str, str] = {}
    for item in args.worker_pub or []:
        if "=" not in item:
            print(f"Invalid --worker-pub format (expected domain=path): {item}", file=sys.stderr)
            return 2
        dom, ppath = item.split("=", 1)
        worker_pubs[dom.strip()] = ppath.strip()

    doc = export_trust_json_from_credentials_db(
        credentials_db_path=args.credentials_db,
        realm=args.realm,
        rp_id=args.rp_id,
        portal_relay_pub_path=args.portal_pub,
        ledger_pub_path=args.ledger_pub,
        worker_pub_paths=worker_pubs,
        owner=args.owner,
    )
    parse_trust_bundle(doc)
    rendered = json.dumps(doc, indent=2) + "\n"
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


def _cmd_inspect_history(args: argparse.Namespace) -> int:
    from hitl_ledger.inspection import inspect_command
    return inspect_command(args)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="hitl", description="Sovereign HITL cryptographic verification CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    pv = sub.add_parser("verify", help="Offline-verify an exported .hitl.json evidence bundle")
    pv.add_argument("bundle", help="Path to .hitl.json file")
    pv.add_argument("--trust", required=True, help="Path to root-owned trust.json")
    pv.set_defaults(func=_cmd_verify)

    history = sub.add_parser("inspect-history", allow_abbrev=False,
                             help="Inspect a private offline session ledger snapshot without reaping deadlines")
    history.add_argument("--snapshot-dir", required=True, help="Private directory containing only ledger.snapshot.sqlite")
    history.add_argument("--sha256", required=True, help="Independently recorded snapshot SHA-256")
    history.add_argument("--realm", required=True, help="Expected realm of the entire snapshot")
    history.add_argument("--session", help="Include bounded detail for one exact session")
    history.set_defaults(func=_cmd_inspect_history)

    pe = sub.add_parser("export-trust", help="Export trust.json from credentials.db without passkey re-enrollment")
    pe.add_argument("--credentials-db", required=True)
    pe.add_argument("--realm", default="primary")
    pe.add_argument("--rp-id", default="approve.example.com")
    pe.add_argument("--owner", required=True, help="Export active credentials of this reviewer only")
    pe.add_argument("--portal-pub", default="")
    pe.add_argument("--ledger-pub", default="")
    pe.add_argument("--worker-pub", action="append", help="Repeatable domain=path")
    pe.add_argument("--output", default="")
    pe.set_defaults(func=_cmd_export_trust)

    args = p.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
