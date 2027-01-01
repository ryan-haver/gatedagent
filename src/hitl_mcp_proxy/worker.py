"""Isolated MCP domain worker. Only this process opens the downstream token file."""
import argparse
import json
from functools import partial
from pathlib import Path
from urllib.parse import urlsplit

from hitl_core.crypto import load_ed25519_private
from hitl_core.trust import load_trust_bundle
from hitl_ledger.ipc import call_unix_rpc, serve_unix_rpc
from hitl_ledger.service import WORKER_USER_TO_DOMAIN
from hitl_worker_sdk.verifier import WorkerVerifier
from .proxy import DownstreamMCPProxyWorker, load_adapter_manifests
from .proposal_lab import unique_fields
from .unifi_worker import Qualification, configuration


def make_worker(proxy, ledger):
    def handle(method, args):
        if method == "catalog":
            return {"ok": True, "tools": [
                {"domain": m.domain, "tool": m.tool, "min_tier": m.min_tier, "required": sorted(m.required_args),
                 "allowed": sorted(m.allowed_args), "patterns": m.arg_patterns, "display": m.display_template}
                for m in proxy.manifests.values()
            ]}
        if method == "resolve":
            return proxy.resolve_step(args["tool"], args["params"])
        if method == "run":
            return proxy.execute_session_step(cs_id=args["cs_id"], step=args["step"],
                                              principal_id=args["principal_id"], expected_epoch=args["epoch"],
                                              ledger_call=ledger)
        if method == "redeliver":
            return proxy.verifier.deliver_pending_completions(ledger, cs_id=args["cs_id"])
        return {"ok": False, "code": "UNKNOWN_WORKER_OPERATION"}
    return handle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Validate configuration without starting")
    mode.add_argument("--readback", type=Path, help="Operator-observed completion JSON. Never runs a tool.")
    mode.add_argument("--fixture-supervise", action="store_true", help="One local fixture recovery check")
    args = parser.parse_args()
    cfg = json.loads(args.config.read_text(encoding="utf8"), object_pairs_hook=unique_fields)
    if "unifi_replay_inventory" in cfg:
        from .unifi_inventory import inventory_handler
        if args.readback is not None or args.fixture_supervise:
            parser.error("Inventory accepts no reconciliation or supervision")
        try:
            handler = inventory_handler(cfg, args.config.parent)
        except (ValueError, TypeError, KeyError, OSError):
            parser.error("Invalid offline inventory configuration or capture")
        if args.check:
            return 0
        serve_unix_rpc(cfg["worker_socket"], "broker-gw", handler, strict_request=True)
        return 0
    if args.fixture_supervise:
        from .unifi_fixture import Fixture
        profile, observe = configuration(cfg)
        if not Path(cfg["state_db"]).is_file():
            parser.error("No existing qualification state")
        status = Fixture(cfg["state_db"], profile, observe).supervise()
        print(json.dumps({"mode": "fixture", "status": status}))
        return 1 if status == "HOLD" else 0
    domain = cfg["domain"]
    if domain not in WORKER_USER_TO_DOMAIN.values():
        parser.error("Unregistered ledger domain")
    trust = load_trust_bundle(cfg["trust"])
    key = load_ed25519_private(cfg["key"])
    if key.public_key() != trust.worker_attest_pubkeys.get(domain):
        parser.error("Worker identity does not match trust bundle")
    def open_verifier():
        return WorkerVerifier(domain=domain, trust=trust, attest_priv_key=key, state_db_path=cfg["state_db"])

    ledger = partial(call_unix_rpc, cfg["ledger_socket"])
    if "unifi_fixture" in cfg:
        if args.readback:
            parser.error("Qualification does not accept manual outcome overrides")
        profile, observe = configuration(cfg)
        if args.check:
            return 0
        worker = Qualification(open_verifier(), profile, observe)
        worker.verifier.deliver_pending_completions(ledger)
        serve_unix_rpc(cfg["worker_socket"], "broker-gw", worker.handler(ledger))
        return 0
    if args.readback:
        obs = json.loads(args.readback.read_text(encoding="utf8"))
        if obs.get("outcome") not in {"succeeded", "failed"} or not obs.get("result", {}).get("evidence_ref"):
            parser.error("Provide an observed outcome and result.evidence_ref")
        result = open_verifier().deliver_reconciliation(ledger, **obs)
        print(json.dumps({"ok": result["ok"], "code": result.get("code")}))
        return 0 if result["ok"] else 1
    manifests = load_adapter_manifests(cfg["manifests"])
    if not manifests or any(m.domain != domain for m in manifests.values()):
        parser.error("Provide reviewed manifests for exactly this domain")
    token = Path(cfg["token_file"]).read_text(encoding="utf8").strip()
    url = urlsplit(cfg["downstream_url"])
    if not token or url.scheme != "https" or not url.hostname or url.username is not None or url.query or url.fragment:
        parser.error("Configure an authenticated HTTPS downstream")
    if not cfg["worker_socket"] or not cfg["state_db"]:
        parser.error("Provide a worker socket and persistent state database")
    if args.check:
        return 0
    verifier = open_verifier()
    proxy = DownstreamMCPProxyWorker(domain=domain, downstream_mcp_url=cfg["downstream_url"],
                                     downstream_bearer_token=token, manifests=manifests, verifier=verifier)
    verifier.deliver_pending_completions(ledger)
    serve_unix_rpc(cfg["worker_socket"], "broker-gw", make_worker(proxy, ledger))


if __name__ == "__main__":
    raise SystemExit(main())
