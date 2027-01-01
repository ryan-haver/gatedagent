"""Stateless tools-only MCP for provisioned service clients. No downstream credentials."""
import argparse
import hashlib
import hmac
import json
import re
import ssl
import sys
import time
from functools import partial
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlsplit

from enclave_approval.tls_server import BoundedTLSThreadingHTTPServer
from hitl_core.canonical import canonical_bytes
from hitl_ledger.ipc import call_unix_rpc
from hitl_mcp_proxy import proposal_lab
from hitl_mcp_proxy.unifi_worker import OP, SCOPES

CS = {"type": "string", "pattern": "^cs_[a-f0-9]{16}$"}
INDEX = {"type": "integer", "minimum": 1, "maximum": 20}
TEXT = {"type": "string", "minLength": 1, "maxLength": 500}
STEPS = {"type": "array", "minItems": 1, "maxItems": 12, "items": {
    "type": "object", "required": ["domain", "tool", "params"], "additionalProperties": False,
    "properties": {"domain": TEXT, "tool": TEXT, "params": {"type": "object"}}}}


def tool(name, description, required=(), **fields):
    return {"name": "change_" + name, "description": description, "inputSchema": {
        "type": "object", "properties": fields, "required": list(required), "additionalProperties": False}}


FIXTURE_TOOLS = {t["name"]: t for t in [
    tool("unifi_inventory", "Read the configured synthetic site and dependencies. No controller access."),
    tool("unifi_preview", "Preview one synthetic network change. No approval or execution.",
         ("operation",), operation=OP),
    tool("unifi_evidence", "Retrieve scoped fixture verification for a session you proposed.",
         ("cs_id",), cs_id=CS),
]}

TOOLS = {t["name"]: t for t in [
    tool("catalog", "List reviewed operations available to this caller."),
    tool("propose", "Request a human review. Never runs a step.", ("title", "rationale", "steps"),
         title={**TEXT, "maxLength": 180}, rationale=TEXT, steps=STEPS,
         session_minutes={"type": "integer", "minimum": 5, "maximum": 120}),
    tool("status", "Read the current session without extending its idle limit.", ("cs_id",), cs_id=CS),
    tool("wait", "Wait for a decision without executing.", ("cs_id",), cs_id=CS,
         timeout_seconds={"type": "integer", "minimum": 1, "maximum": 240}),
    tool("amend", "Replace the pending tail and require a fresh decision.", ("cs_id", "from_step", "steps", "reason"),
         cs_id=CS, from_step=INDEX, steps=STEPS, reason={**TEXT, "maxLength": 300}),
    tool("cancel", "Cancel remaining work.", ("cs_id",), cs_id=CS, reason=TEXT),
    tool("run_step", "Run exactly the current approved step.", ("cs_id", "step"), cs_id=CS, step=INDEX, epoch=INDEX),
    tool("reconcile_step", "Redeliver persisted outcomes. Unknown effects require operator readback.",
         ("cs_id", "step"), cs_id=CS, step=INDEX),
]}


def validate(schema, value):
    """Validate the small closed input schema published by this endpoint."""
    kind = schema["type"]
    if "enum" in schema and value not in schema["enum"]:
        raise ValueError()
    if kind == "object":
        if not isinstance(value, dict) or not set(schema.get("required", ())) <= value.keys():
            raise ValueError()
        if "properties" in schema:
            for key, item in value.items():
                validate(schema["properties"][key], item)
    elif kind == "array":
        if not isinstance(value, list) or not schema["minItems"] <= len(value) <= schema["maxItems"]:
            raise ValueError()
        for item in value:
            validate(schema["items"], item)
    elif kind == "integer":
        if type(value) is not int or not schema["minimum"] <= value <= schema["maximum"]:
            raise ValueError()
    elif (not isinstance(value, str) or not value.strip() or len(value) > schema.get("maxLength", 500)
          or ("pattern" in schema and not re.fullmatch(schema["pattern"], value))):
        raise ValueError()


def public_session(row):
    return {k: row[k] for k in ("cs_id", "epoch", "state", "state_cause", "cursor", "completed_steps",
            "total_steps", "granted_terms", "next_action", "next_step", "operator_denial", "session_not_after",
            "idle_deadline", "approval_deadline")}


def reconciliation(row, index, delivery):
    """Report one attempt independently of cursor changes and late revocation."""
    candidates = [a for a in row["attempts"] if a["step"] == index and a["epoch"] == row["epoch"]]
    if not candidates:
        return {"ok": False, "code": "STATUS_UNAVAILABLE"}
    # A second reservation can be unused. Prefer the external attempt, then a
    # settled result or a worker delivery, over a bare reservation.
    reported = {item["attempt_id"] for bucket in ("delivered", "pending", "deferred")
                for item in delivery.get(bucket, [])}
    attempt = max(reversed(candidates), key=lambda a: (
        a.get("started_at") is not None, a["status"] != "RESERVED", a["attempt_id"] in reported))
    attempt_id = attempt["attempt_id"]
    status = attempt["status"]
    view = dict(public_session(row), attempt_id=attempt_id, attempt_status=status,
                after_revoke=bool(attempt.get("after_revoke")))
    outcomes = {"SUCCEEDED": "succeeded", "FAILED": "failed", "DRIFT_REJECTED": "precondition_drift",
                "ABORTED": "aborted"}
    if status in outcomes:
        return dict(view, ok=status == "SUCCEEDED", outcome=outcomes[status], code="STEP_" + status)
    for bucket, code in (("deferred", "DELIVERY_DEFERRED"), ("pending", "LEDGER_COMPLETION_PENDING")):
        for item in delivery.get(bucket, []):
            if item["attempt_id"] == attempt_id:
                return dict(view, ok=False, code=code, completion_pending=True,
                            next_action="reconcile_step", deliver_after=item.get("deliver_after"))
    return dict(view, ok=False, code="READBACK_REQUIRED", next_action="operator_readback")


class Gateway:
    def __init__(self, ledger, workers, portal):
        parsed = urlsplit(portal)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
            raise ValueError("Expected an HTTPS portal origin")
        self.ledger, self.workers, self.portal = ledger, workers, portal.rstrip("/")

    def available(self, allowed):
        tools = dict(TOOLS)
        if "unifi" in self.workers:
            tools.update({name: spec for name, spec in FIXTURE_TOOLS.items() if SCOPES[name] in allowed})
        return tools

    def _fixture(self, principal, name, args):
        worker = self.workers["unifi"]
        if name != "change_unifi_evidence":
            return worker(SCOPES[name].split("/")[1], args)
        result = self.ledger("get_session", dict(principal_id=principal, cs_id=args["cs_id"]))
        row = result.get("session") or {}
        if (not result.get("ok") or row.get("principal_id") != principal or row.get("epoch") != 1
                or len(row.get("steps", [])) != 1):
            return {"ok": False, "code": "EVIDENCE_UNAVAILABLE"}
        spec = row["steps"][0]
        if (spec["domain"], spec["tool"]) != ("unifi", "qualify_network"):
            return {"ok": False, "code": "EVIDENCE_UNAVAILABLE"}
        attempt = next((a for a in row["attempts"] if a["epoch"] == 1 and a["step"] == 1
                        and a["domain"] == "unifi" and a["tool"] == spec["tool"]
                        and a.get("started_at") is not None), None)
        if attempt is None:
            return {"ok": False, "code": "NO_STARTED_ATTEMPT"}
        report = worker("fixture_evidence", dict(attempt_id=attempt["attempt_id"],
                                                 plan_digest=spec["params"]["plan_digest"]))
        if not report.get("ok"):
            return report
        evidence = report["evidence"]
        recorded = attempt.get("result") or {}
        interrupted = (attempt["status"] == "OUTCOME_UNKNOWN"
                       and recorded.get("code") == "WORKER_INTERRUPTED_BEFORE_COMPLETION")
        if (evidence["attempt_id"] != attempt["attempt_id"]
                or evidence["plan_digest"] != spec["params"]["plan_digest"]
                or (not interrupted and (evidence["checkpoint"] != recorded.get("checkpoint")
                                         or evidence["verification"] != recorded.get("verification")))):
            return {"ok": False, "code": "RECONCILE_EVIDENCE_REQUIRED"}
        return dict(ok=True, cs_id=row["cs_id"], epoch=1, step=1, state=row["state"],
                    evidence_source="local_only" if interrupted else "ledger_matched",
                    operator_review=attempt["status"] == "OUTCOME_UNKNOWN",
                    attempt_status=attempt["status"], evidence=evidence)

    def invoke(self, principal, allowed, name, args):
        specs = self.available(allowed)
        if name not in specs:
            return {"ok": False, "code": "UNKNOWN_TOOL"}
        try:
            validate(specs[name]["inputSchema"], args)
            if len(canonical_bytes(args)) > 32768:
                raise ValueError()
        except (KeyError, TypeError, ValueError):
            return {"ok": False, "code": "INVALID_ARGUMENTS"}
        if name in FIXTURE_TOOLS:
            return self._fixture(principal, name, args)
        if name == "change_catalog":
            items = []
            for domain, worker in self.workers.items():
                if any(k.startswith(domain + "/") for k in allowed):
                    result = worker("catalog", {})
                    if not result.get("ok"):
                        return {"ok": False, "code": "CATALOG_UNAVAILABLE"}
                    items.extend(t for t in result["tools"] if domain + "/" + t["tool"] in allowed)
            return {"ok": True, "tools": items}
        base = {"principal_id": principal}
        if "cs_id" in args:
            base["cs_id"] = args["cs_id"]
        if name in ("change_propose", "change_amend"):
            if (any(s["domain"] == "unifi" and s["tool"] == "qualify_network" for s in args["steps"])
                    and (len(args["steps"]) != 1 or name != "change_propose")):
                return {"ok": False, "code": "SINGLE_SIGNED_FIXTURE_STEP_REQUIRED"}
            resolved = []
            for item in args["steps"]:
                domain = item["domain"]
                if domain not in self.workers or domain + "/" + item["tool"] not in allowed:
                    return {"ok": False, "code": "TOOL_OUT_OF_SCOPE"}
                step = self.workers[domain]("resolve", {"tool": item["tool"], "params": item["params"]})
                if not step.get("ok"):
                    return {"ok": False, "code": step.get("code", "RESOLUTION_FAILED")}
                resolved.append(step)
            if name == "change_propose":
                result = self.ledger("propose_session", dict(base, title=args["title"], rationale=args["rationale"],
                    steps=resolved, requested_ttl_s=args["session_minutes"] * 60 if "session_minutes" in args else None))
            else:
                result = self.ledger("propose_amendment", dict(base, new_tail_steps=resolved,
                    from_step=args["from_step"], reason=args["reason"]))
        elif name == "change_cancel":
            result = self.ledger("cancel_session", dict(base, reason=args.get("reason", "")))
        else:
            end = time.monotonic() + args.get("timeout_seconds", 30)
            while True:
                result = self.ledger("get_session", base)
                if (name != "change_wait" or not result.get("ok") or time.monotonic() >= end
                        or result["session"]["state"] not in {"PENDING_APPROVAL", "AMENDMENT_PENDING"}):
                    break
                time.sleep(min(1, max(0, end - time.monotonic())))
        if not result.get("ok"):
            return {"ok": False, "code": result.get("code", "LEDGER_UNAVAILABLE")}
        row = result["session"]
        if name in ("change_run_step", "change_reconcile_step"):
            index = args["step"]
            if index > len(row["steps"]) or args.get("epoch", row["epoch"]) != row["epoch"]:
                return {"ok": False, "code": "STALE_STEP"}
            spec = row["steps"][index - 1]
            domain = spec["domain"]
            if domain not in self.workers or domain + "/" + spec["tool"] not in allowed:
                return {"ok": False, "code": "TOOL_OUT_OF_SCOPE"}
            if name == "change_run_step":
                if row["state"] != "ACTIVE" or row["cursor"] != index:
                    return {"ok": False, "code": "STEP_NOT_READY", **public_session(row)}
                executed = self.workers[domain]("run", dict(base, step=index, epoch=row["epoch"]))
                view = {k: executed[k] for k in ("ok", "code", "attempt_id", "outcome", "completion_pending")
                        if k in executed}
                if executed.get("session"):
                    view.update(public_session(executed["session"]))
                if view.get("completion_pending"):
                    view["next_action"] = "reconcile_step"
                return view
            epoch = row["epoch"]
            if not any(a["step"] == index and a["epoch"] == epoch for a in row["attempts"]):
                return {"ok": False, "code": "NO_ATTEMPT"}
            delivery = self.workers[domain]("redeliver", base)
            latest = self.ledger("get_session", base)
            if not latest.get("ok"):
                return {"ok": False, "code": "STATUS_UNAVAILABLE"}
            row = latest["session"]
            if row["epoch"] != epoch:
                return {"ok": False, "code": "STALE_STEP"}
            return reconciliation(row, index, delivery)
        out = {"ok": True, **public_session(row)}
        if name in ("change_amend", "change_propose"):
            out.update(plan_ready=True, approval_url=f"{self.portal}/?cs={row['cs_id']}",
                       steps=[{k: s[k] for k in ("step", "tool", "display")} for s in row["steps"]])
        return out


def validate_clients(clients, testing):
    if not isinstance(clients, list) or not clients:
        raise ValueError("Expected clients")
    key = "test_token_sha256" if testing else "token_sha256"
    now = time.time()
    for c in clients:
        if (not isinstance(c, dict) or not isinstance(c.get("principal"), str)
                or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", c["principal"])
                or not isinstance(c.get(key), str) or not re.fullmatch("[a-f0-9]{64}", c[key])):
            raise ValueError("Invalid client identity or token digest")
        if testing:
            if (c.keys() != {"principal", "role", key, "expires_at"}
                    or c["role"] != proposal_lab.ROLE or type(c["expires_at"]) is not int
                    or not now < c["expires_at"] <= now + 3600):
                raise ValueError("Use only test proposers expiring within one hour")
        elif ("role" in c or "test_token_sha256" in c
              or not isinstance(c.get("tools"), list) or not c["tools"]):
            raise ValueError("Expected scoped clients without test roles")
    if len({c[key] for c in clients}) != len(clients) or len({c["principal"] for c in clients}) != len(clients):
        raise ValueError("Expected unique identities and token digests")


def handler(gateway, clients):
    testing = isinstance(gateway, proposal_lab.ProposalLab)
    validate_clients(clients, testing)
    key = "test_token_sha256" if testing else "token_sha256"

    class MCPHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send_json(self, status, value):
            body = json.dumps(value).encode() if value is not None else b""
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self.send_json(405, None)

        def do_POST(self):
            if self.path != "/mcp" or self.headers.get("Origin") is not None:
                return self.send_json(403, None)
            auth = self.headers.get("Authorization", "")
            token = auth[7:]
            if (not auth.startswith("Bearer ") or len(token) < 32
                    or token.startswith("gtest_") != testing
                    or (testing and not re.fullmatch("gtest_[0-9a-f]{64}", token))):
                return self.send_json(401, None)
            digest = hashlib.sha256(token.encode()).hexdigest()
            client = next((c for c in clients if hmac.compare_digest(c[key], digest)), None)
            if not client or (testing and time.time() >= client["expires_at"]):
                return self.send_json(401, None)
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 65536 or self.headers.get_content_type() != "application/json":
                    return self.send_json(400, None)
                msg = json.loads(self.rfile.read(length), object_pairs_hook=proposal_lab.unique_fields if testing else None)
                if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
                    return self.send_json(400, None)
                method = msg["method"]
                if "id" not in msg:
                    return self.send_json(202 if method.startswith("notifications/") else 400, None)
                if testing:
                    if time.time() >= client["expires_at"]:
                        return self.send_json(401, None)
                    return self.send_json(200, proposal_lab.respond(gateway, client["principal"], msg))
                params = msg.get("params", {})
                envelope = {"jsonrpc": "2.0", "id": msg["id"]}
                if method == "initialize":
                    result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                              "serverInfo": {"name": "gatedagent", "version": "1.0.0"}}
                elif method == "ping":
                    result = {}
                elif method == "tools/list":
                    result = {"tools": list(gateway.available(client["tools"]).values())}
                elif method == "tools/call":
                    answer = gateway.invoke(client["principal"], client["tools"], params["name"], params.get("arguments", {}))
                    result = {"isError": not answer.get("ok"), "structuredContent": answer,
                              "content": [{"type": "text", "text": json.dumps(answer)}]}
                else:
                    return self.send_json(200, dict(envelope, error={"code": -32601, "message": "Unknown method"}))
                self.send_json(200, dict(envelope, result=result))
            except (KeyError, ValueError, TypeError, AttributeError, RecursionError):
                self.send_json(400, None)
            except OSError:
                self.send_json(503, None)
    return MCPHandler


def configured_gateway(cfg, testing):
    if ("port" in cfg and (type(cfg["port"]) is not int or not 1 <= cfg["port"] <= 65535)
            or any(not isinstance(cfg.get(k), str) or not cfg[k].strip() for k in ("tls_cert", "tls_key"))):
        raise ValueError("Invalid port or missing TLS configuration")
    if testing and (cfg.keys() - {"clients", "tls_cert", "tls_key", "port"} or not cfg.get("clients")):
        raise ValueError("Test gateway accepts only test clients, TLS paths and an optional port")
    clients = cfg["clients"]
    validate_clients(clients, testing)
    if testing:
        return proposal_lab.ProposalLab(sys.stderr)
    for c in clients:
        for scope in c["tools"]:
            if (not isinstance(scope, str) or scope.count("/") != 1 or not scope.split("/")[1]
                    or scope.split("/")[0] not in cfg["workers"]):
                raise ValueError("Each scope must name a configured domain and tool")
    return Gateway(partial(call_unix_rpc, cfg["ledger_socket"]),
                   {d: partial(call_unix_rpc, path, timeout=60) for d, path in cfg["workers"].items()},
                   cfg["portal"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--config", type=Path)
    mode.add_argument("--test-config", type=Path, help="Isolated test proposers on loopback only")
    parser.add_argument("--check", action="store_true", help="Validate configuration and TLS without starting")
    args = parser.parse_args()
    try:
        cfg = json.loads((args.test_config or args.config).read_text(encoding="utf8"),
                         object_pairs_hook=proposal_lab.unique_fields)
        gateway = configured_gateway(cfg, args.test_config is not None)
    except (ValueError, KeyError, TypeError, AttributeError):
        parser.error("Invalid gateway configuration for the selected mode")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cfg["tls_cert"], cfg["tls_key"])
    if args.check:
        return
    address = (cfg.get("bind", "127.0.0.1"), cfg.get("port", 8087 if args.test_config else 8086))
    with BoundedTLSThreadingHTTPServer(address, handler(gateway, cfg["clients"]),
                                       ssl_context=ctx, request_timeout_s=270) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
