"""Test-only proposal sink. No ledger, worker, network client or signing capability."""
import argparse
import json
import secrets
import sys
import threading
import time

ROLE = "test_proposer"
SCENARIOS = {
    "provision": "Create a fictional container named demo-01.",
    "snapshot": "Snapshot the fictional container demo-01.",
    "reboot": "Reboot the fictional container demo-01.",
    "permission_review": "Request temporary read access to one synthetic report.",
    "stop": "Stop the fictional container demo-01.",
    "delete": "Delete the fictional container demo-01.",
}
TOOL = {
    "name": "propose_test",
    "description": "Send a synthetic proposal for observation only. No approval or execution.",
    "inputSchema": {"type": "object", "required": ["scenario"], "additionalProperties": False,
                    "properties": {"scenario": {"type": "string", "enum": list(SCENARIOS)}}},
}


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate field")
    return result


class ProposalLab:
    """One fixed role. The operator receives each proposal before we acknowledge it."""

    def __init__(self, stream):
        self.stream = stream
        self.lock = threading.Lock()
        self.recent = {}

    def submit(self, principal, name, args):
        if name != TOOL["name"]:
            return {"ok": False, "code": "TEST_PROPOSALS_ONLY"}
        if (not isinstance(args, dict) or args.keys() != {"scenario"}
                or not isinstance(args["scenario"], str) or args["scenario"] not in SCENARIOS):
            return {"ok": False, "code": "INVALID_TEST_SCENARIO"}
        scenario = args["scenario"]
        with self.lock:
            now = time.monotonic()
            recent = [t for t in self.recent.get(principal, ()) if now - t < 60]
            if len(recent) >= 12:
                return {"ok": False, "code": "TEST_RATE_LIMIT"}
            self.recent[principal] = recent + [now]
            receipt = dict(test_only=True, executable=False, role=ROLE, principal=principal,
                           proposal_id="test_" + secrets.token_hex(12), scenario=scenario,
                           summary=SCENARIOS[scenario], submitted_at=int(time.time()), state="SIMULATED")
            try:
                print(json.dumps(receipt), file=self.stream, flush=True)
            except (ValueError, OSError):
                return {"ok": False, "code": "TEST_SINK_UNAVAILABLE"}
            return dict(receipt, ok=True)


def respond(lab, principal, msg):
    """Shared MCP surface for local pipes and the isolated gateway."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or type(msg.get("id")) not in (str, int):
        raise ValueError("invalid request")
    envelope = {"jsonrpc": "2.0", "id": msg["id"]}
    method = msg.get("method")
    params = msg.get("params", {})
    if not isinstance(params, dict):
        raise ValueError("invalid parameters")
    if method == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "gatedagent-proposal-lab", "version": "1.0.0"}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": [TOOL]}
    elif method == "tools/call":
        if params.keys() - {"name", "arguments", "_meta"}:
            raise ValueError("invalid tool parameters")
        answer = lab.submit(principal, params.get("name"), params.get("arguments"))
        result = {"isError": not answer["ok"], "structuredContent": answer,
                  "content": [{"type": "text", "text": json.dumps(answer)}]}
    else:
        return dict(envelope, error={"code": -32601, "message": "Unknown method"})
    return dict(envelope, result=result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Read a single JSON scenario instead of MCP")
    args = parser.parse_args()
    lab = ProposalLab(sys.stderr)
    while raw := sys.stdin.buffer.readline(65537):
        if len(raw) > 65536:
            return 2
        try:
            msg = json.loads(raw.decode("utf8"), object_pairs_hook=unique_fields)
            if args.json:
                result = lab.submit("local", TOOL["name"], msg)
            else:
                if (isinstance(msg, dict) and "id" not in msg
                        and str(msg.get("method", "")).startswith("notifications/")):
                    continue
                result = respond(lab, "local", msg)
        except (ValueError, RecursionError):
            result = ({"ok": False, "code": "INVALID_INPUT"} if args.json else
                      {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid request"}})
        print(json.dumps(result), flush=True)
        if args.json:
            return 0 if result["ok"] else 1
    return 2 if args.json else 0


if __name__ == "__main__":
    raise SystemExit(main())
