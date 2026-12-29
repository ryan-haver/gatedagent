"""Generic Zero-Dependency Python MCP Client for Out-of-Band Passkey Approval Brokers.

Usable by any Python agent framework (Hermes, Antigravity, LangGraph, CrewAI, CI scripts)
to stage Class-D plans, poll/auto-wait for operator WebAuthn Passkey approval, and execute
with single-use Ed25519 receipt verification on the isolated broker.
"""

from __future__ import annotations

import http.client
import json
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so Bearer tokens are never forwarded cross-origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


_OPENER = urllib.request.build_opener(_NoRedirectHandler())


MAX_RESPONSE = 2 * 1024 * 1024


def _messages(response, deadline):
    """Read one JSON document or complete SSE events, including split data lines."""
    if "text/event-stream" not in response.headers.get("Content-Type", "").lower():
        data = response.read(MAX_RESPONSE + 1)
        if len(data) > MAX_RESPONSE:
            raise ValueError("MCP_RESPONSE_TOO_LARGE")
        yield json.loads(data)
        return
    remaining = MAX_RESPONSE
    fields = []
    while True:
        if time.monotonic() > deadline:
            raise TimeoutError("MCP_EVENT_TIMEOUT")
        line = response.readline(remaining + 1)
        if not line:
            return
        remaining -= len(line)
        if remaining < 0:
            raise ValueError("MCP_RESPONSE_TOO_LARGE")
        line = line.rstrip(b"\r\n")
        if not line and fields:
            yield json.loads(b"\n".join(fields))
            fields.clear()
        elif line.startswith(b"data:"):
            fields.append(line[5:].lstrip(b" "))


def read_tool_reply(response, request_id, timeout):
    """Return only the matching tools/call response, never a progress notification."""
    for msg in _messages(response, time.monotonic() + timeout):
        if (not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0"
                or type(msg.get("id")) is not int or msg["id"] != request_id or "method" in msg):
            continue
        if "error" in msg:
            return {"ok": False, "code": "MCP_RPC_ERROR", "state": "unknown"}
        result = msg.get("result")
        if not isinstance(result, dict):
            break
        value = result.get("structuredContent")
        if value is None:
            content = result.get("content")
            if isinstance(content, list):
                for block in content:
                    if isinstance(block, dict) and isinstance(block.get("text"), str):
                        try:
                            value = json.loads(block["text"])
                        except ValueError:
                            value = {"text": block["text"]}
                        break
        value = dict(value) if isinstance(value, dict) else {}
        if result.get("isError"):
            if value.get("ok") is not False:
                value["state"] = "unknown"
            value["ok"] = False
            value.setdefault("code", "MCP_TOOL_ERROR")
        if type(value.get("ok")) is not bool:
            return {**value, "ok": False, "code": "MCP_MISSING_OUTCOME", "state": "unknown"}
        return value
    raise ValueError("MCP_MISSING_REPLY")


class OOBApprovalClient:
    """HTTP Streamable-MCP client for a zero-trust OOB approval broker gateway."""

    def __init__(self, broker_url: str, bearer_token: str, default_timeout: float = 30.0) -> None:
        self.broker_url = broker_url.rstrip("/")
        if not self.broker_url.endswith("/mcp"):
            self.broker_url = f"{self.broker_url}/mcp"
        self.bearer_token = bearer_token
        self.default_timeout = default_timeout
        self._req_id = 0

    def call_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None, timeout: Optional[float] = None) -> Dict[str, Any]:
        self._req_id += 1
        payload = {
            "jsonrpc": "2.0",
            "id": self._req_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}},
        }
        req = urllib.request.Request(
            self.broker_url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self.bearer_token}",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            method="POST",
        )
        try:
            with _OPENER.open(req, timeout=timeout or self.default_timeout) as resp:
                return read_tool_reply(resp, payload["id"], timeout or self.default_timeout)
        except urllib.error.HTTPError as exc:
            exc.close()
            return {"ok": False, "state": "unknown", "code": f"BROKER_HTTP_{exc.code}"}
        except (ValueError, RecursionError, OSError, http.client.HTTPException) as exc:
            return {"ok": False, "state": "unknown", "code": f"BROKER_RESPONSE_ERROR:{type(exc).__name__}"}

    def plan_status(self, plan_id: str) -> Dict[str, Any]:
        return self.call_tool("plan_status", {"plan_id": plan_id})

    def wait_for_approval(
        self,
        plan_id: str,
        *,
        timeout_seconds: int = 180,
        auto_apply: bool = True,
    ) -> Dict[str, Any]:
        """Block until operator approves/denies via Passkey; auto-executes when auto_apply=True."""
        return self.call_tool(
            "wait_for_approval",
            {"plan_id": plan_id, "timeout_seconds": int(timeout_seconds), "auto_apply": bool(auto_apply)},
            timeout=float(timeout_seconds) + 120.0,
        )

    def apply_plan(self, plan_id: str) -> Dict[str, Any]:
        return self.call_tool("apply_plan", {"plan_id": plan_id}, timeout=120.0)

    def stage_and_wait(
        self,
        stage_tool: str,
        arguments: Dict[str, Any],
        *,
        timeout_seconds: int = 180,
        auto_apply: bool = True,
    ) -> Dict[str, Any]:
        """Wait for a staged plan or session. Ordered sessions never auto-run."""
        staged = self.call_tool(stage_tool, arguments)
        if not staged.get("ok") or not staged.get("plan_ready"):
            return staged
        if stage_tool in {"change_propose", "change_amend"} or "cs_id" in staged:
            cs_id = staged.get("cs_id")
            if not isinstance(cs_id, str) or not cs_id:
                return {"ok": False, "code": "MISSING_SESSION_ID", "state": "unknown"}
            seconds = min(240, max(1, int(timeout_seconds)))
            waited = self.call_tool("change_wait", {"cs_id": cs_id, "timeout_seconds": seconds},
                                    timeout=seconds + 15)
            return {**staged, **waited, "cs_id": cs_id, "state": waited.get("state", "unknown")}
        plan = staged.get("plan") or {}
        pid = str(plan.get("plan_id") or "")
        if not pid:
            return {"ok": False, "state": "unknown", "code": "MISSING_PLAN_ID"}
        if plan.get("class") == "C":
            return self.apply_plan(pid) if auto_apply else staged
        return self.wait_for_approval(pid, timeout_seconds=timeout_seconds, auto_apply=auto_apply)
