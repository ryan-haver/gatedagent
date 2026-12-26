"""Generic Zero-Dependency Python MCP Client for Out-of-Band Passkey Approval Brokers.

Usable by any Python agent framework (Hermes, Antigravity, LangGraph, CrewAI, CI scripts)
to stage Class-D plans, poll/auto-wait for operator WebAuthn Passkey approval, and execute
with single-use Ed25519 receipt verification on the isolated broker.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Dict, Optional


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so Bearer tokens are never forwarded cross-origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


_OPENER = urllib.request.build_opener(_NoRedirectHandler())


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
            },
            method="POST",
        )
        try:
            with _OPENER.open(req, timeout=timeout or self.default_timeout) as resp:
                outer = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return {"ok": False, "code": f"BROKER_HTTP_{exc.code}", "error": str(exc)}
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return {"ok": False, "code": f"BROKER_TRANSPORT_ERROR:{type(exc).__name__}", "error": str(exc)}

        if "error" in outer:
            return {"ok": False, "code": "MCP_RPC_ERROR", "error": outer["error"]}
        result_obj = outer.get("result") or {}
        is_err = bool(result_obj.get("isError"))
        content = result_obj.get("content") or []
        if content and isinstance(content[0], dict) and isinstance(content[0].get("text"), str):
            try:
                parsed = json.loads(content[0]["text"])
                if isinstance(parsed, dict):
                    if is_err and "ok" not in parsed:
                        parsed["ok"] = False
                    return parsed
            except Exception:
                return {"ok": not is_err, "text": content[0]["text"]}
        return {"ok": not is_err, "result": result_obj}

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
        """One-call helper: stage a Class-D plan and immediately auto-wait for Passkey approval."""
        staged = self.call_tool(stage_tool, arguments)
        if not staged.get("ok") or not staged.get("plan_ready"):
            return staged
        plan = staged.get("plan") or {}
        pid = str(plan.get("plan_id") or "")
        if plan.get("class") == "C":
            return self.apply_plan(pid) if auto_apply else staged
        return self.wait_for_approval(pid, timeout_seconds=timeout_seconds, auto_apply=auto_apply)
