"""Universal Declarative Tool Adapter & Downstream MCP Proxy Worker.

Security invariants:
  - NO raw downstream MCP tool passthrough! Every mutating tool MUST be registered in a
    root-owned reviewed *.adapter.json manifest with closed allowed_args, required_args,
    min_tier (H1/H2/A1), target_key template, and WYSIWYS display template.
  - Every execution runs strictly through hitl_worker_sdk.WorkerVerifier (raw WebAuthn UV
    assertion against /etc/gatedagent/trust.json + predecessor attestation + local revoke fence
    + single-use nonce + two-phase mark_started CAS).
"""

from __future__ import annotations

import http.client
import json
import re
import string
import urllib.request

from hermes_oob_approvals.client import _OPENER, read_tool_reply
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Tuple

from hitl_worker_sdk.verifier import WorkerVerifier
from hitl_core.review import check_resolution


@dataclass(frozen=True)
class AdapterManifest:
    domain: str
    tool: str
    downstream_tool: str
    action_class: str  # "C" or "D"
    min_tier: str      # "A1", "H1", or "H2"
    required_args: FrozenSet[str]
    allowed_args: FrozenSet[str]
    arg_patterns: Dict[str, str]
    target_key_template: str
    display_template: str
    undo_hint: str = ""


def load_adapter_manifests(manifest_dir: Path | str) -> Dict[str, AdapterManifest]:
    """Load all reviewed *.adapter.json manifests from a root-owned directory."""
    d = Path(manifest_dir)
    out: Dict[str, AdapterManifest] = {}
    if not d.is_dir():
        return out
    for p in sorted(d.glob("*.adapter.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        dom = str(doc["domain"]).strip()
        for entry in doc.get("tools") or []:
            req = frozenset(str(k) for k in entry.get("required_args") or [])
            allow = frozenset(str(k) for k in entry.get("allowed_args") or []) | req
            m = AdapterManifest(
                domain=dom,
                tool=str(entry["tool"]).strip(),
                downstream_tool=str(entry.get("downstream_tool") or entry["tool"]).strip(),
                action_class=str(entry.get("action_class", "D")).strip().upper(),
                min_tier=str(entry.get("min_tier", "H1")).strip().upper(),
                required_args=req,
                allowed_args=allow,
                arg_patterns={str(k): str(v) for k, v in (entry.get("arg_patterns") or {}).items()},
                target_key_template=str(entry["target_key_template"]),
                display_template=str(entry["display_template"]),
                undo_hint=str(entry.get("undo_hint", "")),
            )
            if (not dom or not m.tool or not m.downstream_tool or m.tool in out or m.action_class != "D"
                    or (dom == "unifi" and (m.tool == "qualify_network" or m.tool.startswith("fixture_")))
                    or m.min_tier not in {"H1", "H2"} or not set(m.arg_patterns) <= allow):
                raise ValueError(f"Invalid or duplicate adapter: {m.tool}")
            for pattern in m.arg_patterns.values():
                re.compile(pattern)
            for template in (m.target_key_template, m.display_template):
                for _, key, fmt, conversion in string.Formatter().parse(template):
                    if key is not None and (key not in req or fmt or conversion):
                        raise ValueError(f"Invalid template field for {m.tool}")
            out[m.tool] = m
    return out


class DownstreamMCPProxyWorker:
    """Generic zero-trust proxy putting any downstream HTTP MCP server behind HITL Change Sessions."""

    def __init__(
        self,
        *,
        domain: str,
        downstream_mcp_url: str,
        downstream_bearer_token: str,
        manifests: Mapping[str, AdapterManifest],
        verifier: WorkerVerifier,
    ) -> None:
        self.domain = domain
        self.downstream_mcp_url = downstream_mcp_url
        self.downstream_bearer_token = downstream_bearer_token
        self.manifests = dict(manifests)
        self.verifier = verifier

    def validate_args(self, tool: str, args: Mapping[str, Any]) -> Tuple[bool, str, Dict[str, Any]]:
        m = self.manifests.get(tool)
        if not m or m.domain != self.domain:
            return False, f"UNREGISTERED_ADAPTER_TOOL:{tool}", {}
        if not isinstance(args, Mapping):
            return False, "ARGS_MUST_BE_OBJECT", {}
        keys = set(args.keys())
        missing = sorted(m.required_args - keys)
        if missing:
            return False, f"MISSING_REQUIRED_ARGS:{','.join(missing)}", {}
        extra = sorted(keys - m.allowed_args)
        if extra:
            return False, f"UNEXPECTED_ARGS:{','.join(extra)}", {}
        clean: Dict[str, Any] = {}
        for k, v in args.items():
            if type(v) not in (str, bool, int) or len(str(v)) > 1024:
                return False, "UNSUPPORTED_ARGUMENT_VALUE", {}
            pat = m.arg_patterns.get(k)
            if pat is not None and not re.fullmatch(pat, str(v)):
                return False, f"ARG_PATTERN_MISMATCH:{k}", {}
            clean[str(k)] = v
        return True, "OK", clean

    def resolve_step(self, tool: str, args: Mapping[str, Any]) -> Dict[str, Any]:
        ok, code, clean = self.validate_args(tool, args)
        if not ok:
            return {"ok": False, "code": code}
        m = self.manifests[tool]
        try:
            target_key = m.target_key_template.format(**clean)
            display = m.display_template.format(**clean)
        except Exception as exc:
            return {"ok": False, "code": f"TEMPLATE_RENDER_ERROR:{type(exc).__name__}"}
        signed_res = self.verifier.sign_resolution(
            tool=tool,
            normalized_params=clean,
            target_key=target_key,
            facts={"downstream_tool": m.downstream_tool, "endpoint": self.downstream_mcp_url, "undo_hint": m.undo_hint, "display": display,
                   "min_tier": m.min_tier, "action_class": m.action_class},
        )
        return {
            "ok": True,
            "domain": self.domain,
            "tool": tool,
            "action_class": m.action_class,
            "min_tier": m.min_tier,
            "target_key": target_key,
            "display": display,
            "params": clean,
            "resolution": signed_res,
        }

    def _call_downstream_mcp(self, downstream_tool: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        hdrs = {
            "Authorization": f"Bearer {self.downstream_bearer_token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": downstream_tool, "arguments": arguments},
        }
        req = urllib.request.Request(
            self.downstream_mcp_url,
            data=json.dumps(payload).encode("utf-8"),
            headers=hdrs,
            method="POST",
        )
        try:
            with _OPENER.open(req, timeout=30.0) as response:
                reply = read_tool_reply(response, payload["id"], 30.0)
        except (ValueError, RecursionError, OSError, http.client.HTTPException) as exc:
            reply = {"ok": False, "state": "unknown", "code": f"MCP_RESPONSE_ERROR:{type(exc).__name__}"}
        return {"ok": reply["ok"], "state": reply.get("state", ""),
                "downstream_tool": downstream_tool, "response": reply}

    def _verify_mapping(self, tool, params, resolution):
        current = self.resolve_step(tool, params)
        if not current["ok"]:
            return False, current["code"]
        previous = {k: v for k, v in resolution.items() if not k.startswith("_verified_")}
        same = (current["resolution"]["payload"]["facts"] == previous.get("payload", {}).get("facts")
                and check_resolution({**current, "resolution": previous}, self.verifier.trust))
        return (True, "OK") if same else (False, "ADAPTER_CHANGED")

    def execute_session_step(
        self,
        *,
        cs_id: str,
        step: int,
        principal_id: Optional[str],
        expected_epoch: Optional[int],
        ledger_call,
    ) -> Dict[str, Any]:
        return self.verifier.execute_verified_step(
            cs_id=cs_id,
            step=step,
            principal_id=principal_id,
            expected_epoch=expected_epoch,
            ledger_call=ledger_call,
            validate_fn=lambda t, p, r: self.validate_args(t, p)[:2],
            precheck_fn=self._verify_mapping,
            execute_fn=lambda t, p: self._call_downstream_mcp(self.manifests[t].downstream_tool, p),
        )
