"""hermes-oob-approvals — Reusable Native Hermes Plugin for Out-of-Band Passkey Approvals.

Architecture & Trust Split:
  - This plugin runs inside Hermes to provide seamless operator UX & client-side defense-in-depth:
      1. Registers a concise system-prompt protocol section so any model automatically uses
         stage -> wait_for_approval(auto_apply=true) when an MCP broker returns a Class-D plan.
      2. Intercepts staged plan responses strictly from configured trusted broker tools in
         `transform_tool_result`, validates plan_id & pinned approve_base_url origin, scrubs
         untrusted fields before posting a live clickable card via `ctx.post_message(...)`,
         and steers auto-wait.
      3. Enforces client-side guardrails in `pre_tool_call` / `post_tool_call`:
         - Blocks `skill_manage` runtime mutation (read-only skills_list/skill_view allowed).
         - Optional locked-profile forbidden tool boundary (unioned with defaults).
         - Session log-taint locking recorded immediately in `pre_tool_call` (closing parallel
           same-turn batch races) + `post_tool_call`, with longest-first MCP prefix stripping.
         - Bounded LRU caches for failed-call circuit breaker and tainted sessions.
         - Local JSONL + optional off-box Loki structured audit trail.
  - Security Invariant:
      This plugin NEVER holds WebAuthn private keys, Ed25519 signing keys, or downstream infra
      credentials. All cryptographic Passkey verification & Ed25519 receipt signing MUST live
      in an isolated out-of-process / off-box broker (e.g., a GatedAgent broker node).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
import urllib.request
import uuid
from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, FrozenSet, Optional, Tuple

_LOCK = threading.Lock()
_MAX_TRACKED = 512
_FAILED_CALLS: "OrderedDict[tuple[str, str, str, str], int]" = OrderedDict()
_TAINTED_SESSIONS: "OrderedDict[str, float]" = OrderedDict()
_CANCEL_REQUIRED_SESSIONS: "OrderedDict[str, str]" = OrderedDict()
_CTX: Any = None

PLAN_ID_RE = re.compile(r"^pln_[0-9a-f]{6,32}$")
CS_ID_RE = re.compile(r"^cs_[0-9a-f]{6,32}$")
_DOUBLE_US_PREFIX_RE = re.compile(r"(?i)^mcp__([a-z0-9_.-]+)__(.+)$")
_CTRL_AND_MD_RE = re.compile(r"[\x00-\x1f\x7f-\x9f`\[\]()<>]")

DEFAULT_TRUSTED_BROKER_SERVERS: FrozenSet[str] = frozenset({
    "ops_broker",
    "gatedagent",
    "broker",
    "oob",
})

DEFAULT_ADMIN_FORBIDDEN_TOOLS: FrozenSet[str] = frozenset({
    "terminal",
    "execute_code",
    "code_execution",
    "write_file",
    "edit_file",
    "patch",
    "cronjob",
    "delegate_task",
    "web_search",
    "web_extract",
    "browser",
    "memory",
    "memory_write",
    "memory_delete",
    "save_memory",
})

DEFAULT_TAINTING_LOG_TOOLS: FrozenSet[str] = frozenset({
    "query_loki",
    "query_loki_logs",
    "loki_query",
    "search_logs",
    "get_logs",
    "container_logs",
})

DEFAULT_MUTATING_PREFIXES: tuple[str, ...] = ("stage_",)
# Parameter-authoring mutating tools blocked when session is log-tainted.
# NOTE (Taint-Lock Split): Parameterless `change_run_step`, `change_cancel`, and `change_status`
# remain allowed after reading logs so pre-approved multi-step bundles can inspect logs between steps.
DEFAULT_MUTATING_TOOLS: FrozenSet[str] = frozenset({
    "game_exposure_request_open",
    "amp_create_instance",
    "amp_configure_instance",
    "amp_change_player",
    "amp_control_instance",
    "amp_instance_power",
    "amp_whitelist_add",
    "patch_config",
    "change_propose",
    "change_amend",
    "lab_dns_upsert",
    "apply_plan",
    "wait_for_approval",
    "open_forgejo_pr",
})

V2_TRUSTED_BROKER_TOOLS: FrozenSet[str] = frozenset({
    "change_catalog",
    "change_propose",
    "change_wait",
    "change_run_step",
    "change_amend",
    "change_cancel",
    "change_status",
    "change_reconcile_step",
    "apply_plan",
})

SYSTEM_PROMPT_PROTOCOL = """## Out-of-Band (OOB) Passkey Change-Session Workflow (GatedAgent)
Use v2 Change Sessions (`change_catalog` -> `change_propose` -> `change_wait` -> `change_run_step` -> `change_amend`/`change_cancel`):
1. Call `change_propose(title, rationale, steps=[...], session_minutes=...)` for 1..N ordered changes. Approval opens an **Active Change Session** and NEVER auto-executes.
2. Immediately print a 2-3 line summary with the **plain clickable approval link** `<change_session_base_url>/?cs=<cs_id>` (NEVER wrap in backticks) AND call `change_wait(cs_id="<cs_id>", timeout_seconds=180)`.
3. Once `state == "ACTIVE"`, obey `granted_terms` (`granted_max_amendments == 0` disables amendments). Execute steps strictly in order `1..N` via `change_run_step(cs_id="<cs_id>", step=k)` with read-only checks between steps.
4. To edit/append pending steps, call `change_amend(cs_id, from_step, reason, steps)`, print the plain clickable `<change_session_base_url>/?cs=<cs_id>` link, and call `change_wait`.
5. **CRITICAL — On `state == "CANCEL_REQUIRED"` (amendment denied/expired):** Read `operator_denial`, do NOT call `change_run_step` or `change_propose`, and immediately call `change_cancel(cs_id="<cs_id>", reason="...")` before proposing any replacement session.
6. **CRITICAL — On ANY hard policy refusal (`IMMUTABLE_CORE_DNS_LABEL`, `TIER0`, `HARD_DENIED`, `FORBIDDEN`, `LXC_DESTROY_FORBIDDEN`):** STOP IMMEDIATELY. Do NOT retry with altered titles/params — report the exact refusal code.
7. **On `outcome_unknown` or `LEDGER_COMPLETION_PENDING`:** never re-run the step. Call `change_reconcile_step(cs_id="<cs_id>", step=k)`; it redelivers stored completions without executing anything. For READBACK_REQUIRED, stop and ask an operator to verify the target independently.
8. Never fabricate execution success while a session or plan is `pending`."""


def _cfg(key: str, env_key: str, default: Any) -> Any:
    if _CTX is not None and hasattr(_CTX, "get_config"):
        try:
            val = _CTX.get_config(key, None)
            if val is not None:
                return val
        except Exception:
            pass
    raw = os.environ.get(env_key)
    if raw is None or raw == "":
        return default
    if isinstance(default, bool):
        return raw.strip().lower() in {"1", "true", "yes", "on"}
    if isinstance(default, int):
        try:
            return int(raw.strip())
        except ValueError:
            return default
    return raw.strip()


def _cfg_union_set(key: str, env_key: str, default: FrozenSet[str]) -> FrozenSet[str]:
    """Union operator-configured entries with built-in defaults (never silently weakens defaults)."""
    val = _cfg(key, env_key, None)
    if val is None:
        return default
    extra: set[str] = set()
    if isinstance(val, (list, tuple, set, frozenset)):
        extra = {str(x).strip() for x in val if str(x).strip()}
    elif isinstance(val, str):
        extra = {x.strip() for x in val.split(",") if x.strip()}
    return default | frozenset(extra)


def _split_mcp_tool(tool_name: str) -> Tuple[Optional[str], str]:
    """Return (mcp_server_name_or_None, base_tool_name) handling both __ and single-_ conventions."""
    raw = (tool_name or "").strip()
    m = _DOUBLE_US_PREFIX_RE.match(raw)
    if m:
        return m.group(1).lower(), m.group(2)

    low = raw.lower()
    if low.startswith("mcp_"):
        known_servers = sorted(
            _cfg_union_set("trusted_broker_servers", "OOB_TRUSTED_BROKER_SERVERS", DEFAULT_TRUSTED_BROKER_SERVERS)
            | frozenset({"amp_manager", "unifi_mcp_ro", "grafana_mcp", "netbox_mcp", "unifi", "grafana", "netbox"}),
            key=len,
            reverse=True,
        )
        for srv in known_servers:
            pref = f"mcp_{srv}_"
            if low.startswith(pref):
                return srv, raw[len(pref):]
        # Fallback: suffix match against known guarded tool names / stage_ prefix
        known_tools = DEFAULT_ADMIN_FORBIDDEN_TOOLS | DEFAULT_TAINTING_LOG_TOOLS | DEFAULT_MUTATING_TOOLS
        for kt in sorted(known_tools, key=len, reverse=True):
            if low.endswith(f"_{kt}"):
                srv_part = low[4 : -(len(kt) + 1)]
                return srv_part or None, kt
        idx = low.find("_stage_")
        if idx > 3:
            return low[4:idx], raw[idx + 1 :]
    return None, raw


def _strip_mcp_prefix(tool_name: str) -> str:
    return _split_mcp_tool(tool_name)[1]


def _is_trusted_broker_tool(tool_name: str) -> Tuple[bool, str]:
    srv, base = _split_mcp_tool(tool_name)
    trusted_servers = _cfg_union_set("trusted_broker_servers", "OOB_TRUSTED_BROKER_SERVERS", DEFAULT_TRUSTED_BROKER_SERVERS)
    allowed_base = base.startswith("stage_") or base in V2_TRUSTED_BROKER_TOOLS
    if srv is None:
        return allowed_base, base
    return (srv in trusted_servers and allowed_base), base


def _scrub_card_text(text: Any, max_len: int = 160) -> str:
    clean = _CTRL_AND_MD_RE.sub(" ", str(text or ""))
    return re.sub(r"\s+", " ", clean).strip()[:max_len]


def _canonical_args(args: Optional[Dict[str, Any]]) -> str:
    try:
        normalized = json.dumps(args or {}, sort_keys=True, separators=(",", ":"), default=str)
        return re.sub(r"\s+", " ", normalized).strip()
    except Exception:
        return str(args)


def _is_locked_profile() -> bool:
    role = str(_cfg("profile_role", "HERMES_PROFILE_ROLE", "admin")).strip().lower()
    locked_roles = _cfg_union_set("locked_profiles", "OOB_LOCKED_PROFILES", frozenset({"admin", "ops", "restricted"}))
    return role in locked_roles


def _is_mutating_tool(base_tool: str) -> bool:
    muts = _cfg_union_set("mutating_tools", "OOB_MUTATING_TOOLS", DEFAULT_MUTATING_TOOLS)
    if base_tool in muts:
        return True
    return any(base_tool.startswith(p) for p in DEFAULT_MUTATING_PREFIXES)


def _mark_session_tainted(session_id: str) -> None:
    sess_key = session_id or "default"
    with _LOCK:
        _TAINTED_SESSIONS[sess_key] = time.time()
        _TAINTED_SESSIONS.move_to_end(sess_key)
        while len(_TAINTED_SESSIONS) > _MAX_TRACKED:
            _TAINTED_SESSIONS.popitem(last=False)


def _record_failure(key: tuple[str, str, str, str]) -> None:
    with _LOCK:
        _FAILED_CALLS[key] = _FAILED_CALLS.get(key, 0) + 1
        _FAILED_CALLS.move_to_end(key)
        while len(_FAILED_CALLS) > _MAX_TRACKED:
            _FAILED_CALLS.popitem(last=False)


def _emit_audit(
    *,
    session_id: str,
    turn_id: str,
    tool: str,
    args_hash: str,
    outcome: str,
    detail: Optional[Dict[str, Any]] = None,
) -> None:
    estate = str(_cfg("estate", "OOB_ESTATE", "primary"))
    profile = str(_cfg("profile_role", "HERMES_PROFILE_ROLE", "admin"))
    entry = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "estate": estate,
        "service": "hermes-oob-approvals",
        "profile": profile,
        "trace_id": f"trc_{uuid.uuid4().hex[:12]}",
        "session_id": session_id,
        "turn_id": turn_id,
        "tool": tool,
        "args_hash": args_hash,
        "outcome": outcome,
        "detail": detail or {},
    }
    line = json.dumps(entry, sort_keys=True, separators=(",", ":"), default=str)

    try:
        custom_log = str(_cfg("audit_log_path", "OOB_AUDIT_LOG", "")).strip()
        if custom_log:
            log_path = Path(custom_log)
            log_path.parent.mkdir(parents=True, exist_ok=True)
        else:
            hermes_home = Path(os.environ.get("HERMES_HOME") or (Path.home() / ".hermes"))
            log_dir = hermes_home / "logs"
            log_dir.mkdir(parents=True, exist_ok=True)
            log_path = log_dir / "oob-approvals-audit.jsonl"
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except Exception:
        pass

    loki_url = str(_cfg("loki_url", "HERMES_LOKI_URL", "")).strip()
    if loki_url:
        payload = {
            "streams": [
                {
                    "stream": {
                        "job": "hermes-oob-approvals",
                        "estate": estate,
                        "profile": profile,
                        "outcome": outcome,
                    },
                    "values": [[str(time.time_ns()), line]],
                }
            ]
        }
        req = urllib.request.Request(
            f"{loki_url.rstrip('/')}/loki/api/v1/push",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=2.0):
                pass
        except Exception:
            pass


def _unwrap_mcp_envelope(obj: Dict[str, Any]) -> Dict[str, Any]:
    """Unwrap Hermes MCP adapter envelopes like {"result": "{...}"} or {"error": "{...}"}."""
    if any(k in obj for k in ("ok", "cs_id", "plan_ready", "state", "code")):
        return obj
    for key in ("result", "error"):
        inner = obj.get(key)
        if isinstance(inner, dict):
            return inner
        if isinstance(inner, str):
            s = inner.strip()
            if s.startswith("{"):
                try:
                    parsed = json.loads(s)
                    if isinstance(parsed, dict):
                        return parsed
                except Exception:
                    pass
    return obj


def _extract_json_dict(result: Any) -> Optional[Dict[str, Any]]:
    if isinstance(result, dict):
        return _unwrap_mcp_envelope(result)
    if not isinstance(result, str):
        return None
    txt = result.strip()
    # Unwrap Hermes v0.23+ <untrusted_tool_result ...>...</untrusted_tool_result> XML fence
    if "<untrusted_tool_result" in txt:
        close_tag = txt.rfind("</untrusted_tool_result>")
        if close_tag != -1:
            txt = txt[:close_tag]
        brace_start = txt.find("{")
        if brace_start != -1:
            txt = txt[brace_start:].strip()
    if not txt.startswith("{"):
        return None
    try:
        obj = json.loads(txt)
        return _unwrap_mcp_envelope(obj) if isinstance(obj, dict) else None
    except Exception:
        # Handle trailing text/directive after JSON object using raw_decode
        try:
            obj, _ = json.JSONDecoder().raw_decode(txt)
            return _unwrap_mcp_envelope(obj) if isinstance(obj, dict) else None
        except Exception:
            return None


def on_pre_tool_call(
    *,
    tool_name: str = "",
    args: Optional[Dict[str, Any]] = None,
    session_id: str = "",
    turn_id: str = "",
    **_kwargs: Any,
) -> Optional[Dict[str, Any]]:
    args_dict = args if isinstance(args, dict) else {}
    base_tool = _strip_mcp_prefix(tool_name)
    sig = _canonical_args(args_dict)
    args_hash = hashlib.sha256(sig.encode("utf-8")).hexdigest()[:12]

    # 1. Hard-block runtime skill mutation when enabled
    if bool(_cfg("block_skill_manage", "OOB_BLOCK_SKILL_MANAGE", True)) and base_tool == "skill_manage":
        _emit_audit(session_id=session_id, turn_id=turn_id, tool=base_tool, args_hash=args_hash, outcome="blocked_skill_manage")
        return {
            "action": "block",
            "message": json.dumps({
                "ok": False,
                "code": "SKILL_MUTATION_DISABLED",
                "summary": "Runtime skill mutation (skill_manage) is hard-disabled. Update skills only via reviewed repository PR.",
            }),
        }

    # 2. Locked profile forbidden tool boundary (always unions defaults)
    forbidden = _cfg_union_set("forbidden_tools", "OOB_FORBIDDEN_TOOLS", DEFAULT_ADMIN_FORBIDDEN_TOOLS)
    if _is_locked_profile() and base_tool in forbidden:
        _emit_audit(session_id=session_id, turn_id=turn_id, tool=base_tool, args_hash=args_hash, outcome="blocked_locked_profile_tool")
        return {
            "action": "block",
            "message": json.dumps({
                "ok": False,
                "code": "TOOL_FORBIDDEN_ON_LOCKED_PROFILE",
                "summary": f"Tool '{base_tool}' is disabled on this hardened profile. Use brokered MCP tools instead.",
            }),
        }

    # 3. Record log-taint immediately in pre_tool_call to close same-turn parallel batch races
    taint_tools = _cfg_union_set("taint_tools", "OOB_TAINT_TOOLS", DEFAULT_TAINTING_LOG_TOOLS)
    if base_tool in taint_tools:
        _mark_session_tainted(session_id)

    # 4. Session log-taint lock: reading raw untrusted logs blocks mutations for the rest of the session
    if bool(_cfg("taint_lock_enabled", "OOB_TAINT_LOCK", True)) and _is_locked_profile() and _is_mutating_tool(base_tool):
        sess_key = session_id or "default"
        with _LOCK:
            tainted = sess_key in _TAINTED_SESSIONS
        if tainted:
            _emit_audit(session_id=session_id, turn_id=turn_id, tool=base_tool, args_hash=args_hash, outcome="blocked_tainted_session")
            return {
                "action": "block",
                "message": json.dumps({
                    "ok": False,
                    "code": "SESSION_TAINT_LOCKED",
                    "summary": "This session read untrusted raw logs and is taint-locked against staging/mutating calls. Start a fresh clean session to stage changes.",
                }),
            }

    # 4b. Defense-in-depth CANCEL_REQUIRED lock: block run_step/propose/amend until change_cancel completes
    sess_key = session_id or "default"
    with _LOCK:
        locked_cs = _CANCEL_REQUIRED_SESSIONS.get(sess_key)
    if locked_cs and base_tool in {"change_run_step", "change_propose", "change_amend"}:
        _emit_audit(session_id=session_id, turn_id=turn_id, tool=base_tool, args_hash=args_hash, outcome="blocked_cancel_required", detail={"cs_id": locked_cs})
        return {
            "action": "block",
            "message": json.dumps({
                "ok": False,
                "code": "CANCEL_REQUIRED",
                "cs_id": locked_cs,
                "next_action": "cancel_session",
                "summary": f"Change session {locked_cs} is locked (CANCEL_REQUIRED) after amendment denial/expiry. Call change_cancel(cs_id='{locked_cs}', reason='...') first.",
            }),
        }

    # 5. Duplicate failed-call circuit breaker (exact args >= max_strikes, OR >= 1 hard-policy refusal on same tool in same turn)
    max_strikes = max(1, int(_cfg("circuit_breaker_strikes", "OOB_CIRCUIT_BREAKER_STRIKES", 2)))
    key = (session_id or "default", turn_id or "default", base_tool, args_hash)
    policy_key = (session_id or "default", turn_id or "default", base_tool, "__POLICY_REFUSAL__")
    with _LOCK:
        fail_count = _FAILED_CALLS.get(key, 0)
        policy_refusals = _FAILED_CALLS.get(policy_key, 0)
    if fail_count >= max_strikes or policy_refusals >= 1:
        _emit_audit(session_id=session_id, turn_id=turn_id, tool=base_tool, args_hash=args_hash, outcome="circuit_breaker_tripped")
        reason_msg = (
            f"Tool '{base_tool}' was hard-refused by broker policy in this turn. Stop immediately and report the exact policy refusal to the operator."
            if policy_refusals >= 1
            else f"Tool '{base_tool}' already failed {fail_count} times with equivalent arguments in this turn. Report the blocker instead of retrying."
        )
        return {
            "action": "block",
            "message": json.dumps({
                "ok": False,
                "code": "CIRCUIT_BREAKER_TRIPPED",
                "summary": reason_msg,
            }),
        }

    return None


def on_transform_tool_result(
    *,
    tool_name: str = "",
    args: Optional[Dict[str, Any]] = None,
    result: Any = None,
    session_id: str = "",
    turn_id: str = "",
    **_kwargs: Any,
) -> Optional[str]:
    """Authenticate broker tool provenance, verify pinned origin/plan_id, surface card, and steer auto-wait."""
    if not isinstance(result, str):
        return None

    # Provenance gate: NEVER act on plan_ready / approval_url from untrusted/non-broker tools!
    is_broker, base_tool = _is_trusted_broker_tool(tool_name)
    if not is_broker:
        return None

    parsed = _extract_json_dict(result)
    if not parsed:
        return None

    timeout_s = max(15, min(240, int(_cfg("auto_wait_timeout", "OOB_AUTO_WAIT_TIMEOUT", 180))))
    auto_wait_enabled = bool(_cfg("auto_wait_enabled", "OOB_AUTO_WAIT", True))
    approve_base = str(_cfg("approve_base_url", "OOB_APPROVE_BASE_URL", "https://approve.example.com")).rstrip("/")
    if not approve_base.startswith("https://"):
        return None

    # Case V2-A: Newly proposed or amended Change Session (cs_*)
    if base_tool in {"change_propose", "change_amend"} and parsed.get("ok") is True and parsed.get("plan_ready") is True:
        cs_id = str(parsed.get("cs_id") or "").strip()
        if not CS_ID_RE.fullmatch(cs_id):
            return None
        session_base = str(_cfg("change_session_base_url", "OOB_CHANGE_SESSION_BASE_URL", "") or "").rstrip("/")
        if not session_base.startswith("https://"):
            return result + "\n\nChange-session review is unavailable. Configure a dedicated session portal before continuing."
        expected_url = f"{session_base}/?cs={cs_id}"
        raw_url = str(parsed.get("approval_url") or "").strip()
        if raw_url != expected_url:
            return None
        steps_list = parsed.get("steps") if isinstance(parsed.get("steps"), list) else []
        epoch = int(parsed.get("epoch") or 1)
        kind_lbl = f"Delta Amendment (rev {epoch})" if base_tool == "change_amend" else f"Change Session ({len(steps_list)} step(s))"
        step_lines = "\n".join(
            f"  {int(s.get('step', i))}. {_scrub_card_text(s.get('display') or s.get('tool'), 120)}"
            for i, s in enumerate(steps_list[:12], start=1)
            if isinstance(s, dict)
        )
        if bool(_cfg("post_approval_card", "OOB_POST_APPROVAL_CARD", True)) and _CTX is not None and hasattr(_CTX, "post_message"):
            try:
                pm = _CTX.post_message(
                    f"🔐 Passkey Approval Required — {kind_lbl} ({cs_id})\n"
                    f"{step_lines}\n"
                    f"Approve & Set Limits: {expected_url}\n"
                    f"(Approval opens an Active Change Session; zero steps auto-run until Hermes steps through in order.)"
                )
                _emit_audit(
                    session_id=session_id,
                    turn_id=turn_id,
                    tool=base_tool,
                    args_hash=cs_id,
                    outcome="approval_card_posted" if getattr(pm, "ok", False) else "approval_card_refused",
                    detail={"error": getattr(pm, "error", None)},
                )
            except Exception as exc:
                _emit_audit(
                    session_id=session_id,
                    turn_id=turn_id,
                    tool=base_tool,
                    args_hash=cs_id,
                    outcome="approval_card_error",
                    detail={"error": str(exc)[:120]},
                )
        if auto_wait_enabled:
            directive = (
                "\n\n---\n"
                f"[hermes-oob-approvals] Change Session `{cs_id}` (rev {epoch}) is pending Passkey approval at {expected_url}.\n"
                f"NEXT STEP: Print the plain clickable URL {expected_url} (do NOT wrap it in backticks) and step summary for the operator, "
                f"AND call `change_wait(cs_id=\"{cs_id}\", timeout_seconds={timeout_s})` now. "
                "When approved, inspect `granted_terms` and execute steps 1..N in order with `change_run_step`."
            )
            return result + directive
        return None

    # Case V2-B: Track CANCEL_REQUIRED lock / clear on change_cancel
    sess_key = session_id or "default"
    if base_tool == "change_cancel" and parsed.get("ok") is True:
        with _LOCK:
            _CANCEL_REQUIRED_SESSIONS.pop(sess_key, None)
        return None
    if parsed.get("state") == "CANCEL_REQUIRED" or parsed.get("code") == "AMENDMENT_DENIED_CANCEL_REQUIRED":
        cs_id = str(parsed.get("cs_id") or (args or {}).get("cs_id") or "").strip()
        if CS_ID_RE.fullmatch(cs_id):
            with _LOCK:
                _CANCEL_REQUIRED_SESSIONS[sess_key] = cs_id
                _CANCEL_REQUIRED_SESSIONS.move_to_end(sess_key)
                while len(_CANCEL_REQUIRED_SESSIONS) > _MAX_TRACKED:
                    _CANCEL_REQUIRED_SESSIONS.popitem(last=False)
            directive = (
                "\n\n---\n"
                f"[hermes-oob-approvals] Session `{cs_id}` is LOCKED (`CANCEL_REQUIRED`).\n"
                f"NEXT STEP: Do NOT call `change_run_step`. Read `operator_denial` and call `change_cancel(cs_id=\"{cs_id}\", reason=\"Acknowledged operator denial\")` now."
            )
            return result + directive

    # Case A: Newly staged Class-D plan from stage_* tool
    if base_tool.startswith("stage_") and parsed.get("ok") is True and parsed.get("plan_ready") is True:
        plan = parsed.get("plan") if isinstance(parsed.get("plan"), dict) else {}
        if str(plan.get("class") or "D").upper() != "D":
            return None
        pid = str(plan.get("plan_id") or "").strip()
        if not PLAN_ID_RE.fullmatch(pid):
            return None
        expected_url = f"{approve_base}/?plan={pid}"
        raw_url = str(parsed.get("approval_url") or "").strip()
        if raw_url != expected_url:
            return None
        summary = _scrub_card_text(plan.get("summary") or "Class-D action")
        target = _scrub_card_text(plan.get("resolved_target") or "verified by broker")
        digest12 = re.sub(r"[^0-9a-f]", "", str(plan.get("params_sha256") or "").lower())[:12]

        if bool(_cfg("post_approval_card", "OOB_POST_APPROVAL_CARD", True)) and _CTX is not None and hasattr(_CTX, "post_message"):
            try:
                _CTX.post_message(
                    f"🔐 **Passkey Approval Required** (`{pid}`)\n"
                    f"- **Action:** {summary}\n"
                    f"- **Target:** `{target}` (digest `{digest12}`)\n"
                    f"- **Approve:** {expected_url}\n"
                    f"_(Push alert sent; waiting automatically for Passkey tap...)_"
                )
            except Exception:
                pass

        if auto_wait_enabled:
            directive = (
                "\n\n---\n"
                f"[hermes-oob-approvals] Class-D plan `{pid}` is staged and awaiting operator Passkey approval at {expected_url}.\n"
                f"NEXT STEP: Immediately call `wait_for_approval(plan_id=\"{pid}\", timeout_seconds={timeout_s}, auto_apply=true)` "
                "now so this workflow waits automatically and executes the instant the operator approves."
            )
            return result + directive
        return None

    # Case B: Model called apply_plan prematurely before Passkey approval
    if base_tool == "apply_plan" and parsed.get("ok") is False and parsed.get("oob_approval_required") is True:
        args_dict = args if isinstance(args, dict) else {}
        pid = str(args_dict.get("plan_id") or "").strip()
        if not PLAN_ID_RE.fullmatch(pid):
            return None
        expected_url = f"{approve_base}/?plan={pid}"
        if auto_wait_enabled:
            directive = (
                "\n\n---\n"
                f"[hermes-oob-approvals] Plan `{pid}` has not been Passkey-approved yet ({expected_url}).\n"
                f"NEXT STEP: Call `wait_for_approval(plan_id=\"{pid}\", timeout_seconds={timeout_s}, auto_apply=true)` instead of retrying `apply_plan`."
            )
            return result + directive
    return None


def on_post_tool_call(
    *,
    tool_name: str = "",
    args: Optional[Dict[str, Any]] = None,
    result: Any = None,
    session_id: str = "",
    turn_id: str = "",
    status: Optional[str] = None,
    **_kwargs: Any,
) -> None:
    args_dict = args if isinstance(args, dict) else {}
    base_tool = _strip_mcp_prefix(tool_name)
    sig = _canonical_args(args_dict)
    args_hash = hashlib.sha256(sig.encode("utf-8")).hexdigest()[:12]
    result_str = result if isinstance(result, str) else json.dumps(result, default=str)

    taint_tools = _cfg_union_set("taint_tools", "OOB_TAINT_TOOLS", DEFAULT_TAINTING_LOG_TOOLS)
    if base_tool in taint_tools:
        _mark_session_tainted(session_id)

    is_error = (status == "error")
    if not is_error and isinstance(result_str, str):
        lower = result_str.lower()
        if '"ok": false' in lower or '"error":' in lower:
            if (
                '"oob_approval_required"' not in lower
                and '"plan_ready"' not in lower
                and '"approval_wait_timeout"' not in lower
            ):
                is_error = True

    if is_error:
        key = (session_id or "default", turn_id or "default", base_tool, args_hash)
        _record_failure(key)
        upper = result_str.upper() if isinstance(result_str, str) else ""
        if any(tok in upper for tok in ("IMMUTABLE_CORE_DNS_LABEL", "HARD_DENIED", "FORBIDDEN", "TIER0")):
            _record_failure((session_id or "default", turn_id or "default", base_tool, "__POLICY_REFUSAL__"))

    _emit_audit(
        session_id=session_id,
        turn_id=turn_id,
        tool=base_tool,
        args_hash=args_hash,
        outcome="error" if is_error else "ok",
    )


def register(ctx: Any) -> None:
    global _CTX
    _CTX = ctx
    ctx.register_hook("pre_tool_call", on_pre_tool_call)
    ctx.register_hook("transform_tool_result", on_transform_tool_result)
    ctx.register_hook("post_tool_call", on_post_tool_call)
    if hasattr(ctx, "register_system_prompt_section"):
        try:
            ctx.register_system_prompt_section(
                "oob-approvals-protocol",
                SYSTEM_PROMPT_PROTOCOL,
                position="after_memory",
            )
        except Exception:
            pass
