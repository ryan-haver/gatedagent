"""SO_PEERCRED-authenticated local Unix domain socket JSON-RPC helper."""

from __future__ import annotations

import json
import os
import sys
import socket
import struct
import threading
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Set

MAX_REQUEST = 4 * 1024 * 1024
MAX_REPLY = 32 * 1024 * 1024


def _require_linux() -> None:
    if sys.platform != "linux" or not hasattr(socket, "SO_PEERCRED"):
        raise RuntimeError("GatedAgent ledger IPC requires Linux SO_PEERCRED")


def get_peer_uid(conn: socket.socket) -> int:
    _require_linux()
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", creds)
    return uid


def uid_for_user(username: str) -> int:
    _require_linux()
    import pwd
    return pwd.getpwnam(username).pw_uid


def _strict_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate RPC field")
    return result


def serve_unix_rpc(
    sock_path: str | Path,
    allowed_caller_user: Optional[str],
    handler: Callable[..., Dict[str, Any]],
    *,
    method_acl: Optional[Mapping[str, Iterable[str]]] = None,
    pass_peer_user: bool = False,
    strict_request: bool = False,
) -> None:
    """Serve JSON-RPC over a local Unix socket with SO_PEERCRED per-method UID ACLs."""
    _require_linux()
    path = Path(sock_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if not path.is_socket() or path.is_symlink():
            raise RuntimeError("INVALID_RPC_SOCKET_PATH")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            probe.settimeout(1)
            try:
                probe.connect(str(path))
            except ConnectionRefusedError:
                path.unlink()
            else:
                raise RuntimeError("RPC_SERVICE_ALREADY_RUNNING")

    uid_to_user: Dict[int, str] = {}
    default_allowed_uids: Set[int] = set()
    if allowed_caller_user:
        u = uid_for_user(allowed_caller_user)
        default_allowed_uids.add(u)
        uid_to_user[u] = allowed_caller_user

    method_allowed_uids: Dict[str, Set[int]] = {}
    if method_acl:
        for meth, users in method_acl.items():
            uids: Set[int] = set()
            for uname in users:
                try:
                    uid = uid_for_user(uname)
                    uids.add(uid)
                    uid_to_user[uid] = uname
                except KeyError:
                    continue
            method_allowed_uids[str(meth)] = uids

    all_known_uids = set(uid_to_user.keys())
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(path))
    os.chmod(str(path), 0o660)
    srv.listen(32)
    slots = threading.BoundedSemaphore(32)

    def _handle(conn: socket.socket) -> None:
        try:
            conn.settimeout(10)
            peer_uid = get_peer_uid(conn)
            if peer_uid not in all_known_uids:
                resp = {"ok": False, "code": "PEERCRED_DENIED", "error": f"Unauthorized peer UID {peer_uid}"}
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                return
            chunks = []
            size = 0
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                size += len(data)
                if size > MAX_REQUEST:
                    raise ValueError("RPC_REQUEST_TOO_LARGE")
                chunks.append(data)
                if b"\n" in data:
                    break
            raw = b"".join(chunks).decode("utf-8").strip()
            if not raw:
                return
            req = json.loads(raw, object_pairs_hook=_strict_object if strict_request else None)
            if strict_request and (type(req) is not dict or req.keys() != {"method", "params"}
                                   or type(req["method"]) is not str or type(req["params"]) is not dict):
                conn.sendall(b'{"ok":false,"code":"INVALID_ARGUMENTS"}\n')
                return
            method = str(req.get("method", ""))
            params = req.get("params") if isinstance(req.get("params"), dict) else {}

            if method_acl is not None:
                allowed = method_allowed_uids.get(method)
                if allowed is None:
                    allowed = default_allowed_uids
                if peer_uid not in allowed:
                    resp = {
                        "ok": False,
                        "code": "PEERCRED_METHOD_DENIED",
                        "error": f"UID {peer_uid} not allowed for method {method}",
                    }
                    conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                    return
            elif peer_uid not in default_allowed_uids:
                resp = {"ok": False, "code": "PEERCRED_DENIED", "error": f"Unauthorized peer UID {peer_uid}"}
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                return

            if pass_peer_user:
                res = handler(method, params, uid_to_user.get(peer_uid, str(peer_uid)))
            else:
                res = handler(method, params)
            reply = (json.dumps(res, default=str) + "\n").encode("utf-8")
            if len(reply) > MAX_REPLY:
                reply = b'{"ok":false,"code":"RPC_REPLY_TOO_LARGE"}\n'
            conn.sendall(reply)
        except Exception as exc:
            try:
                conn.sendall((json.dumps({"ok": False, "code": "WORKER_ERROR", "error": type(exc).__name__}) + "\n").encode("utf-8"))
            except Exception:
                pass
        finally:
            conn.close()
            slots.release()

    with srv:
        while True:
            conn, _ = srv.accept()
            if not slots.acquire(blocking=False):
                conn.close()
                continue
            threading.Thread(target=_handle, args=(conn,), daemon=True).start()


def call_unix_rpc(
    sock_path: str | Path,
    method: str,
    params: Optional[Dict[str, Any]] = None,
    timeout: float = 30.0,
) -> Dict[str, Any]:
    _require_linux()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(str(sock_path))
        payload = json.dumps({"method": method, "params": params or {}}, default=str) + "\n"
        if len(payload.encode()) > MAX_REQUEST:
            return {"ok": False, "code": "RPC_REQUEST_TOO_LARGE"}
        s.sendall(payload.encode("utf-8"))
        s.shutdown(socket.SHUT_WR)
        buf = []
        size = 0
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_REPLY:
                return {"ok": False, "code": "RPC_REPLY_TOO_LARGE"}
            buf.append(chunk)
        raw = b"".join(buf).decode("utf-8").strip()
        return json.loads(raw) if raw else {"ok": False, "code": "EMPTY_RESPONSE"}
    finally:
        s.close()
