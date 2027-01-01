"""Inventory-only replay for an isolated worker. No downstream or session capabilities."""
from hashlib import sha256
from pathlib import Path
import re
import time

from .unifi_plan import Hold, fields, require, validate_profile
from .unifi_replay import MAX_BYTES, Pin, Replay


def inventory_handler(cfg, directory: Path, *, clock=lambda: int(time.time())):
    fields(cfg, "domain worker_socket unifi_replay_inventory")
    require(cfg["domain"] == "unifi" and type(cfg["worker_socket"]) is str
            and Path(cfg["worker_socket"]).name == "inventory-replay.sock"
            and Path(cfg["worker_socket"]).is_absolute(), "INVALID_SOCKET")
    spec = cfg["unifi_replay_inventory"]
    fields(spec, "pin profile capture_sha256")
    fields(spec["pin"], "site version build profile contract")
    expected = spec["capture_sha256"]
    require(type(expected) is str and re.fullmatch("[0-9a-f]{64}", expected), "INVALID_CAPTURE_DIGEST")
    validate_profile(spec["profile"])
    path = directory / "inventory.replay.json"

    def read():
        require(path.is_file() and not path.is_symlink(), "CAPTURE_UNAVAILABLE")
        with path.open("rb") as stream:
            data = stream.read(MAX_BYTES + 1)
        require(len(data) <= MAX_BYTES and sha256(data).hexdigest() == expected, "CAPTURE_CHANGED")
        return data

    replay = Replay(Pin(**spec["pin"]), spec["profile"], read, clock)
    replay()  # Validate once for startup, then independently for each inventory request.

    def handle(method, args):
        if type(args) is not dict or args:
            return {"ok": False, "code": "INVALID_ARGUMENTS"}
        if method == "catalog":
            return {"ok": True, "tools": []}
        if method != "fixture_inventory":
            return {"ok": False, "code": "INVENTORY_ONLY"}
        try:
            return {"ok": True, "mode": "fixture", "inventory": replay(), "read_only": True}
        except Hold as exc:
            return {"ok": False, "code": str(exc)}
    return handle
