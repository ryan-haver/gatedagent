"""Offline owner inspection. Never instantiate a ledger, worker or credential store."""
from collections import Counter
from contextlib import closing, ExitStack
from hashlib import sha256
import json
import os
import re
import sqlite3
import stat

from hitl_core.state_machine import SessionState, TERMINAL_STATES

NAME = "ledger.snapshot.sqlite"
MAX_BYTES = 64 * 1024 * 1024
MAX_ROWS = 50_000
MAX_DETAIL = 512
TABLES = {"meta", "settings_versions", "principals", "sessions", "epochs", "step_attempts",
          "resource_holds", "rate_reservations", "session_events", "event_outbox"}
ATTEMPTS = {"RESERVED", "STARTED", "ABORTED", "FAILED", "DRIFT_REJECTED", "OUTCOME_UNKNOWN", "SUCCEEDED"}


class InspectionHold(ValueError):
    """Only fixed reason codes cross the CLI boundary."""


def _check(condition, code="INVALID_HISTORY"):
    if not condition:
        raise InspectionHold(code)


def _private(info, owner):
    _check(info.st_uid == owner and info.st_mode & 0o7077 == 0, "PRIVATE_OWNER_REQUIRED")


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _snapshot(directory: str) -> bytes:
    """Read only the named offline copy under private OS custody."""
    _check(os.name == "posix" and os.getuid() == os.geteuid()
           and os.open in os.supports_dir_fd and os.scandir in os.supports_fd
           and hasattr(os, "O_NOFOLLOW"), "OWNER_PLATFORM_REQUIRED")
    owner = os.geteuid()
    parts = directory.split("/")
    _check(parts[0] == "" and 1 < len(parts) <= 65
           and all(p not in ("", ".", "..") for p in parts[1:]), "INVALID_DIRECTORY")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with ExitStack() as stack:
        current = os.open("/", flags | os.O_DIRECTORY)
        stack.callback(os.close, current)
        for part in parts[1:]:
            current = os.open(part, flags | os.O_DIRECTORY, dir_fd=current)
            stack.callback(os.close, current)
        folder = os.fstat(current)
        _private(folder, owner)
        with os.scandir(current) as entries:
            _check(next(entries, None) is not None and next(entries, None) is None, "SNAPSHOT_DIRECTORY")
        info = os.stat(NAME, dir_fd=current, follow_symlinks=False)
        _private(info, owner)
        _check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "SNAPSHOT_FILE")
        _check(0 < info.st_size <= MAX_BYTES, "SNAPSHOT_SIZE")
        fd = os.open(NAME, flags, dir_fd=current)
        with os.fdopen(fd, "rb") as stream:
            _check(_identity(os.fstat(fd)) == _identity(info), "SNAPSHOT_CHANGED")
            raw = stream.read(info.st_size + 1)
            _check(len(raw) == info.st_size and _identity(os.fstat(fd)) == _identity(info)
                   and _identity(os.stat(NAME, dir_fd=current, follow_symlinks=False)) == _identity(info)
                   and _identity(os.fstat(current)) == _identity(folder), "SNAPSHOT_CHANGED")
        return raw


def _rows(db, query):
    for index, row in enumerate(db.execute(query)):
        _check(index < MAX_ROWS, "HISTORY_LIMIT")
        yield row


def _positive(value):
    return type(value) is int and 0 < value <= 2**31-1


def _id(value, prefix):
    _check(type(value) is str and re.fullmatch(prefix + "_[a-f0-9]{16}", value), "INVALID_IDENTIFIER")
    return value


def _classify(db, realm, selected):
    sessions, epochs, attempts = {}, {}, {}
    states, issues, statuses, siblings = Counter(), Counter(), Counter(), Counter()
    detail = {"epochs": [], "attempts": []}
    for cs, actual_realm, state, epoch, closed in _rows(db,
            "SELECT cs_id,realm,state,epoch,closed_at IS NOT NULL FROM sessions"):
        _id(cs, "cs")
        _check(actual_realm == realm, "REALM_MISMATCH")
        _check(cs not in sessions and _positive(epoch))
        terminal = SessionState(state) in TERMINAL_STATES
        _check(terminal == bool(closed), "CLOSURE_CONFLICT")
        sessions[cs] = (epoch, terminal, state)
        states[state] += 1
        if cs == selected:
            detail.update(state=state, epoch=epoch)
    _check(sessions, "EMPTY_HISTORY")
    _check(selected is None or selected in sessions, "SESSION_NOT_FOUND")

    for cs, number, status, decided, granted, pinned in _rows(db,
            "SELECT cs_id,epoch,status,decided_at IS NOT NULL,grant_json IS NOT NULL,grant_digest IS NOT NULL "
            "FROM epochs ORDER BY cs_id,epoch"):
        _check(cs in sessions and _positive(number) and number <= sessions[cs][0])
        _check(number == len(epochs.setdefault(cs, [])) + 1, "EPOCH_GAP")
        _check(status in ("APPROVED", "DENIED", "EXPIRED", "PENDING"))
        epochs[cs].append(status)
        flags = []
        current, terminal, state = sessions[cs]
        awaiting = state in ("PENDING_APPROVAL", "AMENDMENT_PENDING") and number == current
        if status == "PENDING":
            if terminal:
                flags.append("TERMINAL_PENDING")
            elif awaiting:
                flags.append("AWAITING_DECISION")
            else:
                flags.append("UNEXPECTED_PENDING")
        elif awaiting:
            flags.append("PENDING_SESSION_DECIDED")
        if bool(decided) != (status != "PENDING") or granted != pinned or bool(granted) != (status == "APPROVED"):
            flags.append("DECISION_CONFLICT")
        issues.update(flags)
        if cs == selected:
            _check(len(detail["epochs"]) < MAX_DETAIL, "DETAIL_LIMIT")
            detail["epochs"].append(dict(epoch=number, status=status, flags=flags))
    _check(all(len(epochs.get(cs, [])) == row[0] for cs, row in sessions.items()), "EPOCH_GAP")

    for (cs,) in _rows(db, "SELECT cs_id FROM resource_holds"):
        _check(cs in sessions, "ORPHAN_HOLD")
        if sessions[cs][1]:
            issues["TERMINAL_RESOURCE_HOLD"] += 1
            if cs == selected:
                detail["resource_holds"] = detail.get("resource_holds", 0) + 1

    starts, started_steps = set(), Counter()
    for cs, payload in _rows(db, "SELECT cs_id,detail_json FROM session_events WHERE event_type='STEP_STARTED'"):
        _check(cs in sessions and type(payload) is str and len(payload) <= 4096)
        event = json.loads(payload)
        aid = _id(event["attempt_id"], "att")
        _check(_positive(event["step"]) and (cs, aid, event["step"]) not in starts, "START_CONFLICT")
        starts.add((cs, aid, event["step"]))

    for aid, cs, epoch, step, status, started, finished, proof, result in _rows(db,
            "SELECT attempt_id,cs_id,epoch,step,status,started_at IS NOT NULL,finished_at IS NOT NULL,"
            "attestation_json IS NOT NULL,result_json IS NOT NULL FROM step_attempts ORDER BY cs_id,epoch,step,attempt_id"):
        _id(aid, "att")
        _check(aid not in attempts and cs in sessions and _positive(epoch) and epoch <= sessions[cs][0]
               and _positive(step) and status in ATTEMPTS)
        attempts[aid] = (cs, epoch, step, status)
        siblings[cs, epoch, step] += 1
        statuses[status] += 1
        current, terminal, _ = sessions[cs]
        flags = []
        if status in ("RESERVED", "STARTED", "OUTCOME_UNKNOWN"):
            flags.append(("TERMINAL_" if terminal else "OPEN_") + status)
        if epoch < current:
            flags.append("PRIOR_EPOCH")
        if epochs[cs][epoch-1] != "APPROVED":
            flags.append("ATTEMPT_WITHOUT_APPROVAL")
        event = (cs, aid, step)
        if started or event in starts:
            started_steps[cs, epoch, step] += 1
        if (bool(started) != (event in starts)
                or (started and status in ("RESERVED", "ABORTED"))
                or (not started and status in ("STARTED", "SUCCEEDED", "OUTCOME_UNKNOWN"))):
            flags.append("START_CONFLICT")
        starts.discard(event)
        settled = status not in ("RESERVED", "STARTED", "ABORTED")
        if (bool(finished) != (settled or status == "ABORTED")
                or bool(proof) != settled or bool(result) != settled):
            flags.append("SETTLEMENT_CONFLICT")
        issues.update(flags)
        if cs == selected:
            _check(len(detail["attempts"]) < MAX_DETAIL, "DETAIL_LIMIT")
            detail["attempts"].append(dict(attempt_id=aid, epoch=epoch, step=step, status=status,
                                           started=bool(started), finished=bool(finished), flags=flags))
    _check(not starts, "UNMATCHED_START")
    for count in started_steps.values():
        if count > 1:
            issues["MULTIPLE_STARTS"] += 1
    for cs, epoch, step, status in attempts.values():
        if status == "RESERVED" and siblings[cs, epoch, step] > 1:
            issues["SIBLING_RESERVATION"] += 1
    for item in detail["attempts"]:
        item["attempts_on_step"] = siblings[selected, item["epoch"], item["step"]]
        if started_steps[selected, item["epoch"], item["step"]] > 1:
            item["flags"].append("MULTIPLE_STARTS")
    report = dict(status="HOLD", activation_allowed=False, settlement_allowed=False, journal_status="UNKNOWN",
                  sessions=len(sessions), session_states=dict(states), attempt_states=dict(statuses),
                  findings=dict(issues))
    if selected:
        report["detail"] = detail
    return report


def _inspect(raw: bytes, expected: str, realm: str, selected: str | None):
    _check(type(raw) is bytes and 100 <= len(raw) <= MAX_BYTES, "SNAPSHOT_SIZE")
    _check(re.fullmatch("[0-9a-f]{64}", expected) and sha256(raw).hexdigest() == expected, "DIGEST_MISMATCH")
    _check(raw[:16] == b"SQLite format 3\x00" and raw[18:20] == b"\x01\x01", "STANDALONE_COPY_REQUIRED")
    _check(hasattr(sqlite3.Connection, "deserialize"), "DESERIALIZE_UNAVAILABLE")
    _check(0 < len(realm) <= 128, "INVALID_REALM")
    if selected is not None:
        _id(selected, "cs")
    with closing(sqlite3.connect(":memory:")) as db:
        db.deserialize(raw)
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=MEMORY")
        db.execute("PRAGMA query_only=ON")
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 4 * 1024 * 1024)
        budget = iter(range(10_000))
        db.set_progress_handler(lambda: int(next(budget, None) is None), 1000)
        schema = set()
        for kind, name, sql in _rows(db, "SELECT type,name,sql FROM sqlite_schema WHERE type!='index'"):
            _check(kind == "table" and name in TABLES | {"sqlite_sequence"}
                   and sql.upper().startswith("CREATE TABLE "), "UNSUPPORTED_SCHEMA")
            schema.add(name)
        _check(TABLES <= schema, "UNSUPPORTED_SCHEMA")
        for table in ("sessions", "epochs", "step_attempts", "session_events", "resource_holds"):
            _check(all(row[6] == 0 for row in db.execute(f"PRAGMA table_xinfo({table})")), "UNSUPPORTED_SCHEMA")
        _check(db.execute("PRAGMA quick_check(1)").fetchone() == ("ok",), "INVALID_SNAPSHOT")
        report = _classify(db, realm, selected)
        return dict(report, snapshot_sha256=expected)


def inspect_command(args) -> int:
    try:
        report = _inspect(_snapshot(args.snapshot_dir), args.sha256, args.realm, args.session)
    except (InspectionHold, sqlite3.Error, ValueError, OSError, TypeError, KeyError, RecursionError) as exc:
        reason = str(exc) if isinstance(exc, InspectionHold) else "SNAPSHOT_UNAVAILABLE"
        print(json.dumps(dict(status="HOLD", code=reason, activation_allowed=False, settlement_allowed=False)))
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0
