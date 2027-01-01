"""Offline replay only. The independent observer cannot settle a ledger attempt."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3

from hitl_core.canonical import canonical_json
from .unifi_plan import FRESH_SECONDS, digest, require


def ticket_for(cp):
    return dict(attempt=cp["attempt"], checkpoint=digest(cp), deadline=cp["deadline"], armed_at=cp["armed_at"])


def _linked_close(model, db, cp, current_status, ticket):
    if cp["operation"] != "close_test" or not cp["previous"]:
        return False
    old, status = model._checkpoint(db, cp["previous"])
    return ((status, current_status) in (("CLOSING", "ARMED"), ("VERIFY_PENDING", "VERIFY_PENDING"))
            and ticket == ticket_for(old) and old["operation"] == "open_test"
            and old["target"] == cp["target"] and old["deadline"] == cp["deadline"]
            and old["armed_at"] <= cp["armed_at"] < old["deadline"]
            and old["generation"] + 1 == cp["generation"] and old["after"] == cp["before"]
            and old["before"] == cp["inverse"])


def _read_target(model, attempt):
    """Observe committed controller state, never the writer's transaction or cached result."""
    uri = Path(model.path).resolve(strict=True).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=5)) as reader:
        reader.row_factory = sqlite3.Row
        state, lease = model._state(reader)
        require(lease == attempt, "LEASE_CHANGED")
        return state


def _record(db, cp, status, proof=None):
    db.execute("UPDATE unifi_receipts SET status=?,recovery=? WHERE attempt IN (?,?)",
               (status, proof, cp["attempt"], cp["previous"]))
    return status


def _prepare(model, db, cp, state):
    """Only the exact covered delta is reversible, never a reconstructed site."""
    closing_rule = cp["operation"] in ("open_test", "close_test")
    first = model.replay.capture(closing_exception=closing_rule)
    obs = first.observation
    now = model.clock()
    require(cp["deadline"] <= obs["observed_at"] <= now
            and now - obs["observed_at"] < FRESH_SECONDS, "STALE_RECOVERY")
    require(cp["background"] == first.background or closing_rule, "BACKGROUND_DRIFT")
    if not closing_rule:
        require(not obs["endpoints"] and model.profile["vlan"] not in obs["host"]["tagged"],
                "DEPENDENCIES_CHANGED")
    images = [cp["before"], cp["after"]]
    if cp["partial"] is not None:
        images.insert(1, cp["partial"])
    delta = state["generation"] - cp["generation"]
    require(0 <= delta < len(images) and digest(state["owned"]) == digest(images[delta])
            and digest(_read_target(model, cp["attempt"])) == digest(state), "OWNERSHIP_CHANGED")
    require(cp["operation"] != "retire" or delta != 0, "NO_AUTOMATIC_RETRY")
    model.hook("recover")
    change = state["owned"] != cp["inverse"]
    restored = dict(owned=cp["inverse"], generation=state["generation"] + int(change))
    require(not restored["owned"].get("allows"), "NO_REOPEN")
    mark = dict(ticket=ticket_for(cp), pin=model._identity(), before=digest(state),
                observed=digest(obs), sequence=first.sequence, background=first.background,
                observed_at=obs["observed_at"], prepared_at=model.clock(), expected=restored)
    require(mark["prepared_at"] >= now, "CLOCK_REGRESSION")
    return mark, change


def _pending(db, attempt):
    row = db.execute("SELECT marker,checksum FROM unifi_recovery WHERE attempt=?", (attempt,)).fetchone()
    require(row is not None, "MISSING_RECOVERY_PROOF")
    mark = json.loads(row["marker"])
    require(digest(mark) == row["checksum"], "RECOVERY_PROOF_CHANGED")
    return mark


def _verify(model, ticket):
    """A restart can repeat this read phase. It cannot reapply the inverse."""
    with model.transaction() as db:
        state, lease = model._state(db)
        if not lease:
            return "CLEAR"
        if lease != ticket["attempt"]:
            return "STALE_TICKET"
        cp, status = model._checkpoint(db, lease)
        if status == "HOLD":
            return status
        require(status == "VERIFY_PENDING" and ticket == ticket_for(cp), "LEASE_CHANGED")
        try:
            mark = _pending(db, lease)
            require(mark["ticket"] == ticket and mark["pin"] == model._identity()
                    and mark["expected"]["owned"] == cp["inverse"]
                    and digest(mark["expected"]) == digest(state), "RECOVERY_TARGET_CHANGED")
            # A queued sample may still be within its TTL but predate this committed read.
            read_started = model.clock()
            require(read_started >= mark["prepared_at"], "CLOCK_REGRESSION")
            last = model.replay.capture()
            final = last.observation
            require(last.sequence > mark["sequence"] and final["observed_at"] > mark["prepared_at"]
                    and final["observed_at"] >= read_started
                    and final["observed_at"] <= model.clock() < final["observed_at"] + FRESH_SECONDS
                    and last.background == mark["background"] == cp["background"], "READBACK_DRIFT")
            actual = _read_target(model, lease)
            require(digest(actual) == digest(state) and not actual["owned"].get("allows"),
                    "INVERSE_UNCONFIRMED")
            proof = digest(dict(marker=digest(mark), observed=final, target=actual, at=model.clock()))
        except (ValueError, TypeError, KeyError, OSError, sqlite3.Error):
            return _record(db, cp, "HOLD")
        db.execute("UPDATE unifi_fixture SET lease=NULL WHERE id=1")
        return _record(db, cp, "RECOVERED", proof)


def recover(model, ticket, *, follow_close=False):
    require(model.replay is not None and model.replay.supervisor, "SUPERVISOR_REQUIRED")
    with model.transaction() as db:
        state, lease = model._state(db)
        if not lease:
            return "CLEAR"
        cp, status = model._checkpoint(db, lease)
        if ticket != ticket_for(cp):
            if not follow_close or not _linked_close(model, db, cp, status, ticket):
                return "STALE_TICKET"
            ticket = ticket_for(cp)
        if status == "HOLD":
            return status
        now = model.clock()
        if now < cp["armed_at"]:
            return _record(db, cp, "HOLD")
        if now < cp["deadline"]:
            return "ARMED"
        if status != "VERIFY_PENDING":
            require(status in ("ARMED", "TEMPORARY"), "UNEXPECTED_LEASE")
            try:
                mark, change = _prepare(model, db, cp, state)
            except (ValueError, TypeError, KeyError, OSError, sqlite3.Error):
                return _record(db, cp, "HOLD")
            db.execute("CREATE TABLE IF NOT EXISTS unifi_recovery "
                       "(attempt TEXT PRIMARY KEY, marker TEXT NOT NULL, checksum TEXT NOT NULL)")
            # A delayed target read must not extend the observation window.
            if not mark["prepared_at"] <= model.clock() < mark["observed_at"] + FRESH_SECONDS:
                return _record(db, cp, "HOLD")
            if change:
                model._write(db, cp["inverse"])
            db.execute("INSERT INTO unifi_recovery VALUES (?,?,?)", (lease, canonical_json(mark), digest(mark)))
            _record(db, cp, "VERIFY_PENDING")
    # The observer can disappear here. No path from VERIFY_PENDING repeats a write to the target.
    if status != "VERIFY_PENDING":
        model.hook("inverse_committed")
    return _verify(model, ticket)
