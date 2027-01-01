"""Disposable controller and independently invocable recovery model. No live I/O."""
from contextlib import contextmanager
import json
import sqlite3
import time

from hitl_core.canonical import canonical_json
from .unifi_replay import Replay
from .unifi_plan import (ALLOW_SECONDS, BOUNDARIES, FRESH_SECONDS, RECOVERY_SECONDS, Hold, digest, image, plan,
                         require, validate_observation, validate_profile)


def simulated_checks(profile, owned, obs):
    """Evaluate the fixture's effective flows without opening a network connection."""
    checks = {"management": obs["checks"]["management"], "console": obs["checks"]["console"],
              "peer_isolated": obs["checks"]["l2_guard"], "ipv6_isolated": obs["checks"]["ipv6_guard"]}
    for boundary in BOUNDARIES:
        checks["blocked_" + boundary] = not owned or boundary in owned["deny_new_both_directions"]
    rules = owned.get("allows", [])
    expected = image(profile, "listening")["allows"]
    checks["only_exact_https"] = all(rule in expected for rule in rules)
    for name, address in profile["sources"].items():
        checks["https_" + name] = any(r["from"] == address + "/32" for r in rules)
    return checks


class Fixture:
    """Controller state and checkpoints share the existing test worker database.

    The observation source and failure hook are trusted test harness inputs.
    No caller-supplied fields select a host, driver, probe, callback or database.
    """
    def __init__(self, path, profile, observe, *, clock=lambda: int(time.time()), hook=lambda stage: None):
        validate_profile(profile)
        self.path, self.profile, self.observe = path, profile, observe
        self.clock, self.hook = clock, hook
        self.replay = observe if isinstance(observe, Replay) else None
        if self.replay:
            require(self.replay.pin.profile == digest(profile), "PROFILE_MISMATCH")
        with self.transaction() as db:
            db.execute("CREATE TABLE IF NOT EXISTS unifi_fixture (id INTEGER PRIMARY KEY CHECK(id=1), "
                       "profile TEXT, generation INTEGER, owned TEXT, lease TEXT)")
            db.execute("CREATE TABLE IF NOT EXISTS unifi_receipts (attempt TEXT PRIMARY KEY, "
                       "plan TEXT UNIQUE, checkpoint TEXT, checksum TEXT, status TEXT, verification TEXT, recovery TEXT)")
            db.execute("INSERT OR IGNORE INTO unifi_fixture VALUES (1,?,0,'{}',NULL)", (self._identity(),))
            self._state(db)

    def _identity(self):
        # Preserve the original normalized fixture ID. Never downgrade a replay on reopen.
        return (digest({"profile": self.profile, "pin": self.replay.identity})
                if self.replay else digest(self.profile))

    @contextmanager
    def transaction(self):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        finally:
            db.close()

    def _state(self, db):
        row = db.execute("SELECT * FROM unifi_fixture WHERE id=1").fetchone()
        require(row["profile"] == self._identity(), "PROFILE_MISMATCH")
        return {"generation": row["generation"], "owned": json.loads(row["owned"])}, row["lease"]

    def inspect(self, operation=None):
        with self.transaction() as db:
            state, lease = self._state(db)
            obs = self.observe()
            if operation is None:
                validate_observation(self.profile, obs, self.clock())
                return {"mode": "fixture", "inventory": obs, "state": state, "recovery_armed": bool(lease)}
            if lease:
                cp, status = self._checkpoint(db, lease)
                require(operation == "close_test" and status == "TEMPORARY" and
                        self.clock() < cp["deadline"], "RECOVERY_PENDING")
            return plan(self.profile, obs, state, operation, self.clock())

    def _checkpoint(self, db, attempt):
        row = db.execute("SELECT * FROM unifi_receipts WHERE attempt=?", (attempt,)).fetchone()
        require(row is not None, "CHECKPOINT_MISSING")
        cp = json.loads(row["checkpoint"])
        require(digest(cp) == row["checksum"] and cp["attempt"] == attempt
                and cp["profile"] == digest(self.profile), "CHECKPOINT_MISMATCH")
        return cp, row["status"]

    def _arm(self, db, expected, attempt, expires):
        state, lease = self._state(db)
        now = self.clock()
        current = plan(self.profile, self.observe(), state, expected["operation"], now)
        require(digest(current) == digest(expected), "PLAN_DRIFT")
        require(now < expires, "APPROVAL_EXPIRED")
        op = current["operation"]
        deadline = now + (ALLOW_SECONDS if op == "open_test" else RECOVERY_SECONDS)
        if lease:
            old, status = self._checkpoint(db, lease)
            require(op == "close_test" and status == "TEMPORARY" and now < old["deadline"], "RECOVERY_PENDING")
            deadline = old["deadline"]
            db.execute("UPDATE unifi_receipts SET status='CLOSING' WHERE attempt=?", (lease,))
        inverse = current["after"] if op in ("close_test", "retire") else current["before"]
        cp = dict(current, attempt=attempt, armed_at=now, deadline=deadline, expires=expires, inverse=inverse,
                  previous=lease, partial=image(self.profile, "zone") if op == "install" else None)
        db.execute("INSERT INTO unifi_receipts VALUES (?,?,?,?,'ARMED',NULL,NULL)",
                   (attempt, current["plan_digest"], canonical_json(cp), digest(cp)))
        db.execute("UPDATE unifi_fixture SET lease=? WHERE id=1", (attempt,))
        require(self._checkpoint(db, attempt)[0] == cp, "CHECKPOINT_UNVERIFIED")
        self.hook("arm")

    @staticmethod
    def _write(db, owned):
        db.execute("UPDATE unifi_fixture SET owned=?,generation=generation+1 WHERE id=1", (canonical_json(owned),))

    def _apply(self, attempt, partial):
        with self.transaction() as db:
            state, lease = self._state(db)
            cp, status = self._checkpoint(db, attempt)
            require(status == "ARMED" and lease == attempt, "NO_ACTIVE_LEASE")
            now = self.clock()
            require(cp["armed_at"] <= now < min(cp["expires"], cp["valid_before"], cp["deadline"]),
                    "EXECUTION_EXPIRED")
            require(digest(self.observe()) == cp["snapshot"], "PLAN_DRIFT")
            second = not partial and cp["partial"] is not None
            require(state["generation"] == cp["generation"] + int(second)
                    and digest(state["owned"]) == digest(cp["partial"] if second else cp["before"]),
                    "TARGET_DRIFT")
            self._write(db, cp["partial"] if partial else cp["after"])

    def _verify(self, attempt):
        self.hook("verify")
        with self.transaction() as db:
            state, lease = self._state(db)
            cp, status = self._checkpoint(db, attempt)
            require(status == "ARMED" and lease == attempt, "NO_ACTIVE_LEASE")
            now = self.clock()
            require(cp["armed_at"] <= now < min(cp["deadline"], cp["valid_before"]), "READBACK_EXPIRED")
            obs = self.observe()
            require(digest(obs) == cp["snapshot"] and digest(state["owned"]) == digest(cp["after"])
                    and state["generation"] == cp["generation"] + (2 if cp["partial"] else 1), "READBACK_CHANGED")
            checks = simulated_checks(self.profile, state["owned"], obs)
            require(all(v is (cp["operation"] == "open_test" if k.startswith("https_") else True)
                        for k, v in checks.items()), "CONNECTIVITY_MISMATCH")
            outcome = "TEMPORARY" if cp["operation"] == "open_test" else "VERIFIED"
            if outcome != "TEMPORARY":
                db.execute("UPDATE unifi_fixture SET lease=NULL WHERE id=1")
            if cp["previous"]:
                db.execute("UPDATE unifi_receipts SET status='CLOSED',recovery=? WHERE attempt=?",
                           (digest({"closed_by": attempt, "restored": state, "at": now}), cp["previous"]))
            db.execute("UPDATE unifi_receipts SET status=?,verification=? WHERE attempt=?",
                       (outcome, digest({"state": state, "observation": obs, "checks": checks, "at": now}), attempt))
            return {"ok": True, "state": "reconciled", "code": outcome, "checks": checks,
                    **self._evidence(db, attempt)}

    def _evidence(self, db, attempt):
        cp, status = self._checkpoint(db, attempt)
        verify, recovery = db.execute("SELECT verification,recovery FROM unifi_receipts WHERE attempt=?",
                                      (attempt,)).fetchone()
        return dict(mode="fixture", attempt_id=attempt, plan_digest=cp["plan_digest"], checkpoint=digest(cp),
                    verification=verify, recovery_digest=recovery, deadline=cp["deadline"], recovery=status)

    def evidence(self, attempt):
        with self.transaction() as db:
            return self._evidence(db, attempt)

    def recovery_ticket(self):
        """Local, read-only handoff to the replay supervisor. No execution authority."""
        require(self.replay is not None and self.replay.supervisor, "SUPERVISOR_REQUIRED")
        with self.transaction() as db:
            _, lease = self._state(db)
            require(lease is not None, "NO_ACTIVE_LEASE")
            cp, _ = self._checkpoint(db, lease)
            return dict(attempt=lease, checkpoint=digest(cp), deadline=cp["deadline"], armed_at=cp["armed_at"])

    def wait_for_recovery(self, *, sleep=time.sleep, monotonic=time.monotonic):
        """One foreground wait on the independent test reader. Never schedule or renew."""
        ticket = self.recovery_ticket()
        remaining = ticket["deadline"] - self.clock()
        require(remaining <= ticket["deadline"] - ticket["armed_at"] <= RECOVERY_SECONDS, "CLOCK_REGRESSION")
        if remaining > 0:
            start = monotonic()
            sleep(remaining)
            require(monotonic() - start >= remaining and self.clock() >= ticket["deadline"],
                    "TIMER_UNCONFIRMED")
        return self.supervise(ticket=ticket)

    def supervise(self, *, failure=None, ticket=None):
        """Independent fixture supervisor tick. Never invoked by an agent tool."""
        with self.transaction() as db:
            state, lease = self._state(db)
            if not lease:
                return "CLEAR"
            cp, status = self._checkpoint(db, lease)
            if self.replay:
                if not self.replay.supervisor or failure is not None:
                    return "SUPERVISOR_REQUIRED"
                if ticket != dict(attempt=lease, checkpoint=digest(cp), deadline=cp["deadline"], armed_at=cp["armed_at"]):
                    return "STALE_TICKET"
            elif ticket is not None:
                return "STALE_TICKET"
            if failure is not None and failure != lease:
                return "DIFFERENT_ATTEMPT"
            if status == "HOLD":
                return status
            if failure is None and cp["armed_at"] <= self.clock() < cp["deadline"]:
                return "ARMED"
            # Never restore the entire baseline. Changes to unrelated rows survive.
            try:
                if self.replay:
                    first = self.replay.capture(closing_exception=cp["operation"] in ("open_test", "close_test"))
                    obs = first.observation
                    require(cp["deadline"] <= obs["observed_at"] <= self.clock()
                            and self.clock() - obs["observed_at"] < FRESH_SECONDS, "STALE_RECOVERY")
                else:
                    obs = self.observe()
                stamp = obs["observed_at"]
                require(type(stamp) is int and cp["armed_at"] <= stamp <= self.clock()
                        and self.clock() - stamp < FRESH_SECONDS
                        and obs["host"]["id"] == self.profile["host"]
                        and obs["site"] == self.profile["site"] and obs["dependencies"] == []
                        and obs["checks"]["console"] is True and obs["checks"]["complete"] is True,
                        "RECOVERY_UNOBSERVABLE")
                if cp["operation"] in ("install", "retire"):
                    require(not obs["endpoints"] and self.profile["vlan"] not in obs["host"]["tagged"],
                            "DEPENDENCIES_CHANGED")
                images = [cp["before"], cp["after"]]
                if cp["partial"] is not None:
                    images.insert(1, cp["partial"])
                delta = state["generation"] - cp["generation"]
                require(0 <= delta < len(images) and digest(state["owned"]) == digest(images[delta]),
                        "OWNERSHIP_CHANGED")
                self.hook("recover")
                if cp["operation"] == "retire" and delta == 0:
                    require(False, "NO_AUTOMATIC_RETRY")
                if state["owned"] != cp["inverse"]:
                    self._write(db, cp["inverse"])
                restored, _ = self._state(db)
                require(digest(restored["owned"]) == digest(cp["inverse"]), "INVERSE_UNCONFIRMED")
                if self.replay:
                    applied_at = self.clock()
                    last = self.replay.capture()
                    final = last.observation
                    require(last.sequence > first.sequence and final["observed_at"] > max(stamp, applied_at)
                            and last.background == first.background, "READBACK_NOT_INDEPENDENT")
                else:
                    final = self.observe()
                validate_observation(self.profile, final, self.clock())
                require(not restored["owned"].get("allows") and final["policies"] == obs["policies"]
                        and final["host"] == obs["host"] and final["trunks"] == obs["trunks"],
                        "RECOVERY_CHECK_FAILED")
            except (ValueError, OSError, KeyError, TypeError):
                db.execute("UPDATE unifi_receipts SET status='HOLD' WHERE attempt IN (?,?)", (lease, cp["previous"]))
                return "HOLD"
            db.execute("UPDATE unifi_receipts SET status='RECOVERED',recovery=? WHERE attempt IN (?,?)",
                       (digest({"restored": restored, "at": self.clock(), "before": obs, "readback": final}),
                        lease, cp["previous"]))
            db.execute("UPDATE unifi_fixture SET lease=NULL WHERE id=1")
            return "RECOVERED"

    def execute(self, expected, attempt, expires):
        """Called only by the verified worker or a local test, never an RPC method."""
        try:
            with self.transaction() as db:
                if db.execute("SELECT 1 FROM unifi_receipts WHERE attempt=? OR plan=?",
                              (attempt, expected["plan_digest"])).fetchone():
                    return {"ok": False, "state": "unknown", "code": "DUPLICATE_REVIEW"}
                self._arm(db, expected, attempt, expires)
        except (ValueError, OSError, KeyError, TypeError) as exc:
            return {"ok": False, "state": "failed", "code": str(exc) if isinstance(exc, Hold) else "ARM_FAILED"}
        try:
            self.hook("armed")
            if expected["operation"] == "install":
                self._apply(attempt, True)
                self.hook("zone")
            self._apply(attempt, False)
            self.hook("applied")
            return self._verify(attempt)
        except (ValueError, OSError, KeyError, TypeError) as exc:
            recovered = self.supervise(failure=attempt)
            return {"ok": False, "state": "failed" if recovered == "RECOVERED" else "unknown",
                    "code": str(exc) if isinstance(exc, Hold) else "VERIFICATION_FAILED", **self.evidence(attempt)}
