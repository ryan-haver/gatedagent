"""Optional controller fixture for the existing ordered worker. No downstream credentials."""
import json
from pathlib import Path
import re
import time

from hitl_core.review import check_resolution
from hitl_core.tiers import tier_satisfies
from .proposal_lab import unique_fields
from .unifi_fixture import Fixture
from .unifi_plan import (Hold, OPERATIONS, TOOL, digest, fields, require,
                         validate_observation, validate_profile)

OP = {"type": "string", "enum": list(OPERATIONS)}
HASH = {"type": "string", "pattern": "^[a-f0-9]{64}$"}
PARAMS = {"type": "object", "additionalProperties": False, "required": ["operation", "plan_digest"],
          "properties": {"operation": OP, "plan_digest": HASH}}
SCOPES = {"change_unifi_" + name: "unifi/fixture_" + name for name in ("inventory", "preview", "evidence")}


def configuration(cfg):
    """Strictly separate a qualification worker from a downstream-capable worker."""
    fields(cfg, "domain trust key state_db ledger_socket worker_socket unifi_fixture")
    require(cfg["domain"] == "unifi" and all(isinstance(v, str) and v.strip() for v in cfg.values()),
            "INVALID_FIXTURE_CONFIG")
    path = Path(cfg["unifi_fixture"])

    def load():
        raw = path.read_bytes()
        require(0 < len(raw) <= 262144, "INVALID_FIXTURE_SIZE")
        doc = json.loads(raw, object_pairs_hook=unique_fields)
        fields(doc, "profile observation")
        return doc
    profile = load()["profile"]
    validate_profile(profile)

    def observe():
        doc = load()
        require(digest(doc["profile"]) == digest(profile), "PROFILE_CHANGED")
        return doc["observation"]
    validate_observation(profile, observe(), int(time.time()))
    return profile, observe


class Qualification:
    def __init__(self, verifier, profile, observe):
        require(verifier.domain == "unifi", "WRONG_WORKER")
        self.verifier = verifier
        self.fixture = Fixture(verifier.state_db_path, profile, observe, clock=verifier._clock)

    def resolve(self, args):
        fields(args, "operation plan_digest")
        requested = args["plan_digest"]
        require(type(requested) is str and re.fullmatch(HASH["pattern"], requested), "INVALID_PLAN_DIGEST")
        current = self.fixture.inspect(args["operation"])
        require(current["plan_digest"] == requested, "PLAN_DRIFT")
        return current

    @staticmethod
    def facts(current):
        return dict(action_class="D", min_tier=current["min_tier"], display=current["effect"],
                    undo_hint=current["rollback"], downstream_tool="fixture_only", snapshot=current["snapshot"])

    def run(self, args, ledger):
        require(args.get("epoch") == 1 and args.get("step") == 1, "SINGLE_STEP_ONLY")
        verifier = self.verifier
        approved = {}

        def validate(tool, params, resolution):
            meta = resolution["_verified_grant_meta"]
            owner = resolution["_verified_principal_id"]
            if (tool != TOOL or resolution["_verified_step_count"] != 1
                    or not owner or owner != args["principal_id"] or owner == meta["approver_owner"]
                    or not tier_satisfies(meta["approver_tier"], self.fixture.profile["min_tier"])
                    or meta["epoch"] != 1 or meta["session_not_after"] <= verifier._clock()):
                return False, "REVIEW_REQUIRED"
            approved["expires"] = meta["session_not_after"]
            return True, "OK"

        def precheck(tool, params, resolution):
            try:
                current = self.fixture.inspect(params["operation"])
                facts = self.facts(current)
                require(digest(params) == digest(current) and resolution["payload"]["facts"] == facts
                        and check_resolution(dict(domain="unifi", tool=TOOL, action_class="D",
                                                  min_tier=current["min_tier"], target_key=current["target"],
                                                  display=current["effect"], params=current, resolution=resolution),
                                             verifier.trust), "PLAN_DRIFT")
                return True, "OK"
            except (OSError, ValueError, KeyError, TypeError):
                return False, "PLAN_DRIFT"

        def execute(tool, params, ctx):
            require(ctx["target_key"] == params["target"], "TARGET_CHANGED")
            return self.fixture.execute(params, ctx["attempt_id"], approved["expires"])
        execute.accepts_step_context = True
        return verifier.execute_verified_step(cs_id=args["cs_id"], step=1, principal_id=args["principal_id"],
                                              expected_epoch=1, ledger_call=ledger, validate_fn=validate,
                                              precheck_fn=precheck, execute_fn=execute)

    def handler(self, ledger):
        def handle(method, args):
            try:
                if method == "catalog":
                    return {"ok": True, "tools": [dict(domain="unifi", tool=TOOL, action_class="D",
                        min_tier=self.fixture.profile["min_tier"], mode="fixture", inputSchema=PARAMS,
                        display="SIMULATION ONLY. One isolated network operation. No controller write.")]}
                if method == "fixture_inventory":
                    fields(args, "")
                    return {"ok": True, **self.fixture.inspect()}
                if method == "fixture_preview":
                    fields(args, "operation")
                    return {"ok": True, "plan": self.fixture.inspect(args["operation"])}
                if method == "fixture_evidence":
                    fields(args, "attempt_id plan_digest")
                    result = self.fixture.evidence(args["attempt_id"])
                    require(result["plan_digest"] == args["plan_digest"], "EVIDENCE_MISMATCH")
                    return {"ok": True, "evidence": result}
                if method == "resolve":
                    require(args["tool"] == TOOL, "UNSUPPORTED_TOOL")
                    current = self.resolve(args["params"])
                    facts = self.facts(current)
                    resolution = self.verifier.sign_resolution(tool=TOOL, normalized_params=current,
                        target_key=current["target"], facts=facts)
                    return dict(ok=True, domain="unifi", tool=TOOL, params=current, target_key=current["target"],
                                display=current["effect"], action_class="D", min_tier=current["min_tier"],
                                resolution=resolution)
                if method == "run":
                    return self.run(args, ledger)
                if method == "redeliver":
                    return self.verifier.deliver_pending_completions(ledger, cs_id=args["cs_id"])
                return {"ok": False, "code": "UNKNOWN_WORKER_OPERATION"}
            except Hold as exc:
                return {"ok": False, "code": str(exc)}
            except (ValueError, TypeError, KeyError, OSError):
                return {"ok": False, "code": "FIXTURE_UNAVAILABLE", "state": "unknown"}
        return handle
