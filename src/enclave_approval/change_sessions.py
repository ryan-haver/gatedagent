"""Optional human operator side of the ordered-session ledger protocol."""
import base64
import json
import re
import secrets
import time

from hitl_core.bounds import validate_operator_overrides
from hitl_core.crypto import compute_approval_challenge, compute_grant_digest
from hitl_core.review import check_resolution, review_tier
from hitl_core.tiers import tier_satisfies
from .storage import ApprovalStoreError
from .webauthn_verify import (b64url_encode, extract_challenge_from_credential,
                              make_authentication_options, verify_authentication)

PENDING = {"PENDING_APPROVAL", "AMENDMENT_PENDING"}


class SessionReview:
    def __init__(self, store, call, trust, auditors=()):
        self.store, self.call, self.trust = store, call, trust
        self.auditors = frozenset(auditors)
        if trust.rp_id != store.policy.portal_fqdn or f"https://{trust.rp_id}" not in trust.allowed_origins:
            raise ValueError("SESSION_TRUST_ORIGIN_MISMATCH")

    def rpc(self, method, **kwargs):
        try:
            reply = self.call(method, kwargs)
        except (OSError, ValueError) as exc:
            raise ApprovalStoreError("SESSION_LEDGER_UNAVAILABLE") from exc
        if not reply.get("ok"):
            raise ApprovalStoreError(str(reply.get("code", "SESSION_LEDGER_UNAVAILABLE")).split(":")[0])
        return reply

    def eligible(self, principal, row):
        if principal == row["principal_id"] or row["realm"] != self.trust.realm:
            return []
        tail = row["steps"][row["frozen_prefix_len"]:]
        if not tail or not all(check_resolution(s, self.trust) for s in tail):
            return []
        tier = review_tier(tail)
        active = self.store.list_credentials(principal_id=principal, status="ACTIVE")
        return [c["credential_id"] for c in active
                if (pinned := self.trust.get_human_credential(c["credential_id"]))
                and pinned.owner == principal and tier_satisfies(pinned.tier, tier)
                and pinned.public_key_cose_b64 == c["public_key_b64"]]

    def read(self, principal, cs_id):
        if cs_id is None:
            pending = self.rpc("list_sessions", bucket="pending", summary=True, limit=200)["sessions"]
            recent = self.rpc("list_sessions", limit=30, summary=True)["sessions"]
            seen = set()
            compact = []
            for row in pending + recent:
                if row["cs_id"] not in seen:
                    seen.add(row["cs_id"])
                    compact.append({k: row[k] for k in ("cs_id", "epoch", "title", "principal_id", "state", "total_steps")})
            return {"ok": True, "sessions": compact}
        if not re.fullmatch("cs_[a-f0-9]{16}", cs_id):
            raise ApprovalStoreError("INVALID_SESSION_ID")
        row = self.rpc("get_session", cs_id=cs_id)["session"]
        row["can_approve"] = row["state"] in PENDING and bool(self.eligible(principal, row))
        row["can_export"] = principal in self.auditors
        for attempt in row["attempts"]:
            attempt.pop("result", None)
        return {"ok": True, "session": row}

    def _clock(self):
        now = int(time.time())
        meta = self.store._read_meta()
        self.store._check_clock(meta, now)
        self.store._check_ntp_sync()
        if meta["frozen"]:
            raise ApprovalStoreError("LEDGER_FROZEN")
        return now

    def decide(self, method, principal, origin, body):
        cs_id = str(body.get("cs_id") or "")
        row = self.read(principal, cs_id)["session"]
        epoch = row["epoch"]
        if body.get("epoch") != epoch or body.get("bundle_digest") != row["bundle_digest"]:
            raise ApprovalStoreError("SESSION_CHANGED")
        if method == "export" and principal in self.auditors:
            return self.rpc("export_evidence_bundle", cs_id=cs_id)
        if method == "revoke":
            self.rpc("force_revoke", cs_id=cs_id, revoked_by=principal)
            return {"ok": True}
        if method == "deny":
            self.rpc("deny_pending", cs_id=cs_id, epoch=epoch, denied_by=principal,
                     reason_code=body.get("reason_code", ""))
            return {"ok": True}
        if method not in {"begin", "finish"} or not row["can_approve"]:
            raise ApprovalStoreError("SESSION_APPROVAL_UNAVAILABLE")
        now = self._clock()
        allowed = self.eligible(principal, row)
        if method == "begin":
            first = row["first_issued_at"] or now
            valid, code, terms = validate_operator_overrides(
                body.get("terms"), active_settings=self.rpc("get_settings")["values"],
                requested_session_ttl_s=row["requested_ttl_s"], is_delta=epoch > 1,
                prior_terms=row["granted_terms"], first_issued_at=first, now=now)
            if not valid:
                raise ApprovalStoreError(code)
            if terms["granted_max_amendments"] < epoch - 1:
                raise ApprovalStoreError("AMENDMENT_LIMIT_BELOW_USAGE")
            claims = dict(realm=row["realm"], cs_id=cs_id, epoch=epoch, bundle_digest=row["bundle_digest"],
                          prev_grant_digest=row["prev_grant_digest"], terms=terms, issued_at=now,
                          first_issued_at=first, session_not_after=now + terms["granted_session_ttl_s"])
            digest = compute_grant_digest(**claims)
            nonce = secrets.token_bytes(32)
            challenge = b64url_encode(compute_approval_challenge(digest, nonce))
            context = json.dumps({"claims": dict(claims, grant_digest=digest),
                                  "ceremony_nonce_b64": base64.b64encode(nonce).decode()})
            self.store.create_auth_challenge(kind="change", principal_id=principal, plan_id=cs_id, origin=origin,
                                              challenge_override=challenge, nonce_hex=context, ttl_s=120)
            return {"ok": True, "options": make_authentication_options(rp_id=self.trust.rp_id,
                    challenge_b64=challenge, allow_credential_ids=allowed)}

        assertion = body.get("assertion") or {}
        try:
            challenge = extract_challenge_from_credential(assertion)
            ch = self.store.consume_auth_challenge(challenge_b64=challenge, expected_kind="change")
            grant = json.loads(ch["nonce_hex"])
            cid = assertion["id"]
            if (cid not in allowed or ch["principal_id"] != principal or ch["origin"] != origin
                    or ch["plan_id"] != cs_id or grant["claims"]["epoch"] != epoch):
                raise ValueError()
            cred = self.store.get_credential(cid)
            count = verify_authentication(credential=assertion, expected_challenge_b64=challenge,
                expected_origin=origin, expected_rp_id=self.trust.rp_id, public_key_b64=cred["public_key_b64"],
                current_sign_count=cred["sign_count"])
        except Exception as exc:
            raise ApprovalStoreError("SESSION_PASSKEY_VERIFICATION_FAILED") from exc
        self.store.update_credential_sign_count(credential_id=cid, new_sign_count=count)
        grant["claims"].update(steps=row["steps"], frozen_prefix_len=row["frozen_prefix_len"])
        grant["webauthn_assertion"] = assertion
        self.rpc("activate_grant", cs_id=cs_id, epoch=epoch, grant=grant)
        return {"ok": True}
