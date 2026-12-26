"""3-Voter rqlite Raft backend for packages/enclave-approval (H3 + R1-C2 hardened).

Enforces every ratified H3 & Milestone 414 Audit R1-C2 safety requirement:
  - `level=linearizable` on ALL authoritative reads (never weak, never read-replica!).
  - Synchronous single-request `?transaction=true` batches (never queued writes!).
  - Constraint-violating CAS version guard (`ledger_cas_guard` CHECK(v=0)) as first statement
    so stale versions abort the ENTIRE batch with zero partial writes (Anthropic C1).
  - Strict top-level `"error"` check AND exact `len(results) == len(statements)` check on
    HTTP 200 responses (fixes rqlite v10.10.2 leader-loss HTTP 200 top-level error bug, R1-C2!).
  - Strict mTLS TLSv1.3 transport option when talking across peers / localhost.
  - Fail-closed `QuorumUnavailableError` when a minority partition cannot reach Raft quorum.
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .policy import EnclavePolicy
from .storage import (
    LEDGER_META_SEED_SQL,
    SCHEMA_STATEMENTS,
    ApprovalStoreError,
    BaseApprovalStore,
    CASConflictError,
    QuorumUnavailableError,
)


class RqliteTransportError(ApprovalStoreError):
    """Low-level HTTP/TLS error communicating with rqlite."""


class RqliteClient:
    """Minimal stdlib HTTP/mTLS client for rqlite `/db/query` and `/db/execute`."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 5.0,
        ca_cert: Optional[Path] = None,
        client_cert: Optional[Path] = None,
        client_key: Optional[Path] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._ssl_ctx: Optional[ssl.SSLContext] = None
        if self.base_url.startswith("https://"):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            if ca_cert:
                ctx.load_verify_locations(cafile=str(ca_cert))
            if client_cert and client_key:
                ctx.load_cert_chain(certfile=str(client_cert), keyfile=str(client_key))
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.check_hostname = True
            self._ssl_ctx = ctx

    def _post(self, path: str, payload: Any) -> Dict[str, Any]:
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        req = urllib.request.Request(
            self.base_url + path,
            data=data,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, context=self._ssl_ctx, timeout=self.timeout) as resp:
                obj = json.loads(resp.read().decode("utf-8"))
                if not isinstance(obj, dict):
                    raise QuorumUnavailableError("RQLITE_MALFORMED_RESPONSE")
                # R1-C2: rqlite v10 returns HTTP 200 with top-level "error" on leader-loss / proxy failure!
                if obj.get("error"):
                    raise QuorumUnavailableError(f"RQLITE_TOPLEVEL_ERROR:{obj['error']}")
                return obj
        except QuorumUnavailableError:
            raise
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")[:240]
            if exc.code in (503, 504) or "leader" in body.lower() or "quorum" in body.lower():
                raise QuorumUnavailableError(f"RQLITE_NO_QUORUM:{exc.code}:{body}") from exc
            raise RqliteTransportError(f"RQLITE_HTTP_{exc.code}:{body}") from exc
        except Exception as exc:
            raise QuorumUnavailableError(f"RQLITE_UNREACHABLE:{type(exc).__name__}") from exc

    def query_linearizable(self, sql: str, params: Sequence[Any] = ()) -> List[Dict[str, Any]]:
        body = [[sql, *params]] if params else [[sql]]
        # Always enforce level=linearizable (Anthropic C2 & OpenAI H3)
        res = self._post("/db/query?level=linearizable&associative=true", body)
        results = res.get("results")
        if not isinstance(results, list) or len(results) != 1 or not isinstance(results[0], dict):
            raise QuorumUnavailableError("RQLITE_INCOMPLETE_QUERY_RESULTS")
        first = results[0]
        if first.get("error"):
            err = str(first["error"])
            if "leader" in err.lower() or "quorum" in err.lower() or "timeout" in err.lower():
                raise QuorumUnavailableError(err)
            raise ApprovalStoreError(f"RQLITE_QUERY_ERROR:{err}")
        return list(first.get("rows") or [])

    def execute_transaction(self, statements: List[Tuple[str, Sequence[Any]]]) -> None:
        # Single-request atomic transaction, synchronous (NEVER queued!)
        body = [[sql, *params] if params else [sql] for sql, params in statements]
        res = self._post("/db/execute?transaction=true", body)
        results = res.get("results")
        if not isinstance(results, list):
            raise QuorumUnavailableError("RQLITE_MISSING_TX_RESULTS")
        # Check statement errors first so a CAS CHECK constraint failure raises CASConflictError
        # even if rqlite short-circuits remaining statements after the failed guard!
        for entry in results:
            if not isinstance(entry, dict):
                raise QuorumUnavailableError("RQLITE_MALFORMED_TX_ENTRY")
            if entry.get("error"):
                err = str(entry["error"])
                if "CHECK constraint failed" in err or "ledger_cas_guard" in err:
                    raise CASConflictError(err)
                if "leader" in err.lower() or "quorum" in err.lower() or "timeout" in err.lower():
                    raise QuorumUnavailableError(err)
                raise ApprovalStoreError(f"RQLITE_TX_ERROR:{err}")
        # R1-C2: If no error was reported, EVERY statement must have a result entry!
        if len(results) != len(statements):
            raise QuorumUnavailableError(f"RQLITE_SHORT_TX_RESULTS:{len(results)}!={len(statements)}")


class RqliteApprovalStore(BaseApprovalStore):
    """3-Voter rqlite Raft backend reusing BaseApprovalStore's exact CAS & hash-chain semantics."""

    def __init__(self, client: RqliteClient, policy: EnclavePolicy, **kwargs: Any) -> None:
        self.client = client
        super().__init__(policy, **kwargs)

    def _init_schema(self) -> None:
        self.client.execute_transaction([(stmt, ()) for stmt in SCHEMA_STATEMENTS])
        # Idempotent forward migrations BEFORE seeding ledger_meta (supports pre-M414 legacy Raft ledgers cleanly!)
        lm_cols = {str(r.get("name", "")) for r in self.client.query_linearizable("PRAGMA table_info(ledger_meta)")}
        if "bootstrap_completed" not in lm_cols:
            self.client.execute_transaction([("ALTER TABLE ledger_meta ADD COLUMN bootstrap_completed INTEGER NOT NULL DEFAULT 0", ())])
        ac_cols = {str(r.get("name", "")) for r in self.client.query_linearizable("PRAGMA table_info(auth_challenges)")}
        if "nonce_hex" not in ac_cols:
            self.client.execute_transaction([("ALTER TABLE auth_challenges ADD COLUMN nonce_hex TEXT NOT NULL DEFAULT ''", ())])
        s2_cols = {str(r.get("name", "")) for r in self.client.query_linearizable("PRAGMA table_info(stage2_decisions)")}
        if s2_cols and "delivery_state" not in s2_cols:
            self.client.execute_transaction([
                ("ALTER TABLE stage2_decisions ADD COLUMN delivery_state TEXT NOT NULL DEFAULT 'QUEUED_LOCAL'", ()),
            ])
        # Always backfill any already-applied rows still labeled QUEUED_LOCAL (Astra-M1)
        self.client.execute_transaction([
            ("UPDATE stage2_decisions SET delivery_state = 'LEGACY_TERMINAL' WHERE applied_at > 0 AND delivery_state = 'QUEUED_LOCAL'", ()),
        ])
        self.client.execute_transaction([(LEDGER_META_SEED_SQL, ())])

    def _query(self, sql: str, params: Sequence[Any] = ()) -> List[Dict[str, Any]]:
        return self.client.query_linearizable(sql, params)

    def _execute_batch(self, statements: List[Tuple[str, Sequence[Any]]]) -> None:
        self.client.execute_transaction(statements)
