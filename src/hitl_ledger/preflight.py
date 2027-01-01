"""Compare reviewed deployment metadata offline. Nothing here opens a socket or a database."""
from dataclasses import dataclass
from pathlib import PurePosixPath
import re

from .service import METHOD_ACL


@dataclass(frozen=True)
class Endpoint:
    # Host means an individual execution environment, not the underlying hypervisor.
    host: str
    namespace: str | None
    account: str
    uid: int | None
    ledger_socket: str | None
    clock_synced: bool | None
    linux_peercred: bool | None = None
    ipc_access: bool | None = None
    trust_digest: str | None = None
    state_db: str | None = None
    worker_socket: str | None = None
    origin: str | None = None
    tls: bool | None = None
    realm: str | None = None
    session_status: str | None = None


def _absolute(path):
    return (type(path) is str and path.startswith("/") and not path.startswith("//")
            and path == str(PurePosixPath(path)) and path != "/" and ".." not in PurePosixPath(path).parts
            and not any(ord(ch) < 32 for ch in path))


def assess(*, roster, reviewers, authorities, gateway, worker, rp_id, realm, trust_digest):
    """Evaluate only the existing local IPC model. Never infer identity from a UID alone.

    Callers must supply an independent roster and approved pins. None means unknown.
    The inventory-only reader has no ledger authority and is not an ordered worker.
    """
    holds = set()

    def check(ok, code):
        if not ok:
            holds.add(code)

    def report():
        return dict(activation_allowed=False, assessment="HOLD" if holds else "OFFLINE_MATCH",
                    holds=sorted(holds))

    if (not isinstance(authorities, (tuple, list)) or len(authorities) != 1
            or type(authorities[0]) is not Endpoint):
        check(False, "ONE_AUTHORITY_REQUIRED")
        return report()
    if (not isinstance(roster, (tuple, list)) or not roster or type(reviewers) is not dict
            or any(type(name) is not str or not name.strip() for name in roster)
            or len(set(roster)) != len(roster) or set(roster) != set(reviewers)):
        check(False, "REVIEWER_ROSTER_MISMATCH")
        return report()
    ledger = authorities[0]
    if any(type(e) is not Endpoint for e in [gateway, worker, *reviewers.values()]):
        check(False, "MISSING_ENDPOINT")
        return report()
    check(type(trust_digest) is str and re.fullmatch("[a-f0-9]{64}", trust_digest), "TRUST_PIN_REQUIRED")
    check(type(realm) is str and realm.strip() and type(rp_id) is str
          and re.fullmatch(r"[a-z0-9]+(?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)+", rp_id), "REALM_OR_RP_REQUIRED")
    check(_absolute(ledger.ledger_socket), "LEDGER_SOCKET_REQUIRED")
    check(_absolute(worker.worker_socket) and gateway.worker_socket == worker.worker_socket,
          "WORKER_SOCKET_MISMATCH")
    paths = [ledger.ledger_socket, worker.worker_socket, ledger.state_db, worker.state_db]
    check(all(_absolute(x) for x in paths) and len(set(paths)) == len(paths), "STATE_OR_SOCKET_COLLISION")
    check(all(_absolute(e.state_db) and e.state_db not in paths
              for e in reviewers.values()), "PORTAL_STATE_COLLISION")
    users = {}
    endpoints = [(ledger, "broker-ledger"), (gateway, "broker-gw"), (worker, "broker-unifi")]
    endpoints.extend((peer, "broker-approval") for peer in reviewers.values())
    for e, account in endpoints:
        check(type(e.host) is str and e.host.strip() and e.host == ledger.host, "HOST_SPLIT")
        check(type(e.namespace) is str and e.namespace.strip() and e.namespace == ledger.namespace,
              "IPC_NAMESPACE_UNVERIFIED")
        check(e.linux_peercred is True and e.ipc_access is True, "LOCAL_IPC_UNVERIFIED")
        check(e.clock_synced is True, "CLOCK_UNVERIFIED")
        check(e.ledger_socket == ledger.ledger_socket, "LEDGER_SOCKET_MISMATCH")
        check(e.account == account, "SERVICE_ACCOUNT_MISMATCH")
        valid_uid = type(e.uid) is int and 0 < e.uid < 2**32 - 1
        check(not any(name != account and uid == e.uid for name, uid in users.items()),
              "ROLE_SEPARATION_UNVERIFIED")
        check(valid_uid and users.setdefault(account, e.uid) == e.uid, "SERVICE_UID_UNVERIFIED")
        if account != "broker-gw":
            check(e.trust_digest == trust_digest, "TRUST_MISMATCH")
            check(e.realm == realm, "TRUST_REALM_MISMATCH")
        if account in ("broker-gw", "broker-approval"):
            check(e.tls is True and e.origin == "https://" + str(rp_id), "TLS_OR_ORIGIN_MISMATCH")
        if account == "broker-approval":
            check(e.session_status == "available", "SESSION_LEDGER_NOT_AVAILABLE")
            check(all(e.account in METHOD_ACL[m] for m in ("get_settings", "activate_grant", "deny_pending")),
                  "REVIEW_METHODS_UNAVAILABLE")
    check(len(set(users.values())) == 4, "ROLE_SEPARATION_UNVERIFIED")
    return report()
