"""Hardened ThreadingHTTPServer with worker-thread TLSv1.3, wall-clock watchdog & portal-owned cert reload (R1-C3 + Q5).

Implements:
  - Non-blocking accept() + worker-thread TLSv1.3 handshake + true total-request watchdog timer.
  - Portal-owned atomic SSLContext hot-reload (`validate_and_install_spooled_cert`):
    reads a public PEM chain spooled by `enclave-sync` (zero cross-UID SIGHUP!), verifies that:
      1. Leaf public key matches local `0400` `portal.key` exactly.
      2. Leaf SAN DNSName contains `expected_fqdn` exclusively.
      3. Leaf is currently valid and has `not_valid_after_utc` strictly newer than the installed cert
         (unless `force_initial=True`).
    Atomically installs `portal.crt` and swaps `self._ssl_context` for all subsequent handshakes.
"""

from __future__ import annotations

import datetime
import hashlib
import os
import socket
import ssl
import sys
import threading
import time
from collections import defaultdict
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Dict, Optional, Tuple


def _load_trust_store_certs(trust_store_path: Optional[Path] = None):
    """Load trusted root CAs for X.509 chain verification (fail-closed if none available)."""
    from cryptography import x509

    candidates = []
    if trust_store_path is not None:
        candidates.append(Path(trust_store_path))
    else:
        candidates.append(Path("/etc/ssl/certs/ca-certificates.crt"))
        vp = ssl.get_default_verify_paths()
        if vp.cafile:
            candidates.append(Path(vp.cafile))
        try:
            import certifi  # type: ignore[import-not-found]
            candidates.append(Path(certifi.where()))
        except Exception:
            pass
    for cp in candidates:
        if cp.is_file():
            certs = x509.load_pem_x509_certificates(cp.read_bytes())
            if certs:
                return certs
    return []


def validate_public_cert_for_key(
    *,
    cert_pem_bytes: bytes,
    key_path: Path,
    expected_fqdn: str,
    current_cert_path: Optional[Path] = None,
    trust_store_path: Optional[Path] = None,
) -> Tuple[bool, str]:
    """Cryptographically validate a spooled public leaf+chain PEM against local portal.key AND trusted CA store (Q5/B1)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.verification import PolicyBuilder, Store

    if b"PRIVATE KEY" in cert_pem_bytes:
        return False, "PRIVATE_KEY_FORBIDDEN_IN_PUBLIC_CERT"
    try:
        certs = x509.load_pem_x509_certificates(cert_pem_bytes)
    except Exception as exc:
        return False, f"CERT_PARSE_ERROR:{exc}"
    if not certs:
        return False, "EMPTY_CERT_CHAIN"
    leaf = certs[0]
    intermediates = certs[1:]

    # 1. Exact public key match with local 0400 portal.key
    try:
        priv = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        priv_pub = priv.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        leaf_pub = leaf.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        if priv_pub != leaf_pub:
            return False, "PUBLIC_KEY_MISMATCH"
    except Exception as exc:
        return False, f"KEY_LOAD_ERROR:{exc}"

    # 2. Exact SAN DNSName == expected_fqdn
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_names = [d.lower() for d in san.get_values_for_type(x509.DNSName)]
    except Exception:
        return False, "MISSING_SAN_EXTENSION"
    if dns_names != [expected_fqdn.lower()]:
        return False, f"SAN_MISMATCH:{dns_names}"

    # 3. Verify complete X.509 chain against system/pinned CA trust store for serverAuth + exact FQDN BEFORE expiry compare! (B1)
    now = datetime.datetime.now(datetime.timezone.utc)
    trust_certs = _load_trust_store_certs(trust_store_path)
    if not trust_certs:
        return False, "TRUST_STORE_UNAVAILABLE"
    try:
        verifier = (
            PolicyBuilder()
            .store(Store(trust_certs))
            .time(now)
            .max_chain_depth(6)
            .build_server_verifier(x509.DNSName(expected_fqdn.lower()))
        )
        verifier.verify(leaf, intermediates)
    except Exception as exc:
        return False, f"UNTRUSTED_CERT_CHAIN:{exc}"

    # 4. Monotonic expiry check against current cert (only AFTER issuer chain is proven trusted!)
    if leaf.not_valid_after_utc <= now:
        return False, "CERT_ALREADY_EXPIRED"
    if leaf.not_valid_before_utc > now + datetime.timedelta(minutes=5):
        return False, "CERT_NOT_YET_VALID"
    if current_cert_path and current_cert_path.is_file():
        try:
            cur_leaf = x509.load_pem_x509_certificates(current_cert_path.read_bytes())[0]
            if leaf.not_valid_after_utc <= cur_leaf.not_valid_after_utc:
                return False, "CERT_NOT_NEWER_THAN_CURRENT"
        except Exception:
            pass
    return True, "OK"


class BoundedTLSThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        RequestHandlerClass,
        *,
        ssl_context: Optional[ssl.SSLContext] = None,
        tls_cert_path: Optional[Path] = None,
        tls_key_path: Optional[Path] = None,
        cert_spool_path: Optional[Path] = None,
        cert_trust_store_path: Optional[Path] = None,
        expected_fqdn: str = "",
        handshake_timeout_s: float = 10.0,
        request_timeout_s: float = 15.0,
        max_workers: int = 64,
        max_per_source: int = 16,
    ) -> None:
        self._ssl_lock = threading.Lock()
        self._reload_lock = threading.Lock()
        self._stop_reload = threading.Event()
        self._watcher = None
        self._ssl_context = ssl_context
        self._tls_cert_path = Path(tls_cert_path) if tls_cert_path else None
        self._tls_key_path = Path(tls_key_path) if tls_key_path else None
        self._cert_spool_path = Path(cert_spool_path) if cert_spool_path else None
        self._cert_trust_store_path = Path(cert_trust_store_path) if cert_trust_store_path else None
        self._expected_fqdn = expected_fqdn
        self._last_spool_sha = ""
        self._handshake_timeout_s = float(handshake_timeout_s)
        self._request_timeout_s = float(request_timeout_s)
        self._worker_sem = threading.BoundedSemaphore(max(4, int(max_workers)))
        self._max_per_source = max(2, int(max_per_source))
        self._src_lock = threading.Lock()
        self._src_counts: Dict[str, int] = defaultdict(int)
        super().__init__(server_address, RequestHandlerClass)
        if self._cert_spool_path and self._tls_cert_path and self._tls_key_path and self._expected_fqdn:
            self._watcher = threading.Thread(target=self._cert_watch_loop, daemon=True)
            self._watcher.start()

    def server_close(self) -> None:
        self._stop_reload.set()
        if self._watcher:
            self._watcher.join(timeout=5)
        super().server_close()

    def reload_spooled_cert_once(self) -> Tuple[bool, str]:
        """Validate ALL spooled public cert candidates inside portal process and atomically install newest trusted chain (Q5/B1)."""
        from cryptography import x509

        with self._reload_lock:
            if not (self._cert_spool_path and self._tls_cert_path and self._tls_key_path and self._expected_fqdn):
                return False, "CERT_RELOAD_NOT_CONFIGURED"
            candidates: list[Path] = []
            if self._cert_spool_path.is_file():
                candidates.append(self._cert_spool_path)
            spool_dir = self._cert_spool_path.parent
            if spool_dir.is_dir():
                for p in sorted(spool_dir.glob("*.crt")):
                    if p.is_file() and p not in candidates:
                        candidates.append(p)
            if not candidates:
                return False, "NO_SPOOLED_CERT"

            # Hash all candidate files together so any change in any hub's candidate triggers re-evaluation
            h = hashlib.sha256()
            raws: list[Tuple[Path, bytes]] = []
            for p in candidates:
                try:
                    b = p.read_bytes()
                    h.update(p.name.encode("utf-8") + b"\0" + b + b"\0")
                    raws.append((p, b))
                except Exception:
                    continue
            combined_sha = h.hexdigest()
            if combined_sha == self._last_spool_sha:
                return False, "UNCHANGED"

            best_raw: Optional[bytes] = None
            best_exp: Optional[datetime.datetime] = None
            last_err = "NO_VALID_CANDIDATE"
            transient_err = False
            for _, raw in raws:
                ok, msg = validate_public_cert_for_key(
                    cert_pem_bytes=raw,
                    key_path=self._tls_key_path,
                    expected_fqdn=self._expected_fqdn,
                    current_cert_path=self._tls_cert_path,
                    trust_store_path=self._cert_trust_store_path,
                )
                if not ok:
                    last_err = msg
                    if msg.startswith(("TRUST_STORE_UNAVAILABLE", "KEY_LOAD_ERROR")):
                        transient_err = True
                    continue
                leaf = x509.load_pem_x509_certificates(raw)[0]
                if best_exp is None or leaf.not_valid_after_utc > best_exp:
                    best_exp = leaf.not_valid_after_utc
                    best_raw = raw

            if best_raw is None:
                if not transient_err:
                    self._last_spool_sha = combined_sha
                return False, last_err

            # Build & verify SSLContext from temp file BEFORE atomically replacing portal.crt! (B1)
            tmp_cert = self._tls_cert_path.with_suffix(".crt.tmp")
            tmp_cert.write_bytes(best_raw)
            os.chmod(tmp_cert, 0o644)
            try:
                new_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                new_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                new_ctx.load_cert_chain(certfile=str(tmp_cert), keyfile=str(self._tls_key_path))
            except Exception as exc:
                try:
                    tmp_cert.unlink(missing_ok=True)
                except Exception:
                    pass
                return False, f"SSL_CONTEXT_LOAD_ERROR:{exc}"
            os.replace(tmp_cert, self._tls_cert_path)
            with self._ssl_lock:
                self._ssl_context = new_ctx
            self._last_spool_sha = combined_sha
            return True, "RELOADED"

    def _cert_watch_loop(self) -> None:
        while not self._stop_reload.is_set():
            try:
                ok, msg = self.reload_spooled_cert_once()
                if ok:
                    print(f"enclave-portal cert hot-reload succeeded for {self._expected_fqdn}", file=sys.stderr, flush=True)
                elif msg not in ("UNCHANGED", "NO_SPOOLED_CERT", "CERT_RELOAD_NOT_CONFIGURED", "CERT_NOT_NEWER_THAN_CURRENT"):
                    print(f"enclave-portal cert reload skipped ({self._expected_fqdn}): {msg}", file=sys.stderr, flush=True)
            except Exception as exc:
                print(f"enclave-portal cert watcher error ({self._expected_fqdn}): {exc}", file=sys.stderr, flush=True)
            self._stop_reload.wait(30.0)

    def process_request(self, request: socket.socket, client_address) -> None:
        src_ip = str(client_address[0]) if client_address else "unknown"
        if not self._worker_sem.acquire(blocking=False):
            self.close_request(request)
            return
        with self._src_lock:
            if self._src_counts[src_ip] >= self._max_per_source:
                self._worker_sem.release()
                self.close_request(request)
                return
            self._src_counts[src_ip] += 1
        t = threading.Thread(
            target=self._worker_entry,
            args=(request, client_address, src_ip),
            daemon=True,
        )
        t.start()

    def _worker_entry(self, raw_sock: socket.socket, client_address, src_ip: str) -> None:
        conn: socket.socket = raw_sock
        deadline = time.monotonic() + self._request_timeout_s

        def _hard_close() -> None:
            for s in (conn, raw_sock):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except Exception:
                    pass
                try:
                    s.close()
                except Exception:
                    pass

        watchdog = threading.Timer(self._request_timeout_s, _hard_close)
        watchdog.daemon = True
        watchdog.start()
        try:
            conn.settimeout(self._handshake_timeout_s)
            with self._ssl_lock:
                ctx = self._ssl_context
            if ctx is not None:
                tls_sock = ctx.wrap_socket(
                    raw_sock,
                    server_side=True,
                    do_handshake_on_connect=False,
                )
                conn = tls_sock
                tls_sock.settimeout(self._handshake_timeout_s)
                tls_sock.do_handshake()
            rem = max(0.5, deadline - time.monotonic())
            conn.settimeout(rem)
            self.finish_request(conn, client_address)
        except (ssl.SSLError, OSError, TimeoutError):
            pass
        except Exception:
            try:
                self.handle_error(conn, client_address)
            except Exception:
                pass
        finally:
            watchdog.cancel()
            try:
                self.shutdown_request(conn)
            except Exception:
                try:
                    conn.close()
                except Exception:
                    pass
            with self._src_lock:
                self._src_counts[src_ip] = max(0, self._src_counts[src_ip] - 1)
                if self._src_counts[src_ip] == 0:
                    self._src_counts.pop(src_ip, None)
            self._worker_sem.release()
