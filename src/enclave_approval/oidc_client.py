"""Stdlib Pocket ID OIDC Authorization Code + PKCE S256 client for enclave-approval portals (Q3 / N1)."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import ssl
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, Optional


@dataclass(frozen=True)
class OIDCConfig:
    issuer: str
    auth_url: str
    token_url: str
    userinfo_url: str
    client_id: str
    client_secret: str
    redirect_uri: str
    sub_map: Dict[str, str] = field(default_factory=dict)       # immutable Pocket ID sub -> principal_id (preferred!)
    username_map: Dict[str, str] = field(default_factory=dict)  # fallback only when sub_map is empty

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "OIDCConfig":
        issuer = str(raw["issuer"]).rstrip("/")
        return cls(
            issuer=issuer,
            auth_url=str(raw.get("auth_url") or f"{issuer}/authorize"),
            token_url=str(raw.get("token_url") or f"{issuer}/api/oidc/token"),
            userinfo_url=str(raw.get("userinfo_url") or f"{issuer}/api/oidc/userinfo"),
            client_id=str(raw["client_id"]),
            client_secret=str(raw["client_secret"]),
            redirect_uri=str(raw["redirect_uri"]),
            sub_map={str(k).strip(): str(v).strip() for k, v in (raw.get("sub_map") or {}).items() if str(k).strip()},
            username_map={str(k).lower(): str(v) for k, v in (raw.get("username_map") or {}).items()},
        )


def generate_pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    return verifier, challenge


def build_authorize_url(cfg: OIDCConfig, *, state: str, nonce: str, code_challenge: str) -> str:
    qs = urllib.parse.urlencode({
        "response_type": "code",
        "client_id": cfg.client_id,
        "redirect_uri": cfg.redirect_uri,
        "scope": "openid profile email groups",
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    })
    return f"{cfg.auth_url}?{qs}"


def resolve_oidc_principal(
    cfg: OIDCConfig,
    *,
    id_claims: Dict[str, Any],
    userinfo: Dict[str, Any],
    expected_nonce: str,
    now: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    """Validate id_token claims (iss, aud, nonce, exp, sub) + userinfo sub cross-check and map principal (N1)."""
    ts = int(time.time()) if now is None else int(now)
    if str(id_claims.get("iss") or "").rstrip("/") != cfg.issuer:
        return None
    if str(id_claims.get("nonce") or "") != expected_nonce:
        return None
    # Strictly enforce exp (and nbf if present)
    raw_exp = id_claims.get("exp")
    if not isinstance(raw_exp, (int, float)) or isinstance(raw_exp, bool) or ts >= int(raw_exp):
        return None
    raw_nbf = id_claims.get("nbf")
    if raw_nbf is not None and (not isinstance(raw_nbf, (int, float)) or ts < int(raw_nbf) - 60):
        return None
    aud = id_claims.get("aud")
    if isinstance(aud, list):
        if cfg.client_id not in aud:
            return None
    elif str(aud or "") != cfg.client_id:
        return None

    # Require non-empty exact sub match between id_token and userinfo (OIDC Core §5.3.4)
    id_sub = str(id_claims.get("sub") or "").strip()
    ui_sub = str(userinfo.get("sub") or "").strip()
    if not id_sub or id_sub != ui_sub:
        return None

    # Prefer immutable issuer+sub pinning; fall back to username_map ONLY if sub_map is unconfigured
    uname = str(userinfo.get("preferred_username") or id_claims.get("preferred_username") or "").strip().lower()
    if cfg.sub_map:
        principal = cfg.sub_map.get(id_sub)
    else:
        principal = cfg.username_map.get(uname)
    if not principal:
        return None
    return {
        "principal_id": principal,
        "oidc_sub": id_sub,
        "oidc_username": uname,
        "display_name": str(userinfo.get("name") or principal),
    }


def exchange_code_and_get_principal(
    cfg: OIDCConfig,
    *,
    code: str,
    code_verifier: str,
    expected_nonce: str,
    timeout: float = 8.0,
) -> Optional[Dict[str, Any]]:
    """Exchange authorization code + PKCE verifier at Pocket ID and resolve pinned enclave principal."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    form = urllib.parse.urlencode({
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": cfg.redirect_uri,
        "client_id": cfg.client_id,
        "client_secret": cfg.client_secret,
        "code_verifier": code_verifier,
    }).encode("utf-8")
    req = urllib.request.Request(
        cfg.token_url,
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
        tok_data = json.loads(resp.read().decode("utf-8"))

    access_token = str(tok_data.get("access_token") or "")
    id_token = str(tok_data.get("id_token") or "")
    if not access_token or not id_token:
        return None

    parts = id_token.split(".")
    if len(parts) != 3:
        return None
    pad = "=" * ((4 - len(parts[1]) % 4) % 4)
    claims = json.loads(base64.urlsafe_b64decode(parts[1] + pad).decode("utf-8"))

    ureq = urllib.request.Request(
        cfg.userinfo_url,
        headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
        method="GET",
    )
    with urllib.request.urlopen(ureq, context=ctx, timeout=timeout) as uresp:
        uinfo = json.loads(uresp.read().decode("utf-8"))

    return resolve_oidc_principal(cfg, id_claims=claims, userinfo=uinfo, expected_nonce=expected_nonce)
