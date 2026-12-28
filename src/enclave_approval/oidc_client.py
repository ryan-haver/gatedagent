"""Signed OpenID Connect OIDC Authorization Code + PKCE S256 client for enclave-approval portals (Q3 / N1)."""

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

import jwt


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

    jwks_uri: str = ""
    signing_alg: str = "RS256"

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "OIDCConfig":
        issuer = str(raw["issuer"])
        for name in ("issuer", "auth_url", "token_url", "userinfo_url", "redirect_uri", "jwks_uri"):
            if raw.get(name):
                _require_https(raw[name])
        if raw.get("signing_alg", "RS256") not in {"RS256", "ES256", "EdDSA"}:
            raise ValueError("OIDC_SIGNING_ALGORITHM_UNSUPPORTED")
        base = issuer.rstrip("/")
        return cls(
            issuer=issuer,
            auth_url=str(raw.get("auth_url") or f"{base}/authorize"),
            token_url=str(raw.get("token_url") or f"{base}/api/oidc/token"),
            userinfo_url=str(raw.get("userinfo_url") or f"{base}/api/oidc/userinfo"),
            jwks_uri=str(raw.get("jwks_uri") or ""),
            signing_alg=str(raw.get("signing_alg", "RS256")),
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
    if id_claims.get("iss") != cfg.issuer:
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
    if id_claims.get("azp", cfg.client_id) != cfg.client_id:
        return None
    aud = id_claims.get("aud")
    if isinstance(aud, list):
        if cfg.client_id not in aud or (len(aud) > 1 and "azp" not in id_claims):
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


def _require_https(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or parsed.fragment:
        raise ValueError("INVALID_OIDC_ENDPOINT")
    return url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _verified_claims(cfg, token, fetch):
    uri = cfg.jwks_uri
    if not uri:
        discovery = fetch(cfg.issuer.rstrip("/") + "/.well-known/openid-configuration")
        if discovery.get("issuer") != cfg.issuer:
            raise ValueError("OIDC_DISCOVERY_ISSUER_MISMATCH")
        uri = discovery["jwks_uri"]
    header = jwt.get_unverified_header(token)
    keys = [k for k in fetch(_require_https(uri))["keys"]
            if k.get("use", "sig") == "sig" and k.get("alg", cfg.signing_alg) == cfg.signing_alg
            and ("kid" not in header or k.get("kid") == header["kid"])]
    if len(keys) != 1:
        raise ValueError("OIDC_SIGNING_KEY_UNAVAILABLE")
    key = jwt.PyJWK.from_dict(keys[0], algorithm=cfg.signing_alg)
    return jwt.decode(token, key.key, algorithms=[cfg.signing_alg], issuer=cfg.issuer,
                      audience=cfg.client_id, options={"require": ["iss", "sub", "aud", "exp", "iat", "nonce"]})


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
    opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=ctx))

    def fetch(request):
        with opener.open(request, timeout=timeout) as resp:
            raw = resp.read(1048577)
            if len(raw) > 1048576:
                raise ValueError("OIDC_RESPONSE_TOO_LARGE")
            return json.loads(raw)

    try:
        tok_data = fetch(req)
        access_token = tok_data["access_token"]
        if not access_token:
            return None
        claims = _verified_claims(cfg, tok_data["id_token"], fetch)
    except (ValueError, KeyError, TypeError, jwt.PyJWTError):
        return None

    ureq = urllib.request.Request(
        cfg.userinfo_url,
        headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
        method="GET",
    )
    uinfo = fetch(ureq)
    return resolve_oidc_principal(cfg, id_claims=claims, userinfo=uinfo, expected_nonce=expected_nonce)
