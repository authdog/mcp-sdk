"""Local JWT verification against the issuer's JWKS (PyJWT)."""

import base64
import json
import re
import threading
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

import jwt as pyjwt
import requests

from .exceptions import APIError, AuthenticationError
from .jwks import JwksStore
from .retry import with_retry
from .types import AuthInfo

DEFAULT_ALGORITHMS = ("RS256", "ES256", "EdDSA")
_JWT_SHAPE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$")
_REJECTED = "Invalid or expired token"


def looks_like_jwt(token: str) -> bool:
    """True when the token has the three dot-separated segments of a compact JWS."""
    return bool(_JWT_SHAPE.match(token))


def scopes_from_claims(claims: Dict[str, Any]) -> List[str]:
    """Scopes from ``scope`` (space separated string or list) or ``scp``."""
    raw = claims.get("scope", claims.get("scp"))
    if isinstance(raw, str):
        return [s for s in raw.split() if s]
    if isinstance(raw, list):
        return [s for s in raw if isinstance(s, str) and s]
    return []


def _header(token: str) -> Dict[str, Any]:
    try:
        seg = token.split(".")[0]
        data = base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))
        header = json.loads(data)
        return header if isinstance(header, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


def _str(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value else None


class JwtVerifier:
    """Verifies signature, ``iss``, ``aud``, ``exp`` and ``nbf`` locally.

    A rejected token is an :class:`AuthenticationError`; an unreachable or
    broken issuer is an :class:`APIError`. ``none`` and HMAC are never accepted.
    """

    def __init__(
        self,
        issuer: str,
        audience: Optional[str],
        jwks_uri: Optional[str],
        algorithms: Optional[List[str]],
        clock_skew_seconds: float,
        timeout: float,
        jwks_cache_seconds: float,
        jwks_cooldown_seconds: float,
        max_retries: int,
        retry_base_delay_ms: float,
        now: Callable[[], datetime],
    ):
        self.issuer = issuer
        self.audience = audience
        self.skew = clock_skew_seconds
        self.timeout = timeout
        self._jwks_uri = jwks_uri
        self._now = now
        self._cache_s = jwks_cache_seconds
        self._cooldown_s = jwks_cooldown_seconds
        self._max_retries = max_retries
        self._base_delay = retry_base_delay_ms
        wanted = DEFAULT_ALGORITHMS if algorithms is None else algorithms
        self.algorithms = [
            a for a in wanted if a != "none" and not str(a).upper().startswith("HS")
        ]
        if not self.algorithms:
            raise ValueError("algorithms has no asymmetric algorithm")
        self._store: Optional[JwksStore] = None
        self._store_lock = threading.Lock()

    def _now_ms(self) -> float:
        return self._now().timestamp() * 1000

    def _get_store(self) -> JwksStore:
        with self._store_lock:  # a failed discovery is retried on the next call
            if self._store is None:
                uri = self._jwks_uri or self._discover()
                self._store = JwksStore(
                    uri, self.timeout, self._cache_s, self._cooldown_s,
                    self._max_retries, self._base_delay, self._now_ms,
                )
            return self._store

    def _discover(self) -> str:
        issuer = self.issuer.rstrip("/")
        try:
            response = with_retry(
                lambda: requests.get(
                    issuer + "/.well-known/openid-configuration", timeout=self.timeout
                ),
                self._max_retries,
                self._base_delay,
            )
            if not response.ok:
                raise ValueError("status")
            data = response.json()
            if not isinstance(data, dict) or not isinstance(data.get("jwks_uri"), str):
                raise ValueError("missing jwks_uri")
            reported = data.get("issuer")
            if isinstance(reported, str) and reported.rstrip("/") != issuer:
                raise ValueError("issuer mismatch")
            return data["jwks_uri"]
        except Exception:  # noqa: BLE001
            raise APIError("OIDC discovery failed for the configured issuer") from None

    def verify(self, token: str) -> AuthInfo:
        header = _header(token)
        alg = header.get("alg")
        kid = header.get("kid") if isinstance(header.get("kid"), str) else None
        # Reject disallowed algorithms (none, HMAC, unlisted) before any I/O.
        if not isinstance(alg, str) or alg not in self.algorithms:
            raise AuthenticationError(_REJECTED)

        keys = self._get_store().keys_for(kid)
        candidates = [k for k in keys if kid is None or k.get("kid") == kid]
        claims = None
        for jwk in candidates:
            claims = self._try_key(token, alg, jwk)
            if claims is not None:
                break
        if claims is None:
            raise AuthenticationError(_REJECTED)
        self._check_claims(claims)
        return self._to_auth_info(token, claims)

    @staticmethod
    def _try_key(token: str, alg: str, jwk: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        try:
            key = pyjwt.PyJWK(jwk).key
            return pyjwt.decode(
                token,
                key,
                algorithms=[alg],
                options={
                    "verify_signature": True,
                    "verify_exp": False,
                    "verify_nbf": False,
                    "verify_iat": False,
                    "verify_aud": False,
                    "verify_iss": False,
                },
            )
        except Exception:  # noqa: BLE001
            return None

    def _check_claims(self, claims: Dict[str, Any]) -> None:
        now = self._now().timestamp()
        if claims.get("iss") != self.issuer:
            raise AuthenticationError(_REJECTED)
        if self.audience:
            aud = claims.get("aud")
            auds = aud if isinstance(aud, list) else [aud]
            if self.audience not in auds:
                raise AuthenticationError(_REJECTED)
        exp = claims.get("exp")
        if isinstance(exp, bool) or not isinstance(exp, (int, float)):
            raise AuthenticationError(_REJECTED)
        if exp <= now - self.skew:
            raise AuthenticationError(_REJECTED)
        nbf = claims.get("nbf")
        if nbf is not None:
            if isinstance(nbf, bool) or not isinstance(nbf, (int, float)):
                raise AuthenticationError(_REJECTED)
            if nbf > now + self.skew:
                raise AuthenticationError(_REJECTED)
        if not _str(claims.get("sub")):
            raise AuthenticationError(_REJECTED)

    @staticmethod
    def _to_auth_info(token: str, claims: Dict[str, Any]) -> AuthInfo:
        sub = claims["sub"]
        return AuthInfo(
            token=token,
            subject=sub,
            username=_str(claims.get("preferred_username"))
            or _str(claims.get("username"))
            or sub,
            email=_str(claims.get("email")),
            scopes=scopes_from_claims(claims),
            expires_at=datetime.fromtimestamp(claims["exp"], tz=timezone.utc),
            user=None,
            claims=claims,
        )
