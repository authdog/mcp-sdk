"""Bearer-token verifier for Authdog-protected MCP servers."""

import dataclasses
import hashlib
import threading
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests

from .exceptions import APIError, AuthenticationError
from .introspection import introspect_token
from .jwt_verifier import JwtVerifier, looks_like_jwt
from .retry import with_retry
from .types import AuthInfo, IntrospectionConfig

USERINFO_CACHE_MAX_ENTRIES = 1000

USER_AGENT = "authdog-mcp-python-sdk/0.1.0"


class AuthdogVerifier:
    """Verifies MCP bearer tokens against an Authdog userinfo endpoint."""

    def __init__(
        self,
        base_url: str,
        timeout: float = 10.0,
        *,
        mode: str = "auto",
        issuer: Optional[str] = None,
        audience: Optional[str] = None,
        jwks_uri: Optional[str] = None,
        algorithms: Optional[List[str]] = None,
        clock_skew_seconds: float = 60,
        now: Optional[Callable[[], datetime]] = None,
        max_retries: int = 0,
        retry_base_delay_ms: float = 100,
        jwks_cache_seconds: float = 300,
        jwks_cooldown_seconds: float = 30,
        userinfo_cache_seconds: float = 0,
        introspection: Optional[IntrospectionConfig] = None,
    ):
        """
        Initialize the verifier.

        Args:
            base_url: The base URL of the Authdog API
            timeout: Request timeout in seconds (default: 10.0)
            mode: ``"auto"`` (default), ``"jwt"`` or ``"userinfo"``
            issuer: Expected ``iss``; enables local JWT verification
            audience: Expected ``aud``; not checked when unset
            jwks_uri: JWKS URL; discovered from the issuer when unset
            algorithms: Allowed algorithms (default RS256, ES256, EdDSA);
                ``none`` and HMAC are never accepted
            clock_skew_seconds: Tolerance for ``exp`` and ``nbf`` (default 60)
            now: Injectable clock returning an aware ``datetime``
            max_retries: Retries for timeouts, 502, 503, 504 (default 0)
            retry_base_delay_ms: Backoff base, doubled per attempt with jitter
            jwks_cache_seconds: JWKS refresh age (default 300)
            jwks_cooldown_seconds: Minimum gap between JWKS refreshes (default 30)
            userinfo_cache_seconds: Success cache TTL, 0 disables (default)
            introspection: Opt-in RFC 7662 settings for opaque tokens

        Raises:
            ValueError: invalid configuration
        """
        if not base_url or not base_url.strip():
            raise ValueError("base_url is required")
        if mode not in ("auto", "jwt", "userinfo"):
            raise ValueError("mode must be 'auto', 'jwt' or 'userinfo'")
        if mode == "jwt" and not issuer:
            raise ValueError("issuer is required when mode is 'jwt'")
        self.base_url = base_url.rstrip('/')
        self.timeout = timeout or 10.0
        self.mode = mode
        self.issuer = issuer
        self.audience = audience
        self.max_retries = max_retries
        self.retry_base_delay_ms = retry_base_delay_ms
        self.userinfo_cache_seconds = userinfo_cache_seconds
        self.introspection = introspection
        self._now = now or (lambda: datetime.now(timezone.utc))
        self._cache: "OrderedDict[str, Tuple[AuthInfo, float]]" = OrderedDict()
        self._cache_lock = threading.Lock()
        self._jwt: Optional[JwtVerifier] = None
        if issuer and mode != "userinfo":
            self._jwt = JwtVerifier(
                issuer=issuer,
                audience=audience,
                jwks_uri=jwks_uri,
                algorithms=algorithms,
                clock_skew_seconds=clock_skew_seconds,
                timeout=self.timeout,
                jwks_cache_seconds=jwks_cache_seconds,
                jwks_cooldown_seconds=jwks_cooldown_seconds,
                max_retries=max_retries,
                retry_base_delay_ms=retry_base_delay_ms,
                now=self._now,
            )

    def verify_token(self, access_token: str) -> AuthInfo:
        """
        Verify a bearer access token and return the resolved identity.

        Order: local JWT verification (``issuer`` set, mode not ``userinfo``,
        and mode ``jwt`` or a JWT-shaped token; a failure is final), then
        introspection (opaque tokens, when configured), then
        ``GET {base_url}/v1/userinfo`` with an optional success cache.

        Args:
            access_token: The bearer access token to verify

        Returns:
            AuthInfo describing the verified identity

        Raises:
            AuthenticationError: If the token is rejected
            APIError: If verification could not be completed
        """
        if not access_token or not access_token.strip():
            raise AuthenticationError("Access token must not be empty")

        if self._jwt is not None and (self.mode == "jwt" or looks_like_jwt(access_token)):
            # Never retried against userinfo.
            return self._jwt.verify(access_token)

        if self.introspection is not None and self.mode != "userinfo":
            return introspect_token(
                self.introspection, self.issuer, self.audience, self.timeout, access_token
            )

        return self._verify_via_userinfo_cached(access_token)

    def _now_ms(self) -> float:
        return self._now().timestamp() * 1000

    def _verify_via_userinfo_cached(self, access_token: str) -> AuthInfo:
        ttl_ms = (self.userinfo_cache_seconds or 0) * 1000
        if ttl_ms <= 0:
            return self._verify_via_userinfo(access_token)

        key = hashlib.sha256(access_token.encode()).hexdigest()
        with self._cache_lock:
            hit = self._cache.get(key)
            if hit is not None:
                if self._now_ms() < hit[1]:
                    return dataclasses.replace(hit[0])
                del self._cache[key]

        info = self._verify_via_userinfo(access_token)
        now = self._now_ms()
        token_end = info.expires_at.timestamp() * 1000 if info.expires_at else float("inf")
        valid_until = min(now + ttl_ms, token_end)
        if valid_until > now:
            with self._cache_lock:
                if key not in self._cache and len(self._cache) >= USERINFO_CACHE_MAX_ENTRIES:
                    self._cache.popitem(last=False)
                self._cache[key] = (info, valid_until)
        return dataclasses.replace(info)

    def _verify_via_userinfo(self, access_token: str) -> AuthInfo:
        headers = {
            "Authorization": f"Bearer {access_token}",
            "User-Agent": USER_AGENT,
        }

        try:
            response = with_retry(
                lambda: requests.get(
                    f"{self.base_url}/v1/userinfo",
                    headers=headers,
                    timeout=self.timeout,
                ),
                self.max_retries,
                self.retry_base_delay_ms,
            )
        except requests.RequestException as e:
            raise APIError(f"Request failed: {str(e)}")

        if response.status_code == 401:
            raise AuthenticationError("Unauthorized - invalid or expired token")

        if not response.ok:
            raise APIError(
                f"HTTP error {response.status_code}: {response.text}"
            )

        try:
            data = response.json()
        except ValueError as e:
            raise APIError(f"Invalid JSON response: {str(e)}")

        return self._to_auth_info(access_token, data)

    def _to_auth_info(self, access_token: str, data: Dict[str, Any]) -> AuthInfo:
        """Map a raw userinfo payload to an :class:`AuthInfo`."""
        user = data.get("user") if isinstance(data, dict) else None
        if not isinstance(user, dict) or not isinstance(user.get("id"), str) or not user["id"]:
            raise APIError("Invalid response: missing user id in userinfo payload")

        emails = user.get("emails") or []
        email: Optional[str] = None
        for entry in emails:
            value = (entry or {}).get("value")
            if value:
                email = value
                break

        expires_at: Optional[datetime] = None
        session = data.get("session") or {}
        remaining = session.get("remainingSeconds")
        if isinstance(remaining, (int, float)) and remaining > 0:
            expires_at = self._now() + timedelta(
                seconds=remaining
            )

        return AuthInfo(
            token=access_token,
            subject=user.get("id"),
            username=user.get("userName"),
            email=email,
            scopes=[],
            expires_at=expires_at,
            user=user,
        )
