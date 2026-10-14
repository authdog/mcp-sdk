"""RFC 7662 token introspection for opaque tokens."""

import base64
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from urllib.parse import quote

import requests

from .exceptions import APIError, AuthenticationError
from .jwt_verifier import scopes_from_claims
from .types import AuthInfo, IntrospectionConfig

_REJECTED = "Invalid or expired token"


def _str(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value else None


def introspect_token(
    settings: IntrospectionConfig,
    issuer: Optional[str],
    audience: Optional[str],
    timeout: float,
    token: str,
) -> AuthInfo:
    """Introspect ``token``. Not retried.

    ``active`` not true, wrong issuer/audience or no subject is an
    :class:`AuthenticationError`; anything else that goes wrong is an
    :class:`APIError`.
    """
    endpoint = settings.endpoint or (
        issuer.rstrip("/") + "/introspect" if issuer else None
    )
    if not endpoint:
        raise APIError("Introspection needs an endpoint or an issuer")

    basic = base64.b64encode(
        ("%s:%s" % (settings.client_id, settings.client_secret)).encode()
    ).decode()
    try:
        response = requests.post(
            endpoint,
            data="token=%s&token_type_hint=access_token" % quote(token, safe=""),
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
                "Authorization": "Basic " + basic,
            },
            timeout=timeout,
        )
        if not response.ok:
            raise ValueError("status")
        data: Dict[str, Any] = response.json()
        if not isinstance(data, dict):
            raise ValueError("invalid body")
    except Exception:  # noqa: BLE001
        raise APIError(
            "Token introspection failed: the introspection endpoint "
            "did not return a usable response"
        ) from None

    if data.get("active") is not True:
        raise AuthenticationError(_REJECTED)
    if issuer and "iss" in data and data["iss"] != issuer:
        raise AuthenticationError(_REJECTED)
    if audience:
        aud = data.get("aud")
        auds = aud if isinstance(aud, list) else ([] if aud is None else [aud])
        if audience not in auds:
            raise AuthenticationError(_REJECTED)
    subject = _str(data.get("sub"))
    if not subject:
        raise AuthenticationError(_REJECTED)

    exp = data.get("exp")
    expires_at = (
        datetime.fromtimestamp(exp, tz=timezone.utc)
        if isinstance(exp, (int, float)) and not isinstance(exp, bool)
        else None
    )
    return AuthInfo(
        token=token,
        subject=subject,
        username=_str(data.get("username")) or _str(data.get("preferred_username")) or subject,
        email=_str(data.get("email")),
        scopes=scopes_from_claims(data),
        expires_at=expires_at,
        user=None,
        claims=data,
    )
