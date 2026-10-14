"""Adapter for the official MCP Python SDK (``pip install authdog-mcp[mcp]``).

Implements the SDK's ``mcp.server.auth.provider.TokenVerifier`` protocol over an
:class:`~authdog_mcp.AuthdogVerifier`. This module is never imported by
``authdog_mcp`` itself, so the core package does not depend on ``mcp``.

How the official SDK turns the result into HTTP (verified against mcp 2.3.0):

* ``AccessToken`` returned: the request proceeds with the identity attached.
  The SDK also rejects an expired token (401) and, when
  ``AuthSettings.validate_token_resource`` is on, a token whose ``resource`` is
  not ``resource_server_url`` (401).
* ``None`` returned: 401 ``WWW-Authenticate: Bearer error="invalid_token"``
  (plus ``resource_metadata`` when ``AuthSettings.resource_server_url`` is set).
* Missing or non-Bearer ``Authorization`` header: 401, same challenge. The
  verifier is not called.
* Exception raised: not handled by the SDK; it surfaces as HTTP 500.
* 403 ``insufficient_scope`` is produced by the SDK itself from
  ``AuthSettings.required_scopes`` and the scopes this adapter reports.

The verifier outcomes therefore map as: token rejected -> ``None`` (401);
verification could not be completed (``APIError``) -> raised (500, never 401,
never authenticated; the SDK has no 503); ``InsufficientScopeError`` from the
wrapped verifier -> ``None`` (fail closed; use ``AuthSettings.required_scopes``
for the 403). Error text never contains the bearer token.
"""

import asyncio
from typing import Any, Optional

from mcp.server.auth.provider import AccessToken

from .exceptions import APIError, AuthenticationError, InsufficientScopeError
from .verifier import AuthdogVerifier

__all__ = ["AuthdogTokenVerifier"]


class AuthdogTokenVerifier:
    """``mcp.server.auth.provider.TokenVerifier`` backed by an ``AuthdogVerifier``.

    Args:
        verifier: The configured :class:`AuthdogVerifier`.
        resource: RFC 8707 resource identifier of this MCP server, reported as
            ``AccessToken.resource`` so ``AuthSettings.validate_token_resource``
            can confirm the token was issued for this server. Authdog has
            already checked ``aud`` if you configured ``audience``.
    """

    def __init__(self, verifier: AuthdogVerifier, *, resource: Optional[str] = None):
        self._verifier = verifier
        self._resource = resource

    async def verify_token(self, token: str) -> Optional[AccessToken]:
        loop = asyncio.get_running_loop()
        try:
            # The verifier is blocking (requests); keep it off the event loop.
            info = await loop.run_in_executor(None, self._verifier.verify_token, token)
        except (AuthenticationError, InsufficientScopeError):
            return None
        except APIError:
            # Fresh exception, no chaining: nothing from the upstream error
            # (URL, headers) can carry the token into logs or responses.
            raise APIError("Token verification is temporarily unavailable") from None

        claims = info.claims or {}
        client_id = claims.get("client_id") or claims.get("azp") or info.subject

        fields = {
            "token": info.token,
            "client_id": client_id,
            "scopes": list(info.scopes),
            "expires_at": int(info.expires_at.timestamp()) if info.expires_at else None,
            "resource": self._resource,
            # Present in mcp >= 2; dropped on older SDKs by the check below.
            "subject": info.subject,
            "claims": {**claims, "username": info.username, "email": info.email},
        }
        known = getattr(AccessToken, "model_fields", None)
        if known is not None:
            fields = {k: v for k, v in fields.items() if k in known}
        return AccessToken(**fields)
