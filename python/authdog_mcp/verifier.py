"""Bearer-token verifier for Authdog-protected MCP servers."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

import requests

from .exceptions import APIError, AuthenticationError
from .types import AuthInfo

USER_AGENT = "authdog-mcp-python-sdk/0.1.0"


class AuthdogVerifier:
    """Verifies MCP bearer tokens against an Authdog userinfo endpoint."""

    def __init__(self, base_url: str, timeout: float = 10.0):
        """
        Initialize the verifier.

        Args:
            base_url: The base URL of the Authdog API
            timeout: Request timeout in seconds (default: 10.0)
        """
        self.base_url = base_url.rstrip('/')
        self.timeout = timeout

    def verify_token(self, access_token: str) -> AuthInfo:
        """
        Verify a bearer access token and return the resolved identity.

        Performs ``GET {base_url}/v1/userinfo`` with an
        ``Authorization: Bearer <access_token>`` header.

        Args:
            access_token: The bearer access token to verify

        Returns:
            AuthInfo describing the verified identity

        Raises:
            AuthenticationError: If the token is invalid or expired (HTTP 401)
            APIError: If the request fails for any other reason
        """
        headers = {
            "Authorization": f"Bearer {access_token}",
            "User-Agent": USER_AGENT,
        }

        try:
            response = requests.get(
                f"{self.base_url}/v1/userinfo",
                headers=headers,
                timeout=self.timeout,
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

    @staticmethod
    def _to_auth_info(access_token: str, data: Dict[str, Any]) -> AuthInfo:
        """Map a raw userinfo payload to an :class:`AuthInfo`."""
        user: Dict[str, Any] = data.get("user", {}) or {}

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
        if remaining is not None:
            expires_at = datetime.now(timezone.utc) + timedelta(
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
