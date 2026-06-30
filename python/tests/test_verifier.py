"""Tests for AuthdogVerifier."""

from datetime import datetime, timezone

import pytest
import requests
import responses

from authdog_mcp.exceptions import AuthenticationError, APIError
from authdog_mcp.verifier import AuthdogVerifier, USER_AGENT

BASE_URL = "https://api.authdog.com"
USERINFO_URL = f"{BASE_URL}/v1/userinfo"

USERINFO_PAYLOAD = {
    "meta": {"code": 200, "message": "Success"},
    "session": {"remainingSeconds": 3600},
    "user": {
        "id": "user-123",
        "externalId": "external-1",
        "userName": "jdoe",
        "displayName": "Jane Doe",
        "emails": [{"value": "jane@example.com", "type": None}],
        "provider": "google-oauth20",
        "environmentId": "env-1",
    },
}


class TestAuthdogVerifier:
    """Test cases for AuthdogVerifier."""

    def test_init_defaults(self):
        """Test verifier initialization defaults."""
        verifier = AuthdogVerifier(BASE_URL)
        assert verifier.base_url == BASE_URL
        assert verifier.timeout == 10.0

    def test_init_strips_trailing_slash(self):
        """Test that trailing slash is stripped from base URL."""
        verifier = AuthdogVerifier("https://api.authdog.com/")
        assert verifier.base_url == "https://api.authdog.com"

    def test_init_custom_timeout(self):
        """Test verifier initialization with a custom timeout."""
        verifier = AuthdogVerifier(BASE_URL, timeout=5.0)
        assert verifier.timeout == 5.0

    @responses.activate
    def test_verify_token_success(self):
        """Test successful token verification and AuthInfo mapping."""
        responses.add(
            responses.GET,
            USERINFO_URL,
            json=USERINFO_PAYLOAD,
            status=200,
        )

        verifier = AuthdogVerifier(BASE_URL)
        info = verifier.verify_token("test-token")

        assert info.token == "test-token"
        assert info.subject == "user-123"
        assert info.username == "jdoe"
        assert info.email == "jane@example.com"
        assert info.scopes == []
        assert info.user == USERINFO_PAYLOAD["user"]

        assert info.expires_at is not None
        assert info.expires_at.tzinfo is not None
        # remainingSeconds maps to roughly an hour from now.
        delta = info.expires_at - datetime.now(timezone.utc)
        assert 3500 < delta.total_seconds() <= 3600

        # Correct request headers were sent.
        request = responses.calls[0].request
        assert request.headers["Authorization"] == "Bearer test-token"
        assert request.headers["User-Agent"] == USER_AGENT

    @responses.activate
    def test_verify_token_no_email(self):
        """Test mapping when the user has no emails."""
        payload = {
            "session": {"remainingSeconds": 60},
            "user": {"id": "u1", "userName": "noemail", "emails": []},
        }
        responses.add(responses.GET, USERINFO_URL, json=payload, status=200)

        info = AuthdogVerifier(BASE_URL).verify_token("t")
        assert info.email is None

    @responses.activate
    def test_verify_token_no_session(self):
        """Test that a missing session yields expires_at of None."""
        payload = {
            "user": {
                "id": "u1",
                "userName": "nosession",
                "emails": [{"value": "a@b.com"}],
            }
        }
        responses.add(responses.GET, USERINFO_URL, json=payload, status=200)

        info = AuthdogVerifier(BASE_URL).verify_token("t")
        assert info.expires_at is None

    @responses.activate
    def test_verify_token_unauthorized(self):
        """Test that a 401 raises AuthenticationError."""
        responses.add(responses.GET, USERINFO_URL, status=401)

        verifier = AuthdogVerifier(BASE_URL)
        with pytest.raises(
            AuthenticationError,
            match="Unauthorized - invalid or expired token",
        ):
            verifier.verify_token("invalid-token")

    @responses.activate
    def test_verify_token_server_error(self):
        """Test that a 500 raises APIError."""
        responses.add(
            responses.GET,
            USERINFO_URL,
            json={"error": "Failed to fetch user info"},
            status=500,
        )

        verifier = AuthdogVerifier(BASE_URL)
        with pytest.raises(APIError, match="HTTP error 500"):
            verifier.verify_token("test-token")

    @responses.activate
    def test_verify_token_request_error(self):
        """Test that a transport error raises APIError."""
        responses.add(
            responses.GET,
            USERINFO_URL,
            body=requests.exceptions.ConnectionError("Connection failed"),
        )

        verifier = AuthdogVerifier(BASE_URL)
        with pytest.raises(APIError, match="Request failed"):
            verifier.verify_token("test-token")
