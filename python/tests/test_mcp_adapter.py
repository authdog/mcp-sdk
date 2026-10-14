"""Tests for the official-MCP-SDK adapter, driven through the real ``mcp`` package."""

import asyncio
import json
import time
from datetime import datetime, timezone

import pytest

pytest.importorskip("mcp")

from starlette.testclient import TestClient  # noqa: E402
from mcp.server.mcpserver import MCPServer  # noqa: E402
from mcp.server.auth.settings import AuthSettings  # noqa: E402

from mcp.server.transport_security import TransportSecuritySettings  # noqa: E402
from authdog_mcp import AuthInfo, APIError, AuthenticationError  # noqa: E402
from authdog_mcp.exceptions import InsufficientScopeError  # noqa: E402
from authdog_mcp.mcp import AuthdogTokenVerifier  # noqa: E402

SECURITY = TransportSecuritySettings(allowed_hosts=["localhost"], allowed_origins=[])
RESOURCE = "http://localhost/mcp"
SECRET = "tok-SECRET-do-not-leak"
HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


class StubVerifier:
    """Stands in for AuthdogVerifier with a scripted outcome."""

    def __init__(self, outcome):
        self.outcome = outcome
        self.calls = []

    def verify_token(self, token):
        self.calls.append(token)
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


def info(**kw):
    base = dict(
        token=SECRET, subject="user-1", username="ada", email="ada@example.com",
        scopes=["read"], expires_at=datetime.fromtimestamp(time.time() + 3600, timezone.utc),
        claims={"azp": "client-9"},
    )
    base.update(kw)
    return AuthInfo(**base)


def make_client(outcome, *, required_scopes=None, resource=RESOURCE, validate=False):
    stub = StubVerifier(outcome)
    server = MCPServer(
        "t",
        token_verifier=AuthdogTokenVerifier(stub, resource=resource),
        auth=AuthSettings(
            issuer_url="http://localhost",
            resource_server_url=RESOURCE,
            required_scopes=required_scopes,
            validate_token_resource=validate,
        ),
    )

    @server.tool()
    def ping() -> str:
        return "pong"

    # Don't re-raise server exceptions: we want the HTTP answer a client sees.
    return TestClient(server.streamable_http_app(transport_security=SECURITY), base_url="http://localhost", raise_server_exceptions=False), stub


def init_body():
    return {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "c", "version": "1"}},
    }


def post(client, token=SECRET, headers=None):
    h = dict(HEADERS)
    if token is not None:
        h["Authorization"] = "Bearer " + token
    h.update(headers or {})
    return client.post("/mcp", json=init_body(), headers=h)


def assert_no_secret(resp):
    assert SECRET not in resp.text
    assert SECRET not in json.dumps(dict(resp.headers))


def test_authenticated_request_proceeds():
    with make_client(info())[0] as client:
        resp = post(client)
        assert resp.status_code == 200
        assert "serverInfo" in resp.text


def test_rejected_token_is_401_invalid_token():
    client, stub = make_client(AuthenticationError("bad"))
    with client:
        resp = post(client)
    assert resp.status_code == 401
    challenge = resp.headers["www-authenticate"]
    assert challenge.startswith("Bearer ") and 'error="invalid_token"' in challenge
    assert 'resource_metadata="' in challenge
    assert_no_secret(resp)


def test_missing_and_malformed_header_are_401_without_calling_verifier():
    client, stub = make_client(info())
    with client:
        assert post(client, token=None).status_code == 401
        resp = post(client, token=None, headers={"Authorization": "Basic abc"})
        assert resp.status_code == 401
        assert 'error="invalid_token"' in resp.headers["www-authenticate"]
    assert stub.calls == []


def test_insufficient_scope_is_403_from_required_scopes():
    client, _ = make_client(info(scopes=["read"]), required_scopes=["write"])
    with client:
        resp = post(client)
    assert resp.status_code == 403
    assert 'error="insufficient_scope"' in resp.headers["www-authenticate"]
    assert_no_secret(resp)


def test_sufficient_scope_passes():
    client, _ = make_client(info(scopes=["read", "write"]), required_scopes=["write"])
    with client:
        assert post(client).status_code == 200


def test_api_error_is_server_error_never_401():
    client, _ = make_client(APIError("upstream down: Bearer " + SECRET))
    with client:
        resp = post(client)
    assert resp.status_code == 500
    assert_no_secret(resp)


def test_wrapped_insufficient_scope_fails_closed():
    client, _ = make_client(InsufficientScopeError(["write"], ["write"]))
    with client:
        assert post(client).status_code == 401


def test_expired_token_is_401():
    past = datetime.fromtimestamp(time.time() - 60, timezone.utc)
    client, _ = make_client(info(expires_at=past))
    with client:
        assert post(client).status_code == 401


def test_resource_validation_follows_reported_resource():
    ok, _ = make_client(info(), resource=RESOURCE, validate=True)
    with ok:
        assert post(ok).status_code == 200
    bad, _ = make_client(info(), resource="http://other.example/mcp", validate=True)
    with bad:
        assert post(bad).status_code == 401


def test_real_tool_call_authenticated_and_not():
    client, _ = make_client(info())
    with client:
        init = post(client)
        sid = init.headers.get("mcp-session-id")
        h = {"mcp-protocol-version": "2025-06-18"}
        if sid:
            h["mcp-session-id"] = sid
        h.update(Authorization="Bearer " + SECRET, **HEADERS)
        client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=h)
        call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "ping", "arguments": {}}}
        ok = client.post("/mcp", json=call, headers=h)
        assert ok.status_code == 200 and "pong" in ok.text
        h.pop("Authorization")
        denied = client.post("/mcp", json=call, headers=h)
        assert denied.status_code == 401 and "pong" not in denied.text


def test_access_token_fields():
    asyncio.run(_access_token_fields())


async def _access_token_fields():
    adapter = AuthdogTokenVerifier(StubVerifier(info(claims={"client_id": "cid", "azp": "z"})), resource=RESOURCE)
    tok = await adapter.verify_token("x")
    assert tok.client_id == "cid"
    assert tok.scopes == ["read"]
    assert tok.resource == RESOURCE
    assert isinstance(tok.expires_at, int)
    assert tok.subject == "user-1"
    assert tok.claims["email"] == "ada@example.com"
    fallback = await AuthdogTokenVerifier(StubVerifier(info(claims=None))).verify_token("x")
    assert fallback.client_id == "user-1" and fallback.resource is None
    azp = await AuthdogTokenVerifier(StubVerifier(info())).verify_token("x")
    assert azp.client_id == "client-9"


def test_api_error_message_has_no_token():
    asyncio.run(_api_error_message_has_no_token())


async def _api_error_message_has_no_token():
    adapter = AuthdogTokenVerifier(StubVerifier(APIError("boom " + SECRET)))
    with pytest.raises(APIError) as exc:
        await adapter.verify_token(SECRET)
    assert SECRET not in str(exc.value) and exc.value.__cause__ is None


def _real_client():
    from authdog_mcp import AuthdogVerifier

    server = MCPServer(
        "t",
        token_verifier=AuthdogTokenVerifier(AuthdogVerifier("https://api.authdog.com"), resource=RESOURCE),
        auth=AuthSettings(issuer_url="http://localhost", resource_server_url=RESOURCE, validate_token_resource=False),
    )
    return TestClient(
        server.streamable_http_app(transport_security=SECURITY),
        base_url="http://localhost", raise_server_exceptions=False,
    )


def test_with_real_authdog_verifier_over_http():
    import responses

    url = "https://api.authdog.com/v1/userinfo"
    user = {"user": {"id": "u1", "userName": "ada", "emails": [{"value": "a@example.com"}]},
            "session": {"remainingSeconds": 3600}}
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        with _real_client() as client:
            rsps.add(responses.GET, url, json=user, status=200)
            assert post(client).status_code == 200
            rsps.replace(responses.GET, url, json={}, status=401)
            assert post(client).status_code == 401
            rsps.replace(responses.GET, url, json={}, status=500)
            assert post(client).status_code == 500
