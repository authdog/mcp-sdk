"""Runs the shared vectors in ../conformance against a real local HTTP server."""

import json
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from authdog_mcp.exceptions import APIError, AuthenticationError
from authdog_mcp.verifier import AuthdogVerifier

VECTORS_DIR = Path(__file__).resolve().parents[2] / "conformance" / "vectors"
VECTORS = [
    vector
    for path in sorted(VECTORS_DIR.glob("*.json"))
    for vector in json.loads(path.read_text())["vectors"]
]


class _State:
    current = None
    seen = []


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        _State.seen.append(
            {
                "method": "GET",
                "url": self.path,
                "authorization": self.headers.get("Authorization"),
            }
        )
        up = _State.current["upstream"]
        if up.get("drop"):
            self.connection.close()
            return
        if up.get("delayMs"):
            time.sleep(up["delayMs"] / 1000)
        raw = up["rawBody"] if "rawBody" in up else json.dumps(up.get("body", {}))
        payload = raw.encode()
        try:
            self.send_response(up.get("status", 200))
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except OSError:
            pass  # client gave up (timeout vector)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def server():
    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()


@pytest.mark.parametrize("vector", VECTORS, ids=[v["id"] for v in VECTORS])
def test_vector(server, vector):
    _State.current = vector
    _State.seen = []
    config = vector.get("config", {})
    kwargs = {}
    if "timeoutMs" in config:
        kwargs["timeout"] = config["timeoutMs"] / 1000
    verifier = AuthdogVerifier(server + config.get("baseUrlSuffix", ""), **kwargs)

    result, error = None, None
    try:
        result = verifier.verify_token(vector["token"])
    except Exception as exc:  # noqa: BLE001
        error = exc

    want = vector["expect"]
    if want["outcome"] == "ok":
        assert error is None, repr(error)
        info = want.get("authInfo", {})
        assert result.token == vector["token"]
        if "subject" in info:
            assert result.subject == info["subject"]
        if "username" in info:
            assert result.username == info["username"]
        if "email" in info:
            assert result.email == info["email"]
        if "scopes" in info:
            assert result.scopes == info["scopes"]
        if "hasExpiresAt" in info:
            assert (result.expires_at is not None) == info["hasExpiresAt"]
        if "expiresInSecondsApprox" in info:
            delta = (result.expires_at - datetime.now(timezone.utc)).total_seconds()
            assert abs(delta - info["expiresInSecondsApprox"]) < 5
    elif want["outcome"] == "authentication_error":
        assert isinstance(error, AuthenticationError), repr(error)
    else:
        assert isinstance(error, APIError), repr(error)

    if "requests" in want:
        assert len(_State.seen) == want["requests"]
    req = want.get("request")
    if req and _State.seen:
        got = _State.seen[0]
        if "method" in req:
            assert got["method"] == req["method"]
        if "path" in req:
            assert got["url"] == req["path"]
        if "authorization" in req:
            assert got["authorization"] == req["authorization"]
    if error is not None and want.get("messageMustNotContainToken", True):
        if vector["token"].strip():
            assert vector["token"] not in str(error)
