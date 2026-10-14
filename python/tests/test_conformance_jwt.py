"""Runs the jwt tier in ../conformance/jwt against a real local HTTP server."""

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from authdog_mcp import APIError, AuthdogVerifier, AuthenticationError, IntrospectionConfig

DIR = Path(__file__).resolve().parents[2] / "conformance" / "jwt"
VECTORS = [
    v for p in sorted(DIR.glob("*.json")) for v in json.loads(p.read_text())["vectors"]
]


class _State:
    current = None
    hits = {}
    lock = threading.Lock()


class _Handler(BaseHTTPRequestHandler):
    def _handle(self):
        path = self.path.split("?")[0]
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode() if length else ""
        with _State.lock:
            index = _State.hits.get(path, 0)
            _State.hits[path] = index + 1
        route = _State.current["upstream"]["routes"].get(path)

        def send(r):
            if r.get("delayMs"):
                time.sleep(r["delayMs"] / 1000)
            raw = r["rawBody"] if "rawBody" in r else json.dumps(r.get("body", {}))
            payload = raw.encode()
            try:
                self.send_response(r.get("status", 200))
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            except OSError:
                pass

        if route is None:
            return send({"status": 404})
        if route.get("requireMethod") and self.command != route["requireMethod"]:
            return send({"status": 405})
        if route.get("requireAuthorization") and self.headers.get("Authorization") != route["requireAuthorization"]:
            return send({"status": 401})
        if "requireBody" in route and body != route["requireBody"]:
            return send({"status": 400})
        if "sequence" in route:
            seq = route["sequence"]
            return send(seq[min(index, len(seq) - 1)])
        return send(route)

    do_GET = _handle  # noqa: N815
    do_POST = _handle  # noqa: N815

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()


def _check(want, result, error, token):
    if want["outcome"] == "ok":
        assert error is None, repr(error)
        a = want.get("authInfo", {})
        if "subject" in a:
            assert result.subject == a["subject"]
        if "username" in a:
            assert result.username == a["username"]
        if "email" in a:
            assert result.email == a["email"]
        if "scopes" in a:
            assert result.scopes == a["scopes"]
        if "hasExpiresAt" in a:
            assert (result.expires_at is not None) == a["hasExpiresAt"]
        if "expiresAtEpoch" in a:
            assert int(result.expires_at.timestamp()) == a["expiresAtEpoch"]
    elif want["outcome"] == "authentication_error":
        assert isinstance(error, AuthenticationError), repr(error)
    else:
        assert isinstance(error, APIError), repr(error)
    if error is not None and token.strip():
        assert token not in str(error)


def test_loads_vectors():
    assert VECTORS


@pytest.mark.parametrize("vector", VECTORS, ids=[v["id"] for v in VECTORS])
def test_vector(server, vector):
    _State.current = vector
    _State.hits = {}
    c = vector["config"]
    clock = {"t": c.get("nowEpoch", time.time())}

    def sub(value):
        return value.replace("{{base}}", server) if isinstance(value, str) else value

    kwargs = {}
    for src, dst in (
        ("mode", "mode"),
        ("issuer", "issuer"),
        ("audience", "audience"),
        ("clockSkewSeconds", "clock_skew_seconds"),
        ("maxRetries", "max_retries"),
        ("retryBaseDelayMs", "retry_base_delay_ms"),
        ("jwksCacheSeconds", "jwks_cache_seconds"),
        ("jwksCooldownSeconds", "jwks_cooldown_seconds"),
        ("userinfoCacheSeconds", "userinfo_cache_seconds"),
    ):
        if src in c:
            kwargs[dst] = c[src]
    if "jwksUri" in c:
        kwargs["jwks_uri"] = sub(c["jwksUri"])
    if "introspection" in c:
        i = c["introspection"]
        kwargs["introspection"] = IntrospectionConfig(
            client_id=i["clientId"],
            client_secret=i["clientSecret"],
            endpoint=sub(i.get("endpoint")),
        )
    verifier = AuthdogVerifier(
        server, now=lambda: datetime.fromtimestamp(clock["t"], tz=timezone.utc), **kwargs
    )

    def run(token, want):
        result = error = None
        try:
            result = verifier.verify_token(token)
        except Exception as exc:  # noqa: BLE001
            error = exc
        _check(want, result, error, token)

    if "steps" in vector:
        for step in vector["steps"]:
            clock["t"] += step.get("advanceSeconds", 0)
            run(step.get("token", vector.get("token")), step["expect"])
    elif vector.get("concurrent"):
        n = vector["concurrent"]
        with ThreadPoolExecutor(max_workers=n) as pool:
            for f in [pool.submit(run, vector["token"], vector["expect"]) for _ in range(n)]:
                f.result()
    else:
        run(vector["token"], vector["expect"])

    want_hits = (vector.get("expectAfter") or {}).get("requestsTo") or (
        vector.get("expect") or {}
    ).get("requestsTo") or {}
    for path, count in want_hits.items():
        assert _State.hits.get(path, 0) == count, "requests to " + path
