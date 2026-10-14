"""Runs the pure-function vectors in ../conformance/pure."""

import json
from pathlib import Path

import pytest

from authdog_mcp import (
    InsufficientScopeError,
    build_challenge,
    build_protected_resource_metadata,
    require_scopes,
)

DIR = Path(__file__).resolve().parents[2] / "conformance" / "pure"
VECTORS = [
    v for p in sorted(DIR.glob("*.json")) for v in json.loads(p.read_text())["vectors"]
]


def _run(v):
    i = v["input"]
    if v["op"] == "requireScopes":
        return require_scopes(i["granted"], i["required"])
    if v["op"] == "challenge":
        return build_challenge(i["kind"], i.get("scopes"), i.get("resourceMetadataUrl"))
    if v["op"] == "resourceMetadata":
        return build_protected_resource_metadata(
            i["resource"],
            i.get("authorizationServers"),
            i.get("scopesSupported"),
            i.get("resourceName"),
        )
    raise AssertionError("unknown op " + v["op"])


def test_loads_vectors():
    assert VECTORS


@pytest.mark.parametrize("v", VECTORS, ids=[v["id"] for v in VECTORS])
def test_vector(v):
    want = v["expect"]
    if want.get("error") == "invalid_argument":
        with pytest.raises(ValueError):
            _run(v)
    elif want.get("error") == "insufficient_scope":
        with pytest.raises(InsufficientScopeError) as exc:
            _run(v)
        assert exc.value.missing_scopes == want["missing"]
    elif v["op"] == "requireScopes":
        assert _run(v) is None
    elif v["op"] == "challenge":
        got = _run(v)
        assert (got.status, got.header) == (want["status"], want["header"])
    else:
        doc = _run(v)
        assert doc == want["document"]
        assert list(doc.keys()) == list(want["document"].keys())  # order is contract
