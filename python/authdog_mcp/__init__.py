"""Authdog MCP Python SDK - Bearer-token verifier for MCP servers."""

from .challenge import Challenge, build_challenge, challenge_for_error
from .exceptions import (
    AuthdogError,
    AuthenticationError,
    APIError,
    InsufficientScopeError,
)
from .metadata import build_protected_resource_metadata
from .scopes import require_scopes
from .types import AuthInfo, IntrospectionConfig
from .verifier import AuthdogVerifier

__version__ = "0.1.0"
__all__ = [
    "AuthdogVerifier",
    "AuthInfo",
    "IntrospectionConfig",
    "AuthdogError",
    "AuthenticationError",
    "APIError",
    "InsufficientScopeError",
    "Challenge",
    "require_scopes",
    "build_challenge",
    "challenge_for_error",
    "build_protected_resource_metadata",
]
