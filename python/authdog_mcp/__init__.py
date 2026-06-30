"""Authdog MCP Python SDK - Bearer-token verifier for MCP servers."""

from .exceptions import AuthdogError, AuthenticationError, APIError
from .types import AuthInfo
from .verifier import AuthdogVerifier

__version__ = "0.1.0"
__all__ = [
    "AuthdogVerifier",
    "AuthInfo",
    "AuthdogError",
    "AuthenticationError",
    "APIError",
]
