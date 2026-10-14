"""Type definitions for Authdog MCP SDK."""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, TypedDict


class Email(TypedDict, total=False):
    """A single email entry on a user object."""
    value: str
    type: Optional[str]


class User(TypedDict, total=False):
    """Raw user object returned by the userinfo endpoint."""
    id: str
    externalId: str
    userName: str
    displayName: str
    emails: List[Email]
    provider: str
    environmentId: str


class Session(TypedDict, total=False):
    """Session metadata returned by the userinfo endpoint."""
    remainingSeconds: int


@dataclass
class AuthInfo:
    """Verified identity returned by :meth:`AuthdogVerifier.verify_token`."""

    token: str
    subject: str
    username: str
    email: Optional[str]
    scopes: List[str] = field(default_factory=list)
    expires_at: Optional[datetime] = None
    user: Optional[Dict[str, Any]] = None
    claims: Optional[Dict[str, Any]] = None


@dataclass
class IntrospectionConfig:
    """Opt-in RFC 7662 introspection settings.

    ``endpoint`` defaults to ``{issuer}/introspect``.
    """

    client_id: str
    client_secret: str
    endpoint: Optional[str] = None
