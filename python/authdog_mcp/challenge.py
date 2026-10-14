"""RFC 6750 / RFC 9728 WWW-Authenticate challenges."""

from typing import List, NamedTuple, Optional

from .exceptions import APIError, AuthenticationError, InsufficientScopeError


class Challenge(NamedTuple):
    """HTTP status and ``WWW-Authenticate`` header value."""

    status: int
    header: Optional[str] = None


def _quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def build_challenge(
    kind: str,
    scopes: Optional[List[str]] = None,
    resource_metadata_url: Optional[str] = None,
) -> Challenge:
    """Build the challenge for ``missing_token``, ``invalid_token`` or ``insufficient_scope``.

    Raises :class:`ValueError` for an unknown kind.
    """
    params: List[str] = []
    if kind == "missing_token":
        status = 401
    elif kind == "invalid_token":
        status = 401
        params.append("error=" + _quote("invalid_token"))
    elif kind == "insufficient_scope":
        status = 403
        params.append("error=" + _quote("insufficient_scope"))
        if scopes:
            params.append("scope=" + _quote(" ".join(scopes)))
    else:
        raise ValueError("Unknown challenge kind: %r" % (kind,))
    if resource_metadata_url:
        params.append("resource_metadata=" + _quote(resource_metadata_url))
    return Challenge(status, "Bearer " + ", ".join(params) if params else "Bearer")


def challenge_for_error(
    error: BaseException, resource_metadata_url: Optional[str] = None
) -> Optional[Challenge]:
    """Map a verification error to an HTTP response; None for foreign errors.

    Authentication error: 401 invalid_token. Insufficient scope: 403 with the
    required scopes. API error: 503 with no Bearer challenge.
    """
    if isinstance(error, InsufficientScopeError):
        return build_challenge("insufficient_scope", error.required_scopes, resource_metadata_url)
    if isinstance(error, AuthenticationError):
        return build_challenge("invalid_token", None, resource_metadata_url)
    if isinstance(error, APIError):
        return Challenge(503, None)
    return None
