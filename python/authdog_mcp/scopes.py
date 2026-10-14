"""Scope enforcement helper."""

from typing import Iterable, Union

from .exceptions import InsufficientScopeError
from .types import AuthInfo


def require_scopes(auth: Union[AuthInfo, Iterable[str]], required: Iterable[str]) -> None:
    """Raise :class:`InsufficientScopeError` unless every required scope is granted.

    Exact, case-sensitive match. Missing scopes are reported in required order,
    deduplicated.
    """
    granted = set(auth.scopes if isinstance(auth, AuthInfo) else auth)
    wanted = list(dict.fromkeys(required))
    missing = [s for s in wanted if s not in granted]
    if missing:
        raise InsufficientScopeError(missing, wanted)
