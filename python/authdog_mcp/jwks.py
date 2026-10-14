"""JWKS cache: stampede-collapsed fetches, stale-if-error, kid-miss cooldown."""

import threading
from typing import Any, Callable, Dict, List, Optional

import requests

from .exceptions import APIError
from .retry import with_retry

MAX_STALE_MS = 24 * 60 * 60 * 1000

_JWKS_ERROR = (
    "Token verification failed: could not reach the JWKS endpoint "
    "or it returned an invalid response"
)


class JwksStore:
    """Holds the issuer's signing keys.

    Concurrent callers share one in-flight fetch. Keys are refreshed after
    ``cache_seconds``; a failed refresh keeps the cached keys (at most 24 h).
    An unknown ``kid`` triggers at most one refresh per ``cooldown_seconds``.
    With no cached keys a failed fetch is an :class:`APIError`.
    """

    def __init__(
        self,
        jwks_uri: str,
        timeout: float,
        cache_seconds: float,
        cooldown_seconds: float,
        max_retries: int,
        retry_base_delay_ms: float,
        now_ms: Callable[[], float],
    ):
        self._uri = jwks_uri
        self._timeout = timeout
        self._cache_ms = cache_seconds * 1000
        self._cooldown_ms = cooldown_seconds * 1000
        self._max_retries = max_retries
        self._base_delay = retry_base_delay_ms
        self._now = now_ms
        self._lock = threading.Lock()
        self._keys: Optional[List[Dict[str, Any]]] = None
        self._fetched_at = 0.0
        self._last_attempt = float("-inf")
        self._inflight: Optional["_Flight"] = None

    def keys_for(self, kid: Optional[str]) -> List[Dict[str, Any]]:
        now = self._now()
        with self._lock:
            keys = self._keys
            fetched_at = self._fetched_at
            cooldown_ok = now - self._last_attempt >= self._cooldown_ms
        if keys is None:
            self._refresh()
            return self._keys or []
        stale = now - fetched_at >= self._cache_ms
        unknown = kid is not None and not any(k.get("kid") == kid for k in keys)
        if (stale or unknown) and (cooldown_ok or self._inflight is not None):
            try:
                self._refresh()
            except APIError:
                if now - fetched_at > MAX_STALE_MS:
                    raise
        return self._keys or []

    def _refresh(self) -> None:
        with self._lock:
            flight = self._inflight
            leader = flight is None
            if leader:
                flight = _Flight()
                self._inflight = flight
                self._last_attempt = self._now()
        if leader:
            try:
                self._fetch()
            except BaseException as exc:  # noqa: BLE001
                flight.error = exc
            finally:
                with self._lock:
                    self._inflight = None
                flight.event.set()
        else:
            flight.event.wait()
        if flight.error is not None:
            raise flight.error

    def _fetch(self) -> None:
        try:
            response = with_retry(
                lambda: requests.get(self._uri, timeout=self._timeout),
                self._max_retries,
                self._base_delay,
            )
            if not response.ok:
                raise ValueError("status")
            data = response.json()
            if not isinstance(data, dict) or not isinstance(data.get("keys"), list):
                raise ValueError("invalid JWKS")
            keys = [k for k in data["keys"] if isinstance(k, dict)]
        except Exception:  # noqa: BLE001
            raise APIError(_JWKS_ERROR) from None
        with self._lock:
            self._keys = keys
            self._fetched_at = self._now()


class _Flight:
    def __init__(self):
        self.event = threading.Event()
        self.error: Optional[BaseException] = None
