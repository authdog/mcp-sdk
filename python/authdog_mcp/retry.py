"""Bounded retry for idempotent requests."""

import random
import time
from typing import Callable, TypeVar

import requests

T = TypeVar("T")

RETRYABLE_STATUS = (502, 503, 504)


def _is_retryable(error: Exception) -> bool:
    if isinstance(error, requests.Timeout):
        return True
    if isinstance(error, _RetryableStatus):
        return error.response.status_code in RETRYABLE_STATUS
    return False


class _RetryableStatus(Exception):
    def __init__(self, response: requests.Response):
        super().__init__("HTTP %d" % response.status_code)
        self.response = response


def with_retry(
    run: Callable[[], "requests.Response"],
    max_retries: int = 0,
    retry_base_delay_ms: float = 100,
) -> "requests.Response":
    """Run ``run`` and retry timeouts, 502, 503 and 504 with jittered backoff.

    Returns the final response (whatever its status). Never retries 401 or any
    other status. Transport errors that are not timeouts are not retried.
    """
    retries = max(0, max_retries or 0)
    attempt = 0
    while True:
        try:
            response = run()
            if response.status_code in RETRYABLE_STATUS and attempt < retries:
                raise _RetryableStatus(response)
            return response
        except _RetryableStatus:
            pass
        except requests.Timeout:
            if attempt >= retries:
                raise
        delay = retry_base_delay_ms * (2 ** attempt) * (0.5 + random.random() / 2)
        time.sleep(delay / 1000.0)
        attempt += 1
