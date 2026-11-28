"""HTTP helper with connect/read timeouts and exponential backoff."""

from __future__ import annotations

import random
import time
from typing import Any

import requests

DEFAULT_TIMEOUT = (3, 8)  # (connect, read) seconds — matches prior intel_tools behaviour
DEFAULT_MAX_RETRIES = 3
DEFAULT_BACKOFF_BASE = 0.4
RETRYABLE_STATUS = {429, 500, 502, 503, 504}


class HttpTimeoutError(requests.Timeout):
    """Raised when retries are exhausted on timeout."""


def request_with_retry(
    method: str,
    url: str,
    *,
    timeout: tuple[float, float] = DEFAULT_TIMEOUT,
    max_retries: int = DEFAULT_MAX_RETRIES,
    backoff_base: float = DEFAULT_BACKOFF_BASE,
    session: requests.Session | None = None,
    retry_on_status: set[int] | None = None,
    **kwargs: Any,
) -> requests.Response:
    """
    Perform an HTTP request with exponential backoff on timeouts, connection
    errors, and selected HTTP statuses (default 429/5xx).
    """
    retry_statuses = RETRYABLE_STATUS if retry_on_status is None else retry_on_status
    client = session or requests
    last_exc: Exception | None = None
    last_resp: requests.Response | None = None

    for attempt in range(max_retries):
        try:
            resp = client.request(method, url, timeout=timeout, **kwargs)
        except requests.Timeout as exc:
            last_exc = exc
            if attempt >= max_retries - 1:
                raise HttpTimeoutError(str(exc)) from exc
            _sleep_backoff(attempt, backoff_base)
            continue
        except requests.RequestException as exc:
            last_exc = exc
            if attempt >= max_retries - 1:
                raise
            _sleep_backoff(attempt, backoff_base)
            continue

        if resp.status_code in retry_statuses and attempt < max_retries - 1:
            last_resp = resp
            _sleep_backoff(attempt, backoff_base)
            continue
        return resp

    if last_resp is not None:
        return last_resp
    assert last_exc is not None
    raise last_exc


def _sleep_backoff(attempt: int, backoff_base: float) -> None:
    delay = backoff_base * (2**attempt) + random.uniform(0, 0.05)
    time.sleep(delay)
