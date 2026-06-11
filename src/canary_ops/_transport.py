from __future__ import annotations

import json
import random
import time
import urllib.request
import urllib.error
from typing import Any, Dict, Optional

from ._types import RetryConfig

_DEFAULT_RETRY = RetryConfig()

# ── Circuit breaker ────────────────────────────────────────────────────────────

_CIRCUIT_FAILURE_THRESHOLD = 5
_CIRCUIT_RESET_TIMEOUT_S = 30.0


class _CircuitBreaker:
    def __init__(self) -> None:
        self._failures = 0
        self._opened_at: Optional[float] = None

    @property
    def is_open(self) -> bool:
        if self._opened_at is None:
            return False
        if time.monotonic() - self._opened_at >= _CIRCUIT_RESET_TIMEOUT_S:
            # half-open: try one probe
            return False
        return True

    def record_success(self) -> None:
        self._failures = 0
        self._opened_at = None

    def record_failure(self) -> None:
        self._failures += 1
        if self._failures >= _CIRCUIT_FAILURE_THRESHOLD:
            self._opened_at = time.monotonic()


_circuit = _CircuitBreaker()


# ── HTTP helper ────────────────────────────────────────────────────────────────


class TransportError(Exception):
    def __init__(self, message: str, status: Optional[int] = None) -> None:
        super().__init__(message)
        self.status = status


def post_json(
    url: str,
    payload: Dict[str, Any],
    api_key: str,
    timeout_ms: int = 10_000,
    retry: Optional[RetryConfig] = None,
) -> Dict[str, Any]:
    if _circuit.is_open:
        raise TransportError("Circuit breaker open — Canary backend unreachable")

    retry = retry or _DEFAULT_RETRY
    body = json.dumps(payload).encode()
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
    }

    attempt = 0
    last_exc: Exception = TransportError("No attempts made")
    while attempt <= retry.retries:
        try:
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            timeout_s = timeout_ms / 1000.0
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                raw = resp.read().decode()
                _circuit.record_success()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            status = exc.code
            # Retry on 429 / 5xx; surface 4xx immediately
            retry_after: Optional[float] = None
            if exc.headers:
                ra = exc.headers.get("Retry-After")
                if ra:
                    try:
                        retry_after = float(ra)
                    except ValueError:
                        pass
            if status < 500 and status != 429:
                _circuit.record_failure()
                raise TransportError(str(exc), status=status) from exc
            last_exc = TransportError(str(exc), status=status)
            if retry_after is not None and attempt < retry.retries:
                time.sleep(min(retry_after, retry.max_backoff_ms / 1000.0))
                attempt += 1
                continue
        except (urllib.error.URLError, OSError) as exc:
            last_exc = TransportError(str(exc))

        if attempt >= retry.retries:
            break

        delay_ms = min(
            retry.backoff_ms * (2**attempt) + random.randint(0, 100),
            retry.max_backoff_ms,
        )
        time.sleep(delay_ms / 1000.0)
        attempt += 1

    _circuit.record_failure()
    raise last_exc
