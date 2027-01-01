"""
Thread-safe circuit breaker for the Jev provider (Phase E1).

closed     → calls allowed; consecutive transient failures are counted.
open       → after ``failure_threshold`` consecutive failures; no calls for
             ``open_seconds``.
half_open  → after the cool-down exactly ONE trial call is admitted; success
             closes the breaker, failure re-opens it.
latched    → authentication / permission failure (401/403): stays open until
             an operator calls ``reset()`` (e.g. after rotating the key).

Request-side errors (400/413/415/422) are our own bugs, not provider
outages, and do not trip the breaker.
"""

from __future__ import annotations

import threading
import time
from typing import Callable

TRANSIENT_FAILURES: frozenset[str] = frozenset(
    {"timeout", "connection_error", "server_error", "overloaded", "rate_limited", "invalid_response"}
)
LATCHING_FAILURES: frozenset[str] = frozenset({"auth_error"})


class CircuitBreaker:
    def __init__(
        self,
        failure_threshold: int = 5,
        open_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold < 1 or open_seconds <= 0:
            raise ValueError("invalid breaker settings")
        self._threshold = failure_threshold
        self._open_seconds = open_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._state = "closed"
        self._failures = 0
        self._opened_at = 0.0
        self._trial_in_flight = False

    @property
    def state(self) -> str:
        with self._lock:
            self._maybe_half_open_locked()
            return self._state

    def _maybe_half_open_locked(self) -> None:
        if self._state == "open" and self._clock() - self._opened_at >= self._open_seconds:
            self._state = "half_open"
            self._trial_in_flight = False

    def allow(self) -> bool:
        with self._lock:
            self._maybe_half_open_locked()
            if self._state == "closed":
                return True
            if self._state == "half_open" and not self._trial_in_flight:
                self._trial_in_flight = True
                return True
            return False

    def record(self, status: str) -> None:
        """Record the final status of an admitted call."""
        with self._lock:
            if self._state == "latched":
                return
            if status in LATCHING_FAILURES:
                self._state = "latched"
                self._trial_in_flight = False
                return
            if status in TRANSIENT_FAILURES:
                self._failures += 1
                if self._state == "half_open" or self._failures >= self._threshold:
                    self._state = "open"
                    self._opened_at = self._clock()
                    self._trial_in_flight = False
                return
            if status == "ok":
                self._state = "closed"
                self._failures = 0
                self._trial_in_flight = False
                return
            # Non-provider outcomes (bad_request, too_large, budget_exhausted, ...)
            # neither trip nor heal; release a half-open trial slot.
            if self._state == "half_open":
                self._trial_in_flight = False

    def reset(self) -> None:
        with self._lock:
            self._state = "closed"
            self._failures = 0
            self._trial_in_flight = False
