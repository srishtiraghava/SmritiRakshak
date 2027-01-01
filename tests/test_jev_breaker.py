"""Circuit breaker state machine."""

from __future__ import annotations

import threading

from app.integrations.jev.breaker import CircuitBreaker


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def _breaker(clock=None):
    return CircuitBreaker(failure_threshold=3, open_seconds=60, clock=clock or Clock())


def test_opens_after_consecutive_failures():
    b = _breaker()
    for _ in range(2):
        assert b.allow()
        b.record("timeout")
    assert b.state == "closed"
    b.allow()
    b.record("server_error")
    assert b.state == "open" and not b.allow()


def test_success_resets_failure_count():
    b = _breaker()
    b.record("timeout")
    b.record("timeout")
    b.record("ok")
    b.record("timeout")
    assert b.state == "closed"


def test_half_open_admits_exactly_one_trial():
    clock = Clock()
    b = _breaker(clock)
    for _ in range(3):
        b.record("connection_error")
    clock.t = 61
    assert b.state == "half_open"
    assert b.allow() is True
    assert b.allow() is False


def test_half_open_success_closes_failure_reopens():
    clock = Clock()
    b = _breaker(clock)
    for _ in range(3):
        b.record("overloaded")
    clock.t = 61
    b.allow()
    b.record("ok")
    assert b.state == "closed"
    for _ in range(3):
        b.record("rate_limited")
    clock.t = 200
    b.allow()
    b.record("timeout")
    assert b.state == "open" and not b.allow()


def test_auth_error_latches_until_reset():
    clock = Clock()
    b = _breaker(clock)
    b.record("auth_error")
    clock.t = 10_000
    assert b.state == "latched" and not b.allow()
    b.record("ok")
    assert b.state == "latched"
    b.reset()
    assert b.allow()


def test_request_side_errors_do_not_trip():
    b = _breaker()
    for _ in range(10):
        b.record("bad_request")
        b.record("too_large")
        b.record("budget_exhausted")
    assert b.state == "closed"


def test_concurrent_half_open_single_trial():
    clock = Clock()
    b = _breaker(clock)
    for _ in range(3):
        b.record("timeout")
    clock.t = 61
    results = []
    threads = [threading.Thread(target=lambda: results.append(b.allow())) for _ in range(32)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 1
