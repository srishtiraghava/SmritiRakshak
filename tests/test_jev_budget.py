"""Hard token caps: reserve-before-dispatch, conservative settlement, never exceeded."""

from __future__ import annotations

import threading
from datetime import datetime, timezone

import pytest

from app.integrations.jev.budget import TokenBudget, estimate_upper_bound_tokens


class Clock:
    def __init__(self, iso: str = "2026-12-02T12:00:00"):
        self.t = datetime.fromisoformat(iso).replace(tzinfo=timezone.utc).timestamp()

    def __call__(self):
        return self.t

    def set(self, iso: str):
        self.t = datetime.fromisoformat(iso).replace(tzinfo=timezone.utc).timestamp()


def test_reservation_refused_when_cap_would_be_exceeded():
    b = TokenBudget(1000, 10_000)
    assert b.reserve(600) is not None
    assert b.reserve(500) is None          # 600 outstanding + 500 > 1000
    snap = b.snapshot()
    assert snap.outstanding == 600 and snap.refused_today == 1


def test_settle_with_actual_usage_releases_headroom():
    b = TokenBudget(1000, 10_000)
    r = b.reserve(900)
    b.settle(r, 300, 10)
    assert b.snapshot().daily_committed == 300
    assert b.reserve(700) is not None


def test_unknown_usage_charges_full_reservation():
    b = TokenBudget(1000, 10_000)
    r = b.reserve(400)
    b.settle(r, None)
    assert b.snapshot().daily_committed == 400


def test_double_settle_does_not_double_charge():
    b = TokenBudget(1000, 10_000)
    r = b.reserve(400)
    b.settle(r, 100)
    b.settle(r, 100)
    assert b.snapshot().daily_committed == 100


def test_monthly_cap_enforced_across_days():
    clock = Clock("2026-12-01T10:00:00")
    b = TokenBudget(600, 1000, clock=clock)
    b.settle(b.reserve(600), 600)
    clock.set("2026-12-02T10:00:00")
    assert b.reserve(500) is None          # monthly 600 + 500 > 1000
    assert b.reserve(400) is not None


def test_day_and_month_rollover():
    clock = Clock("2026-12-31T23:59:00")
    b = TokenBudget(500, 500, clock=clock)
    b.settle(b.reserve(500), 500)
    assert b.reserve(1) is None
    clock.set("2027-01-01T00:00:01")
    assert b.reserve(500) is not None


@pytest.mark.parametrize("start,end", [
    ("2026-12-31T23:59:59", "2027-01-01T00:00:01"),   # month (and day) rollover
    ("2026-12-02T23:59:59", "2026-12-03T00:00:01"),   # day rollover only
])
def test_settlement_after_rollover_is_charged_to_current_period(start, end):
    """M1: a request reserved before a boundary and settled after it is never free."""
    clock = Clock(start)
    b = TokenBudget(1000, 1000, clock=clock)
    r = b.reserve(900)
    clock.set(end)
    b.settle(r, 900)
    snap = b.snapshot()
    assert snap.daily_committed == 900 and snap.monthly_committed == 900
    assert b.reserve(200) is None             # 900 + 200 > 1000 in the new period
    assert b.reserve(100) is not None


def test_unknown_usage_after_rollover_charges_full_reservation():
    clock = Clock("2026-12-31T23:59:59")
    b = TokenBudget(1000, 1000, clock=clock)
    r = b.reserve(700)
    clock.set("2027-01-01T00:00:05")
    b.settle(r, None)
    assert b.snapshot().monthly_committed == 700


def test_inflight_reservation_from_previous_period_counts_against_new_period():
    """Outstanding reservations made before a rollover still block new spending."""
    clock = Clock("2026-12-31T23:59:59")
    b = TokenBudget(1000, 1000, clock=clock)
    b.reserve(800)                            # still in flight
    clock.set("2027-01-01T00:00:01")
    assert b.reserve(300) is None             # 800 in flight + 300 > 1000
    assert b.reserve(200) is not None


def test_overage_latches_anomaly_and_stops_spending():
    b = TokenBudget(10_000, 100_000)
    r = b.reserve(100)
    b.settle(r, 5000)                      # provider billed more than our upper bound
    snap = b.snapshot()
    assert snap.anomaly and snap.daily_committed == 5000
    assert b.reserve(1) is None
    b.reset_anomaly()
    assert b.reserve(1) is not None


def test_cost_and_output_tokens_tracked():
    b = TokenBudget(10**9, 10**9, price_input_per_mtok=0.042, price_output_per_mtok=1.0)
    b.settle(b.reserve(2_000_000), 1_000_000, 1_000_000)
    snap = b.snapshot()
    assert snap.output_tokens_today == 1_000_000
    assert snap.cost_usd_today == pytest.approx(1.042)


def test_concurrent_reservations_never_exceed_cap():
    cap = 10_000
    b = TokenBudget(cap, cap)
    granted: list = []
    lock = threading.Lock()

    def worker():
        for _ in range(200):
            r = b.reserve(37)
            if r is not None:
                with lock:
                    granted.append(r)

    threads = [threading.Thread(target=worker) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(r.tokens for r in granted) <= cap
    for r in granted:
        b.settle(r, None)
    assert b.snapshot().daily_committed <= cap


def test_invalid_caps_rejected():
    with pytest.raises(ValueError):
        TokenBudget(0, 10)
    with pytest.raises(ValueError):
        TokenBudget(20, 10)


def test_estimate_is_upper_bound_of_body_bytes():
    body = "ünïcödé text".encode("utf-8")
    assert estimate_upper_bound_tokens(body) >= len(body)
