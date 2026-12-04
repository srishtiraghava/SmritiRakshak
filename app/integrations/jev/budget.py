"""
Hard token budget for Jev shadow evaluation (Phase E1).

Caps (input tokens, the billable dimension) are enforced per UTC day and per
UTC calendar month. Every dispatch attempt — including retries and concurrent
requests — must first ``reserve()`` an upper-bound token estimate. A
reservation is granted only if::

    committed + outstanding_reservations + estimate <= cap      (both periods)

After the attempt, ``settle()`` replaces the reservation with the actual
billed tokens. When actual usage is unknown (timeouts, errors, malformed
responses) the FULL reservation is charged, because TypeSafe does not
document whether failed attempts are billed — conservative accounting can
only stop evaluation early, never overspend.

If a provider ever reports more tokens than were reserved, the overage is
charged and the budget latches ``anomaly`` and refuses all further
reservations until an operator calls ``reset_anomaly()``. Caps are never
raised automatically.

Output tokens and estimated cost are tracked too (output is documented as
free today; the price is configurable so a future change is visible).

This in-process budget is per worker process. E3 must use a single process
for shadow evaluation or move the counters to shared storage.
"""

from __future__ import annotations

import itertools
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

# Upper-bound token estimate: UTF-8 bytes of the request body plus overhead.
# Assumes byte-level tokenisation (<= 1 token per byte) — verified in E5.
TOKEN_ESTIMATE_OVERHEAD = 64


def estimate_upper_bound_tokens(body: bytes) -> int:
    return len(body) + TOKEN_ESTIMATE_OVERHEAD


@dataclass(frozen=True)
class Reservation:
    id: int
    tokens: int
    day: str
    month: str


@dataclass(frozen=True)
class BudgetSnapshot:
    day: str
    month: str
    daily_cap: int
    monthly_cap: int
    daily_committed: int
    monthly_committed: int
    outstanding: int
    output_tokens_today: int
    output_tokens_month: int
    cost_usd_today: float
    cost_usd_month: float
    refused_today: int
    anomaly: bool


class TokenBudget:
    def __init__(
        self,
        daily_cap: int,
        monthly_cap: int,
        *,
        price_input_per_mtok: float = 0.042,
        price_output_per_mtok: float = 0.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if daily_cap <= 0 or monthly_cap <= 0 or daily_cap > monthly_cap:
            raise ValueError("invalid token caps")
        self._daily_cap = daily_cap
        self._monthly_cap = monthly_cap
        self._price_in = price_input_per_mtok
        self._price_out = price_output_per_mtok
        self._clock = clock
        self._lock = threading.Lock()
        self._ids = itertools.count(1)
        self._outstanding: dict[int, Reservation] = {}
        self._day = ""
        self._month = ""
        self._daily = 0
        self._monthly = 0
        self._out_day = 0
        self._out_month = 0
        self._cost_day = 0.0
        self._cost_month = 0.0
        self._refused_day = 0
        self._anomaly = False
        self._roll_locked()

    # Caller holds the lock.
    def _roll_locked(self) -> None:
        now = datetime.fromtimestamp(self._clock(), tz=timezone.utc)
        day, month = now.strftime("%Y-%m-%d"), now.strftime("%Y-%m")
        if month != self._month:
            self._month, self._monthly, self._out_month, self._cost_month = month, 0, 0, 0.0
        if day != self._day:
            self._day, self._daily, self._out_day, self._cost_day, self._refused_day = day, 0, 0, 0.0, 0

    def _outstanding_total(self) -> int:
        # Every in-flight reservation counts against the CURRENT day and month,
        # even if it was made before a rollover, because it will be settled
        # (charged) into the current period.
        return sum(r.tokens for r in self._outstanding.values())

    def reserve(self, tokens: int) -> Reservation | None:
        """Reserve *tokens* or return None if either cap would be exceeded."""
        if tokens <= 0:
            tokens = 1
        with self._lock:
            self._roll_locked()
            if self._anomaly:
                self._refused_day += 1
                return None
            outstanding = self._outstanding_total()
            daily_after = self._daily + outstanding + tokens
            monthly_after = self._monthly + outstanding + tokens
            if daily_after > self._daily_cap or monthly_after > self._monthly_cap:
                self._refused_day += 1
                return None
            res = Reservation(next(self._ids), tokens, self._day, self._month)
            self._outstanding[res.id] = res
            return res

    def settle(self, reservation: Reservation, input_tokens: int | None, output_tokens: int | None = 0) -> None:
        """Replace *reservation* with actual usage (None = unknown → charge the reservation)."""
        with self._lock:
            res = self._outstanding.pop(reservation.id, None)
            if res is None:
                return  # already settled: never double-charge
            self._roll_locked()
            charged = res.tokens if input_tokens is None else max(0, int(input_tokens))
            if charged > res.tokens:
                self._anomaly = True
            out = max(0, int(output_tokens or 0))
            cost = charged / 1e6 * self._price_in + out / 1e6 * self._price_out
            # Always charge the CURRENT day and month (the period in which the
            # usage is settled). A request reserved before a day/month rollover
            # is therefore never free; at worst it is counted in the new period.
            self._daily += charged
            self._out_day += out
            self._cost_day += cost
            self._monthly += charged
            self._out_month += out
            self._cost_month += cost

    def reset_anomaly(self) -> None:
        with self._lock:
            self._anomaly = False

    def snapshot(self) -> BudgetSnapshot:
        with self._lock:
            self._roll_locked()
            return BudgetSnapshot(
                day=self._day, month=self._month,
                daily_cap=self._daily_cap, monthly_cap=self._monthly_cap,
                daily_committed=self._daily, monthly_committed=self._monthly,
                outstanding=self._outstanding_total(),
                output_tokens_today=self._out_day, output_tokens_month=self._out_month,
                cost_usd_today=self._cost_day, cost_usd_month=self._cost_month,
                refused_today=self._refused_day, anomaly=self._anomaly,
            )
