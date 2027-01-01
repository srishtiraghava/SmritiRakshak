"""
Post-decision shadow dispatch for Jev (Phase E3, mock-only).

The ingestion route calls ``submit`` AFTER ``memory_service.process_memory`` has returned its
authoritative decision. ``submit`` copies the decision and findings, puts one job on a bounded
in-process queue and returns immediately. It never raises, never blocks and never touches the
response or storage. A single daemon worker drains the queue and calls ``ShadowEvaluator.evaluate``,
which itself never raises.

Guarantees
  • Disabled unless ``SMRITI_JEV_SHADOW_ENABLED`` is valid; ``configure`` with the default settings
    builds nothing and starts no thread.
  • No real network: the runner is only built with an injected httpx transport. Live transports are
    refused here even when ``SMRITI_JEV_LIVE_CALLS_APPROVED`` is set (that step needs separate
    approval and a new code change).
  • Egress: every request body passes the client's egress guard, which defaults to deny-all.
  • Back-pressure: a full queue drops the job (counted), so a slow or failing provider can never
    grow memory or delay ingestion.
  • Outcomes go to ``on_outcome`` (tests) and a metadata-only log line: status, stratum, verdict,
    latency, attempts. Never content, redacted text, provider bodies or keys.
"""

from __future__ import annotations

import logging
import queue
import threading
from collections import Counter
from typing import Callable

import httpx

from app.integrations.jev.breaker import CircuitBreaker
from app.integrations.jev.budget import TokenBudget
from app.integrations.jev.client import EgressGuard, JevClient, deny_all_egress
from app.integrations.jev.evaluator import ShadowEvaluator
from app.integrations.jev.settings import JevSettings, load_jev_settings
from app.schemas.memory import Decision, DetectorFinding
from app.schemas.shadow import ShadowOutcome

logger = logging.getLogger(__name__)

QUEUE_MAX = 256


class ShadowRunner:
    def __init__(self, settings: JevSettings, *, transport: httpx.BaseTransport | None = None,
                 egress_guard: EgressGuard = deny_all_egress,
                 on_outcome: Callable[[ShadowOutcome], None] | None = None,
                 queue_max: int = QUEUE_MAX, start_worker: bool = True, **client_kwargs) -> None:
        self.stats: Counter = Counter()
        self._on_outcome = on_outcome
        self._queue: queue.Queue = queue.Queue(maxsize=queue_max)
        self._evaluator: ShadowEvaluator | None = None
        self._thread: threading.Thread | None = None
        if not settings.enabled:
            return
        if transport is None:
            # mock-only phase: a real transport needs separate approval, whatever the env flags say
            logger.warning("Jev shadow requested but no transport injected; staying disabled.")
            return
        client = JevClient(settings, transport=transport, egress_guard=egress_guard, **client_kwargs)
        self._evaluator = ShadowEvaluator(settings, client, CircuitBreaker(),
                                          TokenBudget(settings.daily_token_cap, settings.monthly_token_cap))
        if start_worker:
            self._thread = threading.Thread(target=self._work, name="jev-shadow", daemon=True)
            self._thread.start()

    @property
    def active(self) -> bool:
        return self._evaluator is not None

    def submit(self, *, content: str, source: str, decision: Decision,
               findings: list[DetectorFinding], correlation_id: str) -> bool:
        """Queue one shadow evaluation. Never raises; returns False if inactive or dropped."""
        try:
            if self._evaluator is None:
                return False
            job = (content, source, decision, [f.model_copy() for f in findings], correlation_id)
            self._queue.put_nowait(job)
            self.stats["queued"] += 1
            return True
        except queue.Full:
            self.stats["dropped_queue_full"] += 1
            return False
        except Exception as exc:  # defensive: ingestion must never see a shadow error
            self.stats["submit_error"] += 1
            logger.error("Jev shadow submit error (error=%s).", type(exc).__name__)
            return False

    def run_pending(self) -> int:
        """Process queued jobs on the calling thread (tests / start_worker=False). Returns jobs processed."""
        n = 0
        while True:
            try:
                job = self._queue.get_nowait()
            except queue.Empty:
                return n
            self._run(job)
            self._queue.task_done()
            n += 1

    def join(self, timeout: float = 5.0) -> None:
        """Wait until the queue is drained (tests only)."""
        done = threading.Event()
        threading.Thread(target=lambda: (self._queue.join(), done.set()), daemon=True).start()
        done.wait(timeout)

    def _work(self) -> None:
        while True:
            job = self._queue.get()
            try:
                self._run(job)
            finally:
                self._queue.task_done()

    def _run(self, job) -> None:
        content, source, decision, findings, cid = job
        try:
            out = self._evaluator.evaluate(content=content, source=source, local_decision=decision,
                                           local_findings=findings, correlation_id=cid)
            self.stats[f"outcome_{out.status}"] += 1
            verdict = out.call.assessment.verdict if out.call and out.call.assessment else "-"
            logger.info("Jev shadow outcome status=%s stratum=%s verdict=%s disagreement=%s latency_ms=%s attempts=%s",
                        out.status, out.eligibility.stratum if out.eligibility else "-", verdict,
                        out.disagreement or "-", f"{out.call.latency_ms:.1f}" if out.call else "-",
                        out.call.attempts if out.call else 0)
            if self._on_outcome is not None:
                self._on_outcome(out)
        except Exception as exc:
            self.stats["worker_error"] += 1
            logger.error("Jev shadow worker error (error=%s).", type(exc).__name__)


_runner: ShadowRunner | None = None
_lock = threading.Lock()


def get_runner() -> ShadowRunner:
    """Process-wide runner. With default settings it is inactive and starts no thread."""
    global _runner
    with _lock:
        if _runner is None:
            _runner = ShadowRunner(load_jev_settings())
        return _runner


def set_runner(runner: ShadowRunner | None) -> None:
    """Install a runner (tests). None resets to lazy default construction."""
    global _runner
    with _lock:
        _runner = runner
