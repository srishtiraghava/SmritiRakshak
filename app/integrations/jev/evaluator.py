"""
Offline shadow-evaluation orchestrator (Phase E1).

NOT connected to ingestion. E3 will call ``ShadowEvaluator.evaluate`` from a
bounded background worker AFTER the local decision has been committed.

Gate order (each gate is recorded in the outcome):
  enabled → valid correlation ID → sampling draw → privacy gate
  → circuit breaker → hard token budget (inside the client, per attempt)
  → Jev call → strict normalisation → disagreement vs. local decision

The outcome never alters, and is never read by, the local pipeline.
``evaluate`` never raises.
"""

from __future__ import annotations

import logging

from app.integrations.jev import eligibility
from app.integrations.jev.breaker import CircuitBreaker
from app.integrations.jev.budget import TokenBudget
from app.integrations.jev.client import JevClient
from app.integrations.jev.payload import build_safe_state
from app.integrations.jev.questions import get_question_set
from app.integrations.jev.settings import JevSettings
from app.schemas.memory import Decision, DetectorFinding
from app.schemas.shadow import ShadowOutcome

logger = logging.getLogger(__name__)


def disagreement(local_decision: Decision, verdict: str) -> str:
    local_hit = local_decision != Decision.ALLOW
    if verdict == "uncertain":
        return "jev_uncertain"
    jev_hit = verdict == "detected"
    if local_hit and jev_hit:
        return "both"
    if jev_hit:
        return "jev_only"
    if local_hit:
        return "local_only"
    return "neither"


class ShadowEvaluator:
    def __init__(self, settings: JevSettings, client: JevClient | None,
                 breaker: CircuitBreaker, budget: TokenBudget) -> None:
        self._settings = settings
        self._client = client
        self._breaker = breaker
        self._budget = budget
        self._qset = get_question_set(settings.question_set)

    def _outcome(self, status: str, *, correlation_id, local_decision, findings, **extra) -> ShadowOutcome:
        return ShadowOutcome(
            status=status,
            correlation_id=correlation_id if eligibility.CORRELATION_ID_RE.fullmatch(correlation_id or "") else None,
            model_requested=self._settings.model,
            question_set_version=self._qset.version,
            question_set_sha256=self._qset.sha256,
            local_decision=local_decision.value,
            local_prompt_injection=any(f.category == "prompt_injection" for f in findings),
            **extra,
        )

    def evaluate(self, *, content: str, source: str, local_decision: Decision,
                 local_findings: list[DetectorFinding], correlation_id: str) -> ShadowOutcome:
        common = dict(correlation_id=correlation_id, local_decision=local_decision, findings=local_findings)
        try:
            if not self._settings.enabled or self._client is None:
                return self._outcome("disabled", **common)
            if not eligibility.CORRELATION_ID_RE.fullmatch(correlation_id or ""):
                return self._outcome("invalid_correlation_id", **common)

            safe = build_safe_state(content, source)
            decision = eligibility.decide(self._settings, correlation_id=correlation_id,
                                          local_decision=local_decision, local_findings=local_findings,
                                          safe=safe)
            if not decision.sampled:
                return self._outcome("sampled_out", eligibility=decision, **common)
            if not safe.sendable:
                return self._outcome(safe.skip_reason, eligibility=decision, **common)

            key = eligibility.dedupe_key(safe.state, self._qset.sha256, self._settings.model)
            if not self._breaker.allow():
                return self._outcome("circuit_open", eligibility=decision, dedupe_key=key, **common)

            call = self._client.evaluate(safe.state, self._qset, self._budget)
            self._breaker.record(call.status)

            cost = (call.charged_tokens / 1e6 * self._settings.price_input_per_mtok
                    + (call.output_tokens or 0) / 1e6 * self._settings.price_output_per_mtok)
            if call.status != "ok" or call.assessment is None:
                return self._outcome(call.status, eligibility=decision, dedupe_key=key, call=call,
                                     estimated_cost_usd=cost, **common)
            return self._outcome("evaluated", eligibility=decision, dedupe_key=key, call=call,
                                 disagreement=disagreement(local_decision, call.assessment.verdict),
                                 estimated_cost_usd=cost, **common)
        except Exception as exc:
            logger.error("Jev shadow orchestration internal error (error=%s).", type(exc).__name__)
            return self._outcome("internal_error", **common)
