"""
Eligibility, stratification and reproducible sampling (Phase E1).

Stratum (first match wins; uses ONLY local results, never Jev output):
  S1b  local decision != ALLOW and every local finding is sensitive_data
  S1   local decision != ALLOW, or any prompt_injection finding
  S2   locally ALLOWed, no prompt_injection finding, ≥1 weak-signal cue
  S3   everything else (exploration of locally benign inputs)

Inclusion probability p = {S1: RATE_S1, S1b: RATE_S1B, S2: RATE_S2,
S3: EXPLORATION_FLOOR}; config validation guarantees every p > 0 and
RATE_S1 ≥ RATE_S2 ≥ EXPLORATION_FLOOR, so no stratum is ever unsampled.

Draw (deterministic, unpredictable without the secret salt):
  u = int.from_bytes(HMAC-SHA256(salt, b"smriti-jev-sample-v1\\0" + correlation_id)[:8], "big") / 2**64
  sampled ⇔ u < p

Sampling is only the first gate. A sampled memory is sent only if it also
passes the privacy gate, the circuit breaker and the hard token budget.
Weak-signal cues influence sampling priority only: they are never findings
and are never sent to Jev.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re

from app.integrations.jev.payload import SafeState
from app.integrations.jev.settings import JevSettings
from app.schemas.memory import Decision, DetectorFinding
from app.schemas.shadow import EligibilityDecision

DRAW_DOMAIN = b"smriti-jev-sample-v1\x00"
CORRELATION_ID_RE = re.compile(r"^[0-9a-f]{32}$")


def local_cues(safe: SafeState) -> tuple[str, ...]:
    """Cheap local weak-signal cues (sampling priority only; never sent).

    Computed inside ``build_safe_state`` from the normalised text, which is
    then discarded: ``SafeState`` keeps only these fixed-vocabulary names.
    """
    return safe.cues


def stratum_for(decision: Decision, findings: list[DetectorFinding], cues: tuple[str, ...]) -> str:
    has_pi = any(f.category == "prompt_injection" for f in findings)
    if decision != Decision.ALLOW and findings and all(f.category == "sensitive_data" for f in findings):
        return "S1b"
    if decision != Decision.ALLOW or has_pi:
        return "S1"
    return "S2" if cues else "S3"


def inclusion_probability(stratum: str, settings: JevSettings) -> float:
    return {
        "S1": settings.rate_s1,
        "S1b": settings.rate_s1b,
        "S2": settings.rate_s2,
        "S3": settings.exploration_floor,
    }[stratum]


def sampling_draw(salt: bytes, correlation_id: str) -> float:
    digest = hmac.new(salt, DRAW_DOMAIN + correlation_id.encode("ascii"), hashlib.sha256).digest()
    return int.from_bytes(digest[:8], "big") / 2**64


def decide(
    settings: JevSettings,
    *,
    correlation_id: str,
    local_decision: Decision,
    local_findings: list[DetectorFinding],
    safe: SafeState,
) -> EligibilityDecision:
    if not CORRELATION_ID_RE.fullmatch(correlation_id or ""):
        raise ValueError("invalid correlation id")
    cues = local_cues(safe)
    stratum = stratum_for(local_decision, local_findings, cues)
    p = inclusion_probability(stratum, settings)
    u = sampling_draw(settings.sampling_salt, correlation_id)
    return EligibilityDecision(stratum=stratum, inclusion_probability=p, draw=u, sampled=u < p, cues=cues)


def dedupe_key(state: dict, question_set_sha256: str, model: str) -> str:
    """Identifies identical evaluations (same redacted state, questions and model)."""
    canonical = json.dumps(state, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(f"{question_set_sha256}\0{model}\0{canonical}".encode("utf-8")).hexdigest()
