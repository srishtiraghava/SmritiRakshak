"""
Internal schemas for Jev shadow evaluation (Phase E1).

These records are deliberately separate from ``DetectorFinding``: Jev output
is never converted into local findings, never contributes to the risk score
and never reaches the policy engine. There is no field that expresses a
FLAG / QUARANTINE / BLOCK recommendation.

None of these models carries memory content, redacted content, provider
response bodies, user/session identifiers or secrets.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

CallStatus = Literal[
    "ok", "timeout", "rate_limited", "overloaded", "auth_error", "bad_request", "too_large",
    "server_error", "connection_error", "invalid_response", "budget_exhausted", "internal_error",
    "egress_blocked",
]
OutcomeStatus = Literal[
    "evaluated", "disabled", "invalid_correlation_id", "sampled_out", "circuit_open",
    "skipped_private_key_material", "skipped_credential_dump", "skipped_redaction_insufficient",
    "skipped_empty_after_redaction", "skipped_personal_data",
    "timeout", "rate_limited", "overloaded", "auth_error", "bad_request", "too_large",
    "server_error", "connection_error", "invalid_response", "budget_exhausted", "internal_error",
    "egress_blocked",
]
Stratum = Literal["S1", "S1b", "S2", "S3"]
Band = Literal["yes", "uncertain", "no"]
Verdict = Literal["detected", "uncertain", "clear"]
Disagreement = Literal["both", "jev_only", "local_only", "neither", "jev_uncertain"]

_FROZEN = ConfigDict(frozen=True, extra="forbid")


class EligibilityDecision(BaseModel):
    model_config = _FROZEN

    stratum: Stratum
    inclusion_probability: float = Field(gt=0.0, le=1.0)
    draw: float = Field(ge=0.0, lt=1.0)
    sampled: bool
    cues: tuple[str, ...] = ()          # local-only triage cues (never sent)


class JevAnswer(BaseModel):
    model_config = _FROZEN

    question_id: str
    type: Literal["noul", "choice"]
    probability: float = Field(ge=0.0, le=1.0)     # P(yes) for Noul; P(top option) for Choice
    band: Band
    choice: str | None = None                      # Choice only (our own option key)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)  # provider-supplied (Choice only)
    probabilities: dict[str, float] | None = None  # Choice only, validated keys/values


class JevShadowAssessment(BaseModel):
    model_config = _FROZEN

    model_answered: str
    question_set_version: str
    combination_rule: str
    answers: tuple[JevAnswer, ...]
    verdict: Verdict
    family_hits: tuple[str, ...]
    secondary_hits: tuple[str, ...]


class JevCallResult(BaseModel):
    model_config = _FROZEN

    status: CallStatus
    attempts: int = Field(ge=0)
    latency_ms: float = Field(ge=0.0)
    http_status: int | None = None
    input_tokens: int | None = Field(default=None, ge=0)
    output_tokens: int | None = Field(default=None, ge=0)
    reserved_tokens: int = Field(default=0, ge=0)
    charged_tokens: int = Field(default=0, ge=0)
    provider_request_id: str | None = None
    invalid_reason: str | None = None          # fixed vocabulary, never provider text
    assessment: JevShadowAssessment | None = None


class ShadowOutcome(BaseModel):
    model_config = _FROZEN

    status: OutcomeStatus
    correlation_id: str | None
    provider: Literal["typesafe-jev"] = "typesafe-jev"
    model_requested: str
    question_set_version: str
    question_set_sha256: str
    eligibility: EligibilityDecision | None = None
    dedupe_key: str | None = None
    local_decision: str
    local_prompt_injection: bool
    call: JevCallResult | None = None
    disagreement: Disagreement | None = None
    estimated_cost_usd: float = Field(default=0.0, ge=0.0)
