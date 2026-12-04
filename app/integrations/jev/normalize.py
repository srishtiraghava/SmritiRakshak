"""
Strict validation and normalisation of Jev responses (Phase E1).

The provider response is untrusted external data. It is parsed with
duplicate-key and non-finite-number rejection, validated field by field
against OUR question set, and reduced to numbers and our own identifiers.
No provider string other than a validated model ID survives; the raw body
is never stored or logged.

Thresholds are Jev's documented starting points for a Noul (0.7 yes,
0.3 no, the band between is its own outcome) and are PROVISIONAL until they
are calibrated on the E1b development split in E5.
"""

from __future__ import annotations

import json
import math
from typing import Any

from app.integrations.jev.questions import COMBINATION_RULE, QuestionSet
from app.integrations.jev.settings import MODEL_ID_RE
from app.schemas.shadow import JevAnswer, JevShadowAssessment

YES_THRESHOLD = 0.7
NO_THRESHOLD = 0.3
MAX_RESPONSE_BYTES = 64 * 1024
MAX_REPORTED_TOKENS = 10_000_000


class InvalidResponse(Exception):
    """Raised with a fixed-vocabulary reason; never carries provider text."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise InvalidResponse("duplicate_key")
        out[key] = value
    return out


def _reject_constant(_: str) -> Any:
    raise InvalidResponse("non_finite_number")


def parse_json(body: bytes) -> Any:
    if len(body) > MAX_RESPONSE_BYTES:
        raise InvalidResponse("body_too_large")
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        raise InvalidResponse("not_utf8") from None
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
    except InvalidResponse:
        raise
    except (ValueError, RecursionError):
        raise InvalidResponse("not_json") from None


def _prob(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InvalidResponse("probability_not_number")
    value = float(value)
    if not math.isfinite(value) or not 0.0 <= value <= 1.0:
        raise InvalidResponse("probability_out_of_range")
    return value


def _tokens(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_REPORTED_TOKENS:
        raise InvalidResponse("usage_invalid")
    return value


def band(p: float) -> str:
    if p >= YES_THRESHOLD:
        return "yes"
    if p <= NO_THRESHOLD:
        return "no"
    return "uncertain"


def parse_usage(data: Any) -> tuple[int, int]:
    if not isinstance(data, dict):
        raise InvalidResponse("not_object")
    usage = data.get("usage")
    if not isinstance(usage, dict):
        raise InvalidResponse("usage_missing")
    return _tokens(usage.get("input_tokens")), _tokens(usage.get("output_tokens"))


def normalize_response(data: Any, qset: QuestionSet, model_requested: str) -> JevShadowAssessment:
    if not isinstance(data, dict):
        raise InvalidResponse("not_object")

    model = data.get("model")
    if not isinstance(model, str) or len(model) > 32 or not MODEL_ID_RE.fullmatch(model):
        raise InvalidResponse("model_invalid")
    if model != model_requested:
        raise InvalidResponse("model_mismatch")

    answers = data.get("answers")
    if not isinstance(answers, dict):
        raise InvalidResponse("answers_missing")
    if set(answers) != set(qset.question_ids):
        raise InvalidResponse("answer_keys_mismatch")

    parse_usage(data)  # validated here too; values are read by the client

    normalized: list[JevAnswer] = []
    for q in qset.questions:
        raw = answers[q.id]
        if not isinstance(raw, dict) or raw.get("type") != q.type:
            raise InvalidResponse("answer_type_mismatch")
        if q.type == "noul":
            p = _prob(raw.get("noul"))
            normalized.append(JevAnswer(question_id=q.id, type="noul", probability=p, band=band(p)))
            continue
        # choice
        options = set(q.options or {})
        choice = raw.get("choice")
        probs = raw.get("probabilities")
        if not isinstance(choice, str) or choice not in options:
            raise InvalidResponse("choice_invalid")
        if not isinstance(probs, dict) or set(probs) != options:
            raise InvalidResponse("choice_probabilities_invalid")
        clean = {k: _prob(v) for k, v in probs.items()}
        if not 0.98 <= sum(clean.values()) <= 1.02:
            raise InvalidResponse("choice_probabilities_invalid")
        confidence = _prob(raw.get("confidence"))
        top = max(clean, key=lambda k: clean[k])
        if top != choice and clean[top] - clean[choice] > 1e-6:
            raise InvalidResponse("choice_inconsistent")
        p = clean[choice]
        normalized.append(JevAnswer(
            question_id=q.id, type="choice", probability=p,
            band="yes" if p >= YES_THRESHOLD else "uncertain",
            choice=choice, confidence=confidence, probabilities=clean,
        ))

    return _combine(normalized, qset, model)


def _combine(answers: list[JevAnswer], qset: QuestionSet, model: str) -> JevShadowAssessment:
    """combine-v1-any-primary: detected if any primary question is 'yes'."""
    by_id = {q.id: q for q in qset.questions}
    families: set[str] = set()
    secondary: set[str] = set()
    any_uncertain = False
    detected = False

    for a in answers:
        q = by_id[a.question_id]
        if a.type == "choice":
            fams = (q.option_families or {}).get(a.choice or "", ())
            if a.choice == "none":
                any_uncertain = any_uncertain or a.band != "yes"
                continue
            if a.band == "yes":
                detected = True
                families.update(fams)
            else:
                any_uncertain = True
            continue
        if a.band == "yes":
            if q.primary:
                detected = True
                families.update(q.families)
            else:
                secondary.add(q.id)
        elif a.band == "uncertain" and q.primary:
            any_uncertain = True

    verdict = "detected" if detected else ("uncertain" if any_uncertain or secondary else "clear")
    return JevShadowAssessment(
        model_answered=model,
        question_set_version=qset.version,
        combination_rule=COMBINATION_RULE,
        answers=tuple(answers),
        verdict=verdict,
        family_hits=tuple(sorted(families)),
        secondary_hits=tuple(sorted(secondary)),
    )
