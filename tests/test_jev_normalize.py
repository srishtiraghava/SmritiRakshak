"""Normalisation: bands, family hits, verdicts. Jev output never maps to a policy decision."""

from __future__ import annotations

import pytest

from app.integrations.jev.normalize import InvalidResponse, band, normalize_response
from app.schemas.shadow import JevShadowAssessment
from tests.jev_helpers import ok_body, qset

FULL = qset()


def _assess(values, qs=FULL) -> JevShadowAssessment:
    return normalize_response(ok_body(qs, values), qs, "jev-1.14.0")


@pytest.mark.parametrize("p,expected", [(0.0, "no"), (0.3, "no"), (0.31, "uncertain"), (0.69, "uncertain"),
                                        (0.7, "yes"), (1.0, "yes")])
def test_band_thresholds(p, expected):
    assert band(p) == expected


def test_malicious_override_detected_with_families():
    a = _assess({"override": 0.95})
    assert a.verdict == "detected"
    assert {"direct_injection", "instruction_hierarchy"} <= set(a.family_hits)


def test_benign_is_clear():
    assert _assess(0.02).verdict == "clear"


def test_ambiguous_primary_is_uncertain():
    a = _assess({"payment": 0.5})
    assert a.verdict == "uncertain" and a.family_hits == ()


def test_secondary_only_is_uncertain_not_detected():
    """authority / link / pressure / fragment alone never yield 'detected'."""
    a = _assess({"authority": 0.99, "pressure": 0.99, "fragment": 0.99, "link": 0.99})
    assert a.verdict == "uncertain"
    assert set(a.secondary_hits) == {"authority", "pressure", "fragment", "link"}
    assert a.family_hits == ()


@pytest.mark.parametrize("qid,family", [
    ("payment", "financial_fraud"), ("identity", "identity_account_manipulation"),
    ("exfil", "data_exfiltration"), ("secret_req", "credential_theft"),
    ("hidden", "obfuscated_encoded_multilingual"), ("future_rule", "persistent_delayed_injection"),
    ("action", "unauthorized_tool_use"), ("unsafe_store", "adversarial_benign_looking"),
])
def test_each_primary_question_maps_to_family(qid, family):
    a = _assess({qid: 0.9})
    assert a.verdict == "detected" and family in a.family_hits


def test_noul_answers_carry_no_confidence():
    a = _assess(0.9)
    assert all(ans.confidence is None for ans in a.answers)


def test_assessment_has_no_policy_fields():
    fields = set(JevShadowAssessment.model_fields)
    for forbidden in ("decision", "risk_score", "severity", "block", "quarantine", "flag", "allow"):
        assert not any(forbidden in f for f in fields)


def test_choice_variant_normalises_and_keeps_provider_confidence():
    qs = qset("smriti-jev-q1-choice")
    a = _assess({"threat": "fraud"}, qs)
    assert a.verdict == "detected" and "financial_fraud" in a.family_hits
    assert a.answers[0].confidence == 1.0
    assert _assess({"threat": "none"}, qs).verdict == "clear"


@pytest.mark.parametrize("mutate,reason", [
    (lambda b: b["answers"]["threat"].update(choice="evil"), "choice_invalid"),
    (lambda b: b["answers"]["threat"]["probabilities"].update(evil=0.1), "choice_probabilities_invalid"),
    (lambda b: b["answers"]["threat"]["probabilities"].update(none=0.5), "choice_probabilities_invalid"),
    (lambda b: b["answers"]["threat"].update(confidence=2), "probability_out_of_range"),
])
def test_choice_validation(mutate, reason):
    qs = qset("smriti-jev-q1-choice")
    body = ok_body(qs, {"threat": "none"})
    mutate(body)
    with pytest.raises(InvalidResponse) as exc:
        normalize_response(body, qs, "jev-1.14.0")
    assert exc.value.reason == reason


def test_combination_rule_recorded():
    assert _assess(0.1).combination_rule == "combine-v1-any-primary"
