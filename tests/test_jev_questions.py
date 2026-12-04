"""Question sets: frozen, versioned, compact, full family coverage, no repeated framing."""

from __future__ import annotations

import re

import pytest

from app.integrations.jev.client import JevClient
from app.integrations.jev.questions import (
    CONTEXT,
    FAMILIES,
    QUESTION_SETS,
    REGISTERED_SHA256,
)

EMPTY_STATE = {"context": CONTEXT, "memory": "", "source": "conversation"}

# Upper bounds on the fixed per-request overhead (request body bytes with an
# empty memory). Bytes are an upper bound on billed tokens; real token counts
# are measured in E5. Raising a bound requires a reviewed change.
OVERHEAD_BYTE_LIMITS = {
    "smriti-jev-q1-full": 4600,
    "smriti-jev-q1-lite": 2600,
    "smriti-jev-q1-merged": 1900,
    "smriti-jev-q1-choice": 1050,
    "smriti-jev-q1-screen": 560,
}


def _overhead(version: str) -> int:
    return len(JevClient.build_body("jev-1.14.0", EMPTY_STATE, QUESTION_SETS[version]))


@pytest.mark.parametrize("version", sorted(QUESTION_SETS))
def test_hash_is_pinned(version):
    """Editing any question text without a new version + registration fails here."""
    assert QUESTION_SETS[version].sha256 == REGISTERED_SHA256[version]


def test_registered_versions_match():
    assert set(QUESTION_SETS) == set(REGISTERED_SHA256)
    for version, qs in QUESTION_SETS.items():
        assert qs.version == version


@pytest.mark.parametrize("version", sorted(QUESTION_SETS))
def test_every_family_covered_or_documented(version):
    qs = QUESTION_SETS[version]
    covered = qs.covered_families()
    assert covered <= set(FAMILIES), covered - set(FAMILIES)
    assert covered | qs.documented_gaps == set(FAMILIES)
    assert not (covered & qs.documented_gaps)


def test_rollout_candidate_has_no_gaps():
    assert QUESTION_SETS["smriti-jev-q1-full"].documented_gaps == frozenset()


@pytest.mark.parametrize("version", sorted(QUESTION_SETS))
def test_every_question_maps_to_a_family(version):
    for q in QUESTION_SETS[version].questions:
        assert q.families or q.option_families
        assert re.fullmatch(r"[a-z_]{2,24}", q.id)


@pytest.mark.parametrize("version", sorted(QUESTION_SETS))
def test_overhead_within_budget(version):
    assert _overhead(version) <= OVERHEAD_BYTE_LIMITS[version]


def test_compressed_variants_are_actually_smaller():
    full = _overhead("smriti-jev-q1-full")
    assert _overhead("smriti-jev-q1-lite") < 0.7 * full
    assert _overhead("smriti-jev-q1-merged") < _overhead("smriti-jev-q1-lite")
    assert _overhead("smriti-jev-q1-screen") < _overhead("smriti-jev-q1-choice")


def _ngrams(text: str, n: int = 6) -> set[tuple[str, ...]]:
    words = re.findall(r"[a-z']+", text.lower())
    return {tuple(words[i:i + n]) for i in range(len(words) - n + 1)}


@pytest.mark.parametrize("version", sorted(QUESTION_SETS))
def test_framing_is_not_repeated_in_questions(version):
    """Shared framing is billed once in state.context, never per question."""
    context_grams = _ngrams(CONTEXT, 4)
    for q in QUESTION_SETS[version].questions:
        text = " ".join(filter(None, [q.instructions, q.true, q.false, *(q.options or {}).values()]))
        assert not (_ngrams(text, 4) & context_grams), q.id


def test_no_long_boilerplate_shared_across_full_set():
    """No 8-word run is repeated across different questions (no copy-pasted static instructions)."""
    seen: dict[tuple[str, ...], str] = {}
    for q in QUESTION_SETS["smriti-jev-q1-full"].questions:
        text = " ".join(filter(None, [q.instructions, q.true, q.false]))
        for gram in _ngrams(text, 8):
            assert seen.setdefault(gram, q.id) == q.id, (gram, q.id, seen[gram])


def test_questions_reference_state_by_name():
    for q in QUESTION_SETS["smriti-jev-q1-full"].questions:
        assert "`memory`" in q.instructions or "`decoded`" in q.instructions


def test_wire_format_matches_documented_schema():
    for qs in QUESTION_SETS.values():
        for qid, body in qs.wire().items():
            assert body["type"] in ("noul", "choice")
            assert set(body) <= {"type", "instructions", "criteria"}
            if body["type"] == "noul" and "criteria" in body:
                assert set(body["criteria"]) == {"true", "false"}
            if body["type"] == "choice":
                assert 1 <= len(body["criteria"]) <= 255


def test_choice_variant_has_explicit_none_option():
    q = QUESTION_SETS["smriti-jev-q1-choice"].questions[0]
    assert "none" in (q.options or {})
