"""Jev settings: disabled by default, strict validation, no secret echo."""

from __future__ import annotations

import secrets

import pytest

from app.integrations.jev.settings import build_jev_settings

SALT = secrets.token_urlsafe(48)
KEY = "ts-" + secrets.token_hex(20)


def _enabled(**extra):
    env = {"SMRITI_JEV_SHADOW_ENABLED": "true", "SMRITI_JEV_API_KEY": KEY, "SMRITI_JEV_SAMPLING_SALT": SALT}
    env.update(extra)
    return build_jev_settings(env)


def test_disabled_by_default_with_empty_env():
    s = build_jev_settings({})
    assert s.enabled is False
    assert s.live_calls_approved is False
    assert s.problems == ()


def test_default_values_match_approved_decisions():
    s = _enabled()
    assert s.enabled, s.problems
    assert (s.rate_s1, s.rate_s1b, s.rate_s2, s.exploration_floor) == (1.0, 0.05, 0.5, 0.25)
    assert (s.daily_token_cap, s.monthly_token_cap) == (5_000_000, 100_000_000)
    assert s.model == "jev-1.14.0"
    assert s.base_url == "https://api.typesafe.ai"
    assert s.max_retries == 1 and s.total_timeout_s == 6.0
    assert s.live_calls_approved is False


@pytest.mark.parametrize("name,value", [
    ("SMRITI_JEV_RATE_S1", "0"), ("SMRITI_JEV_RATE_S1B", "0"), ("SMRITI_JEV_RATE_S2", "0"),
    ("SMRITI_JEV_EXPLORATION_FLOOR", "0"), ("SMRITI_JEV_EXPLORATION_FLOOR", "-0.1"),
    ("SMRITI_JEV_EXPLORATION_FLOOR", "1.5"), ("SMRITI_JEV_RATE_S2", "nan"), ("SMRITI_JEV_RATE_S2", "inf"),
])
def test_no_stratum_can_be_disabled(name, value):
    s = _enabled(**{name: value})
    assert s.enabled is False
    assert any(name in p for p in s.problems)


def test_cue_can_never_lower_sampling_probability():
    s = _enabled(SMRITI_JEV_RATE_S2="0.2", SMRITI_JEV_EXPLORATION_FLOOR="0.3")
    assert not s.enabled
    s = _enabled(SMRITI_JEV_RATE_S1="0.4", SMRITI_JEV_RATE_S2="0.5")
    assert not s.enabled


@pytest.mark.parametrize("model", ["jev-latest", "jev-preview", "gpt-4", "jev-1.14", "jev-1.14.0; DROP", ""])
def test_model_must_be_pinned_version(model):
    s = _enabled(SMRITI_JEV_MODEL=model)
    if model == "":
        assert s.enabled and s.model == "jev-1.14.0"
    else:
        assert not s.enabled


@pytest.mark.parametrize("url", ["http://api.typesafe.ai", "https://evil.example", "https://api.typesafe.ai.evil.com",
                                 "https://10.0.0.1", "https://api.typesafe.ai@evil.com"])
def test_base_url_is_allowlisted(url):
    s = _enabled(SMRITI_JEV_BASE_URL=url)
    assert not s.enabled
    assert s.base_url == "https://api.typesafe.ai"


def test_caps_validated():
    assert not _enabled(SMRITI_JEV_DAILY_TOKEN_CAP="200", SMRITI_JEV_MONTHLY_TOKEN_CAP="100").enabled
    assert not _enabled(SMRITI_JEV_DAILY_TOKEN_CAP="0").enabled
    assert not _enabled(SMRITI_JEV_DAILY_TOKEN_CAP="1e6").enabled


def test_timeout_and_retries_bounded():
    assert not _enabled(SMRITI_JEV_TOTAL_TIMEOUT_S="30").enabled
    assert not _enabled(SMRITI_JEV_MAX_RETRIES="2").enabled


def test_missing_key_or_short_salt_disables_without_echo():
    s = build_jev_settings({"SMRITI_JEV_SHADOW_ENABLED": "true", "SMRITI_JEV_SAMPLING_SALT": "short"})
    assert not s.enabled
    assert any("API_KEY" in p for p in s.problems)
    assert any("SAMPLING_SALT" in p for p in s.problems)
    bad = "bad key with spaces " + secrets.token_hex(8)
    s = build_jev_settings({"SMRITI_JEV_SHADOW_ENABLED": "true", "SMRITI_JEV_API_KEY": bad,
                            "SMRITI_JEV_SAMPLING_SALT": SALT})
    assert not s.enabled
    assert all(bad not in p and SALT not in p for p in s.problems)


def test_secrets_not_in_repr():
    s = _enabled()
    assert KEY not in repr(s) and SALT not in repr(s)


def test_unknown_question_set_rejected():
    assert not _enabled(SMRITI_JEV_QUESTION_SET="custom").enabled


def test_live_calls_flag_parsed_independently():
    assert _enabled(SMRITI_JEV_LIVE_CALLS_APPROVED="true").live_calls_approved is True
    assert not _enabled(SMRITI_JEV_LIVE_CALLS_APPROVED="maybe").enabled
