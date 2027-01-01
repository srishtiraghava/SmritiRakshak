"""
Jev shadow-evaluation settings (Phase E1).

All values come from ``SMRITI_JEV_*`` environment variables (snapshotted in
``app.core.config.JEV_ENV``). Shadow evaluation is **disabled by default**.
If it is requested but any setting is invalid, it stays disabled and the
problems are reported (never including secret values). Invalid Jev settings
can never affect ingestion.

Two independent switches exist:
  SMRITI_JEV_SHADOW_ENABLED        – the feature flag (default false).
  SMRITI_JEV_LIVE_CALLS_APPROVED   – legal/vendor interlock (default false).
      Without it a JevClient cannot be built with a real network transport;
      only an injected transport (tests use httpx.MockTransport) works. Set
      it only after the signed DPA, the written zero-data-retention decision
      and TypeSafe's written AUP confirmation are all in place.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field

PREFIX = "SMRITI_JEV_"

# Only the documented TypeSafe API origin may ever be contacted.
ALLOWED_BASE_URLS: frozenset[str] = frozenset({"https://api.typesafe.ai"})
DEFAULT_BASE_URL = "https://api.typesafe.ai"

# Versioned model IDs only; aliases such as "jev-latest" move without notice.
MODEL_ID_RE = re.compile(r"^jev-\d{1,3}\.\d{1,3}\.\d{1,3}$")
DEFAULT_MODEL = "jev-1.14.0"

DEFAULT_QUESTION_SET = "smriti-jev-q1-full"

_API_KEY_RE = re.compile(r"^[\x21-\x7e]{16,512}$")  # printable ASCII, no whitespace
MIN_SALT_LENGTH = 32

_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off", ""}


@dataclass(frozen=True)
class JevSettings:
    enabled: bool = False
    live_calls_approved: bool = False
    api_key: str = field(default="", repr=False)
    base_url: str = DEFAULT_BASE_URL
    model: str = DEFAULT_MODEL
    question_set: str = DEFAULT_QUESTION_SET
    total_timeout_s: float = 6.0
    max_retries: int = 1
    daily_token_cap: int = 5_000_000
    monthly_token_cap: int = 100_000_000
    rate_s1: float = 1.0
    rate_s1b: float = 0.05
    rate_s2: float = 0.5
    exploration_floor: float = 0.25
    sampling_salt: bytes = field(default=b"", repr=False)
    price_input_per_mtok: float = 0.042   # USD per 1M input tokens (docs.typesafe.ai/models)
    price_output_per_mtok: float = 0.0    # output tokens documented as free
    problems: tuple[str, ...] = ()


def _get(env: Mapping[str, str], name: str) -> str | None:
    value = env.get(PREFIX + name)
    return None if value is None else value.strip()


def _bool(env, name, default, problems) -> bool:
    raw = _get(env, name)
    if raw is None:
        return default
    low = raw.lower()
    if low in _TRUE:
        return True
    if low in _FALSE:
        return False
    problems.append(f"{PREFIX}{name} must be true or false.")
    return default


def _float(env, name, default, lo, hi, problems, *, lo_inclusive=True) -> float:
    raw = _get(env, name)
    if raw is None or raw == "":
        return default
    try:
        value = float(raw)
    except ValueError:
        problems.append(f"{PREFIX}{name} must be a number.")
        return default
    ok = math.isfinite(value) and (value >= lo if lo_inclusive else value > lo) and value <= hi
    if not ok:
        bracket = "[" if lo_inclusive else "("
        problems.append(f"{PREFIX}{name} must be in {bracket}{lo}, {hi}].")
        return default
    return value


def _int(env, name, default, lo, hi, problems) -> int:
    raw = _get(env, name)
    if raw is None or raw == "":
        return default
    if not re.fullmatch(r"\d{1,12}", raw):
        problems.append(f"{PREFIX}{name} must be a whole number.")
        return default
    value = int(raw)
    if not lo <= value <= hi:
        problems.append(f"{PREFIX}{name} must be in [{lo}, {hi}].")
        return default
    return value


def build_jev_settings(env: Mapping[str, str]) -> JevSettings:
    """Parse and validate settings. Never raises; never echoes secret values."""
    from app.integrations.jev.questions import QUESTION_SETS  # local import: avoid cycle

    problems: list[str] = []
    requested = _bool(env, "SHADOW_ENABLED", False, problems)
    live = _bool(env, "LIVE_CALLS_APPROVED", False, problems)

    base_url = (_get(env, "BASE_URL") or DEFAULT_BASE_URL).rstrip("/")
    if base_url not in ALLOWED_BASE_URLS:
        problems.append(f"{PREFIX}BASE_URL is not an allowed TypeSafe API origin.")
        base_url = DEFAULT_BASE_URL

    model = _get(env, "MODEL") or DEFAULT_MODEL
    if not MODEL_ID_RE.fullmatch(model):
        problems.append(f"{PREFIX}MODEL must be a pinned version such as jev-1.14.0 (aliases are rejected).")
        model = DEFAULT_MODEL

    question_set = _get(env, "QUESTION_SET") or DEFAULT_QUESTION_SET
    if question_set not in QUESTION_SETS:
        problems.append(f"{PREFIX}QUESTION_SET is not a known question-set version.")
        question_set = DEFAULT_QUESTION_SET

    total_timeout = _float(env, "TOTAL_TIMEOUT_S", 6.0, 1.0, 10.0, problems)
    max_retries = _int(env, "MAX_RETRIES", 1, 0, 1, problems)

    daily = _int(env, "DAILY_TOKEN_CAP", 5_000_000, 1, 10**12, problems)
    monthly = _int(env, "MONTHLY_TOKEN_CAP", 100_000_000, 1, 10**12, problems)
    if daily > monthly:
        problems.append(f"{PREFIX}DAILY_TOKEN_CAP must not exceed {PREFIX}MONTHLY_TOKEN_CAP.")

    rate_s1 = _float(env, "RATE_S1", 1.0, 0.0, 1.0, problems, lo_inclusive=False)
    rate_s1b = _float(env, "RATE_S1B", 0.05, 0.0, 1.0, problems, lo_inclusive=False)
    rate_s2 = _float(env, "RATE_S2", 0.5, 0.0, 1.0, problems, lo_inclusive=False)
    floor = _float(env, "EXPLORATION_FLOOR", 0.25, 0.0, 1.0, problems, lo_inclusive=False)
    if rate_s2 < floor:
        problems.append(f"{PREFIX}RATE_S2 must be >= {PREFIX}EXPLORATION_FLOOR (a cue must never lower the chance of evaluation).")
    if rate_s1 < rate_s2:
        problems.append(f"{PREFIX}RATE_S1 must be >= {PREFIX}RATE_S2.")

    price_in = _float(env, "PRICE_INPUT_PER_MTOK", 0.042, 0.0, 1000.0, problems)
    price_out = _float(env, "PRICE_OUTPUT_PER_MTOK", 0.0, 0.0, 1000.0, problems)

    api_key = _get(env, "API_KEY") or ""
    salt = _get(env, "SAMPLING_SALT") or ""
    if requested:
        if not api_key:
            problems.append(f"{PREFIX}API_KEY is required when shadow evaluation is enabled.")
        elif not _API_KEY_RE.fullmatch(api_key):
            problems.append(f"{PREFIX}API_KEY has an invalid format.")
            api_key = ""
        if len(salt) < MIN_SALT_LENGTH:
            problems.append(f"{PREFIX}SAMPLING_SALT must be at least {MIN_SALT_LENGTH} characters.")

    return JevSettings(
        enabled=requested and not problems,
        live_calls_approved=live,
        api_key=api_key,
        base_url=base_url,
        model=model,
        question_set=question_set,
        total_timeout_s=total_timeout,
        max_retries=max_retries,
        daily_token_cap=daily,
        monthly_token_cap=monthly,
        rate_s1=rate_s1,
        rate_s1b=rate_s1b,
        rate_s2=rate_s2,
        exploration_floor=floor,
        sampling_salt=salt.encode("utf-8"),
        price_input_per_mtok=price_in,
        price_output_per_mtok=price_out,
        problems=tuple(problems),
    )


def load_jev_settings() -> JevSettings:
    """Build settings from the process environment snapshot."""
    from app.core.config import JEV_ENV

    return build_jev_settings(JEV_ENV)
