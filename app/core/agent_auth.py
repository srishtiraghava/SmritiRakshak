"""
SmritiRakshak — Agent (machine) Authentication
==============================================

Authenticates AI agents that submit memories to ``POST /api/memories``.
Completely separate from human authentication (app/core/security.py):
different header, different secret, different principal type, and no roles.

Credential
──────────
``sra_<key_id>_<secret>``
  • key_id : 6-32 alphanumeric characters, a public lookup handle.
  • secret : ``secrets.token_urlsafe(32)`` (256 bits of entropy).
Sent in the ``X-SmritiRakshak-Agent-Key`` header.

Storage & verification
──────────────────────
The server stores only ``HMAC-SHA256(SMRITI_AGENT_KEY_SECRET, full_key)`` as
lowercase hex. Verification recomputes the HMAC and compares with
``hmac.compare_digest``. Unknown key IDs are compared against a dummy digest so
timing does not reveal which IDs exist. Because credentials are high-entropy,
a slow password hash is unnecessary.

Configuration (environment, validated strictly; any error → fail closed)
──────────────────────────────────────────────────────────────────────
SMRITI_AGENT_KEY_SECRET : HMAC key, ≥ 32 characters, must differ from SMRITI_AUTH_SECRET.
SMRITI_AGENTS_JSON      : {"agents": [{
                              "id": "support-bot",
                              "keys": [{"id": "k7f3a9c2", "hmac": "<64 hex>",
                                        "expires": "2027-03-01T00:00:00Z", "revoked": false}],
                              "user_ids": ["support:*", "ops-console"],
                              "sources": ["conversation", "tool"],
                              "rate_per_minute": 60,
                              "response_detail": "minimal"}]}

user_ids : exact identifiers, or a prefix ending in "*" ("*" alone permits any user_id).
sources  : explicit allow-list of MemorySource values; "system" is denied unless listed.

Rotation: add a second key to the agent, switch the agent over, then remove the
old key. Revocation: set ``"revoked": true`` or delete the key entry. Settings
are cached, so configuration changes take effect after a restart.

Nothing in this module logs or returns raw keys, digests or the HMAC secret.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from app.core import config
from app.schemas.memory import MemorySource

logger = logging.getLogger(__name__)

AGENT_KEY_HEADER = "X-SmritiRakshak-Agent-Key"
KEY_PREFIX = "sra_"
SECRET_BYTES = 32  # 256 bits
MIN_HMAC_SECRET_LENGTH = 32
MAX_KEY_LENGTH = 128
KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9]{6,32}$")
AGENT_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
SECRET_PATTERN = re.compile(r"^[A-Za-z0-9_-]{43}$")  # token_urlsafe(32) length
_KEY_PATTERN = re.compile(r"^sra_([A-Za-z0-9]{6,32})_([A-Za-z0-9_-]{43})$")
USER_ID_PATTERN_RE = re.compile(r"^(\*|[^*\s]{1,256}\*?)$")


# ═══════════════════════════════════════════════════════════════════
# Key primitives
# ═══════════════════════════════════════════════════════════════════

def generate_agent_key(key_id: str | None = None) -> tuple[str, str]:
    """Return (key_id, full_key) with a fresh 256-bit secret."""
    kid = key_id or secrets.token_hex(4)
    if not KEY_ID_PATTERN.fullmatch(kid):
        raise ValueError("key_id must be 6-32 alphanumeric characters")
    return kid, f"{KEY_PREFIX}{kid}_{secrets.token_urlsafe(SECRET_BYTES)}"


def hash_agent_key(hmac_secret: str, full_key: str) -> str:
    """HMAC-SHA256 digest (lowercase hex) of a full agent key."""
    return hmac.new(hmac_secret.encode("utf-8"), full_key.encode("utf-8"), hashlib.sha256).hexdigest()


def parse_agent_key(raw: str | None) -> tuple[str, str] | None:
    """Return (key_id, full_key) if *raw* is well-formed, else None."""
    if not raw or len(raw) > MAX_KEY_LENGTH:
        return None
    match = _KEY_PATTERN.fullmatch(raw.strip())
    if not match:
        return None
    return match.group(1), raw.strip()


# ═══════════════════════════════════════════════════════════════════
# Configuration models
# ═══════════════════════════════════════════════════════════════════

class AgentKeyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    id: str
    hmac: str = Field(repr=False)
    expires: datetime | None = None
    revoked: bool = False

    @field_validator("id")
    @classmethod
    def _key_id(cls, v: str) -> str:
        if not KEY_ID_PATTERN.fullmatch(v):
            raise ValueError("key id must be 6-32 alphanumeric characters")
        return v

    @field_validator("hmac")
    @classmethod
    def _digest(cls, v: str) -> str:
        if not re.fullmatch(r"[0-9a-f]{64}", v):
            raise ValueError("hmac must be 64 lowercase hex characters")
        return v

    @field_validator("expires")
    @classmethod
    def _aware(cls, v: datetime | None) -> datetime | None:
        if v is not None and v.tzinfo is None:
            raise ValueError("expires must include a timezone (e.g. ...Z)")
        return v


class AgentConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    id: str
    keys: list[AgentKeyConfig] = Field(min_length=1)
    user_ids: list[str] = Field(min_length=1)
    sources: list[MemorySource] = Field(min_length=1)
    rate_per_minute: int = Field(default=60, ge=1, le=6000)
    response_detail: Literal["minimal", "full"] = "minimal"

    @field_validator("id")
    @classmethod
    def _agent_id(cls, v: str) -> str:
        if not AGENT_ID_PATTERN.fullmatch(v):
            raise ValueError("agent id must match [a-z0-9][a-z0-9_.-]{0,63}")
        return v

    @field_validator("user_ids")
    @classmethod
    def _patterns(cls, v: list[str]) -> list[str]:
        for pattern in v:
            if not USER_ID_PATTERN_RE.fullmatch(pattern):
                raise ValueError("user_ids entries must be exact ids or a prefix ending in '*'")
        return v


class AgentsFile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    agents: list[AgentConfig] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique(self) -> "AgentsFile":
        agent_ids = [a.id for a in self.agents]
        if len(agent_ids) != len(set(agent_ids)):
            raise ValueError("duplicate agent id")
        key_ids = [k.id for a in self.agents for k in a.keys]
        if len(key_ids) != len(set(key_ids)):
            raise ValueError("duplicate key id (key ids must be unique across agents)")
        return self


@dataclass(frozen=True)
class AgentKeyRecord:
    agent: AgentConfig
    key: AgentKeyConfig


@dataclass(frozen=True)
class AgentAuthSettings:
    secret: str = field(repr=False)
    keys: dict[str, AgentKeyRecord] = field(repr=False)
    configured: bool
    problem: str | None = None


class DuplicateJSONKeyError(ValueError):
    """Raised when a JSON object (at any depth) repeats a key."""


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict:
    """json object_pairs_hook: called for every object at every nesting level."""
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateJSONKeyError("duplicate JSON object key")
        result[key] = value
    return result


def build_agent_settings(secret: str, agents_json: str, human_secret: str = "") -> AgentAuthSettings:
    """Validate raw configuration. Any problem → configured=False (fail closed).

    Problem descriptions never contain configuration values.
    """
    def fail(problem: str) -> AgentAuthSettings:
        return AgentAuthSettings(secret="", keys={}, configured=False, problem=problem)

    if len(secret or "") < MIN_HMAC_SECRET_LENGTH:
        return fail(f"SMRITI_AGENT_KEY_SECRET is missing or shorter than {MIN_HMAC_SECRET_LENGTH} characters")
    # Compare as UTF-8 bytes: hmac.compare_digest rejects non-ASCII str (F4).
    if human_secret and hmac.compare_digest(secret.encode("utf-8"), human_secret.encode("utf-8")):
        return fail("SMRITI_AGENT_KEY_SECRET must differ from SMRITI_AUTH_SECRET")
    if not (agents_json or "").strip():
        return fail("SMRITI_AGENTS_JSON is not set")
    try:
        # Pass 1: syntax + duplicate keys at every nesting level (F5).
        json.loads(agents_json, object_pairs_hook=_reject_duplicate_keys)
        # Pass 2: strict JSON-mode validation (F6): no "off"→False, no "60"→60,
        # while ISO-8601 strings remain valid datetimes.
        parsed = AgentsFile.model_validate_json(agents_json)
    except DuplicateJSONKeyError:
        return fail("SMRITI_AGENTS_JSON contains a duplicate object key")
    except json.JSONDecodeError:
        return fail("SMRITI_AGENTS_JSON is not valid JSON")
    except ValidationError as exc:
        # Report only locations and error types, never input values.
        where = "; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['type']}" for e in exc.errors()[:5])
        return fail(f"SMRITI_AGENTS_JSON failed validation ({where})")

    keys = {k.id: AgentKeyRecord(agent=a, key=k) for a in parsed.agents for k in a.keys}
    return AgentAuthSettings(secret=secret, keys=keys, configured=True)


@lru_cache(maxsize=1)
def get_agent_settings() -> AgentAuthSettings:
    """FastAPI dependency: agent settings resolved from the environment (cached)."""
    settings = build_agent_settings(config.AGENT_KEY_SECRET, config.AGENTS_JSON, config.AUTH_SECRET)
    if not settings.configured:
        logger.warning("Agent authentication is not configured: %s. Ingestion will return 503.", settings.problem)
    return settings


# ═══════════════════════════════════════════════════════════════════
# Verification
# ═══════════════════════════════════════════════════════════════════

_DUMMY_DIGEST = "0" * 64


@dataclass(frozen=True)
class AgentPrincipal:
    agent_id: str
    key_id: str
    user_ids: tuple[str, ...]
    sources: frozenset[MemorySource]
    rate_per_minute: int
    response_detail: str

    def may_write_user(self, user_id: str) -> bool:
        for pattern in self.user_ids:
            if pattern == "*":
                return True
            if pattern.endswith("*"):
                if user_id.startswith(pattern[:-1]):
                    return True
            elif pattern == user_id:  # user_id is not secret; == handles any Unicode (F3)
                return True
        return False

    def may_use_source(self, source: MemorySource) -> bool:
        return source in self.sources


def verify_agent_key(settings: AgentAuthSettings, raw_key: str | None, now: datetime | None = None) -> AgentPrincipal | None:
    """Return the principal for a valid, active key; None otherwise (never raises)."""
    if not settings.configured:
        return None
    parsed = parse_agent_key(raw_key)
    if parsed is None:
        return None
    key_id, full_key = parsed
    record = settings.keys.get(key_id)
    computed = hash_agent_key(settings.secret, full_key)
    if record is None:
        hmac.compare_digest(computed, _DUMMY_DIGEST)  # equalise timing
        return None
    if not hmac.compare_digest(computed, record.key.hmac):
        return None
    if record.key.revoked:
        return None
    current = now or datetime.now(timezone.utc)
    if record.key.expires is not None and record.key.expires <= current:
        return None
    agent = record.agent
    return AgentPrincipal(
        agent_id=agent.id,
        key_id=key_id,
        user_ids=tuple(agent.user_ids),
        sources=frozenset(agent.sources),
        rate_per_minute=agent.rate_per_minute,
        response_detail=agent.response_detail,
    )


# ═══════════════════════════════════════════════════════════════════
# Rate limiting (per process)
# ═══════════════════════════════════════════════════════════════════

class SlidingWindowLimiter:
    """Thread-safe sliding-window counter keyed by an arbitrary string.

    In-process only: with N workers the effective limit is N × limit.
    """

    def __init__(self, window_seconds: int = 60, max_keys: int = 10_000) -> None:
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._events: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    # The *_locked helpers require self._lock to be held by the caller.

    def _prune_locked(self, key: str, now: float) -> deque[float]:
        bucket = self._events.get(key)
        if bucket is None:
            return deque()
        while bucket and bucket[0] <= now - self.window_seconds:
            bucket.popleft()
        if not bucket:
            self._events.pop(key, None)
        return bucket

    def _retry_after_locked(self, key: str, limit: int, now: float) -> int | None:
        bucket = self._prune_locked(key, now)
        if len(bucket) >= limit:
            return int(bucket[0] + self.window_seconds - now) + 1
        return None

    def _hit_locked(self, key: str, now: float) -> None:
        if key not in self._events and len(self._events) >= self.max_keys:
            stale = sorted(self._events, key=lambda k: self._events[k][-1] if self._events[k] else 0)
            for old in stale[: max(1, self.max_keys // 10)]:
                self._events.pop(old, None)
        self._events.setdefault(key, deque()).append(now)

    def retry_after(self, key: str, limit: int, now: float | None = None) -> int | None:
        now = now if now is not None else time.monotonic()
        with self._lock:
            return self._retry_after_locked(key, limit, now)

    def hit(self, key: str, now: float | None = None) -> None:
        now = now if now is not None else time.monotonic()
        with self._lock:
            self._hit_locked(key, now)

    def try_acquire(self, key: str, limit: int, now: float | None = None) -> int | None:
        """Atomically record one event if under *limit*; else return seconds to wait (F7)."""
        now = now if now is not None else time.monotonic()
        with self._lock:
            wait = self._retry_after_locked(key, limit, now)
            if wait is None:
                self._hit_locked(key, now)
            return wait

    def reset(self) -> None:
        with self._lock:
            self._events.clear()


INVALID_KEY_ATTEMPTS_PER_IP = 30  # per window, per process
agent_rate_limiter = SlidingWindowLimiter(window_seconds=60)
invalid_key_limiter = SlidingWindowLimiter(window_seconds=15 * 60)
