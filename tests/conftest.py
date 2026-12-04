"""
Shared test fixtures: deterministic, isolated authentication configuration.

Credentials and the signing secret are generated randomly per test session;
nothing is hard-coded and nothing is read from the real environment.
"""

from __future__ import annotations

import json
import secrets

import pytest

from app.core.agent_auth import (
    AgentAuthSettings,
    agent_rate_limiter,
    build_agent_settings,
    generate_agent_key,
    get_agent_settings,
    hash_agent_key,
    invalid_key_limiter,
)

from app.core.security import (
    PBKDF2_MIN_ITERATIONS,
    AuthSettings,
    build_auth_settings,
    create_access_token,
    get_auth_settings,
    hash_password,
    login_throttle,
)
from app.main import app

TEST_PASSWORDS = {
    "admin_user": secrets.token_urlsafe(18),
    "analyst_user": secrets.token_urlsafe(18),
}


def _build_test_settings() -> AuthSettings:
    entries = [
        f"admin_user:admin:{hash_password(TEST_PASSWORDS['admin_user'], PBKDF2_MIN_ITERATIONS)}",
        f"analyst_user:analyst:{hash_password(TEST_PASSWORDS['analyst_user'], PBKDF2_MIN_ITERATIONS)}",
    ]
    settings = build_auth_settings(secrets.token_urlsafe(48), ",".join(entries), 30)
    assert settings.configured, settings.problem
    return settings


_TEST_SETTINGS = _build_test_settings()

# ── Agent keys (random per session; never hard-coded) ─────────────
AGENT_HMAC_SECRET = secrets.token_urlsafe(48)
AGENT_KEYS: dict[str, str] = {}  # name -> raw key


def agent_registry(overrides: dict | None = None) -> dict:
    """Agent registry used by tests. Raw keys live only in AGENT_KEYS."""
    def entry(name: str, key_id: str, **extra) -> dict:
        if name not in AGENT_KEYS:
            AGENT_KEYS[name] = generate_agent_key(key_id)[1]
        return {"id": key_id, "hmac": hash_agent_key(AGENT_HMAC_SECRET, AGENT_KEYS[name]), **extra}

    registry = {
        "agents": [
            {   # Full-detail agent permitted to write any user via common sources.
                "id": "test-agent",
                "keys": [entry("test", "testkey01")],
                "user_ids": ["*"],
                "sources": ["conversation", "document", "tool", "unknown"],
                "rate_per_minute": 1000,
                "response_detail": "full",
            },
            {   # Minimal-response, narrowly scoped agent with rotation/revocation/expiry keys.
                "id": "support-bot",
                "keys": [
                    entry("support", "supkey01"),
                    entry("support_new", "supkey02"),
                    entry("support_revoked", "supkey03", revoked=True),
                    entry("support_expired", "supkey04", expires="2020-01-01T00:00:00Z"),
                ],
                "user_ids": ["support:*", "ops-console"],
                "sources": ["conversation"],
                "rate_per_minute": 1000,
            },
            {   # Agent explicitly allowed the system source.
                "id": "system-agent",
                "keys": [entry("system", "syskey01")],
                "user_ids": ["svc:*"],
                "sources": ["system"],
                "rate_per_minute": 3,
            },
        ]
    }
    if overrides:
        registry.update(overrides)
    return registry


_AGENT_SETTINGS = build_agent_settings(AGENT_HMAC_SECRET, json.dumps(agent_registry()))
assert _AGENT_SETTINGS.configured, _AGENT_SETTINGS.problem


def agent_headers_for(name: str) -> dict[str, str]:
    return {"X-SmritiRakshak-Agent-Key": AGENT_KEYS[name]}


@pytest.fixture(scope="session")
def auth_settings() -> AuthSettings:
    return _TEST_SETTINGS


@pytest.fixture(scope="session")
def agent_settings() -> AgentAuthSettings:
    return _AGENT_SETTINGS


@pytest.fixture(autouse=True)
def _install_test_auth(auth_settings: AuthSettings, agent_settings: AgentAuthSettings):
    """Every test runs with isolated human + agent auth and clean limiters."""
    app.dependency_overrides[get_auth_settings] = lambda: auth_settings
    app.dependency_overrides[get_agent_settings] = lambda: agent_settings
    login_throttle.reset()
    agent_rate_limiter.reset()
    invalid_key_limiter.reset()
    yield
    app.dependency_overrides.pop(get_auth_settings, None)
    app.dependency_overrides.pop(get_agent_settings, None)
    login_throttle.reset()
    agent_rate_limiter.reset()
    invalid_key_limiter.reset()


@pytest.fixture(autouse=True)
def _memory_service_singleton_has_no_instance_patches():
    """Guard against monkeypatching methods on the shared ``memory_service`` instance.

    monkeypatch.setattr(instance, "method", ...) restores the original by
    leaving a bound method in the instance __dict__, which then shadows any
    later class-level patch (this silently disabled two DB rollback tests).
    Patch ``MemoryService`` (the class) instead. Runs after monkeypatch
    teardown because it is set up first (autouse fixtures precede requested ones).
    """
    from app.services.memory_service import memory_service

    yield
    leaked = sorted(k for k, v in vars(memory_service).items() if callable(v))
    if leaked:
        for name in leaked:
            delattr(memory_service, name)
        pytest.fail(f"Test left instance-level patches on memory_service: {leaked}. Patch MemoryService instead.")


def bearer(settings: AuthSettings, username: str) -> dict[str, str]:
    token, _ = create_access_token(settings, username)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def admin_headers(auth_settings: AuthSettings) -> dict[str, str]:
    return bearer(auth_settings, "admin_user")


@pytest.fixture
def agent_headers() -> dict[str, str]:
    """Full-detail test agent (any user_id; conversation/document/tool/unknown)."""
    return agent_headers_for("test")


@pytest.fixture
def analyst_headers(auth_settings: AuthSettings) -> dict[str, str]:
    return bearer(auth_settings, "analyst_user")
