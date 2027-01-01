"""
Regression tests for the Stage A security follow-up (findings F1–F7).

No database: the DB dependency is a Mock. No timing-based assertions:
the concurrency test uses a barrier and checks exact counts.
"""

from __future__ import annotations

import json
import logging
import threading
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core import agent_auth
from app.core.agent_auth import (
    AGENT_KEY_HEADER,
    SlidingWindowLimiter,
    build_agent_settings,
    get_agent_settings,
    verify_agent_key,
)
from app.core.logging_config import APP_LOGGER_NAME, configure_app_logging, resolve_level
from app.db.session import get_db
from app.main import app, create_app
from app.services.memory_service import memory_service
from tests.conftest import AGENT_HMAC_SECRET, AGENT_KEYS, agent_headers_for, agent_registry

BENIGN = {"content": "User prefers dark mode.", "source": "conversation", "user_id": "support:42"}
BAD_KEY = {AGENT_KEY_HEADER: "sra_testkey01_" + "C" * 43}


@pytest.fixture
def db() -> Mock:
    return Mock(spec=Session)


@pytest.fixture
def client(db: Mock):
    memory_service.clear()
    app.dependency_overrides[get_db] = lambda: db
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.pop(get_db, None)
    memory_service.clear()


def _registry_json(mutate=None) -> str:
    reg = agent_registry()
    if mutate:
        mutate(reg)
    return json.dumps(reg)


# ═══════════════════════════════════════════════════════════════════
# F1 — invalid-key throttling must not block valid agents
# ═══════════════════════════════════════════════════════════════════

class TestF1InvalidKeyThrottle:
    def _exhaust(self, client):
        for _ in range(agent_auth.INVALID_KEY_ATTEMPTS_PER_IP):
            assert client.post("/api/memories", json=BENIGN, headers=BAD_KEY).status_code == 401
        assert client.post("/api/memories", json=BENIGN, headers=BAD_KEY).status_code == 429

    def test_valid_agent_authenticates_after_ip_threshold_reached(self, client):
        self._exhaust(client)
        res = client.post("/api/memories", json=BENIGN, headers=agent_headers_for("support"))
        assert res.status_code == 201
        # The failure throttle is still active for invalid keys from this IP.
        assert client.post("/api/memories", json=BENIGN, headers=BAD_KEY).status_code == 429
        assert client.post("/api/memories", json=BENIGN).status_code == 429

    def test_valid_requests_do_not_consume_failure_budget(self, client):
        for _ in range(agent_auth.INVALID_KEY_ATTEMPTS_PER_IP + 5):
            assert client.post("/api/memories", json=BENIGN, headers=agent_headers_for("support")).status_code == 201
        assert client.post("/api/memories", json=BENIGN, headers=BAD_KEY).status_code == 401

    def test_valid_agent_still_subject_to_own_rate_limit_after_threshold(self, client):
        self._exhaust(client)
        body = {**BENIGN, "source": "system", "user_id": "svc:cron"}
        for _ in range(3):  # system-agent rate_per_minute=3
            assert client.post("/api/memories", json=body, headers=agent_headers_for("system")).status_code == 201
        res = client.post("/api/memories", json=body, headers=agent_headers_for("system"))
        assert res.status_code == 429
        assert res.json()["detail"] == "Agent rate limit exceeded. Try again later."


# ═══════════════════════════════════════════════════════════════════
# F2 — audit INFO events reach the configured application handler
# ═══════════════════════════════════════════════════════════════════

class _ListHandler(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record):
        self.records.append(record)


class TestF2Logging:
    def test_app_factory_configures_app_logger_at_info(self):
        create_app()
        logger = logging.getLogger(APP_LOGGER_NAME)
        assert logger.level == logging.INFO
        assert logging.getLogger("app.api.routes.memory").getEffectiveLevel() == logging.INFO
        assert logger.propagate is False
        app_handlers = [h for h in logger.handlers if h.name == "smritirakshak-app-handler"]
        assert len(app_handlers) == 1

    def test_configuration_is_idempotent_and_leaves_root_and_uvicorn_alone(self):
        root, uv = logging.getLogger(), logging.getLogger("uvicorn")
        before = (list(root.handlers), root.level, list(uv.handlers), uv.level)
        for _ in range(3):
            create_app()
            configure_app_logging()
        assert sum(h.name == "smritirakshak-app-handler" for h in logging.getLogger(APP_LOGGER_NAME).handlers) == 1
        assert (list(root.handlers), root.level, list(uv.handlers), uv.level) == before

    def test_uvicorn_default_config_does_not_disable_app_logger(self):
        import logging.config

        from uvicorn.config import LOGGING_CONFIG

        configure_app_logging()
        logging.config.dictConfig(LOGGING_CONFIG)  # what uvicorn applies at startup
        logger = logging.getLogger(APP_LOGGER_NAME)
        assert not logging.getLogger("app.api.routes.memory").disabled
        assert any(h.name == "smritirakshak-app-handler" for h in logger.handlers)
        assert logger.getEffectiveLevel() == logging.INFO

    @pytest.mark.parametrize("raw,expected", [("debug", logging.DEBUG), ("WARNING", logging.WARNING),
                                               ("", logging.INFO), ("nonsense", logging.INFO), (None, logging.INFO)])
    def test_level_resolution(self, raw, expected):
        assert resolve_level(raw) == expected

    def test_ingestion_audit_event_emitted_through_app_handler(self, client):
        create_app()  # real configured path
        logger = logging.getLogger(APP_LOGGER_NAME)
        capture = _ListHandler()
        logger.addHandler(capture)  # sibling of the configured handler, same logger/level
        try:
            res = client.post("/api/memories", json=BENIGN, headers=agent_headers_for("support"))
        finally:
            logger.removeHandler(capture)
        assert res.status_code == 201
        audit = [r.getMessage() for r in capture.records
                 if r.name == "app.api.routes.memory" and r.levelno == logging.INFO]
        assert any("agent=support-bot" in m and "decision=allow" in m and res.json()["correlation_id"] in m
                   for m in audit), audit
        joined = "\n".join(r.getMessage() for r in capture.records)
        assert AGENT_KEYS["support"] not in joined and BENIGN["content"] not in joined


# ═══════════════════════════════════════════════════════════════════
# F3 / F4 — Unicode inputs never raise
# ═══════════════════════════════════════════════════════════════════

class TestF3F4Unicode:
    @pytest.mark.parametrize("user_id", ["opsé", "ops-consoleé", "ｏｐｓ-console", "用户", "support​:1"])
    def test_unicode_user_id_outside_scope_is_403_not_500(self, client, db, user_id):
        res = client.post("/api/memories", json={**BENIGN, "user_id": user_id}, headers=agent_headers_for("support"))
        assert res.status_code == 403
        db.add.assert_not_called()

    def test_unicode_user_id_inside_scope_allowed(self, client):
        def scope(reg):
            reg["agents"][1]["user_ids"] = ["café-console", "支持:*"]
        app.dependency_overrides[get_agent_settings] = lambda: build_agent_settings(AGENT_HMAC_SECRET, _registry_json(scope))
        for uid in ("café-console", "支持:42"):
            res = client.post("/api/memories", json={**BENIGN, "user_id": uid}, headers=agent_headers_for("support"))
            assert res.status_code == 201, uid

    def test_unicode_agent_secret_accepted_and_verifies(self):
        secret = "ключ-секрет-" + "é" * 30
        # Must not raise for a non-ASCII secret; "{}" is an invalid registry → fail closed.
        assert build_agent_settings(secret, "{}", human_secret="h" * 40).configured is False
        from app.core.agent_auth import generate_agent_key, hash_agent_key
        _, raw = generate_agent_key("unikey001")
        reg = {"agents": [{"id": "uni", "keys": [{"id": "unikey001", "hmac": hash_agent_key(secret, raw)}],
                           "user_ids": ["*"], "sources": ["tool"]}]}
        s = build_agent_settings(secret, json.dumps(reg), human_secret="human-" + "x" * 40)
        assert s.configured and verify_agent_key(s, raw).agent_id == "uni"

    def test_unicode_secret_equal_to_human_secret_rejected(self):
        secret = "秘密" * 20
        s = build_agent_settings(secret, _registry_json(), human_secret=secret)
        assert not s.configured and "differ" in s.problem

    def test_secret_comparison_still_constant_time(self, monkeypatch):
        calls = []
        real = agent_auth.hmac.compare_digest
        monkeypatch.setattr(agent_auth.hmac, "compare_digest", lambda a, b: calls.append((type(a), type(b))) or real(a, b))
        build_agent_settings("é" * 40, _registry_json(), human_secret="ö" * 40)
        assert calls and all(t == (bytes, bytes) for t in calls)


# ═══════════════════════════════════════════════════════════════════
# F5 — duplicate JSON keys rejected at every nesting level
# ═══════════════════════════════════════════════════════════════════

HEX = "0" * 64


class TestF5DuplicateKeys:
    @pytest.mark.parametrize(
        "raw",
        [
            '{"agents": [], "agents": []}',
            '{"agents": [{"id": "a", "keys": [{"id": "abcdef12", "hmac": "' + HEX + '"}], '
            '"user_ids": ["*"], "sources": ["conversation"], "sources": ["system"]}]}',
            '{"agents": [{"id": "a", "keys": [{"id": "abcdef12", "hmac": "' + HEX + '", "revoked": true, "revoked": false}], '
            '"user_ids": ["*"], "sources": ["tool"]}]}',
            '{"agents": [{"id": "a", "id": "b", "keys": [{"id": "abcdef12", "hmac": "' + HEX + '"}], '
            '"user_ids": ["*"], "sources": ["tool"]}]}',
        ],
    )
    def test_duplicate_keys_fail_closed(self, raw):
        s = build_agent_settings(AGENT_HMAC_SECRET, raw)
        assert not s.configured and s.keys == {}
        assert "duplicate" in s.problem

    def test_problem_message_has_no_values(self):
        raw = '{"agents": [{"id": "a", "keys": [{"id": "abcdef12", "hmac": "' + HEX + '"}], ' \
              '"user_ids": ["SECRETUSER"], "user_ids": ["*"], "sources": ["tool"]}]}'
        s = build_agent_settings(AGENT_HMAC_SECRET, raw)
        assert not s.configured and "SECRETUSER" not in s.problem


# ═══════════════════════════════════════════════════════════════════
# F6 — strict configuration types
# ═══════════════════════════════════════════════════════════════════

class TestF6StrictTypes:
    @pytest.mark.parametrize(
        "path,value",
        [
            (("keys", 0, "revoked"), "off"),
            (("keys", 0, "revoked"), "false"),
            (("keys", 0, "revoked"), 0),
            (("keys", 0, "revoked"), 1),
            (("rate_per_minute",), "60"),
            (("rate_per_minute",), 60.0),
            (("rate_per_minute",), True),
            (("response_detail",), 1),
            (("user_ids",), "support:*"),
            (("sources",), "conversation"),
        ],
    )
    def test_malformed_types_rejected(self, path, value):
        def mutate(reg):
            target = reg["agents"][1]
            for p in path[:-1]:
                target = target[p]
            target[path[-1]] = value
        s = build_agent_settings(AGENT_HMAC_SECRET, _registry_json(mutate))
        assert not s.configured and s.keys == {}

    def test_existing_valid_configuration_still_accepted(self, agent_settings):
        assert agent_settings.configured
        s = build_agent_settings(AGENT_HMAC_SECRET, _registry_json())
        assert s.configured
        assert s.keys["supkey03"].key.revoked is True
        assert s.keys["supkey04"].key.expires.year == 2020
        assert s.keys["supkey01"].agent.rate_per_minute == 1000

    def test_explicit_boolean_and_integer_accepted(self):
        def mutate(reg):
            reg["agents"][1]["keys"][0]["revoked"] = False
            reg["agents"][1]["rate_per_minute"] = 60
        assert build_agent_settings(AGENT_HMAC_SECRET, _registry_json(mutate)).configured


# ═══════════════════════════════════════════════════════════════════
# F7 — atomic check-and-record
# ═══════════════════════════════════════════════════════════════════

class TestF7AtomicLimiter:
    def test_concurrent_acquires_never_exceed_limit(self):
        limiter = SlidingWindowLimiter(window_seconds=3600)
        limit, threads_n = 5, 64
        barrier = threading.Barrier(threads_n)
        results: list[int | None] = []
        lock = threading.Lock()

        def worker():
            barrier.wait()
            r = limiter.try_acquire("agent|x", limit, now=1000.0)
            with lock:
                results.append(r)

        threads = [threading.Thread(target=worker) for _ in range(threads_n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert sum(r is None for r in results) == limit
        assert len(limiter._events["agent|x"]) == limit

    def test_check_and_record_happen_under_one_lock(self, monkeypatch):
        limiter = SlidingWindowLimiter()

        class CountingLock:
            def __init__(self):
                self.inner, self.acquisitions = threading.Lock(), 0

            def __enter__(self):
                self.inner.acquire()
                self.acquisitions += 1

            def __exit__(self, *a):
                self.inner.release()

        counting = CountingLock()
        limiter._lock = counting
        limiter.try_acquire("k", 10, now=1.0)
        assert counting.acquisitions == 1

    def test_window_expiry_still_works(self):
        limiter = SlidingWindowLimiter(window_seconds=60)
        assert limiter.try_acquire("k", 1, now=0.0) is None
        assert limiter.try_acquire("k", 1, now=30.0) == 31
        assert limiter.try_acquire("k", 1, now=61.0) is None
