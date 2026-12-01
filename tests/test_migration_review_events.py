"""
Stage D1 — guarded migration tests for review_events and BLOCK attribution.

Database safety (never bypassed or mocked):
  1. assert_disposable_database(TEST_DATABASE_URL) runs before any engine is
     created (and again inside make_disposable_engine).
  2. The configured database name must be exactly "smritirakshak_test".
  3. Every migration runs on a connection whose current_database() has been
     verified to be exactly "smritirakshak_test" in the same transaction, and
     that connection is handed to Alembic via cfg.attributes["connection"],
     so Alembic never resolves a URL.
  4. Cleanup uses the Stage B guarded helper (identity re-checked before any
     TRUNCATE/DELETE).

The module leaves the test database at the new head revision.
"""

from __future__ import annotations

import logging
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.config import TEST_DATABASE_URL
from tests.db_safety import (
    assert_disposable_database,
    make_disposable_engine,
    truncate_security_tables,
    verify_connected_database,
)

pytestmark = pytest.mark.db

ROOT = Path(__file__).resolve().parent.parent
EXPECTED_DB = "smritirakshak_test"
BASE_REV = "1c4c4d54a307"
HEAD_REV = "3ce3a9e36bb4"
CID = "0123456789abcdef0123456789abcdef"

# ═══════════════════════════════════════════════════════════════════
# Guarded infrastructure
# ═══════════════════════════════════════════════════════════════════


@pytest.fixture(scope="module")
def engine():
    # (1) static URL validation BEFORE any engine exists
    assert_disposable_database(TEST_DATABASE_URL)
    # (2) exact expected database name
    if make_url(TEST_DATABASE_URL).database != EXPECTED_DB:
        pytest.exit(f"Migration tests only run against {EXPECTED_DB}.", returncode=3)
    eng = make_disposable_engine()  # re-validates URL, then verifies current_database()
    with eng.connect() as conn:
        if verify_connected_database(conn) != EXPECTED_DB:
            eng.dispose()
            pytest.exit(f"Connected database is not exactly {EXPECTED_DB}.", returncode=3)
    yield eng
    eng.dispose()


def _verified(conn) -> None:
    """Exact identity check on the live connection, before any migration SQL."""
    if verify_connected_database(conn) != EXPECTED_DB:
        raise AssertionError(f"refusing to migrate: not {EXPECTED_DB}")


def _alembic_config(conn) -> Config:
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.attributes["connection"] = conn
    return cfg


def migrate(engine, direction: str, target: str) -> None:
    """Run an Alembic command on a freshly verified connection, in one transaction."""
    with engine.begin() as conn:
        _verified(conn)
        cfg = _alembic_config(conn)
        (command.upgrade if direction == "up" else command.downgrade)(cfg, target)


def current_revision(engine) -> str | None:
    with engine.connect() as conn:
        _verified(conn)
        return conn.execute(text("SELECT version_num FROM alembic_version")).scalar()


def guarded_cleanup(engine) -> None:
    with Session(engine) as session:
        truncate_security_tables(session)  # Stage B guard: identity check before TRUNCATE/DELETE


@pytest.fixture(scope="module")
def at_head(engine):
    migrate(engine, "up", "head")
    assert current_revision(engine) == HEAD_REV
    yield
    # Leave the disposable database at head for the other DB modules.
    migrate(engine, "up", "head")


@pytest.fixture
def tx(engine, at_head):
    """A verified connection inside a transaction that is always rolled back."""
    conn = engine.connect()
    trans = conn.begin()
    try:
        _verified(conn)  # identity check inside this transaction, before any test SQL
        yield conn
    finally:
        trans.rollback()
        conn.close()


def _q(conn, sql, **params):
    return conn.execute(text(sql), params)


# ═══════════════════════════════════════════════════════════════════
# Row builders
# ═══════════════════════════════════════════════════════════════════

REVIEW_COLS = (
    "memory_id", "memory_user_id", "action", "outcome", "actor_username", "actor_role", "reason",
    "original_risk_score", "original_risk_level", "rescan_decision", "rescan_risk_score", "correlation_id",
)


def review_row(**overrides) -> dict:
    row = {
        "memory_id": "mem-test00000001",
        "memory_user_id": "u1",
        "action": "approve",
        "outcome": "released",
        "actor_username": "admin_user",
        "actor_role": "admin",
        "reason": "Verified benign documentation.",
        "original_risk_score": 55,
        "original_risk_level": "high",
        "rescan_decision": "flag",
        "rescan_risk_score": 35,
        "correlation_id": CID,
    }
    row.update(overrides)
    return row


def insert_review(conn, **overrides):
    row = review_row(**overrides)
    cols = ", ".join(REVIEW_COLS)
    vals = ", ".join(f":{c}" for c in REVIEW_COLS)
    return _q(conn, f"INSERT INTO review_events ({cols}) VALUES ({vals}) RETURNING id, created_at", **row).one()


_audit_seq = iter(range(10**6))


def insert_audit(conn, **overrides):
    row = {
        "id": f"aud-{next(_audit_seq):012d}",
        "reason": "test",
        "risk_score": 90,
        "risk_level": "critical",
        "user_id": "u1",
        "source": "conversation",
        "content_sha256": "0" * 64,
        "agent_id": None,
        "agent_key_id": None,
        "correlation_id": None,
    }
    row.update(overrides)
    _q(
        conn,
        "INSERT INTO security_audit_events (id, event_type, decision, reason, risk_score, risk_level, user_id, "
        "source, findings_json, content_sha256, created_at, agent_id, agent_key_id, correlation_id) VALUES "
        "(:id, 'MEMORY_BLOCKED', 'block', :reason, :risk_score, :risk_level, :user_id, :source, '[]'::jsonb, "
        ":content_sha256, now(), :agent_id, :agent_key_id, :correlation_id)",
        **row,
    )


def rejects(conn, fn, **overrides) -> bool:
    """True if the insert is rejected by the database (checked inside a savepoint)."""
    try:
        with conn.begin_nested():
            fn(conn, **overrides)
    except DBAPIError:
        return True
    return False


# ═══════════════════════════════════════════════════════════════════
# 1–3. Target validation, supplied connection, logging
# ═══════════════════════════════════════════════════════════════════


class TestTargetAndEnvironment:
    def test_configured_target_is_exactly_the_disposable_database(self):
        assert_disposable_database(TEST_DATABASE_URL)  # static, no connection
        assert make_url(TEST_DATABASE_URL).database == EXPECTED_DB

    def test_live_connection_identity(self, engine):
        with engine.connect() as conn:
            assert verify_connected_database(conn) == EXPECTED_DB

    def test_alembic_uses_supplied_connection_and_never_resolves_a_url(self, engine, at_head, monkeypatch):
        bogus = "postgresql+psycopg://nobody@prod.invalid:5432/production_db"
        monkeypatch.setenv("ALEMBIC_DATABASE_URL", bogus)
        monkeypatch.setenv("DATABASE_URL", bogus)
        monkeypatch.setattr("app.core.config.DATABASE_URL", bogus)

        def forbidden(*args, **kwargs):
            raise AssertionError("env.py tried to build an engine from a URL")

        monkeypatch.setattr("sqlalchemy.engine_from_config", forbidden)
        # Runs env.py fully on the supplied connection; would fail if any URL path were used.
        with engine.begin() as conn:
            _verified(conn)
            cfg = _alembic_config(conn)
            cfg.set_main_option("sqlalchemy.url", bogus)
            command.upgrade(cfg, "head")
            assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar() == HEAD_REV

    def test_app_logger_still_enabled_after_in_process_alembic(self, engine, at_head):
        from app.core.logging_config import configure_app_logging

        configure_app_logging()
        migrate(engine, "up", "head")  # executes env.py → fileConfig(alembic.ini)
        for name in ("app", "app.api.routes.memory", "app.services.memory_service", "app.api.agent_deps"):
            assert logging.getLogger(name).disabled is False, name
        app_logger = logging.getLogger("app")
        assert any(h.name == "smritirakshak-app-handler" for h in app_logger.handlers)
        assert app_logger.getEffectiveLevel() == logging.INFO


# ═══════════════════════════════════════════════════════════════════
# 4–5. Upgrade and schema shape
# ═══════════════════════════════════════════════════════════════════


class TestSchema:
    def test_upgrade_from_base_to_head(self, engine, at_head):
        guarded_cleanup(engine)
        migrate(engine, "down", BASE_REV)
        assert current_revision(engine) == BASE_REV
        migrate(engine, "up", "head")
        assert current_revision(engine) == HEAD_REV

    def test_review_events_columns(self, tx):
        cols = {
            r.column_name: r
            for r in _q(
                tx,
                "SELECT column_name, data_type, is_nullable, column_default, character_maximum_length "
                "FROM information_schema.columns WHERE table_name = 'review_events'",
            )
        }
        expected = {
            "id": ("uuid", "NO", None),
            "memory_id": ("character varying", "NO", 36),
            "memory_user_id": ("character varying", "NO", 256),
            "action": ("character varying", "NO", 10),
            "outcome": ("character varying", "NO", 10),
            "actor_username": ("character varying", "NO", 64),
            "actor_role": ("character varying", "NO", 20),
            "reason": ("text", "YES", None),
            "original_risk_score": ("smallint", "NO", None),
            "original_risk_level": ("character varying", "NO", 20),
            "rescan_decision": ("character varying", "YES", 20),
            "rescan_risk_score": ("smallint", "YES", None),
            "correlation_id": ("character", "NO", 32),
            "created_at": ("timestamp with time zone", "NO", None),
        }
        assert set(cols) == set(expected)
        for name, (dtype, nullable, maxlen) in expected.items():
            assert cols[name].data_type == dtype, name
            assert cols[name].is_nullable == nullable, name
            if maxlen is not None:
                assert cols[name].character_maximum_length == maxlen, name
        assert "gen_random_uuid()" in cols["id"].column_default
        assert "now()" in cols["created_at"].column_default
        assert "content_sha256" not in cols

    def test_review_events_constraints_and_no_foreign_keys(self, tx):
        rows = _q(
            tx, "SELECT conname, contype FROM pg_constraint WHERE conrelid = 'review_events'::regclass"
        ).all()
        names = {r.conname for r in rows if r.contype == "c"}
        assert names == {
            "ck_review_events_action", "ck_review_events_outcome", "ck_review_events_action_outcome",
            "ck_review_events_actor_username", "ck_review_events_actor_role", "ck_review_events_reason_length",
            "ck_review_events_approve_reason", "ck_review_events_original_score",
            "ck_review_events_rescan_decision", "ck_review_events_rescan_score", "ck_review_events_rescan_pair",
            "ck_review_events_rescan_presence", "ck_review_events_refused_block",
            "ck_review_events_released_not_block", "ck_review_events_correlation_id",
        }
        assert not [r for r in rows if r.contype == "f"], "review_events must have no foreign key"
        # CHECK constraints only (PostgreSQL 18 also lists NOT NULL constraints as contype 'n').
        check_defs = " ".join(
            r[0] for r in _q(tx, "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                                 "WHERE conrelid = 'review_events'::regclass AND contype = 'c'")
        )
        assert "original_risk_level" not in check_defs, "original_risk_level must have no value CHECK"

    def test_review_events_indexes(self, tx):
        idx = dict(_q(tx, "SELECT indexname, indexdef FROM pg_indexes WHERE tablename = 'review_events'").all())
        for name in ("idx_review_events_memory_created", "idx_review_events_actor_created",
                     "idx_review_events_created", "idx_review_events_outcome_created",
                     "uq_review_events_final_outcome"):
            assert name in idx, name
        uq = idx["uq_review_events_final_outcome"]
        assert "UNIQUE" in uq and "WHERE" in uq and "released" in uq and "rejected" in uq and "refused" not in uq

    def test_review_events_triggers(self, tx):
        trig = dict(_q(tx, "SELECT tgname, pg_get_triggerdef(oid) FROM pg_trigger "
                           "WHERE tgrelid = 'review_events'::regclass AND NOT tgisinternal").all())
        assert set(trig) == {"trg_review_events_no_update_delete", "trg_review_events_created_at"}
        guard = trig["trg_review_events_no_update_delete"]
        # PostgreSQL renders the event list in its own order ("BEFORE DELETE OR UPDATE").
        assert "BEFORE" in guard and " UPDATE" in guard and " DELETE" in guard and "INSERT" not in guard
        assert "FOR EACH ROW" in guard
        assert "BEFORE INSERT" in trig["trg_review_events_created_at"]

    def test_security_audit_events_attribution_schema(self, tx):
        cols = {
            r.column_name: r
            for r in _q(tx, "SELECT column_name, data_type, is_nullable, character_maximum_length "
                            "FROM information_schema.columns WHERE table_name = 'security_audit_events'")
        }
        assert (cols["agent_id"].data_type, cols["agent_id"].is_nullable, cols["agent_id"].character_maximum_length) \
            == ("character varying", "YES", 64)
        assert (cols["agent_key_id"].data_type, cols["agent_key_id"].is_nullable,
                cols["agent_key_id"].character_maximum_length) == ("character varying", "YES", 32)
        assert (cols["correlation_id"].data_type, cols["correlation_id"].is_nullable,
                cols["correlation_id"].character_maximum_length) == ("character", "YES", 32)
        cons = dict(_q(tx, "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
                           "WHERE conrelid = 'security_audit_events'::regclass AND contype = 'c'").all())
        assert "check_audit_decision_block" in cons  # existing BLOCK-only constraint preserved
        for name in ("ck_audit_agent_id_format", "ck_audit_agent_key_id_format",
                     "ck_audit_correlation_id_format", "ck_audit_key_requires_agent"):
            assert name in cons, name
        assert 'COLLATE "C"' in cons["ck_audit_agent_id_format"]
        assert 'COLLATE "C"' in cons["ck_audit_agent_key_id_format"]
        idx = {r[0] for r in _q(tx, "SELECT indexname FROM pg_indexes WHERE tablename = 'security_audit_events'")}
        assert {"idx_audit_agent_created", "idx_audit_correlation"} <= idx


# ═══════════════════════════════════════════════════════════════════
# 6–8. Constraints, legacy compatibility, partial unique index
# ═══════════════════════════════════════════════════════════════════

INVALID_REVIEWS = {
    "unknown action": dict(action="delete"),
    "unknown outcome": dict(outcome="approved"),
    "reject with released": dict(action="reject", outcome="released", reason=None,
                                 rescan_decision=None, rescan_risk_score=None),
    "approve with rejected": dict(outcome="rejected"),
    "approve without reason": dict(reason=None),
    "approve with short reason": dict(reason="too short"),
    "approve without rescan": dict(rescan_decision=None, rescan_risk_score=None),
    "rescan decision without score": dict(rescan_risk_score=None),
    "rescan score without decision": dict(rescan_decision=None),
    "reject with rescan fields": dict(action="reject", outcome="rejected", reason=None),
    "refused without block": dict(outcome="refused", rescan_decision="flag"),
    "released with block": dict(rescan_decision="block", rescan_risk_score=90),
    "unknown rescan decision": dict(rescan_decision="maybe"),
    "original score below 0": dict(original_risk_score=-1),
    "original score above 100": dict(original_risk_score=101),
    "rescan score above 100": dict(rescan_risk_score=101),
    "rescan score below 0": dict(rescan_risk_score=-1),
    "analyst actor": dict(actor_role="analyst"),
    "actor username with space": dict(actor_username="admin user"),
    "empty actor username": dict(actor_username=""),
    "actor username too long": dict(actor_username="a" * 65),
    "empty reason on reject": dict(action="reject", outcome="rejected", reason="",
                                   rescan_decision=None, rescan_risk_score=None),
    "reason over 1000": dict(reason="r" * 1001),
    "uppercase correlation id": dict(correlation_id=CID.upper()),
    "non-hex correlation id": dict(correlation_id="g" * 32),
    "short correlation id": dict(correlation_id="abc123"),
}


class TestReviewConstraints:
    @pytest.mark.parametrize("case", sorted(INVALID_REVIEWS))
    def test_invalid_rows_rejected(self, tx, case):
        assert rejects(tx, insert_review, **INVALID_REVIEWS[case]), case

    @pytest.mark.parametrize(
        "overrides",
        [
            dict(),                                                       # approve → released
            dict(outcome="refused", rescan_decision="block", rescan_risk_score=40),
            dict(action="reject", outcome="rejected", reason=None, rescan_decision=None, rescan_risk_score=None),
            dict(action="reject", outcome="rejected", reason="Confirmed malicious.",
                 rescan_decision=None, rescan_risk_score=None),
            dict(reason="x" * 10),                                        # exact minimum
            dict(reason="y" * 1000),                                      # exact maximum
            dict(original_risk_score=0, rescan_decision="allow", rescan_risk_score=0),
            dict(original_risk_score=100, rescan_decision="quarantine", rescan_risk_score=100),
        ],
    )
    def test_valid_rows_accepted(self, tx, overrides):
        assert not rejects(tx, insert_review, **overrides)

    def test_legacy_values_accepted(self, tx):
        assert not rejects(tx, insert_review, original_risk_level="CRIT!!legacy", memory_user_id="")
        assert not rejects(tx, insert_review, memory_id="mem-legacy0002", original_risk_level="")

    def test_partial_unique_index(self, tx):
        assert not rejects(tx, insert_review, memory_id="mem-uq01")
        assert rejects(tx, insert_review, memory_id="mem-uq01")                          # second release
        assert rejects(tx, insert_review, memory_id="mem-uq01", action="reject", outcome="rejected",
                       reason=None, rescan_decision=None, rescan_risk_score=None)        # release then reject
        refused = dict(memory_id="mem-uq02", outcome="refused", rescan_decision="block", rescan_risk_score=40)
        for _ in range(3):
            assert not rejects(tx, insert_review, **refused)                             # repeated refusals
        assert not rejects(tx, insert_review, memory_id="mem-uq02")                      # then one release


class TestAttributionConstraints:
    @pytest.mark.parametrize("agent_id", ["a", "a" * 64, "support-bot", "bot_1.v2", "0agent"])
    def test_valid_agent_ids(self, tx, agent_id):
        assert not rejects(tx, insert_audit, agent_id=agent_id)

    @pytest.mark.parametrize("agent_id", ["Agent", "agenté", "é", "-agent", ".agent", "a" * 65, "ag ent", ""])
    def test_invalid_agent_ids(self, tx, agent_id):
        assert rejects(tx, insert_audit, agent_id=agent_id)

    @pytest.mark.parametrize("key_id", ["abcdef", "A1" * 16, "Key123"])
    def test_valid_key_ids(self, tx, key_id):
        assert not rejects(tx, insert_audit, agent_id="support-bot", agent_key_id=key_id)

    @pytest.mark.parametrize("key_id", ["abcde", "a" * 33, "key-01", "kéy123", ""])
    def test_invalid_key_ids(self, tx, key_id):
        assert rejects(tx, insert_audit, agent_id="support-bot", agent_key_id=key_id)

    def test_key_id_requires_agent_id(self, tx):
        assert rejects(tx, insert_audit, agent_key_id="abcdef12")

    @pytest.mark.parametrize("cid", [CID.upper(), "g" * 32, "abc"])
    def test_invalid_correlation_id(self, tx, cid):
        assert rejects(tx, insert_audit, correlation_id=cid)

    def test_null_attribution_still_valid(self, tx):
        assert not rejects(tx, insert_audit)                       # historical / non-agent rows
        assert not rejects(tx, insert_audit, agent_id="support-bot", agent_key_id="supkey01", correlation_id=CID)


# ═══════════════════════════════════════════════════════════════════
# 9–10. Append-only triggers and server timestamp
# ═══════════════════════════════════════════════════════════════════


class TestTriggers:
    def test_insert_allowed_update_and_delete_rejected(self, tx):
        event_id, _ = insert_review(tx, memory_id="mem-trg01")
        for sql in ("UPDATE review_events SET reason = 'Tampered reason text' WHERE id = :id",
                    "DELETE FROM review_events WHERE id = :id"):
            with pytest.raises(DBAPIError) as exc:
                with tx.begin_nested():
                    _q(tx, sql, id=event_id)
            assert getattr(exc.value.orig, "sqlstate", None) == "42501"
            assert "append-only" in str(exc.value.orig)
        row = _q(tx, "SELECT reason FROM review_events WHERE id = :id", id=event_id).one()
        assert row.reason == "Verified benign documentation."

    def test_delete_matching_no_rows_is_noop(self, tx):
        with tx.begin_nested():
            result = _q(tx, "DELETE FROM review_events WHERE memory_id = 'mem-does-not-exist'")
        assert result.rowcount == 0

    def test_server_timestamp_overrides_supplied_value(self, tx):
        cols = ", ".join(REVIEW_COLS) + ", created_at"
        vals = ", ".join(f":{c}" for c in REVIEW_COLS) + ", '2000-01-01T00:00:00Z'"
        created, now = _q(
            tx,
            f"INSERT INTO review_events ({cols}) VALUES ({vals}) RETURNING created_at, now()",
            **review_row(memory_id="mem-ts01"),
        ).one()
        assert created == now
        assert created.year != 2000


# ═══════════════════════════════════════════════════════════════════
# 11–14. Downgrade policy and lifecycle (runs last in this module)
# ═══════════════════════════════════════════════════════════════════


def _schema_snapshot(engine) -> dict:
    with engine.connect() as conn:
        _verified(conn)
        return {
            "rev": conn.execute(text("SELECT version_num FROM alembic_version")).scalar(),
            "table": conn.execute(text("SELECT to_regclass('public.review_events')")).scalar(),
            "triggers": sorted(r[0] for r in conn.execute(text(
                "SELECT tgname FROM pg_trigger WHERE NOT tgisinternal AND tgname LIKE 'trg_review_events%'"))),
            "functions": sorted(r[0] for r in conn.execute(text(
                "SELECT proname FROM pg_proc WHERE proname LIKE 'review_events_%'"))),
            "audit_cols": sorted(r[0] for r in conn.execute(text(
                "SELECT column_name FROM information_schema.columns WHERE table_name = 'security_audit_events' "
                "AND column_name IN ('agent_id', 'agent_key_id', 'correlation_id')"))),
            "audit_idx": sorted(r[0] for r in conn.execute(text(
                "SELECT indexname FROM pg_indexes WHERE tablename = 'security_audit_events' "
                "AND indexname IN ('idx_audit_agent_created', 'idx_audit_correlation')"))),
            "block_check": conn.execute(text(
                "SELECT count(*) FROM pg_constraint WHERE conname = 'check_audit_decision_block'")).scalar(),
        }


HEAD_SNAPSHOT = {
    "rev": HEAD_REV,
    "table": "review_events",
    "triggers": ["trg_review_events_created_at", "trg_review_events_no_update_delete"],
    "functions": ["review_events_append_only", "review_events_set_created_at"],
    "audit_cols": ["agent_id", "agent_key_id", "correlation_id"],
    "audit_idx": ["idx_audit_agent_created", "idx_audit_correlation"],
    "block_check": 1,
}
BASE_SNAPSHOT = {
    "rev": BASE_REV, "table": None, "triggers": [], "functions": [], "audit_cols": [], "audit_idx": [],
    "block_check": 1,
}


def _commit(engine, fn, **kw):
    with engine.begin() as conn:
        _verified(conn)
        fn(conn, **kw)


class TestDowngradeLifecycle:
    def test_downgrade_refused_with_review_events(self, engine, at_head):
        guarded_cleanup(engine)
        _commit(engine, insert_review, memory_id="mem-dg01")
        with pytest.raises(DBAPIError) as exc:
            migrate(engine, "down", BASE_REV)
        assert "review_events contains audit records" in str(exc.value)
        assert _schema_snapshot(engine) == HEAD_SNAPSHOT
        guarded_cleanup(engine)

    @pytest.mark.parametrize(
        "attribution",
        [
            dict(agent_id="support-bot"),
            dict(agent_id="support-bot", agent_key_id="supkey01"),
            dict(correlation_id=CID),
        ],
    )
    def test_downgrade_refused_with_attribution_data(self, engine, at_head, attribution):
        guarded_cleanup(engine)
        _commit(engine, insert_audit, **attribution)
        with pytest.raises(DBAPIError) as exc:
            migrate(engine, "down", BASE_REV)
        assert "agent attribution data" in str(exc.value)
        assert _schema_snapshot(engine) == HEAD_SNAPSHOT
        guarded_cleanup(engine)

    def test_downgrade_allowed_with_unattributed_audit_rows(self, engine, at_head):
        guarded_cleanup(engine)
        _commit(engine, insert_audit)  # historical-style row: all attribution NULL
        migrate(engine, "down", BASE_REV)
        assert _schema_snapshot(engine) == BASE_SNAPSHOT
        migrate(engine, "up", "head")
        guarded_cleanup(engine)

    def test_cleanup_then_downgrade_when_empty_then_upgrade_again(self, engine, at_head):
        _commit(engine, insert_review, memory_id="mem-dg02")
        guarded_cleanup(engine)  # identity-verified TRUNCATE of review_events
        with engine.connect() as conn:
            _verified(conn)
            assert conn.execute(text("SELECT count(*) FROM review_events")).scalar() == 0
        migrate(engine, "down", BASE_REV)
        assert _schema_snapshot(engine) == BASE_SNAPSHOT
        guarded_cleanup(engine)  # works below head too (review_events absent → skipped)
        migrate(engine, "up", "head")
        assert _schema_snapshot(engine) == HEAD_SNAPSHOT

    def test_final_state_is_head(self, engine, at_head):
        assert current_revision(engine) == HEAD_REV
