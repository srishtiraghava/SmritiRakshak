"""
Unit tests for the disposable-database guard (tests/db_safety.py).

These tests never open a database connection: the static checks are pure,
and the connected-database check uses a stub.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from tests import db_safety
from tests.db_safety import (
    UnsafeTestDatabaseError,
    assert_disposable_database,
    verify_connected_database,
)

APP = "postgresql+psycopg://postgres@localhost:5432/smritirakshak"


class TestStaticGuard:
    @pytest.mark.parametrize(
        "url",
        [
            "postgresql+psycopg://postgres@localhost:5432/smritirakshak_test",
            "postgresql+psycopg://u:pw@127.0.0.1/other_test",
            "postgresql://u@[::1]:5432/x_test",
        ],
    )
    def test_accepts_local_test_databases(self, url):
        assert_disposable_database(url, APP)

    @pytest.mark.parametrize(
        "url",
        [
            "",
            "not a url",
            "postgresql+psycopg://u@db.example.com:5432/smritirakshak_test",   # remote host
            "postgresql+psycopg://u@10.0.0.5/smritirakshak_test",              # LAN host
            "postgresql+psycopg:///smritirakshak_test",                        # no explicit host
            "postgresql+psycopg://u@localhost:5432/smritirakshak",             # no _test suffix
            "postgresql+psycopg://u@localhost:5432/test_smritirakshak",        # prefix, not suffix
            "postgresql+psycopg://u@localhost:5432/",                          # no database
            "sqlite:///tmp/x_test",                                            # not PostgreSQL
        ],
    )
    def test_rejects_unsafe_targets(self, url):
        with pytest.raises(UnsafeTestDatabaseError):
            assert_disposable_database(url, APP)

    def test_rejects_same_database_as_application(self):
        same = "postgresql+psycopg://u@localhost:5432/shared_test"
        with pytest.raises(UnsafeTestDatabaseError):
            assert_disposable_database(same, same)

    def test_error_message_hides_password(self):
        with pytest.raises(UnsafeTestDatabaseError) as exc:
            assert_disposable_database("postgresql+psycopg://u:s3cr3tpw@prod.example.com/app", APP)
        assert "s3cr3tpw" not in str(exc.value)


class TestConnectedDatabaseCheck:
    def _conn(self, name):
        conn = MagicMock()
        conn.execute.return_value.scalar.return_value = name
        return conn

    def test_accepts_test_database(self):
        assert verify_connected_database(self._conn("smritirakshak_test")) == "smritirakshak_test"

    @pytest.mark.parametrize("name", ["smritirakshak", "postgres", None])
    def test_rejects_non_test_database(self, name):
        with pytest.raises(UnsafeTestDatabaseError):
            verify_connected_database(self._conn(name))


class TestDestructiveHelpers:
    def test_unsafe_url_aborts_before_connecting(self, monkeypatch):
        create = MagicMock()
        monkeypatch.setattr(db_safety, "create_engine", create)
        with pytest.raises(pytest.exit.Exception):
            db_safety.make_disposable_engine("postgresql+psycopg://u@prod.example.com/app")
        create.assert_not_called()

    def test_server_side_mismatch_aborts(self, monkeypatch):
        engine = MagicMock()
        conn = engine.connect.return_value.__enter__.return_value
        conn.execute.return_value.scalar.return_value = "smritirakshak"  # routed to the real DB
        monkeypatch.setattr(db_safety, "create_engine", lambda *a, **k: engine)
        with pytest.raises(pytest.exit.Exception):
            db_safety.make_disposable_engine("postgresql+psycopg://u@localhost/x_test")
        engine.dispose.assert_called_once()

    def test_truncate_refuses_without_issuing_delete(self):
        session = MagicMock()
        session.execute.return_value.scalar.return_value = "smritirakshak"
        with pytest.raises(pytest.exit.Exception):
            db_safety.truncate_security_tables(session)
        executed = [str(c.args[0]) for c in session.execute.call_args_list]
        assert not any("DELETE" in sql for sql in executed)
        assert not any("TRUNCATE" in sql for sql in executed)
        assert executed == ["SELECT current_database()"]
        session.commit.assert_not_called()
        session.rollback.assert_called_once()

    @staticmethod
    def _session(review_events_exists: bool):
        """Stub session: correct identity; to_regclass reports table presence."""
        session = MagicMock()

        def execute(stmt):
            sql = str(stmt)
            result = MagicMock()
            if "current_database" in sql:
                result.scalar.return_value = "smritirakshak_test"
            elif "to_regclass" in sql:
                result.scalar.return_value = "review_events" if review_events_exists else None
            return result

        session.execute.side_effect = execute
        return session

    def test_truncate_deletes_only_after_verification(self):
        session = self._session(review_events_exists=True)
        db_safety.truncate_security_tables(session)
        executed = [str(c.args[0]) for c in session.execute.call_args_list]
        assert executed[0] == "SELECT current_database()"
        assert executed[1:] == (
            ["SELECT to_regclass('public.review_events')", "TRUNCATE TABLE review_events"]
            + [f"DELETE FROM {t}" for t in db_safety.DESTRUCTIVE_TABLES]
        )
        session.commit.assert_called_once()

    def test_review_events_is_truncated_never_deleted(self):
        session = self._session(review_events_exists=True)
        db_safety.truncate_security_tables(session)
        executed = [str(c.args[0]) for c in session.execute.call_args_list]
        assert "DELETE FROM review_events" not in executed
        assert db_safety.TRUNCATE_TABLES == ("review_events",)
        assert "review_events" not in db_safety.DESTRUCTIVE_TABLES

    def test_missing_review_events_table_is_skipped(self):
        # e.g. after a migration test downgraded below the D1 revision
        session = self._session(review_events_exists=False)
        db_safety.truncate_security_tables(session)
        executed = [str(c.args[0]) for c in session.execute.call_args_list]
        assert not any("TRUNCATE" in sql for sql in executed)
        assert executed[-len(db_safety.DESTRUCTIVE_TABLES):] == [
            f"DELETE FROM {t}" for t in db_safety.DESTRUCTIVE_TABLES
        ]

    def test_original_four_tables_still_use_delete(self):
        assert db_safety.DESTRUCTIVE_TABLES == (
            "trusted_memories", "pending_review_memories", "quarantined_memories", "security_audit_events",
        )
