"""
Disposable-database safety guard for destructive integration tests.

The DB-backed test modules DELETE every row from the four memory/security
tables. These helpers make sure that can only ever happen against a clearly
disposable, local ``*_test`` PostgreSQL database.

Layers
──────
1. ``assert_disposable_database(url)`` — static check of the configured URL
   *before any connection is made*:
     • PostgreSQL driver
     • explicit host in {localhost, 127.0.0.1, ::1}
     • database name ends with ``_test``
     • not the same database as the application's DATABASE_URL
2. ``make_disposable_engine()`` — runs the static check, then connects once
   and verifies ``current_database()`` server-side (catches proxies, service
   files or connection poolers routing elsewhere). Unsafe → the whole pytest
   session aborts (``pytest.exit``); unreachable → the test is skipped.
3. ``truncate_security_tables(session)`` — re-verifies ``current_database()``
   on the *same session* immediately before issuing any TRUNCATE or DELETE.
   ``review_events`` is append-only (its triggers reject DELETE), so it is
   emptied with TRUNCATE — only after that verification, and only if the
   table exists at the current migration revision. The four original tables
   are still cleared with DELETE.

Messages never include passwords.
"""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import ArgumentError, OperationalError
from sqlalchemy.orm import Session

from app.core.config import DATABASE_URL, TEST_DATABASE_URL

LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
REQUIRED_SUFFIX = "_test"
DESTRUCTIVE_TABLES = (
    "trusted_memories",
    "pending_review_memories",
    "quarantined_memories",
    "security_audit_events",
)
# Append-only tables (DELETE is rejected by triggers): emptied with TRUNCATE.
TRUNCATE_TABLES = ("review_events",)


class UnsafeTestDatabaseError(RuntimeError):
    """Raised when a test database target is not clearly disposable."""


def _safe(url_text: str) -> str:
    """Render a URL for messages with the password hidden."""
    try:
        return make_url(url_text).render_as_string(hide_password=True)
    except Exception:  # noqa: BLE001 - never echo an unparseable (possibly secret) value
        return "<unparseable URL>"


def assert_disposable_database(test_url: str, app_url: str = DATABASE_URL) -> None:
    """Static safety check. Raises UnsafeTestDatabaseError if *test_url* is unsafe."""
    if not test_url:
        raise UnsafeTestDatabaseError("TEST_DATABASE_URL is empty.")
    try:
        url = make_url(test_url)
    except ArgumentError:
        raise UnsafeTestDatabaseError("TEST_DATABASE_URL could not be parsed.") from None

    if not url.drivername.startswith("postgresql"):
        raise UnsafeTestDatabaseError(f"Test database must be PostgreSQL: {_safe(test_url)}")
    if (url.host or "").lower() not in LOCAL_HOSTS:
        raise UnsafeTestDatabaseError(
            f"Test database host must be one of {sorted(LOCAL_HOSTS)}: {_safe(test_url)}"
        )
    if not url.database or not url.database.endswith(REQUIRED_SUFFIX):
        raise UnsafeTestDatabaseError(
            f"Test database name must end with '{REQUIRED_SUFFIX}': {_safe(test_url)}"
        )

    try:
        app = make_url(app_url) if app_url else None
    except ArgumentError:
        app = None
    if app is not None and app.database == url.database:
        raise UnsafeTestDatabaseError(
            f"Test database must differ from the application database: {_safe(test_url)}"
        )


def verify_connected_database(conn_or_session) -> str:
    """Server-side check: the live connection really is a ``*_test`` database."""
    name = conn_or_session.execute(text("SELECT current_database()")).scalar()
    if not isinstance(name, str) or not name.endswith(REQUIRED_SUFFIX):
        raise UnsafeTestDatabaseError(
            f"Connected database {name!r} is not a '*{REQUIRED_SUFFIX}' database."
        )
    return name


def make_disposable_engine(test_url: str | None = None) -> Engine:
    """Create an engine for destructive tests, or abort/skip safely.

    • Unsafe configuration → ``pytest.exit`` (aborts the whole run, never silent).
    • Database unreachable → ``pytest.skip``.
    """
    target = TEST_DATABASE_URL if test_url is None else test_url
    try:
        assert_disposable_database(target)
    except UnsafeTestDatabaseError as exc:
        pytest.exit(f"Refusing to run destructive DB tests: {exc}", returncode=3)

    engine = create_engine(target, pool_pre_ping=True)
    try:
        with engine.connect() as conn:
            verify_connected_database(conn)
    except UnsafeTestDatabaseError as exc:
        engine.dispose()
        pytest.exit(f"Refusing to run destructive DB tests: {exc}", returncode=3)
    except OperationalError:
        engine.dispose()
        pytest.skip(f"Disposable test database unreachable: {_safe(target)}")
    return engine


def truncate_security_tables(session: Session) -> None:
    """Empty the memory/security tables after re-verifying the target database.

    The identity check runs first, on the same session; if it fails, nothing
    is truncated or deleted and the run aborts.
    """
    try:
        verify_connected_database(session)
    except UnsafeTestDatabaseError as exc:
        session.rollback()
        pytest.exit(f"Refusing to TRUNCATE/DELETE: {exc}", returncode=3)
    for table in TRUNCATE_TABLES:
        # Only present at migration head; skip cleanly if a migration test has
        # downgraded the schema. Table names are constants above.
        if session.execute(text(f"SELECT to_regclass('public.{table}')")).scalar() is not None:
            session.execute(text(f"TRUNCATE TABLE {table}"))
    for table in DESTRUCTIVE_TABLES:
        session.execute(text(f"DELETE FROM {table}"))  # table names are constants above
    session.commit()
