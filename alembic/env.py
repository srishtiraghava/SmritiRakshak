"""
SmritiRakshak — Alembic Environment Configuration
"""

from __future__ import annotations

import os
from logging.config import fileConfig

from sqlalchemy import engine_from_config, pool

from alembic import context
from app.core.config import DATABASE_URL
from app.db.base import Base
import app.db.models  # noqa: F401 - Register models with metadata

config = context.config

if config.config_file_name is not None:
    # disable_existing_loggers=False: when Alembic runs in-process (e.g. guarded
    # migration tests), the default (True) would silently disable the app.* audit
    # loggers configured by app/core/logging_config.py.
    fileConfig(config.config_file_name, disable_existing_loggers=False)

target_metadata = Base.metadata


def get_url() -> str:
    """Return database URL from env/config, allowing test overrides."""
    return os.getenv("ALEMBIC_DATABASE_URL") or os.getenv("DATABASE_URL") or DATABASE_URL


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode."""
    url = get_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_with_connection(connection) -> None:
    """Run migrations on a caller-supplied, already-validated connection.

    No database URL is read or resolved on this path: not ALEMBIC_DATABASE_URL,
    DATABASE_URL, alembic.ini or app config. The caller owns the connection and
    is responsible for having verified its target (tests/db_safety.py).
    """
    context.configure(connection=connection, target_metadata=target_metadata)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode."""
    supplied = config.attributes.get("connection")
    if supplied is not None:
        run_migrations_with_connection(supplied)
        return
    configuration = config.get_section(config.config_ini_section, {})
    configuration["sqlalchemy.url"] = get_url()

    connectable = engine_from_config(
        configuration,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
