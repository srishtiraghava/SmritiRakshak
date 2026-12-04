"""
SmritiRakshak — Application Logging
===================================

Why this exists
───────────────
Uvicorn's default logging config (``uvicorn.config.LOGGING_CONFIG``) attaches
handlers only to the ``uvicorn``, ``uvicorn.error`` and ``uvicorn.access``
loggers and leaves the root logger unconfigured. Application loggers
(``app.*``) therefore had no handler and an effective level of WARNING, so
security audit events logged at INFO (ingestion, quarantine review, logins)
were silently discarded.

What it does
────────────
``configure_app_logging()`` configures ONLY the ``app`` package logger:
  • level from SMRITI_LOG_LEVEL (default INFO; invalid values fall back to INFO)
  • one stderr StreamHandler, tagged so repeated calls never add duplicates
  • ``propagate = False`` so records are not emitted twice if an operator also
    configures the root logger
It never touches the root logger or uvicorn's loggers, and uvicorn's
``disable_existing_loggers=False`` means its later/earlier configuration does
not disable this one. Called from ``app.main.create_app()``.

Log content policy: application code must never log raw credentials, tokens,
key digests or memory content. Only identifiers (agent id, key id, username,
memory id, correlation id) and decisions are logged.
"""

from __future__ import annotations

import logging
import sys

APP_LOGGER_NAME = "app"
_HANDLER_NAME = "smritirakshak-app-handler"
LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


def resolve_level(raw: str | None) -> int:
    """Map a level name to a logging level; unknown/empty → INFO."""
    value = logging.getLevelName((raw or "INFO").strip().upper())
    return value if isinstance(value, int) else logging.INFO


def configure_app_logging(level: str | None = None) -> logging.Logger:
    """Idempotently configure the ``app`` logger. Returns it."""
    if level is None:
        from app.core.config import LOG_LEVEL

        level = LOG_LEVEL
    logger = logging.getLogger(APP_LOGGER_NAME)
    logger.setLevel(resolve_level(level))
    if not any(getattr(h, "name", None) == _HANDLER_NAME for h in logger.handlers):
        handler = logging.StreamHandler(sys.stderr)
        handler.set_name(_HANDLER_NAME)
        handler.setFormatter(logging.Formatter(LOG_FORMAT))
        logger.addHandler(handler)
    logger.propagate = False
    return logger
