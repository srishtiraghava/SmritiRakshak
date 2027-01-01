"""
SmritiRakshak — Agent Authentication Dependency
===============================================

``require_agent`` protects agent ingestion. It reads ONLY the
``X-SmritiRakshak-Agent-Key`` header; a human ``Authorization: Bearer`` token
is ignored entirely and can never authorize ingestion. Conversely, human
endpoints use app/api/deps.py and never read this header.

Order of checks (each response is generic and never echoes the key):
  1. 503  agent authentication not configured (fail closed)
  2. The key is verified FIRST (HMAC: microseconds). A valid key is never
     subject to the per-IP failure limiter, so unauthenticated traffic sharing
     an IP (NAT, reverse proxy) cannot lock out legitimate agents.
  3. Invalid key → atomically check-and-record the per-IP failure counter:
       429 if this IP already exceeded the failure threshold, else 401
       (missing / malformed / unknown / wrong / revoked / expired key).
  4. Valid key → 429 if the agent's own rate limit is exceeded.
Scope (user_id / source → 403) is checked in the route, after body validation.
"""

from __future__ import annotations

import logging

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import APIKeyHeader

from app.core.agent_auth import (
    AGENT_KEY_HEADER,
    INVALID_KEY_ATTEMPTS_PER_IP,
    AgentAuthSettings,
    AgentPrincipal,
    agent_rate_limiter,
    get_agent_settings,
    invalid_key_limiter,
    verify_agent_key,
)

logger = logging.getLogger(__name__)

_agent_key_scheme = APIKeyHeader(
    name=AGENT_KEY_HEADER,
    auto_error=False,
    description="Per-agent ingestion key (sra_<key_id>_<secret>).",
)

_UNAUTHORIZED = {"WWW-Authenticate": "AgentKey"}


def require_agent(
    request: Request,
    raw_key: str | None = Depends(_agent_key_scheme),
    settings: AgentAuthSettings = Depends(get_agent_settings),
) -> AgentPrincipal:
    if not settings.configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Agent authentication is not configured. Ingestion is disabled.",
        )

    principal = verify_agent_key(settings, raw_key)
    if principal is None:
        client_ip = request.client.host if request.client else "unknown"
        wait = invalid_key_limiter.try_acquire(f"ip|{client_ip}", INVALID_KEY_ATTEMPTS_PER_IP)
        if wait is not None:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many invalid agent credentials. Try again later.",
                headers={"Retry-After": str(wait)},
            )
        logger.info("Rejected agent credential from %s (missing or invalid).", client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid agent credentials.",
            headers=_UNAUTHORIZED,
        )

    wait = agent_rate_limiter.try_acquire(f"agent|{principal.agent_id}", principal.rate_per_minute)
    if wait is not None:
        logger.warning("Agent %s exceeded its rate limit.", principal.agent_id)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Agent rate limit exceeded. Try again later.",
            headers={"Retry-After": str(wait)},
        )
    return principal
