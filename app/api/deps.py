"""
SmritiRakshak — API Authentication & Authorization Dependencies
===============================================================

FastAPI dependencies that derive the caller's identity and role from a
validated bearer token. Client-supplied identity fields are never trusted.

Error contract
──────────────
• 401 Unauthorized  : missing, malformed, tampered or expired token, or the
                      token's user no longer exists. Includes
                      ``WWW-Authenticate: Bearer``.
• 403 Forbidden     : authenticated, but the role lacks the permission.
• 503 Unavailable   : authentication is not configured (fail closed).

Error details are intentionally generic and never echo tokens.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.security import (
    AuthSettings,
    Role,
    TokenError,
    decode_access_token,
    get_auth_settings,
    role_satisfies,
)

# auto_error=False so we control the status codes and messages.
_bearer_scheme = HTTPBearer(auto_error=False, description="Access token from POST /api/auth/login")

_UNAUTHORIZED_HEADERS = {"WWW-Authenticate": "Bearer"}


@dataclass(frozen=True)
class Principal:
    """The authenticated caller, resolved server-side."""

    username: str
    role: Role
    token_expires_at: int


def ensure_auth_configured(settings: AuthSettings = Depends(get_auth_settings)) -> AuthSettings:
    """Fail closed when authentication is not configured."""
    if not settings.configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication is not configured. Protected endpoints are disabled.",
        )
    return settings


def get_current_principal(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    settings: AuthSettings = Depends(ensure_auth_configured),
) -> Principal:
    """Validate the bearer token and resolve the current user and role."""
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated.",
            headers=_UNAUTHORIZED_HEADERS,
        )
    try:
        claims = decode_access_token(settings, credentials.credentials)
    except TokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired credentials.",
            headers=_UNAUTHORIZED_HEADERS,
        ) from None

    # Re-resolve the user on every request: removed users and changed roles
    # take effect immediately instead of at token expiry.
    user = settings.users.get(claims.subject.lower())
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired credentials.",
            headers=_UNAUTHORIZED_HEADERS,
        )
    return Principal(username=user.username, role=user.role, token_expires_at=claims.expires_at)


def require_role(required: Role) -> Callable[..., Principal]:
    """Build a dependency that requires the caller to hold *required*."""

    def _dependency(principal: Principal = Depends(get_current_principal)) -> Principal:
        if not role_satisfies(principal.role, required):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this action.",
            )
        return principal

    _dependency.__name__ = f"require_{required.value}"
    return _dependency


# Convenience dependencies used by routes.
require_analyst = require_role(Role.ANALYST)
require_admin = require_role(Role.ADMIN)
