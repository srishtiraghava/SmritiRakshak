"""
SmritiRakshak — Authentication Routes
=====================================

• POST /api/auth/login : exchange username + password for a short-lived bearer token.
• GET  /api/auth/me    : return the authenticated principal (identity + role).

Logout is client-side (discard the in-memory token). Tokens are stateless and
expire after SMRITI_AUTH_TOKEN_TTL_MINUTES; rotating SMRITI_AUTH_SECRET
revokes all outstanding tokens, and removing a user revokes theirs at once.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.api.deps import Principal, ensure_auth_configured, get_current_principal
from app.core.security import (
    AuthSettings,
    authenticate_user,
    create_access_token,
    login_throttle,
)
from app.schemas.auth import LoginRequest, PrincipalResponse, TokenResponse

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Log in",
    description="Exchange valid credentials for a short-lived bearer access token.",
    responses={
        401: {"description": "Invalid credentials."},
        429: {"description": "Too many failed attempts."},
        503: {"description": "Authentication is not configured."},
    },
)
def login(
    payload: LoginRequest,
    request: Request,
    settings: AuthSettings = Depends(ensure_auth_configured),
) -> TokenResponse:
    client_ip = request.client.host if request.client else "unknown"

    retry_after = login_throttle.retry_after(client_ip, payload.username)
    if retry_after is not None:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    user = authenticate_user(settings, payload.username, payload.password)
    if user is None:
        login_throttle.record_failure(client_ip, payload.username)
        # Do not log the submitted password or reveal whether the username exists.
        logger.info("Failed login attempt from %s", client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    login_throttle.record_success(client_ip, payload.username)
    token, expires_at = create_access_token(settings, user.username)
    logger.info("User %s logged in (role=%s)", user.username, user.role.value)
    return TokenResponse(
        access_token=token,
        expires_at=expires_at,
        username=user.username,
        role=user.role,
    )


@router.get(
    "/me",
    response_model=PrincipalResponse,
    summary="Current principal",
    description="Return the identity and role derived from the bearer token.",
)
def me(principal: Principal = Depends(get_current_principal)) -> PrincipalResponse:
    return PrincipalResponse(
        username=principal.username,
        role=principal.role,
        expires_at=principal.token_expires_at,
    )
