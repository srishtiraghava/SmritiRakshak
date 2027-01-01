"""
SmritiRakshak — Authentication Schemas
======================================
Request/response models for the authentication endpoints.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from app.core.security import MAX_PASSWORD_LENGTH, Role


class LoginRequest(BaseModel):
    """Credentials submitted to POST /api/auth/login."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=MAX_PASSWORD_LENGTH, repr=False)


class TokenResponse(BaseModel):
    """Issued access token. The password is never echoed."""

    access_token: str
    token_type: str = "bearer"
    expires_at: int = Field(..., description="Expiry as a Unix timestamp (seconds).")
    username: str
    role: Role


class PrincipalResponse(BaseModel):
    """The authenticated caller, as resolved by the server."""

    username: str
    role: Role
    expires_at: int
