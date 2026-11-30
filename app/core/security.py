"""
SmritiRakshak — Authentication Primitives
=========================================

Small, dependency-free authentication core (Python standard library only).

Components
──────────
• Password hashing: PBKDF2-HMAC-SHA256 with a per-password random salt.
  Stored format: ``pbkdf2_sha256$<iterations>$<salt_b64url>$<hash_b64url>``.
• Access tokens: stateless, HMAC-SHA256-signed bearer tokens.
  Format: ``v1.<payload_b64url>.<signature_b64url>`` where payload is
  ``{"sub", "iat", "exp", "jti"}``.  The role is deliberately NOT carried
  in the token: it is re-resolved from the configured user store on every
  request, so removing a user or changing a role takes effect immediately.
• User store: parsed from the ``SMRITI_AUTH_USERS`` environment variable
  (no database table, no default accounts).
• Login throttling: in-process sliding-window limiter.

Security notes
──────────────
• No credentials or secrets are hard-coded.  If the signing secret or the
  user store is missing or malformed, authentication is reported as
  "not configured" and every protected endpoint fails closed (HTTP 503).
• Signature comparison and password verification use constant-time
  comparisons.  Unknown usernames are verified against a dummy hash so
  response timing does not reveal which usernames exist.
• Nothing in this module logs passwords, hashes, secrets or tokens.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache

from app.core import config

logger = logging.getLogger(__name__)

# ── Tunables (not secrets) ─────────────────────────────────────────
PBKDF2_ALGORITHM = "pbkdf2_sha256"
PBKDF2_DEFAULT_ITERATIONS = 600_000      # OWASP 2023 guidance for PBKDF2-SHA256
PBKDF2_MIN_ITERATIONS = 100_000          # stored hashes weaker than this are rejected
PBKDF2_SALT_BYTES = 16
MIN_SECRET_LENGTH = 32
TOKEN_VERSION = "v1"
TOKEN_TTL_MIN_MINUTES = 5
TOKEN_TTL_MAX_MINUTES = 8 * 60
CLOCK_SKEW_SECONDS = 60
MAX_PASSWORD_LENGTH = 1024
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


class Role(str, Enum):
    """Authorization roles.

    ANALYST : read security telemetry, memories, audit events, threats; run simulations.
    ADMIN   : everything ANALYST can do, plus quarantine review (approve / reject).
    """

    ANALYST = "analyst"
    ADMIN = "admin"


# Permissions granted by each role.
ROLE_GRANTS: dict[Role, frozenset[Role]] = {
    Role.ANALYST: frozenset({Role.ANALYST}),
    Role.ADMIN: frozenset({Role.ANALYST, Role.ADMIN}),
}


def role_satisfies(actual: Role, required: Role) -> bool:
    """Return True if *actual* role grants the *required* role."""
    return required in ROLE_GRANTS.get(actual, frozenset())


# ═══════════════════════════════════════════════════════════════════
# Base64url helpers
# ═══════════════════════════════════════════════════════════════════

def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise ValueError("invalid base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# ═══════════════════════════════════════════════════════════════════
# Password hashing
# ═══════════════════════════════════════════════════════════════════

def hash_password(password: str, iterations: int = PBKDF2_DEFAULT_ITERATIONS) -> str:
    """Hash *password* with PBKDF2-HMAC-SHA256 and a random salt."""
    if not password:
        raise ValueError("Password must not be empty.")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError("Password is too long.")
    if iterations < PBKDF2_MIN_ITERATIONS:
        raise ValueError(f"Iterations must be >= {PBKDF2_MIN_ITERATIONS}.")
    salt = secrets.token_bytes(PBKDF2_SALT_BYTES)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"{PBKDF2_ALGORITHM}${iterations}${_b64e(salt)}${_b64e(digest)}"


def _parse_password_hash(encoded: str) -> tuple[int, bytes, bytes]:
    """Parse a stored hash, raising ValueError if malformed or too weak."""
    parts = encoded.split("$")
    if len(parts) != 4 or parts[0] != PBKDF2_ALGORITHM:
        raise ValueError("unsupported password hash format")
    iterations = int(parts[1])
    if iterations < PBKDF2_MIN_ITERATIONS:
        raise ValueError("password hash iterations below minimum")
    salt, digest = _b64d(parts[2]), _b64d(parts[3])
    if len(salt) < 8 or len(digest) != 32:
        raise ValueError("invalid password hash salt or digest length")
    return iterations, salt, digest


def verify_password(password: str, encoded: str) -> bool:
    """Constant-time verification of *password* against a stored hash.

    Returns False (never raises) for malformed hashes or oversized input.
    """
    try:
        iterations, salt, expected = _parse_password_hash(encoded)
    except (ValueError, TypeError):
        return False
    if not password or len(password) > MAX_PASSWORD_LENGTH:
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(candidate, expected)


@lru_cache(maxsize=1)
def _dummy_hash() -> str:
    """Hash used to equalise timing for unknown usernames."""
    return hash_password(secrets.token_urlsafe(16))


# ═══════════════════════════════════════════════════════════════════
# User store & settings
# ═══════════════════════════════════════════════════════════════════

@dataclass(frozen=True)
class AuthUser:
    username: str
    role: Role
    password_hash: str = field(repr=False)


@dataclass(frozen=True)
class AuthSettings:
    """Resolved authentication configuration.

    ``configured`` is False when the secret or user store is missing or
    malformed; in that case protected endpoints must fail closed.
    """

    secret: bytes = field(repr=False)
    users: dict[str, AuthUser] = field(repr=False)
    token_ttl_seconds: int
    configured: bool
    problem: str | None = None


def parse_user_store(raw: str) -> dict[str, AuthUser]:
    """Parse ``username:role:hash`` entries separated by commas.

    Raises ValueError (without echoing secret material) on any malformed entry.
    """
    users: dict[str, AuthUser] = {}
    for index, entry in enumerate(e.strip() for e in raw.split(",")):
        if not entry:
            continue
        parts = entry.split(":")
        if len(parts) != 3:
            raise ValueError(f"user entry #{index + 1} must be 'username:role:hash'")
        username, role_raw, password_hash = (p.strip() for p in parts)
        if not USERNAME_PATTERN.fullmatch(username):
            raise ValueError(f"user entry #{index + 1} has an invalid username")
        try:
            role = Role(role_raw.lower())
        except ValueError:
            raise ValueError(f"user entry #{index + 1} has an unknown role") from None
        try:
            _parse_password_hash(password_hash)
        except (ValueError, TypeError):
            raise ValueError(f"user entry #{index + 1} has an invalid password hash") from None
        key = username.lower()
        if key in users:
            raise ValueError(f"user entry #{index + 1} duplicates an existing username")
        users[key] = AuthUser(username=username, role=role, password_hash=password_hash)
    return users


def build_auth_settings(secret: str, users_raw: str, ttl_minutes: int) -> AuthSettings:
    """Validate raw configuration values and build AuthSettings (fail closed)."""
    ttl = max(TOKEN_TTL_MIN_MINUTES, min(TOKEN_TTL_MAX_MINUTES, ttl_minutes)) * 60
    problem: str | None = None
    users: dict[str, AuthUser] = {}

    if len(secret or "") < MIN_SECRET_LENGTH:
        problem = f"SMRITI_AUTH_SECRET is missing or shorter than {MIN_SECRET_LENGTH} characters"
    else:
        try:
            users = parse_user_store(users_raw or "")
            if not users:
                problem = "SMRITI_AUTH_USERS defines no users"
        except ValueError as exc:
            problem = f"SMRITI_AUTH_USERS is invalid: {exc}"
            users = {}

    return AuthSettings(
        secret=(secret or "").encode("utf-8"),
        users=users if problem is None else {},
        token_ttl_seconds=ttl,
        configured=problem is None,
        problem=problem,
    )


@lru_cache(maxsize=1)
def get_auth_settings() -> AuthSettings:
    """FastAPI dependency returning auth settings resolved from the environment."""
    settings = build_auth_settings(
        config.AUTH_SECRET, config.AUTH_USERS, config.AUTH_TOKEN_TTL_MINUTES
    )
    if not settings.configured:
        # Problem descriptions never contain secret material.
        logger.warning("Authentication is not configured: %s. Protected endpoints will return 503.", settings.problem)
    return settings


def authenticate_user(settings: AuthSettings, username: str, password: str) -> AuthUser | None:
    """Return the user if credentials are valid, else None (timing-equalised)."""
    user = settings.users.get((username or "").lower())
    if user is None:
        verify_password(password, _dummy_hash())
        return None
    return user if verify_password(password, user.password_hash) else None


# ═══════════════════════════════════════════════════════════════════
# Tokens
# ═══════════════════════════════════════════════════════════════════

class TokenError(Exception):
    """Raised for any invalid, tampered or expired token. Message is generic."""


def _sign(secret: bytes, signing_input: str) -> str:
    return _b64e(hmac.new(secret, signing_input.encode("ascii"), hashlib.sha256).digest())


def create_access_token(settings: AuthSettings, username: str, now: float | None = None) -> tuple[str, int]:
    """Create a signed token for *username*. Returns (token, expires_at_epoch)."""
    if not settings.configured:
        raise TokenError("authentication not configured")
    issued = int(now if now is not None else time.time())
    expires = issued + settings.token_ttl_seconds
    payload = {"sub": username, "iat": issued, "exp": expires, "jti": secrets.token_urlsafe(12)}
    payload_b64 = _b64e(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{TOKEN_VERSION}.{payload_b64}"
    return f"{signing_input}.{_sign(settings.secret, signing_input)}", expires


@dataclass(frozen=True)
class TokenClaims:
    subject: str
    issued_at: int
    expires_at: int


def decode_access_token(settings: AuthSettings, token: str, now: float | None = None) -> TokenClaims:
    """Verify signature, structure and lifetime. Raises TokenError on any failure."""
    if not settings.configured or not token or len(token) > 2048:
        raise TokenError("invalid token")
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != TOKEN_VERSION:
        raise TokenError("invalid token")
    signing_input = f"{parts[0]}.{parts[1]}"
    if not hmac.compare_digest(_sign(settings.secret, signing_input), parts[2]):
        raise TokenError("invalid token")
    try:
        payload = json.loads(_b64d(parts[1]))
        subject, issued, expires = payload["sub"], payload["iat"], payload["exp"]
    except (ValueError, KeyError, TypeError):
        raise TokenError("invalid token") from None
    if (
        not isinstance(subject, str)
        or not USERNAME_PATTERN.fullmatch(subject)
        or type(issued) is not int
        or type(expires) is not int
    ):
        raise TokenError("invalid token")
    current = int(now if now is not None else time.time())
    if issued > current + CLOCK_SKEW_SECONDS:
        raise TokenError("invalid token")
    if expires <= current:
        raise TokenError("expired token")
    if expires - issued > TOKEN_TTL_MAX_MINUTES * 60:
        raise TokenError("invalid token")
    return TokenClaims(subject=subject, issued_at=issued, expires_at=expires)


# ═══════════════════════════════════════════════════════════════════
# Login throttling (per process)
# ═══════════════════════════════════════════════════════════════════

class LoginThrottle:
    """Sliding-window limiter for failed logins.

    Limits failures per (client IP, username) pair and per client IP.
    State is in-process only: with multiple workers each worker keeps its own
    counters (documented limitation).
    """

    def __init__(
        self,
        max_failures_per_user: int = 5,
        max_failures_per_ip: int = 20,
        window_seconds: int = 15 * 60,
        max_keys: int = 10_000,
    ) -> None:
        self.max_failures_per_user = max_failures_per_user
        self.max_failures_per_ip = max_failures_per_ip
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._failures: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _keys(self, client_ip: str, username: str) -> tuple[str, str]:
        return f"u|{client_ip}|{username.lower()}", f"i|{client_ip}"

    def _recent(self, key: str, now: float) -> deque[float]:
        bucket = self._failures.get(key)
        if bucket is None:
            return deque()
        while bucket and bucket[0] <= now - self.window_seconds:
            bucket.popleft()
        if not bucket:
            self._failures.pop(key, None)
        return bucket

    def retry_after(self, client_ip: str, username: str, now: float | None = None) -> int | None:
        """Seconds until another attempt is allowed, or None if not throttled."""
        now = now if now is not None else time.monotonic()
        user_key, ip_key = self._keys(client_ip, username)
        with self._lock:
            waits = []
            for key, limit in ((user_key, self.max_failures_per_user), (ip_key, self.max_failures_per_ip)):
                bucket = self._recent(key, now)
                if len(bucket) >= limit:
                    waits.append(int(bucket[0] + self.window_seconds - now) + 1)
            return max(waits) if waits else None

    def record_failure(self, client_ip: str, username: str, now: float | None = None) -> None:
        now = now if now is not None else time.monotonic()
        with self._lock:
            if len(self._failures) >= self.max_keys:
                # Bound memory: drop the stalest buckets.
                for key in sorted(self._failures, key=lambda k: self._failures[k][-1] if self._failures[k] else 0)[: self.max_keys // 10]:
                    self._failures.pop(key, None)
            for key in self._keys(client_ip, username):
                self._failures.setdefault(key, deque()).append(now)

    def record_success(self, client_ip: str, username: str) -> None:
        user_key, _ = self._keys(client_ip, username)
        with self._lock:
            self._failures.pop(user_key, None)

    def reset(self) -> None:
        with self._lock:
            self._failures.clear()


login_throttle = LoginThrottle()
