"""
Generate an SMRITI_AUTH_USERS entry for SmritiRakshak.

Usage (repo root):
    .venv/Scripts/python scripts/hash_password.py <username> <admin|analyst>

The password is read interactively (not echoed, never passed on the command
line, never written to disk). The printed line is "username:role:hash"; join
multiple entries with commas in SMRITI_AUTH_USERS.

Generate a signing secret with:
    .venv/Scripts/python -c "import secrets; print(secrets.token_urlsafe(48))"
"""

from __future__ import annotations

import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.core.security import USERNAME_PATTERN, Role, hash_password  # noqa: E402

MIN_PASSWORD_LENGTH = 12


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    username, role_raw = sys.argv[1], sys.argv[2].lower()
    if not USERNAME_PATTERN.fullmatch(username):
        print("Invalid username: use 1-64 characters from A-Z a-z 0-9 _ . -", file=sys.stderr)
        return 2
    try:
        role = Role(role_raw)
    except ValueError:
        print("Role must be 'admin' or 'analyst'.", file=sys.stderr)
        return 2

    password = getpass.getpass("Password: ")
    if len(password) < MIN_PASSWORD_LENGTH:
        print(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.", file=sys.stderr)
        return 2
    if password != getpass.getpass("Confirm password: "):
        print("Passwords do not match.", file=sys.stderr)
        return 2

    print(f"{username}:{role.value}:{hash_password(password)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
