"""
Create a SmritiRakshak agent ingestion key.

Usage (repo root, on the machine that holds the server configuration):
    .venv/Scripts/python scripts/create_agent_key.py <agent_id> [--key-id ID]

The HMAC secret is read interactively (not echoed) unless SMRITI_AGENT_KEY_SECRET
is already set in the environment or .env. It must be the SAME value the server
uses, or the generated key will never verify.

Output
──────
• The RAW KEY is printed exactly once to stderr. Give it to the agent operator
  through a secure channel (secret manager), then clear your terminal.
  It is never written to disk and cannot be recovered; lose it → create a new one.
• A JSON key entry (containing only the HMAC digest) is printed to stdout. Add it
  to the agent's "keys" list in SMRITI_AGENTS_JSON and restart the server.

Rotation: create a new key for the same agent, add its entry alongside the old
one, switch the agent over, then delete the old entry (or set "revoked": true).

Generate a fresh HMAC secret (once per deployment) with:
    .venv/Scripts/python -c "import secrets; print(secrets.token_urlsafe(48))"
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.core import config  # noqa: E402
from app.core.agent_auth import (  # noqa: E402
    AGENT_ID_PATTERN,
    KEY_ID_PATTERN,
    MIN_HMAC_SECRET_LENGTH,
    generate_agent_key,
    hash_agent_key,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Create a SmritiRakshak agent ingestion key.")
    parser.add_argument("agent_id", help="Agent identifier, e.g. support-bot")
    parser.add_argument("--key-id", help="Optional key id (6-32 alphanumerics); random if omitted")
    args = parser.parse_args()

    if not AGENT_ID_PATTERN.fullmatch(args.agent_id):
        print("Invalid agent_id: use [a-z0-9][a-z0-9_.-]{0,63}.", file=sys.stderr)
        return 2
    if args.key_id and not KEY_ID_PATTERN.fullmatch(args.key_id):
        print("Invalid --key-id: use 6-32 alphanumeric characters.", file=sys.stderr)
        return 2

    secret = config.AGENT_KEY_SECRET or getpass.getpass("SMRITI_AGENT_KEY_SECRET: ")
    if len(secret) < MIN_HMAC_SECRET_LENGTH:
        print(f"HMAC secret must be at least {MIN_HMAC_SECRET_LENGTH} characters.", file=sys.stderr)
        return 2

    key_id, raw_key = generate_agent_key(args.key_id)
    entry = {"id": key_id, "hmac": hash_agent_key(secret, raw_key)}

    print(
        "\n=== RAW AGENT KEY (shown once; store it in a secret manager, do not paste into tickets/chat) ===\n"
        f"{raw_key}\n"
        f"Header: X-SmritiRakshak-Agent-Key\n"
        "=================================================================================================\n",
        file=sys.stderr,
    )
    print(f'Add this entry to the "keys" list of agent "{args.agent_id}" in SMRITI_AGENTS_JSON:', file=sys.stderr)
    print(json.dumps(entry))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
