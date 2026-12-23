"""Accounts nihil-history (nhi) holds credentials for, in its current engagement.

Read-only, and only usernames and domains: passwords, hashes and secrets are never read.
"""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path


def nhi_accounts() -> set[tuple[str, str]]:
    """(USERNAME, DOMAIN's first label) pairs, upper-case; empty when nhi is absent or unreadable."""
    home = Path(os.environ.get("NIHIL_HISTORY_HOME") or Path.home() / ".nihil-history").expanduser()
    try:
        config = json.loads((home / "config.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    db = Path(config.get("db_path") or home / "history.db")
    if not db.is_file():
        return set()
    try:
        with sqlite3.connect(f"{db.as_uri()}?mode=ro", uri=True) as conn:
            rows = conn.execute(
                "SELECT c.username, c.domain FROM credentials c JOIN engagements e ON e.id = c.engagement_id "
                "WHERE e.name = ? AND c.username IS NOT NULL",
                (config.get("current_engagement") or "default",),
            ).fetchall()
    except sqlite3.Error:
        return set()
    accounts = set()
    for username, domain in rows:
        if "\\" in username:  # NORTH\jon.snow
            domain, username = username.split("\\", 1)
        elif "@" in username:  # jon.snow@north.sevenkingdoms.local
            username, domain = username.split("@", 1)
        accounts.add((username.upper(), str(domain or "").split(".")[0].upper()))
    return accounts
