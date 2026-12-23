"""Accounts nihil-history (nhi) holds credentials for, in its current engagement.

Read-only, and only usernames and domains: passwords, hashes and secrets are never read.
"""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path


def _query(sql: str, *params) -> list[tuple]:
    """Rows from nhi's database for its current engagement (bound as the first ?); [] when absent or unreadable."""
    home = Path(os.environ.get("NIHIL_HISTORY_HOME") or Path.home() / ".nihil-history").expanduser()
    try:
        config = json.loads((home / "config.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    db = Path(config.get("db_path") or home / "history.db")
    if not db.is_file():
        return []
    try:
        with sqlite3.connect(f"{db.as_uri()}?mode=ro", uri=True) as conn:
            return conn.execute(sql, (config.get("current_engagement") or "default", *params)).fetchall()
    except sqlite3.Error:
        return []


def _split(username: str, domain: str | None) -> tuple[str, str]:
    if "\\" in username:  # NORTH\jon.snow
        domain, username = username.split("\\", 1)
    elif "@" in username:  # jon.snow@north.sevenkingdoms.local
        username, domain = username.split("@", 1)
    return username, str(domain or "")


def nhi_accounts() -> set[tuple[str, str]]:
    """(USERNAME, DOMAIN's first label) pairs, upper-case; empty when nhi is absent or unreadable."""
    rows = _query(
        "SELECT c.username, c.domain FROM credentials c JOIN engagements e ON e.id = c.engagement_id "
        "WHERE e.name = ? AND c.username IS NOT NULL"
    )
    accounts = set()
    for username, domain in rows:
        username, domain = _split(username, domain)
        accounts.add((username.upper(), domain.split(".")[0].upper()))
    return accounts


def host_access(ip: str, hostnames: str | None, notes) -> list[str]:
    """Every way in nhi's credentials give to this host: live from nhi, then what BloodHound showed."""
    lines = nhi_host_access(ip, hostnames)
    for note in notes:
        if note.ntype == "bloodhound.nhi":
            lines += [f"{line} (BloodHound)" for line in note.data.splitlines()]
    return lines


def nhi_host_access(ip: str, hostnames: str | None) -> list[str]:
    """What nhi knows gives access to this host: links nxc confirmed, and local accounts of the machine."""
    lines = [
        f"{_split(user, domain)[0]}@{_split(user, domain)[1] or '?'}: {protocol} {status}{', admin' if admin else ''}"
        for user, domain, protocol, status, admin in _query(
            "SELECT c.username, c.domain, l.protocol, l.status, l.admin FROM access_links l "
            "JOIN credentials c ON c.id = l.cred_id JOIN hosts h ON h.id = l.host_id "
            "JOIN engagements e ON e.id = l.engagement_id WHERE e.name = ? AND h.ip = ? ORDER BY l.admin DESC",
            ip,
        )
    ]
    # A local account's "domain" is the machine's short name (CASTELBLACK).
    shorts = {n.strip().split(".")[0].upper() for n in (hostnames or "").split(",") if n.strip()}
    for user, domain in _query(
        "SELECT c.username, c.domain FROM credentials c JOIN engagements e ON e.id = c.engagement_id "
        "WHERE e.name = ? AND c.username IS NOT NULL"
    ):
        user, domain = _split(user, domain)
        if domain.upper() in shorts:
            lines.append(f"{user}: local account of {domain.upper()}")
    return list(dict.fromkeys(lines))
