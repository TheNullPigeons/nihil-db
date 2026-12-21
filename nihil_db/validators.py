from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone

ALLOWED_PROTOCOLS = {"tcp", "udp", "sctp"}


def require_non_empty(value: str, field: str) -> str:
    clean = value.strip()
    if not clean:
        raise ValueError(f"{field} must not be empty.")
    return clean


def validate_ip(value: str) -> str:
    clean = require_non_empty(value, "ip")
    try:
        ipaddress.ip_address(clean)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: {clean}") from exc
    return clean


def validate_network(value: str) -> str:
    """A CIDR or single IP, normalized (10.0.0.5/24 -> 10.0.0.0/24, 10.0.0.5 -> 10.0.0.5/32)."""
    clean = require_non_empty(value, "network")
    try:
        return str(ipaddress.ip_network(clean, strict=False))
    except ValueError as exc:
        raise ValueError(f"Invalid network: {clean}") from exc


def validate_port(value: int) -> int:
    if not 1 <= value <= 65535:
        raise ValueError(f"Invalid port {value}; must be between 1 and 65535.")
    return value


def validate_protocol(value: str) -> str:
    clean = require_non_empty(value, "protocol").lower()
    if clean not in ALLOWED_PROTOCOLS:
        allowed = ", ".join(sorted(ALLOWED_PROTOCOLS))
        raise ValueError(f"Invalid protocol '{clean}'. Allowed: {allowed}")
    return clean


def parse_ports(spec: str) -> list[tuple[int, int]]:
    """Parse "22,445,8000-8100" into inclusive (low, high) ranges."""
    ranges = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        low, sep, high = part.partition("-")
        try:
            bounds = (int(low), int(high) if sep else int(low))
        except ValueError as exc:
            raise ValueError(f"Invalid port spec '{part}'.") from exc
        for bound in bounds:
            validate_port(bound)
        if bounds[0] > bounds[1]:
            raise ValueError(f"Invalid port range '{part}'.")
        ranges.append(bounds)
    if not ranges:
        raise ValueError("Empty port spec.")
    return ranges


def since_cutoff(value: str) -> datetime:
    """'30m', '2h', '1d', '45s' -> the naive UTC datetime that long ago (how SQLite stores timestamps)."""
    clean = require_non_empty(value, "since").lower()
    units = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}
    if len(clean) < 2 or clean[-1] not in units or not clean[:-1].isdigit():
        raise ValueError(f"Invalid duration '{value}': use e.g. 30m, 2h or 1d.")
    delta = timedelta(**{units[clean[-1]]: int(clean[:-1])})
    return (datetime.now(timezone.utc) - delta).replace(tzinfo=None)
