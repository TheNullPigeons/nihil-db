"""Import ProjectDiscovery JSON-lines output: naabu (-json), httpx (-json), nuclei (-jsonl)."""

from __future__ import annotations

import ipaddress
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

from nihil_db.db import get_session
from nihil_db.services import require_workspace, upsert_host, upsert_note, upsert_service

DEFAULT_PORTS = {"http": 80, "https": 443}


def _ip(record: dict) -> str | None:
    """The target IP: field names moved between tool versions, and "host" may be a name."""
    candidates = [record.get("ip"), record.get("host_ip"), record.get("host")]
    candidates += record.get("a") or []  # httpx's resolved A records
    for value in candidates:
        if not isinstance(value, str):
            continue
        value = value.strip().strip("[]")  # bracketed IPv6
        if ":" in value and value.count(":") == 1:
            value = value.split(":")[0]  # nuclei network templates write "ip:port"
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            continue
    return None


def _hostname(record: dict) -> str | None:
    """The name the tool was given, when it was a name (not an IP or a URL)."""
    for key in ("input", "host"):
        value = record.get(key)
        if isinstance(value, str) and value and "://" not in value and _ip({"ip": value}) is None:
            return value.split(":")[0]
    return None


def _port(record: dict, *url_keys: str) -> tuple[int | None, str | None]:
    """(port, scheme) from the port field, else from the first URL that carries one."""
    scheme = record.get("scheme")
    try:
        port = int(record.get("port"))
    except (TypeError, ValueError):
        port = None
    for key in url_keys:
        url = record.get(key)
        if not isinstance(url, str):
            continue
        if "://" not in url:
            if port is None and url.count(":") == 1 and url.split(":")[1].isdigit():
                port = int(url.split(":")[1])  # nuclei network templates: "ip:port"
            continue
        parts = urlsplit(url)
        scheme = scheme or parts.scheme
        if port is None:
            try:
                port = parts.port or DEFAULT_PORTS.get(parts.scheme)
            except ValueError:
                pass
        break
    return port, scheme


def _lines(path: str):
    stream = sys.stdin if path == "-" else Path(path).open(encoding="utf-8", errors="ignore")
    with stream:
        for number, line in enumerate(stream, 1):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{number} is not JSON: {exc.msg}") from exc
            if isinstance(record, dict):
                yield record


def _httpx_note(record: dict) -> str:
    parts = [str(record.get("status_code") or record.get("status-code") or "")]
    for key in ("title", "webserver"):
        if record.get(key):
            parts.append(str(record[key]))
    lines = [" ".join(p for p in parts if p) or "-"]
    if record.get("tech"):
        lines.append("tech: " + ", ".join(map(str, record["tech"])))
    if record.get("url"):
        lines.append(str(record["url"]))
    return "\n".join(lines)


def _nuclei_note(record: dict) -> str:
    info = record.get("info") or {}
    lines = [f"[{str(info.get('severity', 'unknown')).capitalize()}] {info.get('name', record.get('template-id', ''))}"]
    if record.get("matched-at"):
        lines.append(str(record["matched-at"]))
    extracted = record.get("extracted-results") or []
    if extracted:
        lines.append("extracted: " + ", ".join(map(str, extracted)))
    return "\n".join(lines)


def import_jsonl(path: str, tool: str) -> dict[str, int]:
    """Ingest naabu, httpx or nuclei output into the active workspace. Idempotent."""
    if tool not in ("naabu", "httpx", "nuclei"):
        raise ValueError(f"Unknown tool {tool!r}.")
    if path != "-" and not Path(path).is_file():
        raise FileNotFoundError(f"No such file: {path}")
    workspace = require_workspace()
    host_ids: set[int] = set()
    services: set = set()
    notes: set = set()  # stored notes, not lines: a re-sent result replaces its note
    skipped = 0
    with get_session(write=True) as session:
        for record in _lines(path):
            ip = _ip(record)
            port, scheme = _port(record, "url", "matched-at", "host")
            if ip is None:
                skipped += 1  # e.g. a nuclei DNS finding, or httpx on an unresolved name
                continue
            host = upsert_host(session, workspace.id, ip, hostname=_hostname(record))
            session.flush()
            host_ids.add(host.id)
            service = None
            if port and 0 < port < 65536:
                name = scheme if tool == "httpx" else None
                protocol = str(record.get("protocol") or "tcp").lower() if tool == "naabu" else "tcp"
                service = upsert_service(session, workspace.id, host.id, port, protocol if protocol in ("tcp", "udp") else "tcp", name=name)
                services.add(service)
            if tool == "httpx":
                notes.add(upsert_note(session, workspace.id, host.id, service, "httpx", _httpx_note(record)))
            elif tool == "nuclei":
                template = record.get("template-id") or record.get("templateID") or "unknown"
                # One line per matcher (tech-detect:iis, missing-headers:csp): each is its own finding.
                matcher = record.get("matcher-name")
                ntype = f"nuclei.{template}:{matcher}" if matcher else f"nuclei.{template}"
                severity = (record.get("info") or {}).get("severity")
                notes.add(upsert_note(session, workspace.id, host.id, service, ntype, _nuclei_note(record), severity))
        session.commit()
    return {"hosts": len(host_ids), "services": len(services), "notes": len(notes), "skipped": skipped}
