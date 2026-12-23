"""Workspace export/import as JSON, so teammates can merge findings without a shared database."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from nihil_db.db import get_session
from nihil_db.models import Host, Note, ScopeEntry, Service
from nihil_db.services import normalize_severity, require_workspace, sync_tags, upsert_host, upsert_service
from nihil_db.validators import validate_network

FORMAT = "nihil-db"
VERSION = 1


def _notes(notes: list[Note]) -> list[dict]:
    return [
        {"type": note.ntype, "data": note.data, **({"severity": note.severity} if note.severity else {})}
        for note in sorted(notes, key=lambda n: n.id)
    ]


def export_workspace() -> dict:
    workspace = require_workspace()
    with get_session() as session:
        hosts = session.scalars(
            select(Host)
            .where(Host.workspace_id == workspace.id)
            .options(selectinload(Host.services).selectinload(Service.notes), selectinload(Host.notes), selectinload(Host.tags))
        ).all()
        return {
            "format": FORMAT,
            "version": VERSION,
            "workspace": workspace.name,
            "scope": [
                {"network": entry.network, "exclude": entry.exclude}
                for entry in session.scalars(select(ScopeEntry).where(ScopeEntry.workspace_id == workspace.id))
            ],
            "hosts": [
                {
                    "ip": host.ip,
                    "hostname": host.hostname,
                    "os": host.operating_system,
                    "mac": host.mac,
                    "state": host.state,
                    "note": host.note,
                    "roles": host.roles,
                    **({"owned": True} if host.owned else {}),
                    **({"tags": [{"tag": t.tag, "source": t.source} for t in host.tags]} if host.tags else {}),
                    "notes": _notes([n for n in host.notes if n.service_id is None]),
                    "services": [
                        {
                            "port": service.port,
                            "proto": service.protocol,
                            "name": service.name,
                            "state": service.state,
                            "banner": service.banner,
                            "notes": _notes(service.notes),
                        }
                        for service in sorted(host.services, key=lambda s: (s.port, s.protocol))
                    ],
                }
                for host in hosts
            ],
        }


def _str_or_none(record: dict, key: str) -> str | None:
    value = record.get(key)
    if value is not None and not isinstance(value, str):
        raise ValueError(f"'{key}' must be a string, got {value!r}.")
    return value


def _merge_notes(session: Session, workspace_id: int, host_id: int, service_id: int | None, notes) -> int:
    """Add the notes not already present word for word; return how many were added."""
    added = 0
    for record in notes or []:
        ntype, data = _str_or_none(record, "type"), _str_or_none(record, "data")
        if not ntype or not data:
            raise ValueError(f"A note needs a type and data: {record!r}.")
        exists = session.scalar(
            select(Note.id).where(
                Note.host_id == host_id,
                Note.service_id.is_(None) if service_id is None else Note.service_id == service_id,
                Note.ntype == ntype,
                Note.data == data,
            )
        )
        if exists is None:
            session.add(Note(
                workspace_id=workspace_id, host_id=host_id, service_id=service_id, ntype=ntype, data=data,
                severity=normalize_severity(record.get("severity")),
            ))
            session.flush()
            added += 1
    return added


def import_workspace(payload: dict) -> dict[str, int]:
    """Merge an export into the active workspace in one transaction; nothing is written on error."""
    if not isinstance(payload, dict) or payload.get("format") != FORMAT:
        raise ValueError("Not a nihil-db export.")
    if payload.get("version") != VERSION:
        raise ValueError(f"Unsupported nihil-db export version {payload.get('version')!r}.")
    workspace = require_workspace()
    hosts = services = notes = 0
    with get_session(write=True) as session:
        for record in payload.get("scope") or []:
            network = validate_network(_str_or_none(record, "network") or "")
            known = session.scalar(
                select(ScopeEntry).where(ScopeEntry.workspace_id == workspace.id, ScopeEntry.network == network)
            )
            if known is None:  # never overrides a local decision on the same network
                session.add(ScopeEntry(workspace_id=workspace.id, network=network, exclude=record.get("exclude") is True))
        for record in payload.get("hosts") or []:
            host = upsert_host(
                session,
                workspace.id,
                ip=_str_or_none(record, "ip") or "",
                hostname=_str_or_none(record, "hostname"),
                operating_system=_str_or_none(record, "os"),
                mac=_str_or_none(record, "mac"),
                state=_str_or_none(record, "state"),
                note=_str_or_none(record, "note"),
                roles=_str_or_none(record, "roles"),
            )
            if record.get("owned") is True:  # a teammate's mark adds to ours, never removes it
                host.owned = True
            for tag in record.get("tags") or []:  # added, never removed, like owned
                if not isinstance(tag, dict) or not _str_or_none(tag, "tag"):
                    raise ValueError(f"A tag needs a name: {tag!r}.")
                sync_tags(session, workspace.id, host.id, _str_or_none(tag, "source") or "manual", [tag["tag"]], absent=())
            session.flush()
            hosts += 1
            notes += _merge_notes(session, workspace.id, host.id, None, record.get("notes"))
            for svc in record.get("services") or []:
                port = svc.get("port")
                if not isinstance(port, int):
                    raise ValueError(f"Invalid port {port!r} for {host.ip}.")
                service = upsert_service(
                    session,
                    workspace.id,
                    host.id,
                    port,
                    protocol=_str_or_none(svc, "proto") or "tcp",
                    name=_str_or_none(svc, "name"),
                    state=_str_or_none(svc, "state") or "open",
                    banner=_str_or_none(svc, "banner"),
                )
                services += 1
                session.flush()  # new services get their id
                notes += _merge_notes(session, workspace.id, host.id, service.id, svc.get("notes"))
        session.commit()
    return {"hosts": hosts, "services": services, "notes": notes}
