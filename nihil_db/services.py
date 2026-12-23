from __future__ import annotations

import ipaddress
import os
import re

from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from nihil_db.config import load_config, save_config
from nihil_db.db import get_session, init_db
from nihil_db.models import Host, HostTag, Note, ScopeEntry, Service, Workspace, now_utc
from nihil_db.validators import parse_ports, require_non_empty, validate_ip, validate_network, validate_port, validate_protocol


class MissingWorkspaceError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Workspaces
# ---------------------------------------------------------------------------

def ensure_default_workspace() -> None:
    """Activate the 'default' workspace (creating it if needed) when none is active."""
    init_db()
    if not current_workspace_name():
        workspace_init("default")


def current_workspace_name() -> str | None:
    # A per-shell override, so teammates sharing one NIHIL_DB_HOME don't switch each other.
    return os.environ.get("NIHIL_DB_WORKSPACE") or load_config().current_workspace


def _current_workspace_name() -> str:
    ensure_default_workspace()
    return current_workspace_name()


def require_workspace() -> Workspace:
    name = _current_workspace_name()
    with get_session() as session:
        entry = session.scalar(select(Workspace).where(Workspace.name == name))
        if entry is None:
            source = "NIHIL_DB_WORKSPACE" if os.environ.get("NIHIL_DB_WORKSPACE") else "Active workspace"
            raise MissingWorkspaceError(
                f"{source} '{name}' does not exist. Create it with `ndb workspace add {name}`."
            )
        session.expunge(entry)
        return entry


def workspace_init(name: str) -> Workspace:
    """Create the workspace if needed and make it the active one."""
    init_db()
    name = name.strip()
    if not name:
        raise ValueError("Workspace name must not be empty.")
    with get_session(write=True) as session:
        existing = session.scalar(select(Workspace).where(Workspace.name == name))
        if existing is None:
            existing = Workspace(name=name)
            session.add(existing)
            session.commit()
            session.refresh(existing)
        session.expunge(existing)
    cfg = load_config()
    cfg.current_workspace = name
    save_config(cfg)
    return existing


def workspace_use(name: str) -> Workspace:
    init_db()
    with get_session() as session:
        existing = session.scalar(select(Workspace).where(Workspace.name == name))
        if existing is None:
            raise MissingWorkspaceError(f"Workspace '{name}' does not exist.")
        session.expunge(existing)
    cfg = load_config()
    cfg.current_workspace = name
    save_config(cfg)
    return existing


def workspace_list() -> list[Workspace]:
    init_db()
    with get_session() as session:
        rows = list(session.scalars(select(Workspace).order_by(Workspace.created_at.desc())).all())
        for row in rows:
            session.expunge(row)
        return rows


def workspace_counts() -> dict[str, tuple[int, int]]:
    """{workspace name: (hosts, services)} for every workspace."""
    init_db()
    with get_session() as session:
        hosts = dict(session.execute(
            select(Workspace.name, func.count(Host.id)).outerjoin(Host).group_by(Workspace.id)
        ).all())
        services = dict(session.execute(
            select(Workspace.name, func.count(Service.id)).outerjoin(Service).group_by(Workspace.id)
        ).all())
    return {name: (hosts[name], services.get(name, 0)) for name in hosts}


def workspace_rename(old_name: str, new_name: str) -> Workspace:
    init_db()
    new_name = new_name.strip()
    if not new_name:
        raise ValueError("Workspace name must not be empty.")
    with get_session(write=True) as session:
        entry = session.scalar(select(Workspace).where(Workspace.name == old_name))
        if entry is None:
            raise MissingWorkspaceError(f"Workspace '{old_name}' does not exist.")
        if session.scalar(select(Workspace).where(Workspace.name == new_name)) is not None:
            raise ValueError(f"Workspace '{new_name}' already exists.")
        entry.name = new_name
        session.commit()
        session.refresh(entry)
        session.expunge(entry)
    cfg = load_config()
    if cfg.current_workspace == old_name:
        cfg.current_workspace = new_name
        save_config(cfg)
    return entry


def workspace_delete(name: str) -> None:
    init_db()
    with get_session() as session:
        entry = session.scalar(select(Workspace).where(Workspace.name == name))
        if entry is None:
            raise MissingWorkspaceError(f"Workspace '{name}' does not exist.")
        # Bulk deletes, children first: an ORM cascade would load every row of the workspace.
        for model in (HostTag, Note, Service, Host, ScopeEntry):
            session.execute(delete(model).where(model.workspace_id == entry.id))
        session.execute(delete(Workspace).where(Workspace.id == entry.id))
        session.commit()
    cfg = load_config()
    if cfg.current_workspace == name:
        cfg.current_workspace = None
        save_config(cfg)
        ensure_default_workspace()  # msfdb behaviour: fall back to 'default'


# ---------------------------------------------------------------------------
# Hosts
# ---------------------------------------------------------------------------

SEVERITIES = ("info", "low", "medium", "high", "critical")


# Note types tools write; anything else was typed by a person.
TOOL_NOTE_PREFIXES = ("nmap.", "nxc.", "nessus.", "nuclei.", "msf.", "certipy.", "bloodhound", "httpx")


def is_finding():
    """SQL condition: a vulnerability (low and above), a Metasploit vuln, or a note a person wrote.

    The rest (NSE output, fingerprints, AD facts) is context, shown with its host.
    """
    return or_(
        Note.severity.in_(SEVERITIES[SEVERITIES.index("low"):]),
        Note.ntype.startswith("msf."),
        ~or_(*(Note.ntype.startswith(prefix) for prefix in TOOL_NOTE_PREFIXES)),
    )


def normalize_severity(value) -> str | None:
    """A known severity in lower case, or None (nuclei's "unknown", empty...)."""
    value = str(value or "").strip().lower()
    return value if value in SEVERITIES else None


def merge_names(existing: str | None, new: str | None) -> str | None:
    """Union of comma-separated host names: a host keeps every name it was given.

    Most qualified first (the FQDN before the domain or the short name), first seen first among equals.
    """
    names: list[str] = []
    for name in f"{existing or ''},{new or ''}".split(","):
        name = name.strip()
        if name and name.lower() not in (n.lower() for n in names):
            names.append(name)
    return ", ".join(sorted(names, key=lambda n: -n.count("."))) or None


def merge_roles(existing: str | None, new: str | None) -> str | None:
    """Union of upper-case comma-separated roles, as nihil-history writes them (DC,ADCS)."""
    roles = dict.fromkeys(r.strip().upper() for r in f"{existing or ''},{new or ''}".split(",") if r.strip())
    return ",".join(roles) or None


def has_role(host: Host, role: str) -> bool:
    return role.strip().upper() in (host.roles or "").split(",")


def upsert_host(
    session: Session,
    workspace_id: int,
    ip: str,
    hostname: str | None = None,
    operating_system: str | None = None,
    mac: str | None = None,
    state: str | None = None,
    note: str | None = None,
    roles: str | None = None,
) -> Host:
    """Insert the host, or update the given fields if it exists. Caller commits."""
    ip = validate_ip(ip)
    host = session.scalar(select(Host).where(Host.workspace_id == workspace_id, Host.ip == ip))
    if host is None:
        host = Host(
            workspace_id=workspace_id,
            ip=ip,
            hostname=merge_names(None, hostname),
            roles=merge_roles(None, roles),
            operating_system=operating_system,
            mac=mac,
            state=state or "up",
            note=note,
        )
        session.add(host)
        session.flush()
        return host
    if hostname:
        host.hostname = merge_names(host.hostname, hostname)
    if operating_system:
        host.operating_system = operating_system
    if mac:
        host.mac = mac
    if state:
        host.state = state
    if note:
        host.note = note
    if roles:
        host.roles = merge_roles(host.roles, roles)
    return host


def hosts_add(
    ip: str,
    hostname: str | None = None,
    operating_system: str | None = None,
    mac: str | None = None,
    state: str | None = None,
    note: str | None = None,
    roles: str | None = None,
    replace_names: bool = False,
) -> Host:
    """Insert the host, or update the given fields if it already exists.

    Names accumulate; replace_names=True sets them to hostname exactly (to drop a wrong one).
    """
    workspace = require_workspace()
    with get_session(write=True) as session:
        host = upsert_host(session, workspace.id, ip, hostname, operating_system, mac, state, note, roles)
        if replace_names:
            host.hostname = merge_names(None, hostname)
        session.commit()
        session.refresh(host)
        session.expunge(host)
        return host


def _ip_key(ip: str) -> tuple[int, ipaddress.IPv4Address | ipaddress.IPv6Address]:
    addr = ipaddress.ip_address(ip)
    return addr.version, addr


def _contains_any(text: str, *columns):
    pattern = f"%{text}%"
    return or_(*(col.ilike(pattern) for col in columns))


def hosts_list(
    search: str | None = None, scope: bool | None = None, since=None, role: str | None = None,
    owned: bool | None = None, tag: str | None = None,
) -> list[Host]:
    """Hosts of the active workspace in numeric IP order; search matches ip/hostname/os/note."""
    init_db()
    workspace = require_workspace()
    with get_session() as session:
        stmt = select(Host).where(Host.workspace_id == workspace.id)
        if since is not None:  # first seen at or after this naive UTC datetime
            stmt = stmt.where(Host.created_at >= since)
        if owned is not None:
            stmt = stmt.where(Host.owned.is_(owned))
        for name in (tag or "").split(","):  # every tag given, through the (workspace, tag) index
            if name.strip():
                stmt = stmt.where(Host.id.in_(select(HostTag.host_id).where(
                    HostTag.workspace_id == workspace.id, HostTag.tag == normalize_tag(name))))
        if search:
            stmt = stmt.where(
                _contains_any(search, Host.ip, Host.hostname, Host.operating_system, Host.note)
            )
        rows = list(session.scalars(stmt).all())
        for row in rows:
            session.expunge(row)
    if role:
        rows = [h for h in rows if has_role(h, role)]
    return sorted(_scope_filter(rows, lambda h: h.ip, scope), key=lambda h: _ip_key(h.ip))


TAG = re.compile(r"[a-z0-9][a-z0-9._:-]{0,63}")


def normalize_tag(tag: str) -> str:
    tag = str(tag).strip().lower()
    if not TAG.fullmatch(tag):
        raise ValueError(f"Invalid tag {tag!r}: letters, digits, . _ : - (64 at most).")
    return tag


def sync_tags(session: Session, workspace_id: int, host_id: int, source: str, present, absent=None) -> None:
    """Give the host the present tags from this source and take the absent ones off. Caller commits.

    absent=None means the source saw the whole picture: any other tag it had set goes.
    """
    present = {normalize_tag(t) for t in present}
    rows = {t.tag: t for t in session.scalars(select(HostTag).where(HostTag.host_id == host_id, HostTag.source == source))}
    gone = set(rows) - present if absent is None else {normalize_tag(t) for t in absent} - present
    for tag in gone & set(rows):
        session.delete(rows[tag])
    for tag in present - set(rows):
        session.add(HostTag(workspace_id=workspace_id, host_id=host_id, tag=tag, source=source))


def _natural(tag: str) -> list:
    """esc2 before esc11."""
    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", tag)]


def host_tags() -> dict[int, list[str]]:
    """Host ID -> its tags, sorted, every source together, for the active workspace."""
    init_db()
    workspace = require_workspace()
    tags: dict[int, set[str]] = {}
    with get_session() as session:
        for host_id, tag in session.execute(
            select(HostTag.host_id, HostTag.tag).where(HostTag.workspace_id == workspace.id)
        ):
            tags.setdefault(host_id, set()).add(tag)
    return {host_id: sorted(values, key=_natural) for host_id, values in tags.items()}


def tags_count() -> list[tuple[str, int]]:
    """(tag, number of hosts) in the active workspace, most common first."""
    init_db()
    workspace = require_workspace()
    with get_session() as session:
        rows = session.execute(
            select(HostTag.tag, func.count(func.distinct(HostTag.host_id)))
            .where(HostTag.workspace_id == workspace.id)
            .group_by(HostTag.tag)
        ).all()
    return sorted(((tag, count) for tag, count in rows), key=lambda r: (-r[1], _natural(r[0])))


def hosts_tag(target: str | int, tags: str, remove: bool = False) -> Host:
    """Add tags to a host by hand (comma-separated), or take them off whoever set them."""
    names = [normalize_tag(t) for t in tags.split(",") if t.strip()]
    if not names:
        raise ValueError("No tag given.")
    init_db()
    workspace = require_workspace()
    target = str(target).strip()
    match = Host.id == int(target) if target.isdigit() else Host.ip == validate_ip(target)
    with get_session(write=True) as session:
        host = session.scalar(select(Host).where(match, Host.workspace_id == workspace.id))
        if host is None:
            raise ValueError(f"Host {target} does not exist in the active workspace.")
        if remove:
            session.execute(delete(HostTag).where(HostTag.host_id == host.id, HostTag.tag.in_(names)))
        else:
            sync_tags(session, workspace.id, host.id, "manual", names, absent=())
        session.commit()
        session.refresh(host)
        session.expunge(host)
        return host


def hosts_set_owned(target: str | int, owned: bool = True) -> Host:
    """Mark a host (by ID or IP) as owned, or not."""
    init_db()
    workspace = require_workspace()
    target = str(target).strip()
    match = Host.id == int(target) if target.isdigit() else Host.ip == validate_ip(target)
    with get_session(write=True) as session:
        host = session.scalar(select(Host).where(match, Host.workspace_id == workspace.id))
        if host is None:
            raise ValueError(f"Host {target} does not exist in the active workspace.")
        host.owned = owned
        session.commit()
        session.refresh(host)
        session.expunge(host)
        return host


def hosts_remove(target: str | int) -> Host:
    """Delete a host (and its services and notes) given its ID or its IP."""
    init_db()
    workspace = require_workspace()
    target = str(target).strip()
    match = Host.id == int(target) if target.isdigit() else Host.ip == validate_ip(target)
    with get_session() as session:
        host = session.scalar(select(Host).where(match, Host.workspace_id == workspace.id))
        if host is None:
            raise ValueError(f"Host {target} does not exist in the active workspace.")
        session.delete(host)
        session.commit()
        return host


# ---------------------------------------------------------------------------
# Services
# ---------------------------------------------------------------------------

def upsert_service(
    session: Session,
    workspace_id: int,
    host_id: int,
    port: int,
    protocol: str = "tcp",
    name: str | None = None,
    state: str = "open",
    banner: str | None = None,
) -> Service:
    """Insert the service, or update it if (host, port, protocol) exists. Caller commits.

    A new service has no id until the session flushes.
    """
    port = validate_port(port)
    protocol = validate_protocol(protocol)
    host = session.get(Host, host_id)
    if host is None or host.workspace_id != workspace_id:
        raise ValueError(f"Host #{host_id} does not exist in the active workspace.")
    # host.services loads once per host and session; imports then find ports without a query each.
    service = next((svc for svc in host.services if svc.port == port and svc.protocol == protocol), None)
    if service is None:
        service = Service(
            workspace_id=workspace_id,
            host=host,  # through the relationship, so host.services sees it right away
            port=port,
            protocol=protocol,
            name=name,
            state=state,
            banner=banner,
        )
        session.add(service)  # no flush: bulk imports batch the INSERTs at commit
        return service
    if name:
        service.name = name
    if state:
        service.state = state
    if banner:
        service.banner = banner
    service.last_seen = now_utc()
    return service


def services_add(
    host_id: int,
    port: int,
    protocol: str = "tcp",
    name: str | None = None,
    state: str = "open",
    banner: str | None = None,
) -> Service:
    """Insert the service, or update it if the (host, port, protocol) already exists."""
    workspace = require_workspace()
    with get_session(write=True) as session:
        service = upsert_service(session, workspace.id, host_id, port, protocol, name, state, banner)
        session.commit()
        session.refresh(service)
        session.expunge(service)
        return service


def services_remove(ip: str, port: int, protocol: str = "tcp") -> None:
    init_db()
    workspace = require_workspace()
    ip, port, protocol = validate_ip(ip), validate_port(port), validate_protocol(protocol)
    with get_session() as session:
        service = session.scalar(
            select(Service)
            .join(Host, Service.host_id == Host.id)
            .where(
                Service.workspace_id == workspace.id,
                Host.ip == ip,
                Service.port == port,
                Service.protocol == protocol,
            )
        )
        if service is None:
            raise ValueError(f"No service {ip}:{port}/{protocol} in the active workspace.")
        session.delete(service)
        session.commit()


def services_list(
    ports: str | None = None,
    protocol: str | None = None,
    search: str | None = None,
    scope: bool | None = None,
    include_closed: bool = False,
    since=None,
    not_seen_since=None,
) -> list[tuple[Service, str]]:
    """(service, host_ip) pairs of the active workspace, by IP then port.

    ports is a spec like "22,445,8000-8100"; search matches the service name or banner.
    """
    init_db()
    workspace = require_workspace()
    with get_session() as session:
        stmt = (
            select(Service, Host.ip)
            .join(Host, Service.host_id == Host.id)
            .where(Service.workspace_id == workspace.id)
        )
        if ports:
            stmt = stmt.where(or_(*(Service.port.between(lo, hi) for lo, hi in parse_ports(ports))))
        if protocol:
            stmt = stmt.where(Service.protocol == validate_protocol(protocol))
        if not include_closed:
            stmt = stmt.where(Service.state == "open")
        if since is not None:
            stmt = stmt.where(Service.created_at >= since)
        if not_seen_since is not None:
            stmt = stmt.where(func.coalesce(Service.last_seen, Service.created_at) < not_seen_since)
        if search:
            stmt = stmt.where(_contains_any(search, Service.name, Service.banner))
        rows = [(service, ip) for service, ip in session.execute(stmt).all()]
        for service, _ in rows:
            session.expunge(service)
    rows = _scope_filter(rows, lambda row: row[1], scope)
    return sorted(rows, key=lambda row: (_ip_key(row[1]), row[0].port, row[0].protocol))


# ---------------------------------------------------------------------------
# Scope
# ---------------------------------------------------------------------------

def scope_add(network: str, exclude: bool = False) -> ScopeEntry:
    """Add a network (CIDR or single IP) to the scope, or to its exclusions."""
    init_db()
    workspace = require_workspace()
    network = validate_network(network)
    with get_session(write=True) as session:
        entry = session.scalar(
            select(ScopeEntry).where(ScopeEntry.workspace_id == workspace.id, ScopeEntry.network == network)
        )
        if entry is None:
            entry = ScopeEntry(workspace_id=workspace.id, network=network, exclude=exclude)
            session.add(entry)
        else:
            entry.exclude = exclude  # re-adding flips it between included and excluded
        session.commit()
        session.refresh(entry)
        session.expunge(entry)
        return entry


def scope_list() -> list[ScopeEntry]:
    init_db()
    workspace = require_workspace()
    with get_session() as session:
        rows = list(session.scalars(select(ScopeEntry).where(ScopeEntry.workspace_id == workspace.id)).all())
        for row in rows:
            session.expunge(row)
    return sorted(rows, key=lambda e: (e.exclude, *_ip_key(e.network.split("/")[0])))


def scope_remove(network: str) -> None:
    init_db()
    workspace = require_workspace()
    network = validate_network(network)
    with get_session() as session:
        entry = session.scalar(
            select(ScopeEntry).where(ScopeEntry.workspace_id == workspace.id, ScopeEntry.network == network)
        )
        if entry is None:
            raise ValueError(f"{network} is not in the scope of the active workspace.")
        session.delete(entry)
        session.commit()


def scope_checker():
    """A function telling whether an IP is in scope, or None when no scope is defined.

    In scope: inside an included network and outside every excluded one.
    """
    entries = scope_list()
    if not entries:
        return None
    included = [ipaddress.ip_network(e.network) for e in entries if not e.exclude]
    excluded = [ipaddress.ip_network(e.network) for e in entries if e.exclude]

    def in_scope(ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        # With only exclusions defined, everything else is in scope.
        inside = not included or any(addr in net for net in included)
        return inside and not any(addr in net for net in excluded)

    return in_scope


def _scope_filter(rows: list, ip_of, scope: bool | None) -> list:
    """Keep rows in scope (scope=True) or out of it (scope=False); None keeps all."""
    if scope is None:
        return rows
    checker = scope_checker()
    if checker is None:
        return rows if scope else []
    return [row for row in rows if checker(ip_of(row)) == scope]


# ---------------------------------------------------------------------------
# Notes
# ---------------------------------------------------------------------------

def upsert_note(
    session: Session,
    workspace_id: int,
    host_id: int,
    service: Service | None,
    ntype: str,
    data: str,
    severity: str | None = None,
) -> Note:
    """Replace the note of this type on this host/service, or add it. Caller commits.

    Used for tool output (one current result per script), not for manual notes.
    """
    if service is not None and service.id is None:
        session.flush()  # the service is new: get its id
    service_id = service.id if service is not None else None
    note = session.scalar(
        select(Note).where(
            Note.host_id == host_id,
            Note.service_id.is_(None) if service_id is None else Note.service_id == service_id,
            Note.ntype == ntype,
        )
    )
    if note is None:
        note = Note(workspace_id=workspace_id, host_id=host_id, service_id=service_id, ntype=ntype, data=data)
        session.add(note)
    else:
        note.data = data
        note.last_seen = now_utc()
    note.severity = normalize_severity(severity)
    return note


def notes_add(
    ip: str, data: str, port: int | None = None, protocol: str = "tcp", ntype: str = "manual",
    severity: str | None = None,
) -> Note:
    """Attach a note to a host, or to one of its services when port is given."""
    if severity is not None and normalize_severity(severity) is None:
        raise ValueError(f"Unknown severity {severity!r}: use one of {', '.join(SEVERITIES)}.")
    init_db()
    workspace = require_workspace()
    ip = validate_ip(ip)
    data = require_non_empty(data, "note")
    ntype = require_non_empty(ntype, "note type")
    with get_session(write=True) as session:
        host = session.scalar(select(Host).where(Host.workspace_id == workspace.id, Host.ip == ip))
        if host is None:
            raise ValueError(f"Host {ip} does not exist in the active workspace.")
        service_id = None
        if port is not None:
            port, protocol = validate_port(port), validate_protocol(protocol)
            service_id = session.scalar(
                select(Service.id).where(
                    Service.host_id == host.id, Service.port == port, Service.protocol == protocol
                )
            )
            if service_id is None:
                raise ValueError(f"No service {ip}:{port}/{protocol} in the active workspace.")
        note = Note(
            workspace_id=workspace.id, host_id=host.id, service_id=service_id, ntype=ntype, data=data,
            severity=normalize_severity(severity),
        )
        session.add(note)
        session.commit()
        session.refresh(note)
        session.expunge(note)
        return note


def notes_list(
    search: str | None = None,
    ntype: str | None = None,
    ports: str | None = None,
    ip: str | None = None,
    since=None,
    severity: str | None = None,
    not_seen_since=None,
    findings: bool = False,
) -> list[tuple[Note, str, int | None, str | None]]:
    """(note, host_ip, port, protocol) rows; port/protocol are None for host-level notes.

    ntype matches as a substring (e.g. "smb" finds nmap.smb2-security-mode).
    severity keeps that level and above (high: high and critical).
    """
    if severity is not None:
        level = normalize_severity(severity)
        if level is None:
            raise ValueError(f"Unknown severity {severity!r}: use one of {', '.join(SEVERITIES)}.")
    init_db()
    workspace = require_workspace()
    with get_session() as session:
        stmt = (
            select(Note, Host.ip, Service.port, Service.protocol)
            .join(Host, Note.host_id == Host.id)
            .outerjoin(Service, Note.service_id == Service.id)
            .where(Note.workspace_id == workspace.id)
        )
        if search:
            stmt = stmt.where(_contains_any(search, Note.data, Note.ntype))
        if ntype:
            stmt = stmt.where(_contains_any(ntype, Note.ntype))
        if ports:
            stmt = stmt.where(or_(*(Service.port.between(lo, hi) for lo, hi in parse_ports(ports))))
        if ip:
            stmt = stmt.where(Host.ip == validate_ip(ip))
        if since is not None:
            stmt = stmt.where(Note.created_at >= since)
        if severity is not None:
            stmt = stmt.where(Note.severity.in_(SEVERITIES[SEVERITIES.index(level):]))
        if not_seen_since is not None:
            stmt = stmt.where(func.coalesce(Note.last_seen, Note.created_at) < not_seen_since)
        if findings:
            stmt = stmt.where(is_finding())
        rows = [tuple(row) for row in session.execute(stmt).all()]
        for row in rows:
            session.expunge(row[0])
    return sorted(rows, key=lambda r: (_ip_key(r[1]), r[2] or 0, r[0].ntype, r[0].id))


def notes_remove(note_id: int) -> None:
    init_db()
    workspace = require_workspace()
    with get_session() as session:
        note = session.scalar(select(Note).where(Note.id == note_id, Note.workspace_id == workspace.id))
        if note is None:
            raise ValueError(f"Note #{note_id} does not exist in the active workspace.")
        session.delete(note)
        session.commit()


def counts() -> dict[str, int]:
    init_db()
    workspace = require_workspace()
    with get_session() as session:
        return {
            key: session.scalar(select(func.count(model.id)).where(model.workspace_id == workspace.id)) or 0
            for key, model in (("hosts", Host), ("services", Service), ("notes", Note))
        }
