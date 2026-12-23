"""Import hosts NetExec (nxc) has reached, from its per-protocol SQLite databases."""

from __future__ import annotations

import configparser
import os
import sqlite3
from pathlib import Path

from nihil_db.db import get_session
from nihil_db.services import require_workspace, sync_tags, upsert_host, upsert_note, upsert_service

NXC_HOME = Path(os.environ.get("NXC_PATH", "~/.nxc")).expanduser()  # nxc's own override

# protocol db -> (default port, nmap service name), so `ndb services -S` matches nmap imports.
PROTOCOLS: dict[str, tuple[int, str]] = {
    "smb": (445, "microsoft-ds"),
    "ldap": (389, "ldap"),
    "mssql": (1433, "ms-sql-s"),
    "winrm": (5985, "wsman"),
    "rdp": (3389, "ms-wbt-server"),
    "ssh": (22, "ssh"),
    "ftp": (21, "ftp"),
    "wmi": (135, "msrpc"),
    "vnc": (5900, "vnc"),
    "nfs": (2049, "nfs"),
}

# Security-relevant columns, kept as an `nxc.<protocol>` note when present.
FLAGS = (
    "dc", "signing", "smbv1", "spooler", "zerologon", "petitpotam",
    "signing_required", "channel_binding", "nla", "encryptionReq", "root_escape", "instances",
)


# (column, tag, value that sets the tag) per protocol; a column nxc left empty changes nothing.
TAG_FLAGS = {
    "smb": (("signing", "smb-signing-off", False), ("smbv1", "smbv1", True), ("spooler", "spooler", True),
            ("zerologon", "zerologon", True), ("petitpotam", "petitpotam", True)),
    "ldap": (("signing_required", "ldap-signing-off", False),),
    "rdp": (("nla", "rdp-nla-off", False),),
}


def _tags(proto: str, row: dict) -> tuple[list[str], list[str]]:
    """(present, absent) tags this nxc row tells about."""
    present, absent = [], []
    for column, tag, when in TAG_FLAGS.get(proto, ()):
        if row.get(column) is not None:
            (present if bool(row[column]) == when else absent).append(tag)
    if proto == "ldap" and row.get("channel_binding") is not None:
        (present if row["channel_binding"] == "Never" else absent).append("ldap-channel-binding-off")
    return present, absent


def active_workspace_dir() -> Path:
    """~/.nxc/workspaces/<the workspace nxc.conf marks active>."""
    parser = configparser.ConfigParser()
    parser.read(NXC_HOME / "nxc.conf")
    name = parser.get("nxc", "workspace", fallback="default")
    return NXC_HOME / "workspaces" / name


def _fqdn(hostname: str | None, domain: str | None) -> str | None:
    if not hostname:
        return None
    # nxc stores the hostname as domain for workgroup machines; only append real DNS domains.
    if domain and "." in domain and not hostname.lower().endswith(domain.lower()):
        return f"{hostname}.{domain}"
    return hostname


def _names(row: dict, dc_ips: set[str]) -> str | None:
    """FQDN, plus the bare domain for a domain controller: Kerberos tools resolve the domain to a DC."""
    fqdn = _fqdn(row.get("hostname"), row.get("domain"))
    domain = row.get("domain")
    is_dc = row.get("dc") or (row.get("ip") or row.get("host")) in dc_ips
    if is_dc and domain and "." in domain:
        return ",".join(name for name in (fqdn, domain) if name)
    return fqdn


def _flag(key: str, value) -> str:
    if key != "instances" and value in (0, 1):  # SQLite booleans
        return str(bool(value))
    return str(value)


def _rows(db_path: Path) -> list[dict]:
    # Read-only: never lock or modify nxc's own database.
    with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as conn:
        conn.row_factory = sqlite3.Row
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='hosts'").fetchone():
            return []
        # Old SMB servers send UTF-16 strings that nxc stores with NUL bytes between letters.
        return [
            {k: v.replace("\x00", "") if isinstance(v, str) else v for k, v in dict(row).items()}
            for row in conn.execute("SELECT * FROM hosts")
        ]


def import_nxc(workspace_dir: str | None = None) -> dict[str, int]:
    """Upsert every host in the nxc workspace with the service nxc reached it on."""
    directory = Path(workspace_dir).expanduser() if workspace_dir else active_workspace_dir()
    if not directory.is_dir():
        raise FileNotFoundError(f"No nxc workspace at {directory}")
    workspace = require_workspace()
    host_ids: set[int] = set()
    services: set = set()  # Service objects: new ones have no id before the commit
    skipped = 0
    # Recent nxc leaves smb's dc column empty; a host nxc reached over LDAP is a DC.
    ldap_db = directory / "ldap.db"
    dc_ips = {row.get("ip") for row in _rows(ldap_db)} if ldap_db.is_file() else set()
    with get_session(write=True) as session:
        for proto, (default_port, service_name) in PROTOCOLS.items():
            db_path = directory / f"{proto}.db"
            if not db_path.is_file():
                continue
            for row in _rows(db_path):
                ip = row.get("ip") or row.get("host")  # ssh/ftp name the column "host"
                port = row.get("port") if isinstance(row.get("port"), int) else default_port
                try:
                    host = upsert_host(
                        session,
                        workspace.id,
                        ip=ip or "",
                        hostname=_names(row, dc_ips),
                        operating_system=row.get("os") or None,
                        roles=",".join(
                            r for r, present in (("DC", row.get("dc") or (ip in dc_ips)), ("MSSQL", proto == "mssql"))
                            if present
                        ) or None,
                    )
                    session.flush()
                    service = upsert_service(
                        session, workspace.id, host.id, port, name=service_name,
                        banner=row.get("banner") or row.get("server_banner") or row.get("mssqlversion") or None,
                    )
                except ValueError:  # nxc also stores hostnames / ranges in the ip column
                    skipped += 1
                    continue
                host_ids.add(host.id)
                services.add(service)
                flags = " ".join(f"{key}={_flag(key, row[key])}" for key in FLAGS if row.get(key) is not None)
                if flags:
                    upsert_note(session, workspace.id, host.id, service, f"nxc.{proto}", flags)
                present, absent = _tags(proto, row)
                if present or absent:
                    sync_tags(session, workspace.id, host.id, f"nxc.{proto}", present, absent)
        session.commit()
    return {"hosts": len(host_ids), "services": len(services), "skipped": skipped}
