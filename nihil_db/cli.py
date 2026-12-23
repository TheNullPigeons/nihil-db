from __future__ import annotations

import argparse
import csv
import json
import os
import sqlite3
import sys
from enum import Enum
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from nihil_db import __version__
from nihil_db.config import load_config
from nihil_db.exchange import export_workspace, import_workspace
from nihil_db.import_bloodhound import import_bloodhound
from nihil_db.import_certipy import import_certipy
from nihil_db.nhi import host_access
from nihil_db.import_jsonl import import_jsonl
from nihil_db.import_msf import import_msf
from nihil_db.import_nessus import import_nessus
from nihil_db.import_nmap import import_nmap_xml
from nihil_db.import_nxc import import_nxc
from nihil_db.run_nmap import apply_scope, run_nmap
from nihil_db.services import (
    MissingWorkspaceError,
    counts,
    current_workspace_name,
    ensure_default_workspace,
    hosts_add,
    hosts_list,
    hosts_remove,
    hosts_set_owned,
    hosts_tag,
    host_tags,
    tags_count,
    scope_add,
    scope_checker,
    scope_list,
    scope_remove,
    notes_add,
    notes_list,
    notes_remove,
    require_workspace,
    services_add,
    services_remove,
    services_list,
    workspace_counts,
    workspace_delete,
    workspace_init,
    workspace_list,
    workspace_rename,
    workspace_use,
)
from nihil_db.validators import since_cutoff, validate_ip, validate_port, validate_protocol

app = typer.Typer(
    help="nihil-db: rootless msfdb-style pentest workspaces fed by nmap, Nessus, NetExec and ProjectDiscovery tools.",
    context_settings={"help_option_names": ["-h", "--help"]},
)
workspace_app = typer.Typer(help="Manage workspaces (alone: list them).")
host_app = typer.Typer(no_args_is_help=True, help="Manage hosts.")
service_app = typer.Typer(no_args_is_help=True, help="Manage services.")
note_app = typer.Typer(no_args_is_help=True, help="Manage notes.")
scope_app = typer.Typer(no_args_is_help=True, help="Manage the engagement scope of the workspace.")
import_app = typer.Typer(no_args_is_help=True, help="Import nmap, Nessus, nxc, naabu, httpx or nuclei results, or a teammate's export.")
console = Console()
# Errors and warnings go to stderr so `-f ips > targets.txt` only ever holds targets.
err_console = Console(stderr=True)


def _fail(message: str) -> None:
    err_console.print(message, style="red", markup=False)
    raise typer.Exit(code=1)


class OutputFormat(str, Enum):
    table = "table"
    ips = "ips"
    targets = "targets"
    urls = "urls"
    etchosts = "etchosts"
    csv = "csv"
    json = "json"


def _last_seen(fmt: OutputFormat, item) -> dict:
    """last_seen for machine-readable output only: the tables are wide enough already."""
    if fmt not in (OutputFormat.json, OutputFormat.csv):
        return {}
    seen = item.last_seen or item.created_at
    return {"last_seen": seen.isoformat() if seen else None}


def _emit(fmt: OutputFormat, records: list[dict], title: str) -> None:
    """Print records as a table, or in a plain format meant for piping into other tools."""
    if fmt is OutputFormat.json:
        print(json.dumps(records, indent=2))
    elif fmt is OutputFormat.csv:
        if records:
            writer = csv.DictWriter(sys.stdout, fieldnames=list(records[0]), lineterminator="\n")
            writer.writeheader()
            writer.writerows(records)
    elif fmt is OutputFormat.ips:
        ips = (record.get("ip") or record["host"] for record in records)
        _print_lines(dict.fromkeys(ips))  # unique, order kept
    elif fmt is OutputFormat.targets:
        _print_lines(f"{r['host']}:{r['port']}" for r in records)
    elif fmt is OutputFormat.etchosts:
        _print_lines(
            f"{r['ip']}\t{hosts_line_names(r['hostname'])}" for r in records if r.get("hostname")
        )
    elif fmt is OutputFormat.urls:
        _print_lines(_url(r) for r in records if _is_web(r))
    else:
        table = Table(title=title)
        for column in records[0]:
            table.add_column(column.upper(), justify="right" if column in ("id", "port") else "left")
        for record in records:
            # Text, not markup: banners and hostnames come from scanned targets.
            table.add_row(*(Text("-" if value is None else str(value)) for value in record.values()))
        console.print(table)


WEB_PORTS = {80, 443, 591, 593, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9443}


def _is_tls(record: dict) -> bool:
    name = record.get("name") or ""
    return name.startswith("ssl/") or "https" in name or record["port"] in (443, 8443, 9443)


def _is_web(record: dict) -> bool:
    name = record.get("name") or ""
    if name == "ncacn_http":  # MS RPC over HTTP (593): not a web application
        return False
    return "http" in name or (not name and record["port"] in WEB_PORTS)


def _url(record: dict) -> str:
    scheme = "https" if _is_tls(record) else "http"
    host = f"[{record['host']}]" if ":" in record["host"] else record["host"]
    default = 443 if scheme == "https" else 80
    return f"{scheme}://{host}" + ("" if record["port"] == default else f":{record['port']}")


def _warn_out_of_scope() -> None:
    """After an import: point at hosts the engagement does not cover."""
    if scope_checker() is None:
        return
    outside = hosts_list(scope=False)
    if outside:
        err_console.print(
            f"{len(outside)} host(s) in this workspace are out of scope: ndb hosts --out-of-scope",
            style="yellow", markup=False,
        )


def _since(value: str | None):
    return since_cutoff(value) if value else None


def hosts_line_names(hostnames: str) -> str:
    """Names for one /etc/hosts line, most qualified first: the first is the canonical name that
    reverse lookups (and Kerberos) see, so it must be the FQDN, not the domain or the short name."""
    names = [n.strip() for n in hostnames.split(",") if n.strip()]
    return " ".join(sorted(names, key=lambda n: -n.count(".")))


def _print_lines(lines) -> None:
    for line in lines:
        print(line)


def _warn_env_override() -> None:
    override = os.environ.get("NIHIL_DB_WORKSPACE")
    if override:
        err_console.print(f"NIHIL_DB_WORKSPACE={override} still takes precedence in this shell.", style="yellow", markup=False)


def _ok(message: str) -> None:
    console.print(message, style="green", markup=False)


def _print_version(value: bool) -> None:
    if value:
        print(f"nihil-db {__version__}")
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: bool = typer.Option(
        False, "--version", "-V", callback=_print_version, is_eager=True, help="Show the version and exit."
    ),
) -> None:
    ensure_default_workspace()
    if ctx.invoked_subcommand is None:
        # Alone in a terminal: the console. Piped or scripted: the help, as before.
        if sys.stdin.isatty() and sys.stdout.isatty():
            console_cmd()
        else:
            console.print(ctx.get_help())
        raise typer.Exit()


@app.command("console", rich_help_panel="Browse")
def console_cmd() -> None:
    """Interactive console: ndb commands without the prefix, Tab completion, history (also: ndb alone)."""
    from nihil_db.console import run_console

    run_console(app)


app.add_typer(workspace_app, name="workspace", rich_help_panel="Manage")
app.add_typer(host_app, name="host", rich_help_panel="Manage")
app.add_typer(service_app, name="service", rich_help_panel="Manage")
app.add_typer(note_app, name="note", rich_help_panel="Manage")
app.add_typer(scope_app, name="scope", rich_help_panel="Manage")
app.add_typer(import_app, name="import", rich_help_panel="Ingest")


# ---------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------

@app.command(rich_help_panel="Browse")
def status() -> None:
    """Show the active workspace and its record counts."""
    try:
        workspace = require_workspace()
    except MissingWorkspaceError as exc:
        _fail(str(exc))
    stats = counts()
    console.print(f"Active workspace: {workspace.name}", markup=False)
    console.print(f"Database: {load_config().db_path}", markup=False)
    console.print(f"Hosts: {stats['hosts']}   Services: {stats['services']}   Notes: {stats['notes']}")


# ---------------------------------------------------------------------------
# workspaces
# ---------------------------------------------------------------------------

def _complete_workspace(incomplete: str) -> list[str]:
    return [ws.name for ws in workspace_list() if ws.name.startswith(incomplete)]


@workspace_app.callback(invoke_without_command=True)
def workspace_main(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand is None:
        workspace_list_cmd()


@workspace_app.command("list")
def workspace_list_cmd() -> None:
    """List workspaces (the active one is marked)."""
    current = current_workspace_name()
    rows = workspace_list()
    if not rows:
        err_console.print("[yellow]No workspace yet.[/yellow]")
        return
    stats = workspace_counts()
    table = Table(title="Workspaces")
    table.add_column("", style="green")
    table.add_column("NAME")
    table.add_column("HOSTS", justify="right")
    table.add_column("SERVICES", justify="right")
    table.add_column("CREATED")
    for ws in rows:
        marker = "*" if ws.name == current else ""
        hosts, services = stats.get(ws.name, (0, 0))
        table.add_row(marker, Text(ws.name), str(hosts), str(services), ws.created_at.strftime("%Y-%m-%d %H:%M"))
    console.print(table)


@workspace_app.command("add")
def workspace_add_cmd(name: str = typer.Argument(..., help="Workspace name.")) -> None:
    """Create a workspace and switch to it."""
    try:
        workspace_init(name)
    except ValueError as exc:
        _fail(str(exc))
    _ok(f"Workspace '{name}' created and active.")
    _warn_env_override()


@workspace_app.command("use")
def workspace_use_cmd(
    name: str = typer.Argument(..., help="Workspace name.", autocompletion=_complete_workspace),
) -> None:
    """Switch to an existing workspace."""
    try:
        workspace_use(name)
    except MissingWorkspaceError as exc:
        _fail(str(exc))
    _ok(f"Active workspace: {name}")
    _warn_env_override()


@workspace_app.command("rm")
def workspace_rm_cmd(
    name: str = typer.Argument(..., help="Workspace name.", autocompletion=_complete_workspace),
) -> None:
    """Delete a workspace and all its hosts and services."""
    try:
        workspace_delete(name)
    except MissingWorkspaceError as exc:
        _fail(str(exc))
    _ok(f"Workspace '{name}' deleted.")


@workspace_app.command("rename")
def workspace_rename_cmd(
    old: str = typer.Argument(..., help="Current name.", autocompletion=_complete_workspace),
    new: str = typer.Argument(..., help="New name."),
) -> None:
    """Rename a workspace."""
    try:
        workspace_rename(old, new)
    except (MissingWorkspaceError, ValueError) as exc:
        _fail(str(exc))
    _ok(f"Workspace '{old}' renamed to '{new}'.")


# ---------------------------------------------------------------------------
# hosts
# ---------------------------------------------------------------------------

@app.command("hosts", rich_help_panel="Browse")
def hosts_cmd(
    search: str = typer.Option(None, "--search", "-S", help="Match IP, hostname, OS or note."),
    up: bool = typer.Option(False, "--up", help="Only hosts up in their latest scan."),
    role: str = typer.Option(None, "--role", "-r", help="Only hosts with this role (DC, ADCS, MSSQL...)."),
    since: str = typer.Option(None, "--since", help="Only first seen in the last 30m, 2h, 1d..."),
    scope: bool = typer.Option(
        None, "--in-scope/--out-of-scope", help="Only hosts inside (or outside) the workspace scope."
    ),
    owned: bool = typer.Option(None, "--owned/--not-owned", help="Only hosts marked owned (or not)."),
    tag: str = typer.Option(None, "--tag", "-T", help="Only hosts with every one of these tags, e.g. smb-signing-off."),
    fmt: OutputFormat = typer.Option(OutputFormat.table, "--format", "-f", help="Output format."),
) -> None:
    """List hosts in the active workspace."""
    try:
        rows = hosts_list(search=search, scope=scope, since=_since(since), role=role, owned=owned, tag=tag)
        tags = host_tags()
        if up:
            rows = [host for host in rows if host.state == "up"]
    except (MissingWorkspaceError, ValueError) as exc:
        _fail(str(exc))
    if fmt in (OutputFormat.targets, OutputFormat.urls):
        _fail(f"--format {fmt.value} only applies to services.")
    if not rows and fmt is OutputFormat.table:
        err_console.print("[yellow]No host in this workspace. Import a scan with `ndb import nmap <file>`.[/yellow]")
        return
    ports: dict[str, list[str]] = {}
    for service, host_ip in services_list():
        label = str(service.port) if service.protocol == "tcp" else f"{service.port}/{service.protocol}"
        ports.setdefault(host_ip, []).append(label)
    records = [
        {
            "id": host.id, "ip": host.ip, "hostname": host.hostname, "os": host.operating_system,
            "roles": host.roles,
            "owned": host.owned if fmt in (OutputFormat.json, OutputFormat.csv) else ("yes" if host.owned else None),
            "tags": tags.get(host.id, []) if fmt is OutputFormat.json else (",".join(tags.get(host.id, [])) or None),
            "ports": ",".join(ports.get(host.ip, [])) or None,
            "mac": host.mac, "state": host.state, "note": host.note,
        }
        for host in rows
    ]
    _emit(fmt, records, f"Hosts ({require_workspace().name})")


@host_app.command("add")
def host_add_cmd(
    ip: str = typer.Argument(..., help="Host IP address."),
    hostname: str = typer.Option(None, "--hostname", "-n", help="Hostname."),
    operating_system: str = typer.Option(None, "--os", help="Operating system."),
    mac: str = typer.Option(None, "--mac", help="MAC address."),
    note: str = typer.Option(None, "--note", help="Free-form note."),
    roles: str = typer.Option(None, "--role", "-r", help="Comma-separated roles, e.g. DC,ADCS (added to existing)."),
    replace: bool = typer.Option(False, "--replace", help="Set the host names to --hostname exactly instead of adding."),
) -> None:
    """Add (or update) a host in the active workspace."""
    try:
        host = hosts_add(
            ip=ip, hostname=hostname, operating_system=operating_system, mac=mac, note=note, roles=roles,
            replace_names=replace,
        )
    except (MissingWorkspaceError, ValueError) as exc:
        _fail(str(exc))
    _ok(f"Host '{host.ip}' saved (#{host.id}).")


@host_app.command("owned")
def host_owned_cmd(
    target: str = typer.Argument(..., help="Host IP address or ID."),
    owned: bool = typer.Option(True, "--yes/--no", help="--no takes the mark off."),
) -> None:
    """Mark a host as owned (compromised), or take the mark off with --no."""
    try:
        host = hosts_set_owned(target, owned)
    except (MissingWorkspaceError, ValueError) as exc:
        _fail(str(exc))
    _ok(f"{host.ip} {'marked owned' if host.owned else 'no longer marked owned'}.")


@host_app.command("tag")
def host_tag_cmd(
    target: str = typer.Argument(..., help="Host IP address or ID."),
    tags: str = typer.Argument(..., help="Comma-separated tags, e.g. vpn-gateway,priority."),
    remove: bool = typer.Option(False, "--rm", help="Take these tags off, whichever tool set them."),
) -> None:
    """Tag a host by hand (imports tag on their own: smb-signing-off, laps-off, esc8...)."""
    try:
        host = hosts_tag(target, tags, remove=remove)
    except (MissingWorkspaceError, ValueError) as exc:
        _fail(str(exc))
    _ok(f"{host.ip}: tags {'removed' if remove else 'added'}.")


@app.command("tags", rich_help_panel="Browse")
def tags_cmd(fmt: OutputFormat = typer.Option(OutputFormat.table, "--format", "-f", help="Output format.")) -> None:
    """Every tag in the workspace with its number of hosts (then: ndb hosts --tag TAG)."""
    try:
        rows = tags_count()
    except MissingWorkspaceError as exc:
        _fail(str(exc))
    if fmt not in (OutputFormat.table, OutputFormat.json, OutputFormat.csv):
        _fail(f"--format {fmt.value} does not apply to tags: ndb hosts --tag TAG -f {fmt.value}.")
    if not rows and fmt is OutputFormat.table:
        err_console.print("[yellow]No tag yet: nxc, nmap, BloodHound and Certipy imports set them.[/yellow]")
        return
    _emit(fmt, [{"tag": tag, "hosts": count} for tag, count in rows], f"Tags ({require_workspace().name})")


@host_app.command("show")
def host_show_cmd(ip: str = typer.Argument(..., help="Host IP address.")) -> None:
    """Everything known about one host: details, services, and notes in full."""
    try:
        ip = validate_ip(ip)
        host = next((h for h in hosts_list() if h.ip == ip), None)
        if host is None:
            _fail(f"Host {ip} does not exist in the active workspace.")
        services = [s for s, sip in services_list(include_closed=True) if sip == ip]
        notes = notes_list(ip=ip)
    except (MissingWorkspaceError, ValueError) as exc:
        _fail(str(exc))
    out = Text()
    out.append(host.ip, style="bold cyan")
    out.append("  OWNED\n" if host.owned else "\n", style="bold red")
    for label, value in (
        ("hostname", host.hostname), ("roles", host.roles), ("tags", ", ".join(host_tags().get(host.id, []))),
        ("os", host.operating_system), ("mac", host.mac), ("state", host.state), ("note", host.note),
    ):
        if value:
            out.append(f"  {label:<9}", style="dim").append(f"{value}\n")
    if access := host_access(host.ip, host.hostname, [n for n, *_ in notes]):
        out.append("\nAccess with nhi credentials\n", style="bold magenta")
        out.append("".join(f"  {line}\n" for line in access))
    notes = [row for row in notes if row[0].ntype != "bloodhound.nhi"]  # shown above
    if services:
        out.append("\nServices\n", style="bold")
        for service in services:
            out.append(f"  {f'{service.port}/{service.protocol}':<10}", style="cyan")
            out.append(f"{service.state:<9} {service.name or '-':<16} {service.banner or ''}\n")
    for note, _, port, proto in notes:
        where = f" {port}/{proto}" if port else ""
        out.append(f"\n[{note.ntype}]{where} #{note.id}\n", style="bold yellow")
        out.append(note.data + "\n")
    console.print(out)


@host_app.command("rm")
def host_rm_cmd(targets: list[str] = typer.Argument(..., help="Host IDs or IPs (from `ndb hosts`).")) -> None:
    """Delete hosts with their services and notes."""
    failed = False
    for target in targets:
        try:
            host = hosts_remove(target)
        except (MissingWorkspaceError, ValueError) as exc:
            err_console.print(str(exc), style="red", markup=False)
            failed = True
            continue
        _ok(f"Host {host.ip} (#{host.id}) deleted.")
    if failed:
        raise typer.Exit(code=1)


# ---------------------------------------------------------------------------
# services
# ---------------------------------------------------------------------------

@app.command("services", rich_help_panel="Browse")
def services_cmd(
    port: str = typer.Option(None, "--port", "-p", help="Ports to keep, e.g. 22,445,8000-8100."),
    protocol: str = typer.Option(None, "--proto", help="tcp, udp or sctp."),
    search: str = typer.Option(None, "--search", "-S", help="Match service name or banner."),
    include_closed: bool = typer.Option(False, "--all", "-a", help="Also list closed / filtered services."),
    since: str = typer.Option(None, "--since", help="Only first seen in the last 30m, 2h, 1d..."),
    not_seen: str = typer.Option(
        None, "--not-seen", help="Only not seen by an import in the last 30m, 2h, 1d... (gone since a rescan)."
    ),
    scope: bool = typer.Option(
        None, "--in-scope/--out-of-scope", help="Only hosts inside (or outside) the workspace scope."
    ),
    fmt: OutputFormat = typer.Option(OutputFormat.table, "--format", "-f", help="Output format."),
) -> None:
    """List open services in the active workspace."""
    try:
        rows = services_list(
            ports=port, protocol=protocol, search=search, scope=scope, include_closed=include_closed,
            since=_since(since), not_seen_since=_since(not_seen),
        )
    except (MissingWorkspaceError, ValueError) as exc:
        _fail(str(exc))
    if fmt is OutputFormat.etchosts:
        _fail("--format etchosts only applies to hosts.")
    if not rows and fmt is OutputFormat.table:
        err_console.print("[yellow]No service matches in this workspace.[/yellow]")
        return
    records = [
        {
            "host": host_ip, "port": service.port, "proto": service.protocol,
            "name": service.name, "state": service.state, "banner": service.banner,
            **_last_seen(fmt, service),
        }
        for service, host_ip in rows
    ]
    _emit(fmt, records, f"Services ({require_workspace().name})")


@service_app.command("add")
def service_add_cmd(
    ip: str = typer.Argument(..., help="Host IP address (the host is created if needed)."),
    port: int = typer.Argument(..., help="Port number."),
    protocol: str = typer.Option("tcp", "--proto", help="tcp, udp or sctp."),
    name: str = typer.Option(None, "--name", "-n", help="Service name, e.g. http."),
    banner: str = typer.Option(None, "--banner", "-b", help="Product / version banner."),
) -> None:
    """Add (or update) an open service in the active workspace."""
    try:
        validate_port(port), validate_protocol(protocol)  # before the host gets created
        host = hosts_add(ip=ip)
        service = services_add(host_id=host.id, port=port, protocol=protocol, name=name, banner=banner)
    except (MissingWorkspaceError, ValueError) as exc:
        _fail(str(exc))
    _ok(f"Service {host.ip}:{service.port}/{service.protocol} saved.")


@service_app.command("rm")
def service_rm_cmd(
    ip: str = typer.Argument(..., help="Host IP address."),
    port: int = typer.Argument(..., help="Port number."),
    protocol: str = typer.Option("tcp", "--proto", help="tcp, udp or sctp."),
) -> None:
    """Delete a service."""
    try:
        services_remove(ip, port, protocol)
    except (MissingWorkspaceError, ValueError) as exc:
        _fail(str(exc))
    _ok(f"Service {ip}:{port}/{protocol} deleted.")


@app.command("search", rich_help_panel="Browse")
def search_cmd(term: str = typer.Argument(..., help="Text to look for (case-insensitive).")) -> None:
    """Search hosts, services and notes of the active workspace at once."""
    try:
        hosts = hosts_list(search=term)
        services = services_list(search=term, include_closed=True)
        notes = notes_list(search=term)
    except MissingWorkspaceError as exc:
        _fail(str(exc))
    if not (hosts or services or notes):
        err_console.print(f"Nothing matches '{term}'.", style="yellow", markup=False)
        raise typer.Exit(code=1)
    if hosts:
        _emit(OutputFormat.table, [
            {"ip": h.ip, "hostname": h.hostname, "os": h.operating_system, "note": h.note} for h in hosts
        ], "Hosts")
    if services:
        _emit(OutputFormat.table, [
            {"host": ip, "port": s.port, "proto": s.protocol, "name": s.name, "state": s.state, "banner": s.banner}
            for s, ip in services
        ], "Services")
    if notes:
        needle = term.lower()
        _emit(OutputFormat.table, [
            {
                "id": n.id, "host": ip, "port": port, "type": n.ntype,
                # The matching line, not the whole (often long) script output.
                "match": next((line.strip() for line in n.data.splitlines() if needle in line.lower()), n.data.splitlines()[0]),
            }
            for n, ip, port, _ in notes
        ], "Notes")


# ---------------------------------------------------------------------------
# scope
# ---------------------------------------------------------------------------

@scope_app.command("add")
def scope_add_cmd(
    networks: list[str] = typer.Argument(..., help="CIDRs or IPs, e.g. 10.0.0.0/24 10.0.1.5."),
    exclude: bool = typer.Option(False, "--exclude", "-x", help="Mark them out of scope instead."),
) -> None:
    """Add networks to the scope (or, with -x, to its exclusions)."""
    for network in networks:
        try:
            entry = scope_add(network, exclude=exclude)
        except (MissingWorkspaceError, ValueError) as exc:
            _fail(str(exc))
        _ok(f"{entry.network} {'excluded from' if entry.exclude else 'added to'} the scope.")


@scope_app.command("rm")
def scope_rm_cmd(networks: list[str] = typer.Argument(..., help="CIDRs or IPs as listed by `ndb scope list`.")) -> None:
    """Remove networks from the scope or its exclusions."""
    for network in networks:
        try:
            scope_remove(network)
        except (MissingWorkspaceError, ValueError) as exc:
            _fail(str(exc))
        _ok(f"{network} removed from the scope.")


@scope_app.command("list")
def scope_list_cmd(
    fmt: OutputFormat = typer.Option(OutputFormat.table, "--format", "-f", help="table, csv or json."),
) -> None:
    """Show the scope: included networks, then exclusions."""
    try:
        entries = scope_list()
    except MissingWorkspaceError as exc:
        _fail(str(exc))
    if fmt in (OutputFormat.ips, OutputFormat.targets, OutputFormat.urls, OutputFormat.etchosts):
        _fail("Use table, csv or json for the scope.")
    if not entries and fmt is OutputFormat.table:
        err_console.print("[yellow]No scope defined: every host counts as in scope.[/yellow]")
        return
    records = [{"network": e.network, "exclude": e.exclude} for e in entries]
    _emit(fmt, records, f"Scope ({require_workspace().name})")


# ---------------------------------------------------------------------------
# import
# ---------------------------------------------------------------------------

@import_app.command("json")
def import_json_cmd(file: str = typer.Argument(..., help="A file written by `ndb export`.")) -> None:
    """Merge a teammate's `ndb export` into the active workspace."""
    try:
        payload = json.loads(Path(file).read_text(encoding="utf-8"))
        result = import_workspace(payload)
    except (OSError, ValueError, AttributeError, TypeError) as exc:
        # AttributeError/TypeError: well-formed JSON of the wrong shape (e.g. a list where a host goes).
        _fail(f"Nothing imported from {file}: {exc}")
    except MissingWorkspaceError as exc:
        _fail(str(exc))
    _ok(
        f"Merged {result['hosts']} host(s), {result['services']} service(s), "
        f"{result['notes']} new note(s) into '{require_workspace().name}'."
    )
    _warn_out_of_scope()


@app.command("report", rich_help_panel="Share")
def report_cmd(
    output: str = typer.Option(None, "--output", "-o", help="Write to this file instead of stdout."),
    all_hosts: bool = typer.Option(False, "--all", "-a", help="Include out-of-scope hosts."),
) -> None:
    """Markdown report of the active workspace (in-scope hosts only when a scope is set)."""
    from nihil_db.report import markdown_report

    try:
        text = markdown_report(scope=None if all_hosts else True)
    except MissingWorkspaceError as exc:
        _fail(str(exc))
    if output:
        Path(output).write_text(text, encoding="utf-8")
        _ok(f"Report written to {output}.")
    else:
        print(text, end="")


BEGIN_MARK, END_MARK = "# nihil-db begin", "# nihil-db end"


def replace_managed_block(text: str, block: list[str]) -> str:
    """text with the nihil-db block replaced by block (appended when absent); other lines untouched."""
    lines = text.splitlines()
    if BEGIN_MARK in lines and END_MARK in lines[lines.index(BEGIN_MARK):]:
        start = lines.index(BEGIN_MARK)
        end = lines.index(END_MARK, start)
        lines[start:end + 1] = [BEGIN_MARK, *block, END_MARK]
    else:
        lines += [BEGIN_MARK, *block, END_MARK]
    return "\n".join(lines) + "\n"


@app.command("etchosts", rich_help_panel="Share")
def etchosts_cmd(
    apply: bool = typer.Option(False, "--apply", help="Write the block into the hosts file instead of printing it."),
    file: str = typer.Option("/etc/hosts", "--file", help="Hosts file to update."),
    all_hosts: bool = typer.Option(False, "--all", "-a", help="Include out-of-scope hosts."),
) -> None:
    """Keep a nihil-db block in /etc/hosts with every known host name (re-run to update it)."""
    try:
        hosts = hosts_list(scope=None if all_hosts else True)
    except MissingWorkspaceError as exc:
        _fail(str(exc))
    block = [
        f"{h.ip}\t{hosts_line_names(h.hostname)}" for h in hosts if h.hostname
    ]
    if not apply:
        _print_lines([BEGIN_MARK, *block, END_MARK])
        return
    path = Path(file)
    try:
        current = path.read_text(encoding="utf-8") if path.exists() else ""
        # In place, not rename: /etc/hosts is often a bind mount in containers.
        path.write_text(replace_managed_block(current, block), encoding="utf-8")
    except OSError as exc:
        _fail(f"Cannot update {path}: {exc}")
    _ok(f"{path}: {len(block)} host(s) in the nihil-db block.")


@app.command("export", rich_help_panel="Share")
def export_cmd(
    output: str = typer.Option(None, "--output", "-o", help="Write to this file instead of stdout."),
) -> None:
    """Export the active workspace as JSON (merge it elsewhere with `ndb import json`)."""
    try:
        text = json.dumps(export_workspace(), indent=2)
    except MissingWorkspaceError as exc:
        _fail(str(exc))
    if output:
        Path(output).write_text(text + "\n", encoding="utf-8")
        _ok(f"Workspace exported to {output}.")
    else:
        print(text)


@import_app.command("nxc")
def import_nxc_cmd(
    path: str = typer.Argument(None, help="nxc workspace directory (default: nxc's active workspace)."),
) -> None:
    """Import the hosts NetExec reached (SMB, LDAP, WinRM, MSSQL, RDP...) with their flags as notes."""
    try:
        result = import_nxc(path)
    except (FileNotFoundError, MissingWorkspaceError, sqlite3.Error) as exc:
        _fail(str(exc))
    _ok(f"Imported {result['hosts']} host(s), {result['services']} service(s) into '{require_workspace().name}'.")
    if result["skipped"]:
        err_console.print(f"Skipped {result['skipped']} nxc row(s) without a valid IP or port.", style="yellow")
    _warn_out_of_scope()


@import_app.command("nessus")
def import_nessus_cmd(files: list[str] = typer.Argument(..., help=".nessus reports (Nessus v2 export).")) -> None:
    """Ingest Nessus reports: hosts, open ports, and Low+ findings as nessus.<plugin-id> notes."""
    failed = False
    for file in files:
        try:
            result = import_nessus(file)
        except (FileNotFoundError, ValueError) as exc:
            err_console.print(str(exc), style="red", markup=False)
            failed = True
            continue
        except MissingWorkspaceError as exc:
            _fail(str(exc))
        _ok(f"{file}: {result['hosts']} host(s), {result['services']} service(s), {result['findings']} finding(s).")
    _warn_out_of_scope()
    if failed:
        raise typer.Exit(code=1)


def _import_jsonl(tool: str, files: list[str]) -> None:
    failed = False
    for file in files:
        try:
            result = import_jsonl(file, tool)
        except (FileNotFoundError, ValueError) as exc:
            err_console.print(str(exc), style="red", markup=False)
            failed = True
            continue
        except MissingWorkspaceError as exc:
            _fail(str(exc))
        _ok(f"{file}: {result['hosts']} host(s), {result['services']} service(s), {result['notes']} note(s).")
        if result["skipped"]:
            err_console.print(f"Skipped {result['skipped']} line(s) without an IP.", style="yellow", markup=False)
    _warn_out_of_scope()
    if failed:
        raise typer.Exit(code=1)


@import_app.command("bloodhound")
def import_bloodhound_cmd(
    paths: list[str] = typer.Argument(..., help="Collector .zip, directory, or *.json (SharpHound, bloodhound-python...)."),
    resolve: bool = typer.Option(True, "--resolve/--no-resolve", help="Resolve computers no known host is named after."),
) -> None:
    """Attach AD facts (delegation, LAPS, sessions, local admins, roastable users) to hosts as bloodhound notes."""
    try:
        result = import_bloodhound(paths, resolve=resolve)
    except (FileNotFoundError, ValueError, OSError, MissingWorkspaceError) as exc:
        _fail(str(exc))
    _ok(
        f"{result['computers']} computer(s): {result['matched']} matched a known host, "
        f"{result['resolved']} resolved by DNS."
    )
    if result["unresolved"]:
        err_console.print(
            f"{result['unresolved']} computer(s) without an address: no known host by that name and no DNS "
            "answer. They are listed in their DC's bloodhound.domain note (import nmap/nxc first, or add "
            "the DC to /etc/hosts or resolv.conf, to give them a host).",
            style="yellow", markup=False,
        )
    _warn_out_of_scope()


@import_app.command("certipy")
def import_certipy_cmd(
    file: str = typer.Argument(..., help="certipy find -json output (the *_Certipy.json file)."),
    resolve: bool = typer.Option(True, "--resolve/--no-resolve", help="Resolve a CA server no known host is named after."),
) -> None:
    """Attach each CA and its vulnerable templates (ESC1...) to the CA's host as certipy notes."""
    try:
        result = import_certipy(file, resolve=resolve)
    except (FileNotFoundError, ValueError, OSError, MissingWorkspaceError) as exc:
        _fail(str(exc))
    _ok(f"{result['cas']} CA(s), {result['templates']} vulnerable template(s) imported.")
    if result["unresolved"]:
        err_console.print(
            f"{result['unresolved']} CA(s) skipped: no known host by that name and no DNS answer.",
            style="yellow", markup=False,
        )
    _warn_out_of_scope()


@import_app.command("msf")
def import_msf_cmd(file: str = typer.Argument(..., help="Metasploit export (msfconsole: db_export -f xml FILE).")) -> None:
    """Migrate a Metasploit workspace: hosts, services, and vulns as msf.<name> notes."""
    try:
        result = import_msf(file)
    except (FileNotFoundError, ValueError, MissingWorkspaceError) as exc:
        _fail(str(exc))
    _ok(f"{file}: {result['hosts']} host(s), {result['services']} service(s), {result['vulns']} vuln(s).")
    _warn_out_of_scope()


@import_app.command("naabu")
def import_naabu_cmd(files: list[str] = typer.Argument(..., help="naabu -json output; - reads stdin.")) -> None:
    """Ingest naabu open ports."""
    _import_jsonl("naabu", files)


@import_app.command("httpx")
def import_httpx_cmd(files: list[str] = typer.Argument(..., help="httpx -json output; - reads stdin.")) -> None:
    """Ingest httpx results: web services, plus status, title, server and tech as an httpx note."""
    _import_jsonl("httpx", files)


@import_app.command("nuclei")
def import_nuclei_cmd(files: list[str] = typer.Argument(..., help="nuclei -jsonl output; - reads stdin.")) -> None:
    """Ingest nuclei findings as nuclei.<template-id> notes."""
    _import_jsonl("nuclei", files)


@import_app.command("nmap")
def import_nmap_cmd(
    files: list[str] = typer.Argument(..., help="nmap XML reports (nmap -oX); - reads stdin."),
) -> None:
    """Ingest nmap XML scans (hosts, open services, NSE script output) into the active workspace."""
    try:
        workspace = require_workspace()
    except MissingWorkspaceError as exc:
        _fail(str(exc))
    failed = False
    for file in files:
        try:
            result = import_nmap_xml(file)
        except (FileNotFoundError, ValueError) as exc:
            err_console.print(str(exc), style="red", markup=False)
            failed = True
            continue
        _ok(
            f"{file}: {result['hosts']} host(s), {result['services']} service(s), "
            f"{result['notes']} script result(s) into '{workspace.name}'."
        )
        if result["truncated"]:
            err_console.print(f"{file} is truncated (interrupted scan?): only complete hosts were imported.",
                          style="yellow", markup=False)
    _warn_out_of_scope()
    if failed:
        raise typer.Exit(code=1)


@app.command("nmap", rich_help_panel="Ingest",
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)
def nmap_cmd(ctx: typer.Context) -> None:
    """Run nmap with the given arguments and import the results (like msf db_nmap).

    Example: ndb nmap -sC -sV -p- 10.0.0.0/24
    """
    if not ctx.args:
        _fail("Give nmap arguments, e.g. `ndb nmap -sV 10.0.0.5`.")
    try:
        workspace = require_workspace()
        entries = scope_list()
        args, warnings = apply_scope(
            ctx.args,
            included=[e.network for e in entries if not e.exclude],
            excluded=[e.network for e in entries if e.exclude],
        )
        for warning in warnings:
            err_console.print(warning, style="yellow", markup=False)
        code, xml_path, temporary = run_nmap(args)
    except (MissingWorkspaceError, FileNotFoundError, ValueError) as exc:
        _fail(str(exc))
    try:
        result = import_nmap_xml(str(xml_path))
    except (FileNotFoundError, ValueError) as exc:
        if code != 0:  # nmap failed before writing a report: its own error above says why
            _fail(f"nmap exited with code {code}; nothing imported.")
        _fail(f"Nothing imported: {exc}")
    finally:
        if temporary:
            xml_path.unlink(missing_ok=True)
    _ok(
        f"Imported {result['hosts']} host(s), {result['services']} service(s), "
        f"{result['notes']} script result(s) into '{workspace.name}'."
    )
    _warn_out_of_scope()
    if code != 0 or result["truncated"]:
        err_console.print(f"nmap exited with code {code}; the results may be partial.", style="yellow", markup=False)
        raise typer.Exit(code=code or 1)


# ---------------------------------------------------------------------------
# notes
# ---------------------------------------------------------------------------

@app.command("notes", rich_help_panel="Browse")
def notes_cmd(
    search: str = typer.Option(None, "--search", "-S", help="Match note text or type."),
    ntype: str = typer.Option(None, "--type", "-t", help="Note type contains, e.g. smb or http-title."),
    port: str = typer.Option(None, "--port", "-p", help="Ports to keep, e.g. 80,443."),
    ip: str = typer.Option(None, "--host", "-H", help="Only this host."),
    since: str = typer.Option(None, "--since", help="Only first seen in the last 30m, 2h, 1d..."),
    severity: str = typer.Option(None, "--severity", help="This level and above: info, low, medium, high, critical."),
    not_seen: str = typer.Option(
        None, "--not-seen", help="Only not seen by an import in the last 30m, 2h, 1d... (gone since a rescan)."
    ),
    fmt: OutputFormat = typer.Option(OutputFormat.table, "--format", "-f", help="Output format."),
) -> None:
    """List every note: tool output (NSE, nxc, BloodHound...), findings and your own notes."""
    _list_notes(False, search, ntype, port, ip, since, severity, not_seen, fmt)


@app.command("findings", rich_help_panel="Browse")
def findings_cmd(
    search: str = typer.Option(None, "--search", "-S", help="Match note text or type."),
    ntype: str = typer.Option(None, "--type", "-t", help="Note type contains, e.g. nuclei or certipy."),
    port: str = typer.Option(None, "--port", "-p", help="Ports to keep, e.g. 80,443."),
    ip: str = typer.Option(None, "--host", "-H", help="Only this host."),
    since: str = typer.Option(None, "--since", help="Only first seen in the last 30m, 2h, 1d..."),
    severity: str = typer.Option(None, "--severity", help="This level and above: low, medium, high, critical."),
    not_seen: str = typer.Option(
        None, "--not-seen", help="Only not seen by an import in the last 30m, 2h, 1d... (gone since a rescan)."
    ),
    fmt: OutputFormat = typer.Option(OutputFormat.table, "--format", "-f", help="Output format."),
) -> None:
    """List findings only: vulnerabilities from low up, Metasploit vulns and your own notes."""
    _list_notes(True, search, ntype, port, ip, since, severity, not_seen, fmt)


def _list_notes(findings: bool, search, ntype, port, ip, since, severity, not_seen, fmt) -> None:
    try:
        rows = notes_list(search=search, ntype=ntype, ports=port, ip=ip, since=_since(since), severity=severity,
                          not_seen_since=_since(not_seen), findings=findings)
    except (MissingWorkspaceError, ValueError) as exc:
        _fail(str(exc))
    if fmt in (OutputFormat.targets, OutputFormat.urls, OutputFormat.etchosts):
        _fail(f"--format {fmt.value} does not apply to notes.")
    if not rows and fmt is OutputFormat.table:
        hint = " Every note: ndb notes." if findings else ""
        err_console.print(f"[yellow]No {'finding' if findings else 'note'} matches in this workspace.{hint}[/yellow]")
        return
    full = not findings or fmt in (OutputFormat.json, OutputFormat.csv)  # findings: one line each in a table
    records = [
        {
            "id": note.id, "host": host_ip, "port": port_number, "proto": proto,
            "type": note.ntype, "severity": note.severity,
            "data": note.data if full else (note.data.splitlines() or [""])[0],  # the rest: host show or -f json
            **_last_seen(fmt, note),
        }
        for note, host_ip, port_number, proto in rows
    ]
    _emit(fmt, records, f"{'Findings' if findings else 'Notes'} ({require_workspace().name})")


@note_app.command("add")
def note_add_cmd(
    ip: str = typer.Argument(..., help="Host IP address."),
    text: str = typer.Argument(..., help="Note text."),
    port: int = typer.Option(None, "--port", "-p", help="Attach to this service instead of the host."),
    protocol: str = typer.Option("tcp", "--proto", help="tcp, udp or sctp."),
    ntype: str = typer.Option("manual", "--type", "-t", help="Note type."),
    severity: str = typer.Option(None, "--severity", help="info, low, medium, high or critical."),
) -> None:
    """Add a note to a host or service."""
    try:
        note = notes_add(ip, text, port=port, protocol=protocol, ntype=ntype, severity=severity)
    except (MissingWorkspaceError, ValueError) as exc:
        _fail(str(exc))
    _ok(f"Note #{note.id} saved.")


@note_app.command("rm")
def note_rm_cmd(note_id: int = typer.Argument(..., help="Note ID (from `ndb notes`).")) -> None:
    """Delete a note."""
    try:
        notes_remove(note_id)
    except (MissingWorkspaceError, ValueError) as exc:
        _fail(str(exc))
    _ok(f"Note #{note_id} deleted.")


@app.command("tui", rich_help_panel="Browse")
def tui_cmd(full: bool = typer.Option(False, "--full", help="Use the whole terminal screen.")) -> None:
    """Browse the active workspace interactively (also: ndbt, ndbtf for full screen)."""
    from nihil_db.tui import NihilDbTUI  # Textual loads only for the TUI

    NihilDbTUI().run(inline=not full)


def tui_main() -> None:
    """ndbt / ndbtf entry point, mirroring nihil-history's nhit / nhitf."""
    parser = argparse.ArgumentParser(prog=Path(sys.argv[0]).name, description="Browse nihil-db interactively.")
    parser.add_argument(
        "--full", action="store_true", default=Path(sys.argv[0]).name == "ndbtf", help="Use the whole terminal screen."
    )
    args = parser.parse_args()
    ensure_default_workspace()
    tui_cmd(full=args.full)


if __name__ == "__main__":
    app()
