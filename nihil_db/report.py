"""Markdown report of the active workspace, for engagement write-ups."""

from __future__ import annotations

from datetime import datetime, timezone

from nihil_db.services import SEVERITIES, host_tags, hosts_list, notes_list, require_workspace, scope_list, services_list


def _cell(value) -> str:
    # Pipes would split a Markdown table cell; newlines would end the row.
    return "-" if value in (None, "") else str(value).replace("|", "\\|").replace("\n", " ")


def _fence(text: str) -> str:
    # A fence longer than any backtick run inside, so scanned output cannot close it early.
    ticks = "`" * max(3, _longest_backtick_run(text) + 1)
    return f"{ticks}\n{text}\n{ticks}"


def _longest_backtick_run(text: str) -> int:
    best = run = 0
    for char in text:
        run = run + 1 if char == "`" else 0
        best = max(best, run)
    return best


def markdown_report(scope: bool | None = None) -> str:
    workspace = require_workspace()
    hosts = hosts_list(scope=scope)
    tags = host_tags()
    services: dict[str, list] = {}
    for service, ip in services_list(include_closed=False):
        services.setdefault(ip, []).append(service)
    notes: dict[str, list] = {}
    for note, ip, port, proto in notes_list(findings=True):  # NSE output and the like would drown them
        notes.setdefault(ip, []).append((note, port, proto))

    lines = [
        f"# {workspace.name}",
        "",
        f"Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC by nihil-db: "
        f"{len(hosts)} host(s), {sum(len(services.get(h.ip, [])) for h in hosts)} open service(s).",
    ]
    entries = scope_list()
    if entries:
        lines += ["", "## Scope", ""]
        lines += [f"- {'excluded: ' if e.exclude else ''}`{e.network}`" for e in entries]
    shown = {h.ip for h in hosts}
    findings = sorted(
        ((note, ip, port) for ip, rows in notes.items() if ip in shown for note, port, _ in rows
         if note.severity in SEVERITIES[SEVERITIES.index("medium"):]),
        key=lambda f: (-SEVERITIES.index(f[0].severity), f[1], f[2] or 0),
    )
    if findings:
        lines += ["", "## Findings", "", "| Severity | Host | Finding |", "|---|---|---|"]
        lines += [
            f"| {note.severity} | {ip}{f':{port}' if port else ''} | {_cell(note.ntype)}: {_cell(note.data.splitlines()[0])} |"
            for note, ip, port in findings
        ]
    lines += ["", "## Hosts", "", "| IP | Hostname | OS | Open ports |", "|---|---|---|---|"]
    for host in hosts:
        ports = ", ".join(f"{s.port}/{s.protocol}" for s in services.get(host.ip, []))
        lines.append(f"| {_cell(host.ip)} | {_cell(host.hostname)} | {_cell(host.operating_system)} | {_cell(ports)} |")

    for host in hosts:
        title = f"{host.ip} ({host.hostname})" if host.hostname else host.ip
        lines += ["", f"## {title}", ""]
        if host.owned:
            lines.append("- **Owned**")
        if tags.get(host.id):
            lines.append(f"- **Tags**: {', '.join(tags[host.id])}")
        for label, value in (("OS", host.operating_system), ("MAC", host.mac), ("State", host.state), ("Note", host.note)):
            if value:
                lines.append(f"- **{label}**: {_cell(value)}")
        if services.get(host.ip):
            lines += ["", "| Port | Service | Banner |", "|---|---|---|"]
            lines += [
                f"| {s.port}/{s.protocol} | {_cell(s.name)} | {_cell(s.banner)} |" for s in services[host.ip]
            ]
        for note, port, proto in notes.get(host.ip, []):
            where = f" on {port}/{proto}" if port else ""
            level = f" ({note.severity})" if note.severity else ""
            lines += ["", f"**{_cell(note.ntype)}**{where}{level}", "", _fence(note.data)]
    return "\n".join(lines) + "\n"
