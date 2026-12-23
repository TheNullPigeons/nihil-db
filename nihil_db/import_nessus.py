"""Import a Nessus v2 report (.nessus): hosts, open ports, and findings as notes."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from nihil_db.db import get_session
from nihil_db.services import require_workspace, upsert_host, upsert_note, upsert_service
from nihil_db.validators import ALLOWED_PROTOCOLS

SEVERITIES = ("Info", "Low", "Medium", "High", "Critical")


def _first_line(value: str | None) -> str | None:
    # Nessus lists several OS / MAC guesses one per line; the first is the best.
    first = (value or "").strip().split("\n", 1)[0].strip()
    return first or None


def _int(value: str | None) -> int:
    try:
        return int(value or 0)
    except ValueError:
        return 0


def _finding(item: ET.Element, severity: int) -> str:
    lines = [f"[{SEVERITIES[severity]}] {item.attrib.get('pluginName', '').strip()}"]
    cves = [cve.text.strip() for cve in item.findall("cve") if cve.text]
    if cves:
        lines.append("CVE: " + ", ".join(cves))
    output = (item.findtext("plugin_output") or "").strip()
    if output:
        lines.append(output)
    return "\n".join(lines)


def import_nessus(path: str) -> dict[str, int]:
    """Upsert every scanned host, its open ports, and its Low+ findings. Idempotent."""
    nessus_path = Path(path)
    if not nessus_path.is_file():
        raise FileNotFoundError(f"No such file: {nessus_path}")
    workspace = require_workspace()
    host_ids: set[int] = set()
    services: set = set()  # Service objects: new ones have no id before the commit
    findings = 0
    with get_session(write=True) as session:
        try:
            # Streamed: reports of whole networks run into hundreds of MB.
            for _, elem in ET.iterparse(nessus_path, events=("end",)):
                if elem.tag != "ReportHost":
                    continue
                tags = {tag.attrib.get("name"): tag.text for tag in elem.findall("./HostProperties/tag")}
                ip = (tags.get("host-ip") or elem.attrib.get("name") or "").strip()
                try:
                    host = upsert_host(
                        session,
                        workspace.id,
                        ip=ip,
                        hostname=(tags.get("host-fqdn") or tags.get("netbios-name") or "").strip() or None,
                        operating_system=_first_line(tags.get("operating-system")),
                        mac=_first_line(tags.get("mac-address")),
                    )
                except ValueError:  # ReportHost named by a hostname that never resolved
                    elem.clear()
                    continue
                session.flush()
                host_ids.add(host.id)
                for item in elem.iterfind("ReportItem"):
                    port, protocol = _int(item.attrib.get("port")), item.attrib.get("protocol", "tcp")
                    service = None
                    if 0 < port < 65536 and protocol in ALLOWED_PROTOCOLS:
                        name = item.attrib.get("svc_name", "").rstrip("?") or None
                        service = upsert_service(session, workspace.id, host.id, port, protocol, name=name)
                        services.add(service)
                    severity = _int(item.attrib.get("severity"))
                    if 1 <= severity <= 4:
                        plugin = item.attrib.get("pluginID", "unknown")
                        upsert_note(
                            session, workspace.id, host.id, service, f"nessus.{plugin}", _finding(item, severity),
                            severity=SEVERITIES[severity],  # Nessus: 0 info .. 4 critical, stored lower-case
                        )
                        findings += 1
                elem.clear()
        except ET.ParseError as exc:
            raise ValueError(f"{nessus_path} is not a valid .nessus report: {exc}") from exc
        if not host_ids and not findings:
            raise ValueError(f"{nessus_path} holds no Nessus host (export the scan as .nessus).")
        session.commit()
    return {"hosts": len(host_ids), "services": len(services), "findings": findings}
