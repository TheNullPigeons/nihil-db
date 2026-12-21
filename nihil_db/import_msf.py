"""Import a Metasploit workspace export (msfconsole: db_export -f xml file.xml)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from nihil_db.db import get_session
from nihil_db.services import require_workspace, upsert_host, upsert_note, upsert_service
from nihil_db.validators import ALLOWED_PROTOCOLS

# msf host states -> ours
STATES = {"alive": "up", "down": "down", "unknown": "up"}


def _text(elem: ET.Element, tag: str) -> str | None:
    value = (elem.findtext(tag) or "").strip()
    return value or None


def import_msf(path: str) -> dict[str, int]:
    """Upsert hosts, services and vulns (as msf.<vuln name> notes). msf notes are Ruby-marshalled: skipped."""
    xml_path = Path(path)
    if not xml_path.is_file():
        raise FileNotFoundError(f"No such file: {xml_path}")
    workspace = require_workspace()
    host_ids: set[int] = set()
    services: set = set()
    vulns = 0
    seen_root = False
    with get_session(write=True) as session:
        try:
            for event, elem in ET.iterparse(xml_path, events=("start", "end")):
                if event == "start":
                    seen_root = seen_root or elem.tag.startswith("Metasploit")
                    continue
                # Only <host> directly under <hosts>: the export repeats services in other sections.
                if elem.tag != "host" or elem.find("address") is None:
                    continue
                try:
                    host = upsert_host(
                        session, workspace.id, ip=_text(elem, "address") or "",
                        hostname=_text(elem, "name"),
                        operating_system=" ".join(filter(None, (_text(elem, "os-name"), _text(elem, "os-flavor"), _text(elem, "os-sp")))) or None,
                        mac=_text(elem, "mac"),
                        state=STATES.get(_text(elem, "state") or "", "up"),
                        note=_text(elem, "comments"),
                    )
                except ValueError:
                    elem.clear()
                    continue
                session.flush()
                host_ids.add(host.id)
                by_id = {}
                for svc in elem.iterfind("services/service"):
                    proto = (_text(svc, "proto") or "tcp").lower()
                    try:
                        port = int(_text(svc, "port") or 0)
                    except ValueError:
                        continue
                    if proto not in ALLOWED_PROTOCOLS or not 0 < port < 65536:
                        continue
                    state = _text(svc, "state") or "open"
                    service = upsert_service(
                        session, workspace.id, host.id, port, proto,
                        name=_text(svc, "name"), state=state, banner=_text(svc, "info"),
                    )
                    services.add(service)
                    by_id[_text(svc, "id")] = service
                for vuln in elem.iterfind("vulns/vuln"):
                    name = _text(vuln, "name")
                    if not name:
                        continue
                    refs = [ref.text.strip() for ref in vuln.iterfind("refs/ref") if ref.text and ref.text.strip()]
                    data = "\n".join(filter(None, (name, _text(vuln, "info"), ("refs: " + ", ".join(refs)) if refs else None)))
                    upsert_note(session, workspace.id, host.id, by_id.get(_text(vuln, "service-id")), f"msf.{name}", data)
                    vulns += 1
                elem.clear()
        except ET.ParseError as exc:
            raise ValueError(f"{xml_path} is not a valid Metasploit XML export: {exc}") from exc
        if not seen_root:
            raise ValueError(f"{xml_path} is not a Metasploit export (msfconsole: db_export -f xml FILE).")
        session.commit()
    return {"hosts": len(host_ids), "services": len(services), "vulns": vulns}
