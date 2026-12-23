from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

from sqlalchemy import select

from nihil_db.db import get_session
from nihil_db.models import Host
from nihil_db.services import require_workspace, sync_tags, upsert_host, upsert_note, upsert_service
from nihil_db.validators import ALLOWED_PROTOCOLS


def _text_or_none(value: str | None) -> str | None:
    value = (value or "").strip()
    return value or None


def _service_banner(service: ET.Element) -> str | None:
    parts = [
        service.attrib.get("product"),
        service.attrib.get("version"),
        service.attrib.get("extrainfo"),
    ]
    banner = " ".join(part for part in parts if part)
    return _text_or_none(banner)


def _script_value(host: ET.Element, *keys: str) -> str | None:
    """First NSE structured value under one of keys, e.g. smb-os-discovery's fqdn or
    *-ntlm-info's DNS_Computer_Name: the names internal hosts rarely have a PTR for."""
    for key in keys:
        for elem in host.iterfind(f".//script/elem[@key='{key}']"):
            if value := _text_or_none(elem.text):
                return value
    return None


def _banner_domain(host: ET.Element) -> str | None:
    """The domain a DC's LDAP banner (-sV) announces, e.g. corp.local. On a child-domain DC
    this is the forest root, not the host's own domain: only a last resort."""
    for service in host.iterfind("./ports/port/service[@extrainfo]"):
        match = re.search(r"Domain: ([A-Za-z0-9.-]+)", service.attrib["extrainfo"])
        if match and "ldap" in (service.attrib.get("name") or ""):
            domain = match.group(1).rstrip(".")
            if domain.endswith("0") and domain[-2:-1].isalpha():
                domain = domain[:-1]  # nmap prints "corp.local0." (a DNS-encoding artifact)
            if "." in domain:
                return domain
    return None


def _open_services(host: ET.Element) -> set[str]:
    # nmap names filtered ports too (1433 -> ms-sql-s): only open ones say what the host runs.
    return {
        port.find("service").attrib.get("name", "")
        for port in host.iterfind("./ports/port")
        if port.find("service") is not None and port.find("state[@state='open']") is not None
    }


def _is_dc(host: ET.Element) -> bool:
    names = _open_services(host)
    return "kerberos-sec" in names or any("ldap" in name for name in names)


def _ad_domain(host: ET.Element, hostname: str | None) -> str | None:
    """A domain controller's own AD domain, so the domain resolves to the right DC."""
    if not _is_dc(host):
        return None
    if domain := _script_value(host, "DNS_Domain_Name"):  # *-ntlm-info: the host's real domain
        return domain
    fqdns = [n.strip() for n in (hostname or "").split(",") if n.strip().count(".") >= 2]
    if fqdns:
        return fqdns[0].split(".", 1)[1]  # winterfell.north.corp.local -> north.corp.local
    return _banner_domain(host)


def _service_ostype(host: ET.Element) -> str | None:
    """-sV's coarse guess ("Windows", "Linux") when OS detection (-O) did not run."""
    for service in host.iterfind("./ports/port/service[@ostype]"):
        return _text_or_none(service.attrib["ostype"])
    return None


def _store_scripts(session, workspace_id: int, host_id: int, service, scripts) -> int:
    """Keep each NSE script output as an `nmap.<script-id>` note; return how many."""
    stored = 0
    for script in scripts:
        script_id = script.attrib.get("id")
        output = _text_or_none(script.attrib.get("output"))
        if script_id and output:
            upsert_note(session, workspace_id, host_id, service, f"nmap.{script_id}", output)
            stored += 1
            if script_id == "smb2-security-mode" and "required" in output:  # "...enabled and required" / "...but not required"
                off = "not required" in output
                sync_tags(session, workspace_id, host_id, "nmap", ["smb-signing-off"] if off else [],
                          [] if off else ["smb-signing-off"])
    return stored


def _complete_hosts(text: str) -> tuple[list[ET.Element], bool]:
    """Every fully written <host>, and whether the XML stops early (scan interrupted)."""
    parser = ET.XMLPullParser(events=("end",))
    hosts: list[ET.Element] = []
    try:
        parser.feed(text)
        hosts.extend(elem for _, elem in parser.read_events() if elem.tag == "host")
        parser.close()
    except ET.ParseError:
        hosts.extend(elem for _, elem in parser.read_events() if elem.tag == "host")
        return hosts, True
    return hosts, False


def import_nmap_xml(path: str) -> dict[str, int]:
    """Ingest an nmap -oX scan into the active workspace. Idempotent (upserts).

    A truncated file (nmap killed mid-scan) still yields its complete hosts;
    the result's "truncated" is then 1. path "-" reads standard input.
    """
    if path == "-":
        text = sys.stdin.read()
    else:
        xml_path = Path(path)
        if not xml_path.is_file():
            raise FileNotFoundError(f"No such file: {xml_path}")
        text = xml_path.read_text(encoding="utf-8", errors="ignore")
    hosts, truncated = _complete_hosts(text)
    if truncated and not hosts:
        raise ValueError(f"{path} is not an nmap XML report (use nmap -oX).")

    workspace = require_workspace()
    with get_session(write=True) as session:
        result = _ingest(session, workspace.id, hosts)
        session.commit()
    result["truncated"] = int(truncated)
    return result


def _ingest(session, workspace_id: int, hosts: list[ET.Element]) -> dict[str, int]:
    # Sets, not counters: masscan writes one <host> element per open port.
    host_ids: set[int] = set()
    services: set = set()  # Service objects: new ones have no id before the commit
    added_notes = 0

    for host in hosts:
        addr = host.find("./address[@addrtype='ipv4']")
        if addr is None:
            addr = host.find("./address[@addrtype='ipv6']")
        if addr is None:
            continue
        ip = addr.attrib.get("addr")
        if not ip:
            continue

        status = host.find("./status")
        # With -Pn nmap calls every target up ("user-set"): one with nothing open is no evidence of a host.
        assumed_up = status is not None and status.attrib.get("reason") == "user-set"
        if assumed_up and not _open_services(host) and host.find("./hostscript") is None:
            continue
        if status is not None and status.attrib.get("state") == "down":
            # Mark a known host down; never create one from a negative result.
            known = session.scalar(select(Host).where(Host.workspace_id == workspace_id, Host.ip == ip))
            if known is not None:
                known.state = "down"
            continue

        mac_node = host.find("./address[@addrtype='mac']")
        mac = mac_node.attrib.get("addr") if mac_node is not None else None

        # Every name nmap gave (the user's target name and the PTR record often differ).
        hostname = ",".join(node.attrib.get("name", "") for node in host.findall("./hostnames/hostname")) or None
        hostname = hostname or _script_value(host, "fqdn", "DNS_Computer_Name")
        if domain := _ad_domain(host, hostname):
            hostname = ",".join(name for name in (hostname, domain) if name)  # a DC answers for its domain

        os_name = None
        osmatch = host.find("./os/osmatch")
        if osmatch is not None:
            os_name = osmatch.attrib.get("name")
        os_name = os_name or _script_value(host, "os") or _service_ostype(host)

        host_state = status.attrib.get("state") if status is not None else "up"

        roles = ",".join(
            role for role, present in (
                ("DC", _is_dc(host)),
                ("MSSQL", "ms-sql-s" in _open_services(host)),
            ) if present
        )
        stored_host = upsert_host(
            session,
            workspace_id,
            roles=roles or None,
            ip=ip,
            hostname=hostname,
            operating_system=os_name,
            mac=mac,
            state=host_state or "up",
        )
        host_ids.add(stored_host.id)
        added_notes += _store_scripts(session, workspace_id, stored_host.id, None, host.findall("./hostscript/script"))

        for port in host.findall("./ports/port"):
            port_state = port.find("./state")
            state = port_state.attrib.get("state") if port_state is not None else None
            try:
                port_number = int(port.attrib.get("portid", ""))
            except ValueError:
                continue
            protocol = port.attrib.get("protocol", "tcp")
            if protocol not in ALLOWED_PROTOCOLS:  # e.g. "ip" from an nmap -sO protocol scan
                continue
            if state != "open":
                # A re-scan finding a known port closed/filtered updates it; unknown ones stay out.
                for known in stored_host.services:
                    if known.port == port_number and known.protocol == protocol and state:
                        known.state = state
                continue
            service = port.find("./service")
            name = service.attrib.get("name") if service is not None else None
            if name and service.attrib.get("tunnel") == "ssl":
                name = f"ssl/{name}"  # nmap's own notation: TLS-wrapped (https on 8443, ldaps...)
            banner = _service_banner(service) if service is not None else None

            stored_service = upsert_service(
                session,
                workspace_id,
                host_id=stored_host.id,
                port=port_number,
                protocol=protocol,
                name=name,
                state="open",
                banner=banner,
            )
            services.add(stored_service)
            added_notes += _store_scripts(
                session, workspace_id, stored_host.id, stored_service, port.findall("./script")
            )

    return {"hosts": len(host_ids), "services": len(services), "notes": added_notes}
