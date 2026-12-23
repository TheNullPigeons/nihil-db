"""Import Certipy's `certipy find -json` output: each CA and its vulnerable templates as notes on the CA's host.

Certipy judges vulnerabilities from the account that ran the query, which is what matters during a test.
"""

from __future__ import annotations

import json
from pathlib import Path

from nihil_db.db import get_session
from nihil_db.import_bloodhound import known_hosts, resolve_name
from nihil_db.services import merge_roles, require_workspace, sync_tags, upsert_host, upsert_note


def _items(section) -> list[dict]:
    # Certipy writes "[!] Could not find any CAs" instead of an empty object.
    return [v for v in section.values() if isinstance(v, dict)] if isinstance(section, dict) else []


def _findings(item: dict) -> list[str]:
    lines = []
    for key, prefix in (("[!] Vulnerabilities", ""), ("[*] Remarks", "remark ")):
        value = item.get(key)
        if isinstance(value, dict):
            lines += [f"{prefix}{esc}: {text}" for esc, text in value.items()]
    return lines


def _web_enrollment(value) -> str | None:
    if isinstance(value, dict):  # certipy 5: {"http": {"enabled": true}, "https": {...}}
        enabled = [proto for proto, state in value.items() if isinstance(state, dict) and state.get("enabled")]
        return ", ".join(enabled) or None
    return str(value) if value and str(value).lower() != "disabled" else None  # certipy 4: "Enabled"


def _ca_note(ca: dict) -> str:
    lines = [f"CA {ca.get('CA Name', '?')} on {ca.get('DNS Name', '?')}"]
    if web := _web_enrollment(ca.get("Web Enrollment")):
        lines.append(f"web enrollment: {web}")
    if str(ca.get("User Specified SAN", "")).lower() == "enabled":
        lines.append("user specified SAN: enabled")
    return "\n".join(lines + _findings(ca))


def _template_note(template: dict) -> str:
    cas = template.get("Certificate Authorities") or []
    lines = [f"template {template.get('Template Name', '?')} (CA {', '.join(cas) or '?'})"]
    lines += _findings(template)
    if principals := template.get("[+] User Enrollable Principals"):
        lines.append("enrollable by: " + ", ".join(principals))
    return "\n".join(lines)


def import_certipy(path: str, resolve: bool = True) -> dict[str, int]:
    """Attach CAs and their enabled, vulnerable templates to the CA hosts. Returns counts."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "Certificate Authorities" not in data:
        raise ValueError(f"{path}: not a certipy find -json output")
    cas = _items(data.get("Certificate Authorities"))
    templates = [
        t for t in _items(data.get("Certificate Templates"))
        if t.get("Enabled") and isinstance(t.get("[!] Vulnerabilities"), dict)
    ]
    workspace = require_workspace()
    counts = {"cas": 0, "templates": 0, "unresolved": 0}
    with get_session(write=True) as session:
        known = known_hosts(session, workspace.id)
        for ca in cas:
            dns = str(ca.get("DNS Name") or "").lower()
            host = known.get(dns) or known.get(dns.split(".")[0])
            if host is None:
                ip = resolve_name(dns) if resolve and dns else None
                if ip is None:
                    counts["unresolved"] += 1
                    continue
            host = upsert_host(session, workspace.id, host.ip if host else ip, hostname=dns or None)
            host.roles = merge_roles(host.roles, "ADCS")
            session.flush()
            name = ca.get("CA Name", "?")
            vulnerable = isinstance(ca.get("[!] Vulnerabilities"), dict) and ca["[!] Vulnerabilities"]
            upsert_note(session, workspace.id, host.id, None, f"certipy.ca:{name}", _ca_note(ca),
                        "high" if vulnerable else "info")
            counts["cas"] += 1
            escs = set(ca["[!] Vulnerabilities"]) if vulnerable else set()
            for template in templates:
                if name in (template.get("Certificate Authorities") or []):
                    escs |= set(template["[!] Vulnerabilities"])
                    upsert_note(session, workspace.id, host.id, None,
                                f"certipy.template:{template.get('Template Name', '?')}", _template_note(template),
                                "high")  # only templates certipy calls vulnerable for this account get here
                    counts["templates"] += 1
            sync_tags(session, workspace.id, host.id, "certipy", [e.lower() for e in escs])  # esc1, esc8...
        session.commit()
    return counts
