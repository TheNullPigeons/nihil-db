"""Import BloodHound collector output (SharpHound, bloodhound-python, rusthound, BashHound-CE).

BloodHound knows computers by name, never by IP: each computer is matched to a known host by
name, or resolved through the system resolver, and its AD facts become a `bloodhound` note.
"""

from __future__ import annotations

import json
import re
import socket
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import delete, select

from nihil_db.db import get_session
from nihil_db.models import Host, Note
from nihil_db.nhi import nhi_accounts
from nihil_db.services import merge_roles, require_workspace, sync_tags, upsert_host, upsert_note


def _load(paths: list[str]) -> dict[str, list[dict]]:
    """{meta.type: objects} from zips, directories and .json files."""
    blobs: list[tuple[str, bytes]] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            blobs += [(str(p), p.read_bytes()) for p in sorted(path.glob("*.json"))]
        elif zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as archive:
                blobs += [(f"{path}:{n}", archive.read(n)) for n in archive.namelist() if n.lower().endswith(".json")]
        elif path.is_file():
            blobs.append((str(path), path.read_bytes()))
        else:
            raise FileNotFoundError(f"No such file or directory: {path}")
    by_type: dict[str, list[dict]] = {}
    for name, blob in blobs:
        try:
            document = json.loads(blob.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"{name} is not JSON: {exc}") from exc
        kind = (document.get("meta") or {}).get("type") if isinstance(document, dict) else None
        if kind and isinstance(document.get("data"), list):
            by_type.setdefault(kind.lower(), []).extend(o for o in document["data"] if isinstance(o, dict))
    if not by_type:
        raise ValueError("No BloodHound data found (expected collector .zip or *.json with a meta.type).")
    return by_type


def computer_name(props: dict) -> str | None:
    """The computer's FQDN. Some collectors (BashHound-CE dev) put the SPN list, joined with |,
    in front of the name: keep the last entry that is not an SPN."""
    for key in ("dnshostname", "name"):
        parts = [p.strip() for p in str(props.get(key) or "").split("|") if p.strip() and "/" not in p]
        if parts:
            return parts[-1]
    sam = str(props.get("samaccountname") or "").rstrip("$")
    domain = props.get("domain")
    return f"{sam}.{domain}" if sam and domain else (sam or None)


def _sids(objects: list) -> list[str]:
    sids = []
    for item in objects or []:
        if isinstance(item, dict):
            sid = item.get("ObjectIdentifier") or item.get("UserSID") or item.get("MemberId")
            if sid:
                sids.append(sid)
        elif isinstance(item, str):
            sids.append(item)  # legacy collectors list SPN strings or SIDs directly
    return sids


def _sessions(computer: dict) -> list[str]:
    sids: list[str] = []
    for key in ("Sessions", "PrivilegedSessions", "RegistrySessions"):
        section = computer.get(key)
        results = section.get("Results") if isinstance(section, dict) else section
        sids += [r.get("UserSID") for r in results or [] if isinstance(r, dict) and r.get("UserSID")]
    return sids


# Built-in local groups by RID, so French or German Windows ("Administrateurs") match too.
LOCAL_GROUPS = (
    ("local admins", "544", "LocalAdmins", "ADMINISTRATORS@"),
    ("RDP users", "555", "RemoteDesktopUsers", "REMOTE DESKTOP USERS@"),
    ("WinRM users", "580", "PSRemoteUsers", "REMOTE MANAGEMENT USERS@"),
    ("DCOM users", "562", "DcomUsers", "DISTRIBUTED COM USERS@"),
)


def _local_group(computer: dict, rid: str, legacy_key: str, english_name: str) -> list[str]:
    legacy = computer.get(legacy_key)  # SharpHound before v2 / BloodHound legacy format
    if isinstance(legacy, dict):
        return _sids(legacy.get("Results"))
    sids: list[str] = []
    for group in computer.get("LocalGroups") or []:
        sid = str(group.get("ObjectIdentifier") or "")
        if sid.endswith(f"-{rid}") or (not sid and str(group.get("Name", "")).upper().startswith(english_name)):
            sids += _sids(group.get("Results"))
    return sids


def _is_dc(computer: dict) -> bool:
    # bloodhound-ce-python sets neither flag: a primary group of Domain Controllers (516) or
    # Read-only Domain Controllers (521) is what BloodHound CE itself goes by.
    primary = str(computer.get("PrimaryGroupSID") or "")
    return bool(
        computer.get("IsDC") or (computer.get("Properties") or {}).get("isdc")
        or primary.endswith("-516") or primary.endswith("-521")
    )


STALE_DAYS = 90
END_OF_LIFE_OS = re.compile(r"windows (xp|vista|7|8(\.1)?|2000)\b|server 20(00|03|08|12)\b", re.I)


def _last_logon(props: dict) -> float | None:
    stamps = [v for v in (props.get("lastlogontimestamp"), props.get("lastlogon")) if isinstance(v, (int, float))]
    return max(stamps) if stamps else None


def _collected_at(data: dict) -> float:
    """Collectors do not stamp their JSON: the latest logon seen is the closest thing to the collection date."""
    stamps = [
        _last_logon(o.get("Properties") or {}) or 0
        for kind in ("computers", "users") for o in data.get(kind, [])
    ]
    return max(stamps, default=0) or time.time()


def _logon_line(props: dict, now: float) -> str | None:
    """Computers silent for months are often unpatched, forgotten, or gone."""
    last = _last_logon(props)
    if last is None:
        return None
    if last <= 0:
        return "never logged on to the domain"
    days = int((now - last) // 86400)
    if days < STALE_DAYS:
        return None
    return f"stale: last logon {datetime.fromtimestamp(last, timezone.utc):%Y-%m-%d} ({days} days before collection)"


def _computer_tags(computer: dict, now: float) -> list[str]:
    """The note's actionable facts as tags, to filter hosts on (ndb hosts --tag laps-off)."""
    props = computer.get("Properties") or {}
    dc = _is_dc(computer)
    checks = (
        ("laps-off", not dc and props.get("haslaps") is False),  # DCs never have LAPS
        ("unconstrained", not dc and props.get("unconstraineddelegation")),
        ("constrained-delegation", computer.get("AllowedToDelegate")),
        ("rbcd", computer.get("AllowedToAct")),
        ("eol", END_OF_LIFE_OS.search(str(props.get("operatingsystem") or ""))),
        ("stale", _logon_line(props, now)),
    )
    return [tag for tag, present in checks if present]


def _computer_note(computer: dict, name: str, names: dict[str, str], now: float) -> str:
    props = computer.get("Properties") or {}

    def label(sids: list[str]) -> str:
        return ", ".join(dict.fromkeys(names.get(sid, sid) for sid in sids))

    lines = [f"{name} (domain {props.get('domain') or '?'})"]
    if props.get("operatingsystem"):
        eol = " (end of life)" if END_OF_LIFE_OS.search(str(props["operatingsystem"])) else ""
        lines.append(f"os: {props['operatingsystem']}{eol}")
    if logon := _logon_line(props, now):
        lines.append(logon)
    if _is_dc(computer):
        lines.append("domain controller")
    elif props.get("unconstraineddelegation"):
        lines.append("unconstrained delegation")  # every DC has it; on anything else it is a finding
    if computer.get("AllowedToDelegate"):
        lines.append("constrained delegation to: " + label(_sids(computer["AllowedToDelegate"])))
    if computer.get("AllowedToAct"):  # msDS-AllowedToActOnBehalfOfOtherIdentity is set
        lines.append("RBCD, may act on its behalf: " + label(_sids(computer["AllowedToAct"])))
    if props.get("enabled") is False:
        lines.append("disabled")
    if props.get("haslaps") is not None:
        lines.append(f"LAPS: {'yes' if props['haslaps'] else 'no'}")
    if sessions := _sessions(computer):
        lines.append("sessions: " + label(sessions))
    for title, rid, legacy_key, english_name in LOCAL_GROUPS:
        if members := _local_group(computer, rid, legacy_key, english_name):
            lines.append(f"{title}: " + label(members))
    if props.get("description"):
        lines.append(f"description: {props['description']}")
    return "\n".join(lines)


TRUST_DIRECTIONS = {0: "Disabled", 1: "Inbound", 2: "Outbound", 3: "Bidirectional"}
TRUST_TYPES = {0: "ParentChild", 1: "CrossLink", 2: "Forest", 3: "External", 4: "Unknown"}
PASSWORD_HINT = re.compile(r"pass|pwd|mdp|mot de passe|kennwort|contrase", re.I)


def _trust(trust: dict) -> str:
    direction = trust.get("TrustDirection")
    kind = trust.get("TrustType")
    details = [
        TRUST_TYPES.get(kind, str(kind)) if kind is not None else None,
        TRUST_DIRECTIONS.get(direction, str(direction)) if direction is not None else None,
        "transitive" if trust.get("IsTransitive") else "non-transitive" if trust.get("IsTransitive") is False else None,
        "SID filtering off" if trust.get("SidFilteringEnabled") is False else None,
    ]
    return f"{trust.get('TargetDomainName', '?')} ({', '.join(d for d in details if d)})"


def _domain_note(users: list[dict], domain: str, domain_object: dict | None, addressless: list[str]) -> str | None:
    accounts = [
        p for p in (u.get("Properties") or {} for u in users)
        if p.get("enabled") is not False and str(p.get("domain", "")).upper() == domain.upper()
        and p.get("name") and not str(p["name"]).upper().startswith("KRBTGT@")
    ]

    def names(keep) -> list[str]:
        return sorted(p["name"] for p in accounts if keep(p))

    lines = []
    props = (domain_object or {}).get("Properties") or {}
    if props.get("functionallevel"):
        lines.append(f"functional level: {props['functionallevel']}")
    quota = props.get("machineaccountquota")
    if isinstance(quota, int) and quota > 0:
        lines.append(f"machine account quota: {quota} (any user can add computers: RBCD, noPac)")
    if trusts := (domain_object or {}).get("Trusts"):
        lines.append("trusts: " + "; ".join(_trust(t) for t in trusts))
    if roastable := names(lambda p: p.get("hasspn")):
        lines.append("kerberoastable: " + ", ".join(roastable))
    if asrep := names(lambda p: p.get("dontreqpreauth")):
        lines.append("AS-REP roastable: " + ", ".join(asrep))
    if unconstrained := names(lambda p: p.get("unconstraineddelegation")):
        lines.append("users with unconstrained delegation: " + ", ".join(unconstrained))
    # Trust accounts (NAME$) always carry PASSWD_NOTREQD.
    if no_password := names(lambda p: p.get("passwordnotreqd") and "$@" not in p["name"]):
        lines.append("password not required: " + ", ".join(no_password))
    if stale_admins := names(lambda p: p.get("admincount") and p.get("pwdneverexpires")):
        lines.append("admin accounts whose password never expires: " + ", ".join(stale_admins))
    if history := names(lambda p: p.get("sidhistory")):
        lines.append("SID history: " + ", ".join(history))
    for p in accounts:
        if PASSWORD_HINT.search(str(p.get("description") or "")):
            lines.append(f"password in description? {p['name']}: {p['description']}")
    # Often computer accounts someone added (MachineAccountQuota) for RBCD: no DNS record, no host.
    lines += [f"computer without an address: {line}" for line in addressless]
    return "\n".join([f"domain {domain}"] + lines) if lines else None


NHI_NOTE = "bloodhound.nhi"
EVERYONE = ("S-1-1-0", "S-1-5-11")  # Everyone, Authenticated Users (BloodHound prefixes them with the domain)


def _nhi_users(data: dict) -> dict[str, set[str]]:
    """SID of each account nhi has a credential for -> itself plus every group it is in, nested ones included."""
    accounts = nhi_accounts()
    if not accounts:
        return {}
    parents: dict[str, set[str]] = {}
    for group in data.get("groups", []):
        for member in _sids(group.get("Members")):
            parents.setdefault(member, set()).add(group.get("ObjectIdentifier"))
    found = {}
    for user in data.get("users", []):
        props = user.get("Properties") or {}
        key = (str(props.get("samaccountname") or "").upper(), str(props.get("domain") or "").split(".")[0].upper())
        if key not in accounts or not user.get("ObjectIdentifier"):
            continue
        sid = user["ObjectIdentifier"]
        seen, todo = {sid}, [sid] + ([user["PrimaryGroupSID"]] if user.get("PrimaryGroupSID") else [])
        while todo:
            current = todo.pop()
            seen.add(current)
            todo += [g for g in parents.get(current, ()) if g and g not in seen]
        found[sid] = seen
    return found


def _nhi_lines(computer: dict, nhi_users: dict[str, set[str]], names: dict[str, str]) -> list[str]:
    """Which accounts nhi holds a credential for can reach this computer, and through what."""
    rights = [(title, _local_group(computer, rid, legacy, english)) for title, rid, legacy, english in LOCAL_GROUPS]
    rights.append(("RBCD", _sids(computer.get("AllowedToAct"))))
    lines = []
    for sid, groups in nhi_users.items():
        reached = []
        for title, members in rights:
            via = [m for m in members if m in groups or m.endswith(EVERYONE)]
            if via:
                how = "" if sid in via else " via " + ", ".join(dict.fromkeys(names.get(m, m) for m in via))
                reached.append(title + how)
        if reached:
            lines.append(f"{names.get(sid, sid)}: " + "; ".join(reached))
    return lines


def known_hosts(session, workspace_id: int) -> dict[str, Host]:
    """Hosts of the workspace by lower-case FQDN and short name."""
    known: dict[str, Host] = {}
    for host in session.scalars(select(Host).where(Host.workspace_id == workspace_id)):
        for host_name in (host.hostname or "").split(","):
            host_name = host_name.strip().lower()
            if host_name:
                known.setdefault(host_name, host)
                known.setdefault(host_name.split(".")[0], host)  # short name, as nxc reports it
    return known


def resolve_name(name: str) -> str | None:
    try:
        return socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)[0][4][0]
    except (OSError, UnicodeError):
        return None


def import_bloodhound(paths: list[str], resolve: bool = True) -> dict[str, int]:
    """Attach each computer's AD facts to its host. Unknown names are resolved (resolve=True) or skipped."""
    data = _load(paths)
    computers = data.get("computers", [])
    users = data.get("users", [])
    collected_at = _collected_at(data)
    nhi_users = _nhi_users(data)
    domains = {str((d.get("Properties") or {}).get("name", "")).upper(): d for d in data.get("domains", [])}
    names = {
        o.get("ObjectIdentifier"): (o.get("Properties") or {}).get("name")
        for kind in ("users", "groups", "computers") for o in data.get(kind, [])
    }
    names = {sid: name for sid, name in names.items() if sid and name}
    for computer in computers:  # computer SIDs read better as their FQDN
        if name := computer_name(computer.get("Properties") or {}):
            names[computer.get("ObjectIdentifier")] = name

    # Enterprise CAs name the server they run on: that host gets the ADCS role.
    ca_hosts = {
        str(p.get("dnshostname") or "").lower()
        for p in ((ca.get("Properties") or {}) for ca in data.get("enterprisecas", []))
    } - {""}
    workspace = require_workspace()
    matched = resolved = unresolved = 0
    with get_session(write=True) as session:
        known = known_hosts(session, workspace.id)
        pending = [
            n for n in (computer_name(c.get("Properties") or {}) for c in computers)
            if n and n.lower() not in known and n.lower().split(".")[0] not in known
        ]
        addresses: dict[str, str | None] = {}
        if resolve and pending:
            # A few lookups at once: ~3x faster than serial on big domains, while 32 at once
            # overwhelmed a local stub resolver (7x slower than serial when measured).
            with ThreadPoolExecutor(max_workers=4) as pool:
                addresses = dict(zip(pending, pool.map(resolve_name, pending)))
        addressless: dict[str, list[str]] = {}
        dcs = []
        for computer in computers:
            name = computer_name(computer.get("Properties") or {})
            if not name:
                continue
            host = known.get(name.lower()) or known.get(name.lower().split(".")[0])
            if host is not None:
                matched += 1
                host = upsert_host(session, workspace.id, host.ip, hostname=name)
            else:
                ip = addresses.get(name)
                if ip is None:
                    unresolved += 1
                    facts = _computer_note(computer, name, names, collected_at).splitlines()[1:]
                    addressless.setdefault(str((computer.get("Properties") or {}).get("domain", "")).upper(), []).append(
                        name + (f" ({'; '.join(facts)})" if facts else ""))
                    continue
                resolved += 1
                host = upsert_host(session, workspace.id, ip, hostname=name)
            props = computer.get("Properties") or {}
            roles = ",".join(r for r, present in (("DC", _is_dc(computer)), ("ADCS", name.lower() in ca_hosts)) if present)
            if roles:
                host.roles = merge_roles(host.roles, roles)
            if props.get("operatingsystem"):
                host.operating_system = props["operatingsystem"]  # AD's OS beats scanner guesses
            session.flush()
            upsert_note(session, workspace.id, host.id, None, "bloodhound", _computer_note(computer, name, names, collected_at))
            sync_tags(session, workspace.id, host.id, "bloodhound", _computer_tags(computer, collected_at))
            # Apart, so host show can put them up front; dropped when nhi no longer reaches the host.
            if access := _nhi_lines(computer, nhi_users, names):
                upsert_note(session, workspace.id, host.id, None, NHI_NOTE, "\n".join(access))
            else:
                session.execute(delete(Note).where(
                    Note.host_id == host.id, Note.service_id.is_(None), Note.ntype == NHI_NOTE))
            if _is_dc(computer) and props.get("domain"):
                dcs.append((host, str(props["domain"])))
        # After the loop: every computer must be seen before the DC's note lists those without an address.
        for host, domain in dcs:
            if note := _domain_note(users, domain, domains.get(domain.upper()), addressless.get(domain.upper(), [])):
                upsert_note(session, workspace.id, host.id, None, "bloodhound.domain", note)
        session.commit()
    return {"matched": matched, "resolved": resolved, "unresolved": unresolved, "computers": len(computers)}
