"""The TUI's Map tab: the whole workspace as a tree, domain by domain, built only as it is unfolded.

A node-link drawing stops being readable past a few dozen hosts in a terminal; a tree that loads each
level on demand stays usable with thousands. Large groups unfold into /24 subnets first.
"""

from __future__ import annotations

import ipaddress
from collections import Counter

from rich.text import Text

from nihil_db.nhi import host_access
from nihil_db.services import SEVERITIES, notes_list

SPLIT = 100  # a group larger than this unfolds into subnets before hosts
OPEN_GROUPS = 8  # up to this many groups, they start unfolded
SEVERITY_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan"}


def host_domain(host) -> str | None:
    """The DNS domain of the host's FQDN (winterfell.north.corp.local -> north.corp.local), if it has one."""
    names = [n.strip().lower() for n in (host.hostname or "").split(",") if n.strip()]
    fqdn = next((n for n in names if n.count(".") >= 2), None)
    return fqdn.split(".", 1)[1] if fqdn else None


def subnet(ip: str) -> str:
    version = ipaddress.ip_address(ip).version
    return str(ipaddress.ip_network(f"{ip}/{24 if version == 4 else 64}", strict=False))


def _net_key(name: str):
    net = ipaddress.ip_network(name)
    return net.version, net.network_address


def group_hosts(hosts, by_domain: bool = True) -> list[tuple[str, list]]:
    """(group name, hosts): domains first, alphabetically, then hosts without one by subnet."""
    domains: dict[str, list] = {}
    nets: dict[str, list] = {}
    for host in hosts:
        domain = host_domain(host) if by_domain else None
        (domains.setdefault(domain, []) if domain else nets.setdefault(subnet(host.ip), [])).append(host)
    return sorted(domains.items()) + sorted(nets.items(), key=lambda item: _net_key(item[0]))


def domain_trusts(domain_notes) -> dict[str, list[str]]:
    """Domain (lower case) -> its trusts, from the bloodhound.domain notes."""
    trusts: dict[str, list[str]] = {}
    for note in domain_notes:
        lines = note.data.splitlines()
        if not lines or not lines[0].startswith("domain "):
            continue
        domain = lines[0][len("domain "):].strip().lower()
        for line in lines[1:]:
            if line.startswith("trusts: "):
                trusts[domain] = line[len("trusts: "):].split("; ")
    return trusts


class MapBuilder:
    def __init__(self, hosts, findings, tags: dict[int, list[str]], services, trusts: dict[str, list[str]]) -> None:
        self.hosts = hosts
        self.tags = tags
        self.trusts = trusts
        self.findings: dict[str, list] = {}
        for note, ip, port, _ in findings:
            self.findings.setdefault(ip, []).append((note, port))
        self._expanded: set[str] = set()
        self.services: dict[str, list] = {}
        for service, ip in services:
            self.services.setdefault(ip, []).append(service)

    # -- labels ---------------------------------------------------------------

    def _counts(self, hosts) -> Text:
        severities = Counter(note.severity for h in hosts for note, _ in self.findings.get(h.ip, []))
        text = Text(f"{len(hosts)} host{'s' if len(hosts) != 1 else ''}", style="dim")
        owned = sum(1 for h in hosts if h.owned)
        if owned:
            text.append(" · ").append(f"{owned} owned", style="bold red")
        for level in reversed(SEVERITIES):
            if severities.get(level):
                text.append(" · ").append(f"{severities[level]} {level}", style=SEVERITY_STYLE.get(level, "dim"))
        return text

    def group_label(self, name: str, hosts) -> Text:
        return Text(name, style="bold").append("  ").append_text(self._counts(hosts))

    def host_label(self, host) -> Text:
        text = Text(host.ip, style="bold")
        names = [n.strip() for n in (host.hostname or "").split(",") if n.strip()]
        if names:
            text.append(f"  {names[0].split('.')[0]}")
        if host.roles:
            text.append(f"  [{host.roles}]", style="green")
        if host.owned:
            text.append("  OWNED", style="bold red")
        severities = Counter(note.severity for note, _ in self.findings.get(host.ip, []))
        for level in reversed(SEVERITIES):
            if severities.get(level):
                text.append(f"  {severities[level]} {level}", style=SEVERITY_STYLE.get(level, "dim"))
        if self.tags.get(host.id):
            text.append("  " + " ".join(self.tags[host.id]), style="cyan")
        return text

    # -- tree ------------------------------------------------------------------

    def fill(self, tree, title: str, expanded: set[str]) -> None:
        """Rebuild the tree; the groups and hosts in expanded unfold again."""
        tree.clear()
        self._expanded = expanded  # hosts to unfold again once their group has loaded
        tree.root.set_label(Text(title, style="bold").append("  ").append_text(self._counts(self.hosts)))
        groups = group_hosts(self.hosts)
        for name, members in groups:
            node = tree.root.add(self.group_label(name, members), data={"key": name, "hosts": members, "domain": name})
            if name in expanded or len(groups) <= OPEN_GROUPS:
                node.expand()
        tree.root.expand()

    def expand(self, node) -> None:
        """Add a node's children the first time it unfolds."""
        data = node.data
        if not isinstance(data, dict) or data.get("loaded"):
            return
        data["loaded"] = True
        if "hosts" in data:
            for trust in self.trusts.get(data.get("domain") or "", []):
                node.add_leaf(Text(f"trust  {trust}", style="magenta"))
            members = data["hosts"]
            if len(members) > SPLIT and data.get("domain"):
                for name, sub in group_hosts(members, by_domain=False):
                    node.add(self.group_label(name, sub), data={"key": f"{data['key']}/{name}", "hosts": sub})
                return
            for host in sorted(members, key=lambda h: _net_key(h.ip)):
                child = node.add(self.host_label(host), data={"key": host.ip, "host": host})
                if host.ip in self._expanded:
                    child.expand()
        elif "host" in data:
            self._host_children(node, data["host"])

    def _host_children(self, node, host) -> None:
        notes = [n for n, *_ in notes_list(ip=host.ip)]  # one host at a time: only what is unfolded is read
        access = host_access(host.ip, host.hostname, notes)
        if access:
            section = node.add(Text(f"Access with nhi credentials ({len(access)})", style="magenta"), expand=True)
            for line in access:
                section.add_leaf(line)
        findings = sorted(self.findings.get(host.ip, []),
                          key=lambda f: -SEVERITIES.index(f[0].severity) if f[0].severity else 0)
        if findings:
            section = node.add(Text(f"Findings ({len(findings)})", style="bold"), expand=True)
            for note, port in findings:
                label = Text(f"[{note.severity or 'note'}] ", style=SEVERITY_STYLE.get(note.severity or "", "dim"))
                label.append(f"{note.ntype}{f' :{port}' if port else ''}  {(note.data.splitlines() or [''])[0]}")
                section.add_leaf(label)
        services = self.services.get(host.ip, [])
        if services:
            section = node.add(Text(f"Services ({len(services)})", style="bold"))
            for service in services:
                section.add_leaf(Text(f"{service.port}/{service.protocol}  {service.name or '-'}  {service.banner or ''}"))
        if not (access or findings or services):
            node.add_leaf(Text("nothing more known", style="dim"))


def expanded_keys(tree) -> set[str]:
    """Keys of the unfolded groups and hosts, to unfold them again after a refresh."""
    keys: set[str] = set()
    stack = list(tree.root.children)
    while stack:
        node = stack.pop()
        if node.is_expanded and isinstance(node.data, dict) and "key" in node.data:
            keys.add(node.data["key"])
            stack.extend(node.children)
    return keys
