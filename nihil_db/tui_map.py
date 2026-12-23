"""The TUI's Map tab: the information system drawn as boxes and links, one zoom level at a time.

The top level draws each AD forest as a tree of domains (parent above child, trusts as links) and the
hosts without a domain as subnet boxes. Enter zooms into a domain or subnet, down to one box per host;
Backspace zooms out. Each level draws at most a few hundred boxes, so a large workspace stays readable:
a domain past SPLIT hosts opens on its /24 subnets, and past MAX_NETS subnets they gather in /16s first.
"""

from __future__ import annotations

import ipaddress
from collections import Counter
from dataclasses import dataclass, field

from rich.text import Text
from textual.binding import Binding
from textual.containers import ScrollableContainer
from textual.geometry import Region
from textual.widgets import Static

from nihil_db.services import SEVERITIES

SPLIT = 100  # a domain with more hosts opens on its subnets first
MAX_NETS = 64  # past this many /24s, they gather in /16s first
SEVERITY_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan"}
SHORT = {"critical": "crit", "high": "high", "medium": "med", "low": "low"}
BOX_W, BOX_H = 32, 6  # a box, borders included: GOAD-length domain names fit
GAP_X, GAP_Y = 3, 3
TOP = 2  # canvas rows above the boxes: the breadcrumb and a blank line


def host_domain(host) -> str | None:
    """The DNS domain of the host's FQDN (winterfell.north.corp.local -> north.corp.local), if it has one."""
    names = [n.strip().lower() for n in (host.hostname or "").split(",") if n.strip()]
    fqdn = next((n for n in names if n.count(".") >= 2), None)
    return fqdn.split(".", 1)[1] if fqdn else None


def subnet(ip: str, prefix: int = 24) -> str:
    version = ipaddress.ip_address(ip).version
    return str(ipaddress.ip_network(f"{ip}/{prefix if version == 4 else prefix + 40}", strict=False))


def _net_key(name: str):
    net = ipaddress.ip_network(name)
    return net.version, net.network_address


def _ip_key(host):
    address = ipaddress.ip_address(host.ip)
    return address.version, address


def domain_trusts(domain_notes) -> dict[str, list[tuple[str, str]]]:
    """Domain -> [(trusted domain, trust type)], from the bloodhound.domain notes; names in lower case."""
    trusts: dict[str, list[tuple[str, str]]] = {}
    for note in domain_notes:
        lines = note.data.splitlines()
        if not lines or not lines[0].startswith("domain "):
            continue
        domain = lines[0][len("domain "):].strip().lower()
        for line in lines[1:]:
            if line.startswith("trusts: "):
                for trust in line[len("trusts: "):].split("; "):
                    name, _, rest = trust.partition(" (")
                    trusts.setdefault(domain, []).append((name.strip().lower(), rest.split(",")[0].rstrip(")")))
    return trusts


@dataclass
class Node:
    """A box: a domain, a subnet or a host."""

    kind: str  # domain, net, host
    key: str
    hosts: list = field(default_factory=list)
    host: object = None
    x: int = 0
    y: int = 0

    @property
    def center(self) -> tuple[float, float]:
        return self.x + BOX_W / 2, self.y + BOX_H / 2


def _by_net(hosts, prefix: int) -> list[Node]:
    nets: dict[str, list] = {}
    for host in hosts:
        nets.setdefault(subnet(host.ip, prefix), []).append(host)
    return [Node("net", name, members) for name, members in sorted(nets.items(), key=lambda i: _net_key(i[0]))]


def _nets(hosts) -> list[Node]:
    """Subnet boxes: /24s, or /16s when there are too many /24s to draw."""
    return _by_net(hosts, 24 if len({subnet(h.ip) for h in hosts}) <= MAX_NETS else 16)


def children(node: Node) -> list[Node]:
    """What a box opens on: the subnets of a large domain or of a /16, else its hosts, DCs first."""
    if node.kind == "domain" and len(node.hosts) > SPLIT:
        return _nets(node.hosts)
    if node.kind == "net" and ipaddress.ip_network(node.key).prefixlen < 24:
        return _by_net(node.hosts, 24)
    dc_first = sorted(node.hosts, key=lambda h: ("DC" not in (h.roles or "").split(","), _ip_key(h)))
    return [Node("host", h.ip, [h], h) for h in dc_first]


class Canvas:
    """A grid of characters with a style each; lines meeting become box-drawing junctions."""

    LINES = {  # (up, down, left, right) -> character
        (1, 1, 0, 0): "│", (0, 0, 1, 1): "─", (0, 1, 0, 1): "┌", (0, 1, 1, 0): "┐", (1, 0, 0, 1): "└",
        (1, 0, 1, 0): "┘", (1, 1, 0, 1): "├", (1, 1, 1, 0): "┤", (0, 1, 1, 1): "┬", (1, 0, 1, 1): "┴",
        (1, 1, 1, 1): "┼", (1, 0, 0, 0): "│", (0, 1, 0, 0): "│", (0, 0, 1, 0): "─", (0, 0, 0, 1): "─",
    }

    def __init__(self, width: int, height: int) -> None:
        self.width, self.height = width, height
        self.chars = [[" "] * width for _ in range(height)]
        self.styles = [[""] * width for _ in range(height)]
        self.links: dict[tuple[int, int], list[int]] = {}

    def put(self, x: int, y: int, char: str, style: str = "") -> None:
        if 0 <= x < self.width and 0 <= y < self.height:
            self.chars[y][x], self.styles[y][x] = char, style

    def write(self, x: int, y: int, text: Text) -> None:
        """A styled line of text, spans included."""
        styles = [str(text.style or "")] * len(text.plain)
        for span in text.spans:
            for i in range(span.start, min(span.end, len(styles))):
                styles[i] = str(span.style)
        for i, char in enumerate(text.plain):
            self.put(x + i, y, char, styles[i])

    def box(self, x: int, y: int, style: str, selected: bool) -> None:
        tl, tr, bl, br, hz, vt = "╔╗╚╝═║" if selected else "┌┐└┘─│"
        self.write(x, y, Text(tl + hz * (BOX_W - 2) + tr, style))
        for row in range(y + 1, y + BOX_H - 1):
            self.put(x, row, vt, style)
            self.put(x + BOX_W - 1, row, vt, style)
        self.write(x, y + BOX_H - 1, Text(bl + hz * (BOX_W - 2) + br, style))

    def link(self, points: list[tuple[int, int]], style: str = "dim") -> None:
        """A line through these points, each segment horizontal or vertical."""
        for (x1, y1), (x2, y2) in zip(points, points[1:]):
            dx, dy = (x2 > x1) - (x2 < x1), (y2 > y1) - (y2 < y1)
            for i in range(max(abs(x2 - x1), abs(y2 - y1))):
                a, b = (x1 + dx * i, y1 + dy * i), (x1 + dx * (i + 1), y1 + dy * (i + 1))
                self._join(a, (dy < 0, dy > 0, dx < 0, dx > 0), style)
                self._join(b, (dy > 0, dy < 0, dx > 0, dx < 0), style)

    def _join(self, cell, direction, style) -> None:
        x, y = cell
        if not (0 <= x < self.width and 0 <= y < self.height):
            return
        dirs = self.links.setdefault(cell, [0, 0, 0, 0])
        for i, on in enumerate(direction):
            dirs[i] |= on
        self.put(x, y, self.LINES[tuple(dirs)], style)

    def render(self) -> Text:
        out = Text()
        for row, (chars, styles) in enumerate(zip(self.chars, self.styles)):
            if row:
                out.append("\n")
            start = 0
            for i in range(1, len(chars) + 1):
                if i == len(chars) or styles[i] != styles[start]:
                    out.append("".join(chars[start:i]), styles[start] or None)
                    start = i
        return out


class MapView(ScrollableContainer, can_focus=True):
    """Boxes and links for one zoom level: arrows move, Enter opens, Backspace goes back up."""

    BINDINGS = [
        Binding("up,k", "go(0,-1)", show=False), Binding("down,j", "go(0,1)", show=False),
        Binding("left", "go(-1,0)", show=False), Binding("right", "go(1,0)", show=False),
        Binding("enter", "open", show=False), Binding("backspace", "back", show=False),
    ]

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.title = "workspace"
        self.hosts: list = []
        self.severities: dict[str, Counter] = {}
        self.tags: dict[int, list[str]] = {}
        self.trusts: dict[str, list[tuple[str, str]]] = {}
        self.path: list[Node] = []  # the boxes zoomed into
        self.nodes: list[Node] = []
        self.links: list[tuple[list[tuple[int, int]], str]] = []
        self.labels: list[tuple[int, int, str]] = []  # trust types written on their line
        self.undrawn: dict[str, list[str]] = {}  # trusts no line shows, listed in the box
        self.selected = 0
        self.on_host = None  # called with the host when Enter opens one

    def compose(self):
        yield Static(id="map_canvas")

    # -- data -----------------------------------------------------------------

    def load(self, title: str, hosts, findings, tags, trusts) -> None:
        """New data; stay zoomed where we were, on the same box, when it still exists."""
        path_keys = [(n.kind, n.key) for n in self.path]
        selected = self._selected_key()
        self.title, self.hosts, self.tags, self.trusts = title, hosts, tags, trusts
        self.severities = {}
        for note, ip, *_ in findings:
            self.severities.setdefault(ip, Counter())[note.severity] += 1
        self.path = []
        for key in path_keys:
            match = next((n for n in self._level() if (n.kind, n.key) == key), None)
            if match is None:
                break
            self.path.append(match)
        self._layout(selected)

    def _selected_key(self):
        return (self.nodes[self.selected].kind, self.nodes[self.selected].key) if self.nodes else None

    def _level(self) -> list[Node]:
        if self.path:
            return children(self.path[-1])
        domains: dict[str, list] = {}
        bare = []
        for host in self.hosts:
            domain = host_domain(host)
            (domains.setdefault(domain, []) if domain else bare).append(host)
        for domain, trusted in self.trusts.items():  # a domain only seen through a trust still gets a box
            for name in (domain, *(t for t, _ in trusted)):
                domains.setdefault(name, [])
        return [Node("domain", name, members) for name, members in sorted(domains.items())] + _nets(bare)

    @property
    def selected_host(self):
        node = self.nodes[self.selected] if self.nodes else None
        return node.host if node is not None and node.kind == "host" else None

    # -- layout ---------------------------------------------------------------

    def _layout(self, selected=None) -> None:
        self.nodes = self._level()
        width = max(self.size.width - 2, BOX_W)
        self.links, self.labels, self.undrawn = [], [], {}
        if self.path:
            self._grid(self.nodes, 0, width)
        else:
            domains = [n for n in self.nodes if n.kind == "domain"]
            self._forest(domains)
            nets = [n for n in self.nodes if n.kind == "net"]
            top = max((n.y + BOX_H for n in domains), default=-GAP_Y) + GAP_Y
            self._grid(nets, top, width)
        keys = [(n.kind, n.key) for n in self.nodes]
        self.selected = keys.index(selected) if selected in keys else 0
        self._draw()

    @staticmethod
    def _grid(nodes: list[Node], top: int, width: int) -> None:
        columns = max(1, (width + GAP_X) // (BOX_W + GAP_X))
        for i, node in enumerate(nodes):
            node.x, node.y = (i % columns) * (BOX_W + GAP_X), top + (i // columns) * (BOX_H + 1)

    def _forest(self, domains: list[Node]) -> None:
        """Each forest as a tree, root on top, children linked below; trusts between forests as lines."""
        names = {n.key: n for n in domains}

        def parent(name: str) -> str | None:
            parents = [other for other in names if name.endswith("." + other)]
            return max(parents, key=len) if parents else None

        kids: dict[str | None, list[str]] = {}
        for name in names:
            kids.setdefault(parent(name), []).append(name)

        def span(name: str) -> int:
            below = kids.get(name, [])
            return max(BOX_W, sum(span(k) for k in below) + GAP_X * (len(below) - 1))

        def place(name: str, x: int, depth: int) -> None:
            names[name].x, names[name].y = x + (span(name) - BOX_W) // 2, depth * (BOX_H + GAP_Y)
            for kid in kids.get(name, []):
                place(kid, x, depth + 1)
                x += span(kid) + GAP_X

        roots = kids.get(None, [])
        x = 0
        for root in roots:
            place(root, x, 0)
            x += span(root) + GAP_X * 3  # room for a trust line between forests
        drawn = set()
        for name, node in names.items():
            for kid in kids.get(name, []):
                child = names[kid]
                px, cx, mid = node.x + BOX_W // 2, child.x + BOX_W // 2, node.y + BOX_H + GAP_Y // 2
                self.links.append(([(px, node.y + BOX_H), (px, mid), (cx, mid), (cx, child.y - 1)], "dim"))
                drawn.add(frozenset((name, kid)))

        def trusted(a: str, b: str) -> bool:
            return any(t == b for t, _ in self.trusts.get(a, [])) or any(t == a for t, _ in self.trusts.get(b, []))

        for a, b in zip(roots, roots[1:]):  # neighbouring forests that trust each other: a line between roots
            if trusted(a, b):
                y = names[a].y + BOX_H // 2
                self.links.append(([(names[a].x + BOX_W, y), (names[b].x - 1, y)], "magenta"))
                kind = next((k for t, k in self.trusts.get(a, []) + self.trusts.get(b, []) if t in (a, b)), "")
                gap = names[b].x - names[a].x - BOX_W
                if kind and len(kind) <= gap - 2:
                    self.labels.append((names[a].x + BOX_W + (gap - len(kind)) // 2, y - 1, kind))
                drawn.add(frozenset((a, b)))
        for name in names:
            others = {t for t, _ in self.trusts.get(name, [])} | {d for d, ts in self.trusts.items() if any(t == name for t, _ in ts)}
            self.undrawn[name] = sorted(t for t in others if frozenset((name, t)) not in drawn and t != name)

    # -- drawing --------------------------------------------------------------

    def _counts(self, hosts) -> Counter:
        severities = Counter()
        for host in hosts:
            severities.update(self.severities.get(host.ip, {}))
        return severities

    def _lines(self, node: Node) -> list[Text]:
        severities = self._counts(node.hosts)
        findings = Text()
        for level in reversed(SEVERITIES[1:]):
            if severities.get(level):
                findings.append(f"{severities[level]} {SHORT[level]} ", SEVERITY_STYLE[level])
        owned = sum(1 for h in node.hosts if h.owned)
        if owned:
            findings.append("OWNED" if node.kind == "host" else f"{owned} owned", "bold red")
        if node.kind == "host":
            host = node.host
            names = [n.strip() for n in (host.hostname or "").split(",") if n.strip()]
            title = Text(names[0].split(".")[0] if names else host.ip, "bold")
            second = Text(host.ip if names else "")
            if host.roles:
                second.append(f"  {host.roles}", "green")
            return [title, second, findings, Text(" ".join(self.tags.get(host.id, [])), "cyan")]
        dcs = sum(1 for h in node.hosts if "DC" in (h.roles or "").split(","))
        count = len(node.hosts)
        second = Text(f"{count} host{'s' if count != 1 else ''}" + (f" · {dcs} DC" if dcs else "")) if count else Text("no host known", "dim")
        others = self.undrawn.get(node.key) if node.kind == "domain" and not self.path else None
        return [Text(node.key, "bold"), second, findings, Text("trust " + ", ".join(others), "magenta") if others else Text("")]

    def _style(self, node: Node) -> str:
        if any(h.owned for h in node.hosts):
            return "red"
        severities = self._counts(node.hosts)
        worst = next((level for level in reversed(SEVERITIES[1:]) if severities.get(level)), None)
        return SEVERITY_STYLE.get(worst, "dim" if not node.hosts else "")

    def _draw(self) -> None:
        crumbs = " › ".join([self.title] + [n.key for n in self.path])
        hint = "   arrows move · Enter open" + (" · Backspace back" if self.path else "")
        width = max([n.x + BOX_W for n in self.nodes] + [self.size.width - 2, len(crumbs + hint)])
        height = max((n.y + BOX_H for n in self.nodes), default=0) + TOP
        canvas = Canvas(width, height)
        canvas.write(0, 0, Text(crumbs, "bold").append(hint, "dim"))
        for points, style in self.links:
            canvas.link([(x, y + TOP) for x, y in points], style)
        for x, y, label in self.labels:
            canvas.write(x, y + TOP, Text(label, "magenta"))
        for i, node in enumerate(self.nodes):
            selected = i == self.selected
            canvas.box(node.x, node.y + TOP, f"bold {self._style(node)}".strip() if selected else self._style(node), selected)
            for row, line in enumerate(self._lines(node)):
                line.truncate(BOX_W - 4, overflow="ellipsis")
                canvas.write(node.x + 2, node.y + TOP + 1 + row, line)
        self.query_one("#map_canvas", Static).update(canvas.render())
        if self.nodes:
            node = self.nodes[self.selected]
            self.call_after_refresh(self.scroll_to_region, Region(node.x, node.y + TOP, BOX_W, BOX_H), animate=False)

    # -- keys -----------------------------------------------------------------

    def action_go(self, dx: int, dy: int) -> None:
        """Move to the nearest box in that direction."""
        if not self.nodes:
            return
        cx, cy = self.nodes[self.selected].center
        best, best_score = None, None
        for i, node in enumerate(self.nodes):
            nx, ny = node.center
            along = (nx - cx) * dx + (ny - cy) * dy
            if along <= 0:
                continue
            score = along + 2 * (abs((nx - cx) * dy) + abs((ny - cy) * dx))
            if best_score is None or score < best_score:
                best, best_score = i, score
        if best is not None:
            self.selected = best
            self._draw()

    def action_open(self) -> None:
        if not self.nodes:
            return
        node = self.nodes[self.selected]
        if node.kind == "host":
            if self.on_host:
                self.on_host(node.host)
        elif node.hosts:
            self.path.append(node)
            self._layout()

    def action_back(self) -> None:
        if self.path:
            node = self.path.pop()
            self._layout((node.kind, node.key))

    def on_resize(self) -> None:
        if self.nodes:
            self._layout(self._selected_key())
