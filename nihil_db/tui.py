"""Interactive browser for the active workspace (ndbt / ndbtf), in the style of nihil-history's nhit."""

from __future__ import annotations

from rich.text import Text
from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, VerticalScroll
from textual.screen import ModalScreen
from textual.strip import Strip
from textual.widgets import (
    Button, DataTable, Footer, Header, Input, Label, OptionList, Static, TabbedContent, TabPane, Tree,
)

from nihil_db.nhi import host_access
from nihil_db.tui_map import MapBuilder, domain_trusts, expanded_keys
from nihil_db.services import (
    MissingWorkspaceError,
    current_workspace_name,
    hosts_list,
    hosts_remove,
    hosts_set_owned,
    host_tags,
    notes_list,
    notes_remove,
    require_workspace,
    scope_checker,
    services_list,
    services_remove,
    workspace_list,
    workspace_use,
)

TABS = ("hosts", "services", "findings", "notes")  # the table tabs; "map" comes after them
HELP = """\
1-5 / F1-F5   switch tab          h / l   previous / next tab
Map tab       Enter / Space unfolds a domain, subnet or host; y copies, o owns the host under the cursor
j / k         next / previous row g / G   first / last row
/             search this tab     Esc     close search
Enter         details             y       copy IP (ip:port on services)
d             delete row          r       refresh
o             owned on / off      q       quit
Ctrl+E        switch workspace
"""


# Lists and free text: a subsequence would match almost any of them, so they keep substring matching.
SUBSTRING_COLUMNS = {"PORTS", "TAGS", "NOTE", "BANNER", "DATA"}


def _matches(query: str, columns: tuple[str, ...], values: tuple[str, ...]) -> bool:
    """nihil-history's fuzzy search: each query word is an ordered subsequence of one field."""

    def subsequence(word: str, field: str) -> bool:
        chars = iter(field)
        return all(char in chars for char in word)

    return all(
        any(word in value.lower() if column in SUBSTRING_COLUMNS else subsequence(word, value.lower())
            for column, value in zip(columns, values))
        for word in query.lower().split()
    )


class DetailScreen(ModalScreen[None]):
    """Full text of a row: notes such as NSE output span many lines."""

    BINDINGS = [Binding("escape,enter,q", "dismiss", "Close")]
    CSS = """
    DetailScreen { align: center middle; }
    DetailScreen > VerticalScroll {
      width: 90%; height: auto; max-height: 90%;
      border: round $accent; background: $panel; padding: 0 1;
    }
    """

    def __init__(self, title: str, body: str) -> None:
        super().__init__()
        self._title, self._body = title, body

    def compose(self) -> ComposeResult:
        with VerticalScroll():
            yield Label(Text(self._title, style="bold"))
            yield Static(Text(self._body))  # Text: scanned data must not be parsed as markup


class ConfirmScreen(ModalScreen[bool]):
    BINDINGS = [Binding("y", "answer(True)", "Yes"), Binding("n,escape", "answer(False)", "No")]
    CSS = """
    ConfirmScreen { align: center middle; }
    ConfirmScreen > Container {
      width: 60; height: auto; border: round $error; background: $panel; padding: 0 1;
    }
    ConfirmScreen Horizontal { height: auto; }
    """

    def __init__(self, question: str) -> None:
        super().__init__()
        self._question = question

    def compose(self) -> ComposeResult:
        with Container():
            yield Label(Text(self._question))
            with Horizontal():
                yield Button("Yes (y)", id="yes", variant="error")
                yield Button("No (n)", id="no")

    def action_answer(self, value: bool) -> None:
        self.dismiss(value)

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "yes")


class WorkspaceScreen(ModalScreen[str | None]):
    BINDINGS = [Binding("escape", "dismiss(None)", "Cancel")]
    CSS = """
    WorkspaceScreen { align: center middle; }
    WorkspaceScreen > OptionList { width: 50; height: auto; max-height: 20; border: round $accent; }
    """

    def compose(self) -> ComposeResult:
        current = current_workspace_name()
        yield OptionList(*(("* " if ws.name == current else "  ") + ws.name for ws in workspace_list()))

    @on(OptionList.OptionSelected)
    def _selected(self, event: OptionList.OptionSelected) -> None:
        self.dismiss(str(event.option.prompt)[2:])


class DbTable(DataTable):
    """DataTable that measures its columns before painting (same fix as nihil-history's HistoryTable)."""

    def render_line(self, y: int) -> Strip:
        # Inline mode may paint before Textual's idle-time column measurement.
        if self._require_update_dimensions:
            self._require_update_dimensions = False
            new_rows = self._new_rows.copy()
            self._new_rows.clear()
            self._update_dimensions(new_rows)
        return super().render_line(y)

    def _update_dimensions(self, new_rows) -> None:
        super()._update_dimensions(new_rows)
        # Inline refreshes may cache cells before their columns have been measured.
        self._clear_caches()
        self.refresh()


class NihilDbTUI(App[None]):
    TITLE = "nihil-db"
    BINDINGS = [
        Binding("q", "quit", "Quit"),
        Binding("r", "refresh", "Refresh"),
        Binding("ctrl+e", "workspace", "Workspace"),
        Binding("1,f1", "tab('hosts')", "Hosts"),
        Binding("2,f2", "tab('services')", "Services"),
        Binding("3,f3", "tab('findings')", "Findings"),
        Binding("4,f4", "tab('notes')", "Notes"),
        Binding("5,f5", "tab('map')", "Map"),
        Binding("y", "copy", "Copy"),
        Binding("d", "delete", "Delete"),
        Binding("o", "owned", "Owned"),
        Binding("/", "search", "Search"),
        Binding("?", "help", "Help"),
        Binding("escape", "close_search", show=False),
        Binding("j", "move(1)", show=False),
        Binding("k", "move(-1)", show=False),
        Binding("g", "edge(False)", show=False),
        Binding("G", "edge(True)", show=False),
        Binding("h", "cycle(-1)", show=False),
        Binding("l", "cycle(1)", show=False),
    ]
    CSS = """
    Screen:inline { height: 90vh; }
    #status { height: 1; color: $text-muted; margin-left: 1; }
    #search { display: none; }
    TabbedContent, TabPane, DataTable, Tree { height: 1fr; }
    """

    def compose(self) -> ComposeResult:
        self._query = ""
        self._search_tab = "hosts"  # the tab the search filters
        self._rows: dict[str, list] = {tab: [] for tab in TABS}  # records shown, aligned with table rows
        self._data: dict[str, tuple] = {tab: ((), []) for tab in TABS}  # loaded (columns, rows) per tab
        self._map = MapBuilder([], [], {}, [], {})
        yield Header()
        yield Static(id="status")
        yield Input(id="search", placeholder="search this tab, Enter to keep, Esc to clear")
        with TabbedContent(initial="hosts"):
            for tab in TABS:
                with TabPane(tab.capitalize(), id=tab):
                    yield DbTable(id=f"{tab}_table", cursor_type="row", zebra_stripes=True)
            with TabPane("Map", id="map"):
                yield Tree("workspace", id="map_tree")
        yield Footer()

    def on_mount(self) -> None:
        self.action_refresh()

    # -- data ---------------------------------------------------------------

    def action_refresh(self) -> None:
        try:
            workspace = require_workspace().name
            in_scope = scope_checker()
            hosts = hosts_list()
            services = services_list()
            notes = notes_list()
            findings = notes_list(findings=True)  # vulnerabilities and your own notes, away from tool output
            tags = host_tags()
        except MissingWorkspaceError as exc:
            self._status(str(exc))
            return
        self.sub_title = workspace
        ports: dict[str, list[str]] = {}
        for service, ip in services:
            ports.setdefault(ip, []).append(str(service.port) if service.protocol == "tcp" else f"{service.port}/{service.protocol}")

        def scope_mark(ip: str) -> str:
            return "" if in_scope is None or in_scope(ip) else "out"

        def cells(*values) -> tuple[str, ...]:
            return tuple("-" if v is None or v == "" else str(v) for v in values)

        self._data = {
            "hosts": (("IP", "HOSTNAME", "ROLES", "OWNED", "TAGS", "OS", "PORTS", "SCOPE", "NOTE"), [
                (h, cells(h.ip, h.hostname, h.roles, "yes" if h.owned else None, ",".join(tags.get(h.id, [])),
                          h.operating_system, ",".join(ports.get(h.ip, [])), scope_mark(h.ip), h.note))
                for h in hosts
            ]),
            "services": (("HOST", "PORT", "PROTO", "NAME", "BANNER"), [
                ((s, ip), cells(ip, s.port, s.protocol, s.name, s.banner)) for s, ip in services
            ]),
            **{tab: (("HOST", "PORT", "SEVERITY", "TYPE", "DATA"), [
                ((n, ip, port), cells(ip, port, n.severity, n.ntype, n.data.splitlines()[0] if n.data else ""))
                for n, ip, port, _ in rows
            ]) for tab, rows in (("findings", findings), ("notes", notes))},
        }
        for tab in TABS:
            self._render(tab)
        self._fill_map(workspace, hosts, findings, tags, services)
        self._status(f"{len(hosts)} hosts, {len(services)} services, {len(findings)} findings, {len(notes)} notes")

    def _fill_map(self, workspace, hosts, findings, tags, services) -> None:
        tree = self.query_one("#map_tree", Tree)
        try:
            trusts = domain_trusts(n for n, *_ in notes_list(ntype="bloodhound.domain"))
        except MissingWorkspaceError:
            trusts = {}
        self._map = MapBuilder(hosts, findings, tags, services, trusts)
        self._map.fill(tree, workspace, expanded_keys(tree))

    @on(Tree.NodeExpanded, "#map_tree")
    def _map_expand(self, event: Tree.NodeExpanded) -> None:
        self._map.expand(event.node)

    def _map_host(self):
        """The host under the map's cursor, or the host a detail line belongs to."""
        node = self.query_one("#map_tree", Tree).cursor_node
        while node is not None:
            if isinstance(node.data, dict) and "host" in node.data:
                return node.data["host"]
            node = node.parent
        return None

    def _render(self, tab: str) -> None:
        """Show the loaded rows of tab, filtered by the search when it is the active tab."""
        columns, rows = self._data[tab]
        if self._query and tab == self._search_tab:
            rows = [row for row in rows if _matches(self._query, columns, row[1])]
        table = self.query_one(f"#{tab}_table", DataTable)
        cursor = table.cursor_row
        table.clear(columns=True)
        table.add_columns(*columns)
        for _, values in rows:
            table.add_row(*(Text(value) for value in values))
        self._rows[tab] = [record for record, _ in rows]
        if rows:
            table.move_cursor(row=min(cursor, len(rows) - 1))

    # -- helpers ------------------------------------------------------------

    @property
    def _tab(self) -> str:
        return self.query_one(TabbedContent).active or "hosts"

    def _table(self):
        """The active tab's table, or the map's tree (it moves and scrolls like one)."""
        return self.query_one("#map_tree", Tree) if self._tab == "map" else self.query_one(f"#{self._tab}_table", DataTable)

    def _selected(self):
        if self._tab == "map":
            return self._map_host()
        rows = self._rows[self._tab]
        row = self._table().cursor_row
        return rows[row] if 0 <= row < len(rows) else None

    def _status(self, message: str) -> None:
        self.query_one("#status", Static).update(Text(message))

    # -- actions ------------------------------------------------------------

    def action_tab(self, tab: str) -> None:
        self.query_one(TabbedContent).active = tab

    def action_cycle(self, step: int) -> None:
        tabs = (*TABS, "map")
        self.action_tab(tabs[(tabs.index(self._tab) + step) % len(tabs)])

    @on(TabbedContent.TabActivated)
    def _tab_changed(self) -> None:
        if self._query:  # a search belongs to the tab it was typed in
            self.action_close_search()
        self._table().focus()

    def action_move(self, step: int) -> None:
        table = self._table()
        if isinstance(table, Tree):
            table.cursor_line += step
        else:
            table.move_cursor(row=table.cursor_row + step)

    def action_edge(self, bottom: bool) -> None:
        table = self._table()
        if isinstance(table, Tree):
            table.cursor_line = table.last_line if bottom else 0
        else:
            table.move_cursor(row=table.row_count - 1 if bottom else 0)

    def action_search(self) -> None:
        if self._tab == "map":
            self._status("The map has no search: / works on the other tabs.")
            return
        self._search_tab = self._tab
        search = self.query_one("#search", Input)
        search.display = True
        search.focus()

    @on(Input.Changed, "#search")
    def _search_changed(self, event: Input.Changed) -> None:
        self._query = event.value.strip()
        self._render(self._search_tab)

    @on(Input.Submitted, "#search")
    def _search_done(self) -> None:
        self._table().focus()

    def action_close_search(self) -> None:
        search = self.query_one("#search", Input)
        search.value = ""
        search.display = False
        self._query = ""
        self._render(self._search_tab)
        self._table().focus()

    @on(DataTable.RowSelected)
    def _row_selected(self) -> None:
        self.action_details()

    def action_details(self) -> None:
        record = self._selected()
        if record is None:
            return
        if self._tab == "hosts":
            ip = record.ip
            lines = [f"{k}: {v}" for k, v in (
                ("hostname", record.hostname), ("tags", ", ".join(host_tags().get(record.id, []))),
                ("os", record.operating_system), ("mac", record.mac),
                ("state", record.state), ("note", record.note)) if v]
            notes = notes_list(ip=ip)
            if access := host_access(ip, record.hostname, [n for n, *_ in notes]):
                lines += ["", "Access with nhi credentials:"] + [f"  {line}" for line in access]
            lines += ["", "Services:"] + [
                f"  {s.port}/{s.protocol}  {s.name or '-'}  {s.banner or ''}" for s, sip in services_list() if sip == ip
            ]
            for note, _, port, _ in notes:
                if note.ntype != "bloodhound.nhi":  # shown above
                    lines += ["", f"[{note.ntype}]" + (f" port {port}" if port else ""), note.data]
            self.push_screen(DetailScreen(ip, "\n".join(lines)))
        elif self._tab == "services":
            service, ip = record
            notes = [n for n, _, port, _ in notes_list(ip=ip) if n.service_id == service.id]
            body = "\n\n".join([f"{service.name or '-'}  {service.banner or ''}"] + [f"[{n.ntype}]\n{n.data}" for n in notes])
            self.push_screen(DetailScreen(f"{ip}:{service.port}/{service.protocol}", body))
        else:
            note, ip, port = record
            self.push_screen(DetailScreen(f"{note.ntype} on {ip}" + (f":{port}" if port else ""), note.data))

    def action_copy(self) -> None:
        record = self._selected()
        if record is None:
            return
        value = {"hosts": lambda r: r.ip, "map": lambda r: r.ip, "services": lambda r: f"{r[1]}:{r[0].port}",
                 "findings": lambda r: r[1], "notes": lambda r: r[1]}[self._tab](record)
        self.copy_to_clipboard(value)  # OSC 52: works over SSH and inside containers
        self._status(f"Copied {value}")

    def action_owned(self) -> None:
        """Toggle the owned mark of the selected host."""
        record = self._selected()
        if self._tab not in ("hosts", "map") or record is None:
            return
        try:
            host = hosts_set_owned(record.id, not record.owned)
        except ValueError as exc:  # a teammate removed it
            self.action_refresh()
            self._status(str(exc))
            return
        self.action_refresh()
        self._status(f"{host.ip} {'marked owned' if host.owned else 'no longer owned'}")

    def action_delete(self) -> None:
        record = self._selected()
        if record is None or self._tab == "map":  # a host deletes from the Hosts tab, where its row is plain to see
            return
        if self._tab == "hosts":
            label, delete = f"host {record.ip} with its services and notes", lambda: hosts_remove(record.id)
        elif self._tab == "services":
            service, ip = record
            label = f"service {ip}:{service.port}/{service.protocol} with its notes"
            delete = lambda: services_remove(ip, service.port, service.protocol)  # noqa: E731
        else:
            label, delete = f"note #{record[0].id} ({record[0].ntype})", lambda: notes_remove(record[0].id)

        def confirmed(yes: bool | None) -> None:
            if yes:
                try:
                    delete()
                except ValueError as exc:  # a teammate on the shared database removed it first
                    self.action_refresh()
                    self._status(str(exc))
                    return
                self.action_refresh()
                self._status(f"Deleted {label}")

        self.push_screen(ConfirmScreen(f"Delete {label}?"), confirmed)

    def action_workspace(self) -> None:
        def chosen(name: str | None) -> None:
            if name:
                workspace_use(name)
                self.action_refresh()

        self.push_screen(WorkspaceScreen(), chosen)

    def action_help(self) -> None:
        self.push_screen(DetailScreen("Shortcuts", HELP))
