from __future__ import annotations

import pytest

SAMPLE_NMAP = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac"/>
    <hostnames><hostname name="dc01.corp.local"/></hostnames>
    <ports>
      <port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds" product="Samba" version="4.1"/></port>
      <port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port>
    </ports>
    <os><osmatch name="Linux 5.x"/></os>
  </host>
  <host>
    <status state="down"/>
    <address addr="10.0.0.9" addrtype="ipv4"/>
  </host>
</nmaprun>
"""


@pytest.fixture
def db_home(tmp_path, monkeypatch):
    monkeypatch.setenv("NIHIL_DB_HOME", str(tmp_path))
    monkeypatch.setenv("NIHIL_HISTORY_HOME", str(tmp_path / "nhi"))  # never read the real nhi database
    import nihil_db.config as config
    config._ensured_home = None  # reset the per-process home cache
    yield tmp_path
    config._ensured_home = None


def test_import_nmap_populates_hosts_and_open_services(db_home):
    from nihil_db.import_nmap import import_nmap_xml
    from nihil_db.services import counts, hosts_list, services_list, workspace_init

    workspace_init("engagement-a")
    xml = db_home / "scan.xml"
    xml.write_text(SAMPLE_NMAP)

    result = import_nmap_xml(str(xml))
    # The down host and the closed port are skipped.
    assert result == {"hosts": 1, "services": 1, "notes": 0, "truncated": 0}

    hosts = hosts_list()
    assert [h.ip for h in hosts] == ["10.0.0.5"]
    assert hosts[0].hostname == "dc01.corp.local"
    assert hosts[0].mac == "AA:BB:CC:DD:EE:FF"
    assert hosts[0].operating_system == "Linux 5.x"

    services = services_list()
    assert len(services) == 1
    svc, ip = services[0]
    assert ip == "10.0.0.5"
    assert svc.port == 445
    assert svc.name == "microsoft-ds"
    assert "Samba" in (svc.banner or "")

    assert counts() == {"hosts": 1, "services": 1, "notes": 0}


def test_import_is_idempotent(db_home):
    from nihil_db.import_nmap import import_nmap_xml
    from nihil_db.services import counts, workspace_init

    workspace_init("ws")
    xml = db_home / "s.xml"
    xml.write_text(SAMPLE_NMAP)
    import_nmap_xml(str(xml))
    import_nmap_xml(str(xml))
    assert counts() == {"hosts": 1, "services": 1, "notes": 0}


def test_workspaces_isolate_data(db_home):
    from nihil_db.services import hosts_add, hosts_list, workspace_init, workspace_use

    workspace_init("alpha")
    hosts_add("1.2.3.4", hostname="a")

    workspace_init("beta")
    assert hosts_list() == []  # beta starts empty
    hosts_add("5.6.7.8")
    assert [h.ip for h in hosts_list()] == ["5.6.7.8"]

    workspace_use("alpha")
    assert [h.ip for h in hosts_list()] == ["1.2.3.4"]


def test_deleting_active_workspace_falls_back_to_default(db_home):
    from nihil_db.services import current_workspace_name, require_workspace, workspace_delete, workspace_init

    workspace_init("a")
    workspace_init("b")
    workspace_delete("b")
    assert require_workspace().name == "default"
    workspace_delete("default")  # deleting 'default' itself recreates an empty one
    assert current_workspace_name() == "default"


def test_env_workspace_overrides_shared_config(db_home, monkeypatch):
    from nihil_db.services import hosts_add, hosts_list, workspace_init

    workspace_init("mine")
    hosts_add("10.0.0.1")
    workspace_init("teammate")  # a teammate switches the shared config
    monkeypatch.setenv("NIHIL_DB_WORKSPACE", "mine")
    assert [h.ip for h in hosts_list()] == ["10.0.0.1"]


def test_parse_ports():
    from nihil_db.validators import parse_ports

    assert parse_ports("22, 445,8000-8100") == [(22, 22), (445, 445), (8000, 8100)]
    for bad in ("", "0", "80-22", "http", "1-70000"):
        with pytest.raises(ValueError):
            parse_ports(bad)


def test_list_filters_and_numeric_ip_order(db_home):
    from nihil_db.services import hosts_add, hosts_list, services_add, services_list, workspace_init

    workspace_init("ws")
    a = hosts_add("10.0.0.10", hostname="web")
    b = hosts_add("10.0.0.9", operating_system="Windows Server")
    services_add(a.id, 8080, name="http", banner="Jetty 9")
    services_add(b.id, 445, name="microsoft-ds")
    services_add(b.id, 161, protocol="udp", name="snmp")

    assert [h.ip for h in hosts_list()] == ["10.0.0.9", "10.0.0.10"]
    assert [h.ip for h in hosts_list(search="windows")] == ["10.0.0.9"]
    assert [(ip, s.port) for s, ip in services_list(ports="400-9000")] == [("10.0.0.9", 445), ("10.0.0.10", 8080)]
    assert [s.port for s, _ in services_list(protocol="udp")] == [161]
    assert [s.port for s, _ in services_list(search="jetty")] == [8080]


def test_cli_service_add_rejects_bad_port_without_creating_host(db_home):
    from typer.testing import CliRunner

    from nihil_db.cli import app
    from nihil_db.services import hosts_list

    runner = CliRunner()
    assert runner.invoke(app, ["service", "add", "10.9.9.9", "70000"]).exit_code == 1
    assert hosts_list() == []
    assert runner.invoke(app, ["service", "add", "10.9.9.9", "443", "-n", "https"]).exit_code == 0
    out = runner.invoke(app, ["services", "-f", "targets"]).output
    assert out.strip() == "10.9.9.9:443"
    assert runner.invoke(app, ["service", "rm", "10.9.9.9", "443"]).exit_code == 0
    assert runner.invoke(app, ["services", "-f", "targets"]).output.strip() == ""


SCRIPTED_NMAP = """<?xml version="1.0"?>
<nmaprun>
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="80"><state state="open"/><service name="http"/><script id="http-title" output="Login"/></port>
<port protocol="ip" portid="1"><state state="open"/></port>
</ports>
<hostscript><script id="smb2-security-mode" output="signing enabled but not required"/></hostscript>
</host>
<host><status state="up"/><address addr="10.0.0.7" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="21"><state state="op"""


def test_import_keeps_scripts_skips_ip_protocol_and_survives_truncation(db_home):
    from nihil_db.import_nmap import import_nmap_xml
    from nihil_db.services import hosts_list, notes_list, workspace_init

    workspace_init("ws")
    xml = db_home / "partial.xml"
    xml.write_text(SCRIPTED_NMAP)
    assert import_nmap_xml(str(xml)) == {"hosts": 1, "services": 1, "notes": 2, "truncated": 1}
    import_nmap_xml(str(xml))  # script notes are replaced, not duplicated
    assert [h.ip for h in hosts_list()] == ["10.0.0.5"]
    notes = {(port, note.ntype): note.data for note, _, port, _ in notes_list()}
    assert notes == {
        (None, "nmap.smb2-security-mode"): "signing enabled but not required",
        (80, "nmap.http-title"): "Login",
    }
    assert [n.ntype for n, *_ in notes_list(ntype="smb")] == ["nmap.smb2-security-mode"]


def test_import_rejects_non_xml(db_home):
    from nihil_db.import_nmap import import_nmap_xml

    bad = db_home / "scan.gnmap"
    bad.write_text("Host: 10.0.0.1 ()\tStatus: Up")
    with pytest.raises(ValueError):
        import_nmap_xml(str(bad))


def test_notes_follow_their_host_and_workspace(db_home):
    from nihil_db.services import (
        hosts_add, hosts_remove, notes_add, notes_list, services_add, workspace_delete, workspace_init,
    )

    workspace_init("ws")
    host = hosts_add("10.0.0.1")
    services_add(host.id, 80)
    notes_add("10.0.0.1", "creds reuse", port=80)
    with pytest.raises(ValueError):
        notes_add("10.0.0.1", "x", port=81)  # no such service
    hosts_remove(host.id)
    assert notes_list() == []

    hosts_add("10.0.0.2")
    notes_add("10.0.0.2", "keep?")
    workspace_delete("ws")
    workspace_init("ws")
    assert notes_list() == []


def test_legacy_database_gets_new_tables(db_home):
    import sqlite3

    import nihil_db.db as db
    from nihil_db.config import load_config
    from nihil_db.services import notes_list, workspace_init

    workspace_init("ws")
    path = load_config().db_path
    with sqlite3.connect(path) as conn:  # back to a pre-Alembic, pre-notes database
        conn.execute("DROP TABLE notes")
        conn.execute("DROP TABLE alembic_version")
    db._migrated.discard(path)
    assert notes_list() == []


def test_xml_output_path():
    from nihil_db.run_nmap import xml_output_path

    assert xml_output_path(["-sV", "10.0.0.1"]) is None
    assert xml_output_path(["-oX", "a.xml", "10.0.0.1"]) == "a.xml"
    assert xml_output_path(["-oXb.xml"]) == "b.xml"
    assert xml_output_path(["-oA", "scan"]) == "scan.xml"


def test_cli_nmap_runs_and_imports(db_home, monkeypatch):
    from typer.testing import CliRunner

    from nihil_db.cli import app
    from nihil_db.services import hosts_list

    bin_dir = db_home / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "nmap"
    # Writes the sample report wherever -oX points, like nmap would.
    fake.write_text(
        "#!/bin/sh\n"
        'while [ $# -gt 0 ]; do [ "$1" = "-oX" ] && out="$2"; shift; done\n'
        f"cat > \"$out\" <<'XML'\n{SAMPLE_NMAP}XML\n"
    )
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:/usr/bin:/bin")

    result = CliRunner().invoke(app, ["nmap", "-sV", "10.0.0.0/24"])
    assert result.exit_code == 0, result.output
    assert [h.ip for h in hosts_list()] == ["10.0.0.5"]


def test_masscan_report_counts_distinct_hosts(db_home):
    from nihil_db.import_nmap import import_nmap_xml
    from nihil_db.services import workspace_init

    workspace_init("ws")
    xml = db_home / "masscan.xml"
    xml.write_text(
        '<?xml version="1.0"?><nmaprun scanner="masscan">'
        '<host><address addr="10.2.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="80">'
        '<state state="open"/></port></ports></host>'
        '<host><address addr="10.2.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="22">'
        '<state state="open"/></port></ports></host></nmaprun>'
    )
    assert import_nmap_xml(str(xml)) == {"hosts": 1, "services": 2, "notes": 0, "truncated": 0}


def test_export_import_round_trip_merges_without_duplicates(db_home):
    from nihil_db.exchange import export_workspace, import_workspace
    from nihil_db.services import (
        counts, hosts_add, hosts_list, notes_add, services_add, workspace_init,
    )

    workspace_init("me")
    host = hosts_add("10.0.0.5", hostname="dc01", note="primary DC")
    services_add(host.id, 445, name="microsoft-ds")
    notes_add("10.0.0.5", "signing not required", port=445, ntype="nmap.smb2-security-mode")
    notes_add("10.0.0.5", "pwned with admin:admin")
    exported = export_workspace()

    workspace_init("teammate")
    hosts_add("10.0.0.9")
    assert import_workspace(exported) == {"hosts": 1, "services": 1, "notes": 2}
    assert import_workspace(exported)["notes"] == 0  # re-merging adds nothing
    assert counts() == {"hosts": 2, "services": 1, "notes": 2}
    assert [h.hostname for h in hosts_list()] == ["dc01", None]

    bad = {"format": "nihil-db", "version": 1, "hosts": [{"ip": "1.1.1.1", "services": [{"port": "x"}]}]}
    with pytest.raises(ValueError):
        import_workspace(bad)
    assert len(hosts_list()) == 2  # the failed merge wrote nothing
    with pytest.raises(ValueError):
        import_workspace({"format": "other"})


def test_import_nxc_workspace(db_home):
    import sqlite3

    from nihil_db.import_nxc import import_nxc
    from nihil_db.services import hosts_list, notes_list, services_list, workspace_init

    nxc = db_home / "nxc"
    nxc.mkdir()
    with sqlite3.connect(nxc / "smb.db") as conn:
        conn.execute("CREATE TABLE hosts (id INTEGER PRIMARY KEY, ip VARCHAR, hostname VARCHAR, domain VARCHAR,"
                     " os VARCHAR, dc BOOLEAN, smbv1 BOOLEAN, signing BOOLEAN)")
        conn.executemany("INSERT INTO hosts (ip, hostname, domain, os, dc, smbv1, signing) VALUES (?,?,?,?,?,?,?)", [
            ("10.0.0.5", "DC01", "corp.local", "Windows Server 2022", 1, 0, 1),
            ("10.0.0.6", "WS01", "WS01", "Windows 10", 0, 0, 0),
            ("dc.corp.local", "DC01", "corp.local", None, None, None, None),  # target given by name
        ])
    with sqlite3.connect(nxc / "ssh.db") as conn:
        conn.execute("CREATE TABLE hosts (id INTEGER PRIMARY KEY, host VARCHAR, port INTEGER, banner VARCHAR)")
        conn.execute("INSERT INTO hosts (host, port, banner) VALUES ('10.0.0.6', 2222, 'SSH-2.0-OpenSSH_9.6')")

    workspace_init("ws")
    assert import_nxc(str(nxc)) == {"hosts": 2, "services": 3, "skipped": 1}
    assert import_nxc(str(nxc))["services"] == 3  # idempotent
    assert {h.ip: h.hostname for h in hosts_list()} == {"10.0.0.5": "DC01.corp.local, corp.local", "10.0.0.6": "WS01"}
    assert [(ip, s.port, s.name) for s, ip in services_list()] == [
        ("10.0.0.5", 445, "microsoft-ds"), ("10.0.0.6", 445, "microsoft-ds"), ("10.0.0.6", 2222, "ssh"),
    ]
    assert [ip for _, ip, *_ in notes_list(search="signing=False")] == ["10.0.0.6"]


def test_hostname_and_os_fall_back_to_script_and_service_data(db_home):
    from nihil_db.import_nmap import import_nmap_xml
    from nihil_db.services import hosts_list, workspace_init

    workspace_init("ws")
    xml = db_home / "ad.xml"
    xml.write_text("""<nmaprun>
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><hostnames/>
<ports><port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server" ostype="Windows"/>
<script id="rdp-ntlm-info" output="..."><elem key="DNS_Computer_Name">DC01.corp.local</elem></script></port></ports>
</host>
<host><status state="up"/><address addr="10.0.0.6" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port></ports>
<hostscript><script id="smb-os-discovery" output="...">
<elem key="os">Windows Server 2016 Standard 14393</elem><elem key="fqdn">FS01.corp.local</elem></script></hostscript>
</host></nmaprun>""")
    import_nmap_xml(str(xml))
    assert [(h.hostname, h.operating_system) for h in hosts_list()] == [
        ("DC01.corp.local", "Windows"),
        ("FS01.corp.local", "Windows Server 2016 Standard 14393"),
    ]


def test_remove_host_by_ip_or_id_and_workspace_counts(db_home):
    from nihil_db.services import hosts_add, hosts_list, hosts_remove, services_add, workspace_counts, workspace_init

    workspace_init("empty")
    workspace_init("ws")
    a = hosts_add("10.0.0.1")
    services_add(a.id, 22)
    b = hosts_add("10.0.0.2")
    assert workspace_counts()["ws"] == (2, 1)
    assert workspace_counts()["empty"] == (0, 0)
    hosts_remove("10.0.0.1")
    hosts_remove(str(b.id))
    assert hosts_list() == []
    with pytest.raises(ValueError):
        hosts_remove("10.0.0.1")


def test_scope_filters_hosts_and_travels_with_exports(db_home):
    from nihil_db.exchange import export_workspace, import_workspace
    from nihil_db.services import (
        hosts_add, hosts_list, scope_add, scope_checker, scope_list, scope_remove, services_add,
        services_list, workspace_init,
    )

    workspace_init("ws")
    assert scope_checker() is None
    for ip in ("10.0.0.1", "10.0.0.5", "192.168.1.1"):
        services_add(hosts_add(ip).id, 80)
    assert [h.ip for h in hosts_list(scope=True)] == ["10.0.0.1", "10.0.0.5", "192.168.1.1"]  # no scope: all in

    scope_add("10.0.0.7/24")
    assert scope_add("10.0.0.5", exclude=True).network == "10.0.0.5/32"
    assert [(e.network, e.exclude) for e in scope_list()] == [("10.0.0.0/24", False), ("10.0.0.5/32", True)]
    assert [h.ip for h in hosts_list(scope=True)] == ["10.0.0.1"]
    assert [h.ip for h in hosts_list(scope=False)] == ["10.0.0.5", "192.168.1.1"]
    assert [ip for _, ip in services_list(scope=True)] == ["10.0.0.1"]

    exported = export_workspace()
    workspace_init("teammate")
    import_workspace(exported)
    assert [h.ip for h in hosts_list(scope=True)] == ["10.0.0.1"]

    scope_remove("10.0.0.0/24")  # only the exclusion is left: everything else is in scope
    assert [h.ip for h in hosts_list(scope=True)] == ["10.0.0.1", "192.168.1.1"]
    with pytest.raises(ValueError):
        scope_add("10.0.0.0/33")


def test_apply_scope_to_nmap_args():
    from nihil_db.run_nmap import apply_scope

    args, warnings = apply_scope(["-sV", "10.0.0.0/24"], ["10.0.0.0/16"], ["10.0.0.5/32"])
    assert args == ["-sV", "10.0.0.0/24", "--exclude", "10.0.0.5/32"] and warnings == []
    args, warnings = apply_scope(["10.1.0.0/15", "dc01.invalid", "--exclude", "x"], ["10.0.0.0/16"], ["10.0.0.5/32"])
    assert args == ["10.1.0.0/15", "dc01.invalid", "--exclude", "x"]
    assert len(warnings) == 3  # own --exclude kept, the /15 overflows the scope, the name does not resolve
    assert apply_scope(["10.9.9.9"], [], []) == (["10.9.9.9"], [])


SAMPLE_NESSUS = """<?xml version="1.0" ?>
<NessusClientData_v2><Report name="internal">
<ReportHost name="10.0.0.5"><HostProperties>
<tag name="host-ip">10.0.0.5</tag><tag name="host-fqdn">dc01.corp.local</tag>
<tag name="operating-system">Microsoft Windows Server 2019
Microsoft Windows Server 2016</tag>
</HostProperties>
<ReportItem port="445" svc_name="cifs" protocol="tcp" severity="2" pluginID="57608" pluginName="SMB Signing not required">
<plugin_output>Signing is not required.</plugin_output></ReportItem>
<ReportItem port="3389" svc_name="msrdp?" protocol="tcp" severity="0" pluginID="10940" pluginName="RDP Detection"/>
<ReportItem port="0" svc_name="general" protocol="tcp" severity="4" pluginID="108797" pluginName="Unsupported Windows OS">
<cve>CVE-2020-0001</cve></ReportItem>
</ReportHost>
<ReportHost name="unresolved.example"><HostProperties/></ReportHost>
</Report></NessusClientData_v2>"""


def test_import_nessus(db_home):
    from nihil_db.import_nessus import import_nessus
    from nihil_db.services import hosts_list, notes_list, services_list, workspace_init

    workspace_init("ws")
    report = db_home / "scan.nessus"
    report.write_text(SAMPLE_NESSUS)
    assert import_nessus(str(report)) == {"hosts": 1, "services": 2, "findings": 2}
    import_nessus(str(report))  # idempotent
    (host,) = hosts_list()
    assert (host.hostname, host.operating_system) == ("dc01.corp.local", "Microsoft Windows Server 2019")
    assert [(s.port, s.name) for s, _ in services_list()] == [(445, "cifs"), (3389, "msrdp")]
    notes = {(port, note.ntype): note.data for note, _, port, _ in notes_list()}
    assert notes == {
        (None, "nessus.108797"): "[Critical] Unsupported Windows OS\nCVE: CVE-2020-0001",
        (445, "nessus.57608"): "[Medium] SMB Signing not required\nSigning is not required.",
    }

    bad = db_home / "bad.nessus"
    bad.write_text("<NessusClientData_v2><Report>")
    with pytest.raises(ValueError):
        import_nessus(str(bad))


def test_tui_search_is_fuzzy_on_short_fields_only():
    from nihil_db.tui import _matches

    columns, row = ("IP", "HOSTNAME", "PORTS", "NOTE"), ("10.0.0.5", "dc01.NORTH.local", "443,5985", "aad3b435 seen")
    assert _matches("dc nrth", columns, row)  # every word is a subsequence of one field
    assert not _matches("dc south", columns, row)
    assert _matches("598 b435", columns, row)  # substrings of the port list and of the note
    assert not _matches("445", columns, row)  # no subsequence across the port list
    assert not _matches("ad35", columns, row)  # nor across free text


def test_tui_browse_search_detail_delete(db_home):
    import asyncio

    from nihil_db.services import hosts_add, hosts_list, hosts_remove, notes_add, services_add, workspace_init
    from nihil_db.tui import DetailScreen, NihilDbTUI

    workspace_init("other")
    workspace_init("ws")
    dc = hosts_add("10.0.0.5", hostname="dc01")
    services_add(dc.id, 445, name="microsoft-ds")
    notes_add("10.0.0.5", "line one\nline two [red]not markup[/red]", port=445)  # a finding: the tab lists only those
    hosts_add("10.0.0.9", hostname="ws01")

    async def scenario() -> None:
        app = NihilDbTUI()
        async with app.run_test() as pilot:
            hosts = app.query_one("#hosts_table")
            assert hosts.row_count == 2
            await pilot.press("slash", *"ws01", "enter")
            assert hosts.row_count == 1
            await pilot.press("escape")
            assert hosts.row_count == 2
            app._render("hosts")  # inline mode paints before the idle-time column measurement
            assert "10.0.0.5" in "".join(segment.text for segment in hosts.render_line(1))
            await pilot.press("slash", *"ws01", "enter", "2")  # leaving the tab drops its filter
            assert hosts.row_count == 2
            await pilot.press("1")

            await pilot.press("4", "enter")  # notes tab, open the note
            assert isinstance(app.screen, DetailScreen)
            await pilot.press("escape")
            await pilot.press("3", "enter")  # findings tab: the same note, a finding
            assert isinstance(app.screen, DetailScreen)
            await pilot.press("escape")

            await pilot.press("1", "G", "y")
            assert app.clipboard == "10.0.0.9"
            await pilot.press("d", "y")
            assert [h.ip for h in hosts_list()] == ["10.0.0.5"]
            await pilot.press("d", "n")  # declined: nothing deleted
            assert len(hosts_list()) == 1
            hosts_remove("10.0.0.5")  # a teammate deletes the row we are on
            await pilot.press("d", "y")
            assert app.is_running and hosts.row_count == 0

            await pilot.press("ctrl+e", "down", "enter")  # pick the other workspace
            assert app.sub_title == "other"
            assert hosts.row_count == 0

    asyncio.run(scenario())


def test_migration_files_are_named_after_their_revision():
    import importlib.util
    from importlib import resources

    from nihil_db.db import head_revision

    versions = resources.files("nihil_db").joinpath("alembic", "versions")
    files = sorted(e for e in versions.iterdir() if e.name[:4].isdigit() and e.name.endswith(".py"))
    previous = None
    for entry in files:
        spec = importlib.util.spec_from_file_location(entry.name[:-3], str(entry))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        assert module.revision == entry.name[:-3]  # init_db's fast path relies on it
        assert module.down_revision == previous  # a straight chain, newest file last
        previous = module.revision
    assert head_revision() == previous


def test_rescan_marks_closed_ports_and_down_hosts(db_home):
    from nihil_db.import_nmap import import_nmap_xml
    from nihil_db.services import hosts_list, services_list, workspace_init

    workspace_init("ws")
    first, second = db_home / "1.xml", db_home / "2.xml"
    first.write_text(SAMPLE_NMAP)
    second.write_text("""<nmaprun>
<host><status state="down"/><address addr="10.0.0.5" addrtype="ipv4"/></host>
<host><status state="down"/><address addr="10.0.0.77" addrtype="ipv4"/></host>
</nmaprun>""")
    import_nmap_xml(str(first))
    import_nmap_xml(str(second))
    assert [(h.ip, h.state) for h in hosts_list()] == [("10.0.0.5", "down")]  # 10.0.0.77 never seen up

    third = db_home / "3.xml"
    third.write_text(SAMPLE_NMAP.replace('portid="445"><state state="open"', 'portid="445"><state state="filtered"'))
    import_nmap_xml(str(third))
    assert hosts_list()[0].state == "up"
    assert services_list() == []
    assert [(s.port, s.state) for s, _ in services_list(include_closed=True)] == [(445, "filtered")]

    import_nmap_xml(str(first))  # open again
    assert [s.state for s, _ in services_list()] == ["open"]


def test_import_nmap_from_stdin(db_home):
    from typer.testing import CliRunner

    from nihil_db.cli import app
    from nihil_db.services import hosts_list

    result = CliRunner().invoke(app, ["import", "nmap", "-"], input=SAMPLE_NMAP)
    assert result.exit_code == 0, result.output
    assert [h.ip for h in hosts_list()] == ["10.0.0.5"]


def test_cli_host_show_and_search(db_home):
    from typer.testing import CliRunner

    from nihil_db.cli import app
    from nihil_db.services import hosts_add, notes_add, services_add, workspace_init

    workspace_init("ws")
    host = hosts_add("10.0.0.5", hostname="ci01")
    services_add(host.id, 8080, name="http", banner="Jetty")
    notes_add("10.0.0.5", "title: Dashboard\nJenkins 2.401 [red]x[/red]", port=8080, ntype="nmap.http-title")
    runner = CliRunner()

    shown = runner.invoke(app, ["host", "show", "10.0.0.5"])
    assert shown.exit_code == 0
    assert "ci01" in shown.output and "8080/tcp" in shown.output and "[red]x[/red]" in shown.output
    assert runner.invoke(app, ["host", "show", "10.0.0.6"]).exit_code == 1

    found = runner.invoke(app, ["search", "jenkins"])
    assert found.exit_code == 0 and "Jenkins 2.401" in found.output and "title: Dashboard" not in found.output
    assert runner.invoke(app, ["search", "nope"]).exit_code == 1


def test_markdown_report(db_home):
    from nihil_db.report import markdown_report
    from nihil_db.services import hosts_add, notes_add, scope_add, services_add, workspace_init

    workspace_init("acme")
    web = hosts_add("10.0.0.5", hostname="web01")
    services_add(web.id, 80, name="http", banner="nginx | proxy")
    notes_add("10.0.0.5", "has ``` inside", port=80)
    hosts_add("192.168.1.1")
    scope_add("10.0.0.0/24")

    report = markdown_report(scope=True)
    assert report.startswith("# acme\n")
    assert "## 10.0.0.5 (web01)" in report and "192.168.1.1" not in report
    assert "| 80/tcp | http | nginx \\| proxy |" in report
    assert "````\nhas ``` inside\n````" in report
    assert "192.168.1.1" in markdown_report(scope=None)


def test_import_projectdiscovery_jsonl(db_home):
    import json

    from nihil_db.import_jsonl import import_jsonl
    from nihil_db.services import hosts_list, notes_list, services_list, workspace_init

    workspace_init("ws")
    naabu = db_home / "naabu.json"
    naabu.write_text(
        json.dumps({"host": "app.corp.local", "ip": "10.0.0.5", "port": 8443, "protocol": "tcp"}) + "\n"
        + json.dumps({"ip": "10.0.0.6", "port": 22}) + "\n\n"
    )
    httpx = db_home / "httpx.json"
    httpx.write_text(json.dumps({
        "url": "https://app.corp.local:8443", "input": "app.corp.local", "host": "10.0.0.5", "port": "8443",
        "scheme": "https", "title": "Grafana", "webserver": "nginx", "tech": ["Grafana", "Nginx"], "status_code": 200,
    }) + "\n")
    nuclei = db_home / "nuclei.jsonl"
    nuclei.write_text(
        json.dumps({
            "template-id": "grafana-default-login", "info": {"name": "Grafana Default Login", "severity": "high"},
            "host": "https://app.corp.local:8443", "matched-at": "https://app.corp.local:8443/login", "ip": "10.0.0.5",
            "extracted-results": ["admin:admin"],
        }) + "\n"
        + json.dumps({"template-id": "smb-v1", "info": {"severity": "low", "name": "SMBv1"},
                      "host": "10.0.0.6:445", "type": "network"}) + "\n"
        + json.dumps({"template-id": "dns-caa", "info": {"severity": "info"}, "host": "corp.local", "type": "dns"}) + "\n"
        + "".join(  # one line per missing header: each must stay its own note
            json.dumps({"template-id": "http-missing-security-headers", "matcher-name": header,
                        "info": {"severity": "info", "name": "HTTP Missing Security Headers"},
                        "host": "https://app.corp.local:8443", "ip": "10.0.0.5"}) + "\n"
            for header in ("content-security-policy", "x-frame-options")
        )
    )

    assert import_jsonl(str(naabu), "naabu") == {"hosts": 2, "services": 2, "notes": 0, "skipped": 0}
    assert import_jsonl(str(httpx), "httpx") == {"hosts": 1, "services": 1, "notes": 1, "skipped": 0}
    assert import_jsonl(str(nuclei), "nuclei") == {"hosts": 2, "services": 2, "notes": 4, "skipped": 1}
    import_jsonl(str(nuclei), "nuclei")  # idempotent

    assert {h.ip: h.hostname for h in hosts_list()} == {"10.0.0.5": "app.corp.local", "10.0.0.6": None}
    assert [(ip, s.port, s.name) for s, ip in services_list()] == [
        ("10.0.0.5", 8443, "https"), ("10.0.0.6", 22, None), ("10.0.0.6", 445, None),
    ]
    notes = {(n.ntype, port): n.data for n, _, port, _ in notes_list()}
    assert notes[("httpx", 8443)] == "200 Grafana nginx\ntech: Grafana, Nginx\nhttps://app.corp.local:8443"
    assert notes[("nuclei.grafana-default-login", 8443)].startswith("[High] Grafana Default Login\n")
    assert "admin:admin" in notes[("nuclei.grafana-default-login", 8443)]
    assert ("nuclei.smb-v1", 445) in notes
    assert ("nuclei.http-missing-security-headers:x-frame-options", 8443) in notes
    assert ("nuclei.http-missing-security-headers:content-security-policy", 8443) in notes

    bad = db_home / "bad.json"
    bad.write_text("not json\n")
    with pytest.raises(ValueError):
        import_jsonl(str(bad), "httpx")


def test_services_as_urls_and_ssl_tunnel(db_home):
    from typer.testing import CliRunner

    from nihil_db.cli import app
    from nihil_db.import_nmap import import_nmap_xml
    from nihil_db.services import services_add, hosts_add, workspace_init

    workspace_init("ws")
    xml = db_home / "web.xml"
    xml.write_text("""<nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
<port protocol="tcp" portid="8443"><state state="open"/><service name="http" tunnel="ssl"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
</ports></host></nmaprun>""")
    import_nmap_xml(str(xml))
    services_add(hosts_add("fe80::1").id, 8080)  # unnamed, on a common web port

    out = CliRunner().invoke(app, ["services", "-f", "urls"]).output.split()
    assert out == ["http://10.0.0.5", "https://10.0.0.5", "https://10.0.0.5:8443", "http://[fe80::1]:8080"]
    assert CliRunner().invoke(app, ["hosts", "-f", "urls"]).exit_code == 1


def test_corrupt_config_falls_back_to_defaults(db_home):
    from nihil_db.config import config_path
    from nihil_db.services import current_workspace_name, ensure_default_workspace

    ensure_default_workspace()
    config_path().write_text("{broken")
    ensure_default_workspace()
    assert current_workspace_name() == "default"
    assert not list(db_home.glob(".config.json.*.tmp"))  # atomic writes leave no temp files


def test_concurrent_imports_do_not_collide(db_home):
    import subprocess
    import sys

    from nihil_db.services import counts, ensure_default_workspace

    ensure_default_workspace()
    hosts = "".join(
        f'<host><address addr="10.3.0.{i}" addrtype="ipv4"/><ports><port protocol="tcp" portid="{p}">'
        f'<state state="open"/></port></ports></host>'
        for i in range(1, 60) for p in (22, 80)
    )
    xml = db_home / "shared.xml"
    xml.write_text(f"<nmaprun>{hosts}</nmaprun>")
    # Separate processes, like teammates on one NIHIL_DB_HOME importing overlapping scans.
    procs = [
        subprocess.Popen([sys.executable, "-m", "nihil_db", "import", "nmap", str(xml)],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for _ in range(4)
    ]
    outputs = [proc.communicate(timeout=120)[0] for proc in procs]
    assert all(proc.returncode == 0 for proc in procs), outputs
    assert counts()["hosts"] == 59


def test_host_names_accumulate_and_export_as_etc_hosts(db_home):
    from typer.testing import CliRunner

    from nihil_db.cli import app
    from nihil_db.import_nmap import import_nmap_xml
    from nihil_db.services import hosts_add, hosts_list, workspace_init

    workspace_init("ws")
    xml = db_home / "names.xml"
    xml.write_text("""<nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/>
<hostnames><hostname name="dc01.corp.local" type="user"/><hostname name="DC01.corp.local" type="PTR"/>
<hostname name="corp.local" type="PTR"/></hostnames></host></nmaprun>""")
    import_nmap_xml(str(xml))
    hosts_add("10.0.0.5", hostname="app.corp.local")
    hosts_add("10.0.0.5", hostname="corp.local")  # already known: no duplicate
    hosts_add("10.0.0.9")
    assert hosts_list()[0].hostname == "dc01.corp.local, app.corp.local, corp.local"  # most qualified first
    hosts_add("10.0.0.5", hostname="dc01.corp.local, corp.local", replace_names=True)  # drop a wrong name
    assert hosts_list()[0].hostname == "dc01.corp.local, corp.local"
    hosts_add("10.0.0.5", hostname="app.corp.local")

    runner = CliRunner()
    out = runner.invoke(app, ["hosts", "-f", "etchosts"]).output
    assert out == "10.0.0.5\tdc01.corp.local app.corp.local corp.local\n"  # FQDNs first
    assert runner.invoke(app, ["services", "-f", "etchosts"]).exit_code == 1


def test_nmap_ldap_banner_names_the_domain(db_home):
    from nihil_db.import_nmap import import_nmap_xml
    from nihil_db.services import hosts_list, workspace_init

    workspace_init("ws")
    xml = db_home / "dc.xml"
    xml.write_text("""<nmaprun><host><address addr="10.10.11.5" addrtype="ipv4"/>
<hostnames><hostname name="dc01.htb.local" type="user"/></hostnames><ports>
<port protocol="tcp" portid="389"><state state="open"/><service name="ldap" product="Microsoft Windows Active Directory LDAP"
 extrainfo="Domain: htb.local0., Site: Default-First-Site-Name"/></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" extrainfo="Domain: not-a-dc.example"/></port>
</ports></host></nmaprun>""")
    import_nmap_xml(str(xml))
    assert hosts_list()[0].hostname == "dc01.htb.local, htb.local"

    # A child-domain DC: the LDAP banner names the forest root, the host's own domain wins.
    child = db_home / "child.xml"
    child.write_text("""<nmaprun><host><address addr="10.1.10.11" addrtype="ipv4"/>
<hostnames><hostname name="winterfell.north.sevenkingdoms.local" type="PTR"/></hostnames><ports>
<port protocol="tcp" portid="389"><state state="open"/><service name="ldap"
 extrainfo="Domain: sevenkingdoms.local0., Site: Default-First-Site-Name"/></port>
</ports></host>
<host><address addr="10.1.10.20" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server"/>
<script id="rdp-ntlm-info" output="..."><elem key="DNS_Domain_Name">essos.local</elem>
<elem key="DNS_Computer_Name">srv02.essos.local</elem></script></port></ports></host></nmaprun>""")
    import_nmap_xml(str(child))
    names = {h.ip: h.hostname for h in hosts_list()}
    assert names["10.1.10.11"] == "winterfell.north.sevenkingdoms.local, north.sevenkingdoms.local"
    assert names["10.1.10.20"] == "srv02.essos.local"  # no LDAP/Kerberos: not a DC, no domain name


def test_import_msf_export(db_home):
    from nihil_db.import_msf import import_msf
    from nihil_db.services import hosts_list, notes_list, services_list, workspace_init

    workspace_init("ws")
    xml = db_home / "msf.xml"
    xml.write_text("""<?xml version="1.0"?><MetasploitV5><hosts><host><id>1</id><address>10.0.0.5</address>
<name>dc01</name><state>alive</state><os-name>Windows</os-name><os-flavor>2019</os-flavor>
<services><service><id>7</id><port>445</port><proto>tcp</proto><state>open</state><name>smb</name><info>SMB 3.1.1</info></service></services>
<vulns><vuln><service-id>7</service-id><name>MS17-010</name><info>EternalBlue</info><refs><ref>CVE-2017-0144</ref></refs></vuln></vulns>
</host></hosts></MetasploitV5>""")
    assert import_msf(str(xml)) == {"hosts": 1, "services": 1, "vulns": 1}
    import_msf(str(xml))  # idempotent
    (host,) = hosts_list()
    assert (host.hostname, host.operating_system) == ("dc01", "Windows 2019")
    assert [(s.port, s.name, s.banner) for s, _ in services_list()] == [(445, "smb", "SMB 3.1.1")]
    ((note, _, port, _),) = notes_list()
    assert (note.ntype, port, note.data) == ("msf.MS17-010", 445, "MS17-010\nEternalBlue\nrefs: CVE-2017-0144")
    other = db_home / "other.xml"
    other.write_text("<nmaprun/>")
    with pytest.raises(ValueError):
        import_msf(str(other))


def test_nxc_dc_inferred_from_ldap_when_dc_column_is_empty(db_home):
    import sqlite3

    from nihil_db.import_nxc import import_nxc
    from nihil_db.services import hosts_list, workspace_init

    nxc = db_home / "nxc"
    nxc.mkdir()
    for proto in ("smb", "ldap"):
        with sqlite3.connect(nxc / f"{proto}.db") as conn:
            conn.execute("CREATE TABLE hosts (id INTEGER PRIMARY KEY, ip VARCHAR, hostname VARCHAR, domain VARCHAR, dc BOOLEAN)")
            conn.execute("INSERT INTO hosts (ip, hostname, domain, dc) VALUES "
                          "('10.1.10.11', 'WINTERFELL', 'north.sevenkingdoms.local', NULL)")
    workspace_init("ws")
    import_nxc(str(nxc))
    assert hosts_list()[0].hostname == "WINTERFELL.north.sevenkingdoms.local, north.sevenkingdoms.local"


def test_import_bloodhound(db_home, monkeypatch):
    import json
    import zipfile

    import nihil_db.import_bloodhound as bh
    from nihil_db.services import hosts_add, hosts_list, notes_list, workspace_init

    domain_sid = "S-1-5-21-1"
    computers = {"meta": {"type": "computers", "version": 5}, "data": [
        # bloodhound-ce-python: no IsDC, only the Domain Controllers primary group.
        {"ObjectIdentifier": f"{domain_sid}-1000", "PrimaryGroupSID": f"{domain_sid}-516",
         "Properties": {"name": "WINTERFELL.NORTH.SEVENKINGDOMS.LOCAL", "domain": "NORTH.SEVENKINGDOMS.LOCAL",
                        "operatingsystem": "Windows Server 2019 Datacenter", "enabled": True,
                        "unconstraineddelegation": True, "haslaps": False},
         "Sessions": {"Results": [{"UserSID": f"{domain_sid}-1101", "ComputerSID": f"{domain_sid}-1000"}]},
         # French Windows: matched by RID (-544, -555), not by name.
         "LocalGroups": [
             {"Name": "ADMINISTRATEURS@WINTERFELL", "ObjectIdentifier": "S-1-5-21-9-544",
              "Results": [{"ObjectIdentifier": f"{domain_sid}-512"}]},
             {"Name": "UTILISATEURS DU BUREAU A DISTANCE@WINTERFELL", "ObjectIdentifier": "S-1-5-21-9-555",
              "Results": [{"ObjectIdentifier": f"{domain_sid}-1101"}]},
         ]},
        {"ObjectIdentifier": f"{domain_sid}-1001",
         # BashHound-CE dev writes the SPNs before the name.
         "Properties": {"name": "HOST/CASTELBLACK|TERMSRV/CASTELBLACK.NORTH.SEVENKINGDOMS.LOCAL|CASTELBLACK.NORTH.SEVENKINGDOMS.LOCAL",
                        "domain": "NORTH.SEVENKINGDOMS.LOCAL", "unconstraineddelegation": True, "haslaps": True,
                        "operatingsystem": "Windows Server 2008 R2 Standard", "lastlogontimestamp": 1700000000},
         "LocalAdmins": {"Results": [{"ObjectIdentifier": f"{domain_sid}-1102"}]},
         "AllowedToDelegate": [{"ObjectIdentifier": f"{domain_sid}-1000"}],
         "AllowedToAct": [{"ObjectIdentifier": f"{domain_sid}-1102", "ObjectType": "User"}]},
        {"ObjectIdentifier": f"{domain_sid}-1002", "Properties": {
            "name": "GHOST.NORTH.SEVENKINGDOMS.LOCAL", "domain": "NORTH.SEVENKINGDOMS.LOCAL",
            "lastlogontimestamp": 0}},
    ]}
    users = {"meta": {"type": "users"}, "data": [
        {"ObjectIdentifier": f"{domain_sid}-1101", "Properties": {
            "name": "EDDARD.STARK@NORTH.SEVENKINGDOMS.LOCAL", "domain": "NORTH.SEVENKINGDOMS.LOCAL", "enabled": True,
            "lastlogon": 1719500000}},
        {"ObjectIdentifier": f"{domain_sid}-1102", "Properties": {
            "name": "JON.SNOW@NORTH.SEVENKINGDOMS.LOCAL", "domain": "NORTH.SEVENKINGDOMS.LOCAL", "enabled": True,
            "hasspn": True}},
        {"ObjectIdentifier": f"{domain_sid}-1103", "Properties": {
            "name": "BRANDON.STARK@NORTH.SEVENKINGDOMS.LOCAL", "domain": "NORTH.SEVENKINGDOMS.LOCAL", "enabled": True,
            "dontreqpreauth": True}},
        {"ObjectIdentifier": f"{domain_sid}-502", "Properties": {
            "name": "KRBTGT@NORTH.SEVENKINGDOMS.LOCAL", "domain": "NORTH.SEVENKINGDOMS.LOCAL", "hasspn": True}},
        {"ObjectIdentifier": f"{domain_sid}-1104", "Properties": {
            "name": "SAMWELL.TARLY@NORTH.SEVENKINGDOMS.LOCAL", "domain": "NORTH.SEVENKINGDOMS.LOCAL", "enabled": True,
            "description": "Samwell Tarly (Password : Heartsbane)", "admincount": True, "pwdneverexpires": True}},
        {"ObjectIdentifier": f"{domain_sid}-1105", "Properties": {  # trust account: PASSWD_NOTREQD is normal
            "name": "SEVENKINGDOMS$@NORTH.SEVENKINGDOMS.LOCAL", "domain": "NORTH.SEVENKINGDOMS.LOCAL", "enabled": True,
            "passwordnotreqd": True}},
    ]}
    domains = {"meta": {"type": "domains"}, "data": [
        {"ObjectIdentifier": domain_sid, "Properties": {
            "name": "NORTH.SEVENKINGDOMS.LOCAL", "functionallevel": "2012 R2", "machineaccountquota": 10},
         "Trusts": [{"TargetDomainName": "SEVENKINGDOMS.LOCAL", "TrustDirection": 3, "TrustType": 0,
                     "IsTransitive": True, "SidFilteringEnabled": False}]}]}
    groups = {"meta": {"type": "groups"}, "data": [
        {"ObjectIdentifier": f"{domain_sid}-512", "Properties": {"name": "DOMAIN ADMINS@NORTH.SEVENKINGDOMS.LOCAL"}}]}
    archive = db_home / "20261221_BloodHound.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        for kind, doc in (("computers", computers), ("users", users), ("groups", groups), ("domains", domains)):
            zf.writestr(f"20261221_{kind}.json", json.dumps(doc))

    # castelblack is not in the workspace: it resolves; ghost does not.
    monkeypatch.setattr(bh, "resolve_name", lambda name: "10.1.10.22" if name.startswith("CASTELBLACK") else None)
    workspace_init("goad")
    hosts_add("10.1.10.11", hostname="winterfell.north.sevenkingdoms.local")
    assert bh.import_bloodhound([str(archive)]) == {"matched": 1, "resolved": 1, "unresolved": 1, "computers": 3}
    bh.import_bloodhound([str(archive)])  # idempotent

    assert [(h.ip, h.operating_system) for h in hosts_list()] == [
        ("10.1.10.11", "Windows Server 2019 Datacenter"), ("10.1.10.22", "Windows Server 2008 R2 Standard")]
    notes = {(ip, n.ntype): n.data for n, ip, *_ in notes_list()}
    dc = notes[("10.1.10.11", "bloodhound")]
    assert "domain controller" in dc and "unconstrained" not in dc
    assert "sessions: EDDARD.STARK@NORTH.SEVENKINGDOMS.LOCAL" in dc
    assert "local admins: DOMAIN ADMINS@NORTH.SEVENKINGDOMS.LOCAL" in dc
    assert "RDP users: EDDARD.STARK@NORTH.SEVENKINGDOMS.LOCAL" in dc
    castel = notes[("10.1.10.22", "bloodhound")]
    assert castel.startswith("CASTELBLACK.NORTH.SEVENKINGDOMS.LOCAL (domain")
    assert "unconstrained delegation" in castel and "LAPS: yes" in castel
    assert "constrained delegation to: WINTERFELL.NORTH.SEVENKINGDOMS.LOCAL" in castel
    assert "local admins: JON.SNOW@NORTH.SEVENKINGDOMS.LOCAL" in castel
    assert "RBCD, may act on its behalf: JON.SNOW@NORTH.SEVENKINGDOMS.LOCAL" in castel
    assert "os: Windows Server 2008 R2 Standard (end of life)" in castel
    assert "stale: last logon 2023-11-14" in castel
    assert "(225 days before collection)" in castel  # measured from eddard's logon, not from today
    assert "end of life" not in dc and "stale" not in dc
    from nihil_db.services import host_tags

    by_ip = {h.ip: host_tags().get(h.id, []) for h in hosts_list()}
    assert by_ip == {"10.1.10.11": [],  # a DC: neither LAPS nor its unconstrained delegation is news
                     "10.1.10.22": ["constrained-delegation", "eol", "rbcd", "stale", "unconstrained"]}
    assert notes[("10.1.10.11", "bloodhound.domain")] == (
        "domain NORTH.SEVENKINGDOMS.LOCAL\n"
        "functional level: 2012 R2\n"
        "machine account quota: 10 (any user can add computers: RBCD, noPac)\n"
        "trusts: SEVENKINGDOMS.LOCAL (ParentChild, Bidirectional, transitive, SID filtering off)\n"
        "kerberoastable: JON.SNOW@NORTH.SEVENKINGDOMS.LOCAL\n"
        "AS-REP roastable: BRANDON.STARK@NORTH.SEVENKINGDOMS.LOCAL\n"
        "admin accounts whose password never expires: SAMWELL.TARLY@NORTH.SEVENKINGDOMS.LOCAL\n"
        "password in description? SAMWELL.TARLY@NORTH.SEVENKINGDOMS.LOCAL: Samwell Tarly (Password : Heartsbane)\n"
        "computer without an address: GHOST.NORTH.SEVENKINGDOMS.LOCAL (never logged on to the domain)"
    )
    with pytest.raises(FileNotFoundError):
        bh.import_bloodhound([str(archive), str(db_home / "nope.json")])
    other = db_home / "other.json"
    other.write_text('{"hosts": []}')
    with pytest.raises(ValueError):
        bh.import_bloodhound([str(other)])


def test_etchosts_apply_maintains_one_block(db_home):
    from typer.testing import CliRunner

    from nihil_db.cli import app
    from nihil_db.services import hosts_add, workspace_init

    workspace_init("ws")
    hosts_add("10.0.0.5", hostname="dc01.corp.local")
    hosts_file = db_home / "hosts"
    hosts_file.write_text("127.0.0.1\tlocalhost\n")
    runner = CliRunner()
    assert runner.invoke(app, ["etchosts", "--apply", "--file", str(hosts_file)]).exit_code == 0
    hosts_add("10.0.0.5", hostname="corp.local")
    hosts_add("10.0.0.6", hostname="web01.corp.local")
    runner.invoke(app, ["etchosts", "--apply", "--file", str(hosts_file)])
    assert hosts_file.read_text() == (
        "127.0.0.1\tlocalhost\n# nihil-db begin\n"
        "10.0.0.5\tdc01.corp.local corp.local\n10.0.0.6\tweb01.corp.local\n# nihil-db end\n"
    )
    from nihil_db.cli import hosts_line_names

    assert hosts_line_names("sevenkingdoms.local, KINGSLANDING, KINGSLANDING.sevenkingdoms.local") == (
        "KINGSLANDING.sevenkingdoms.local sevenkingdoms.local KINGSLANDING"
    )


def test_since_filters_on_first_seen(db_home):
    from datetime import datetime, timedelta, timezone

    from typer.testing import CliRunner

    from nihil_db.cli import app
    from nihil_db.db import get_session
    from nihil_db.models import Host
    from nihil_db.services import hosts_add, hosts_list, notes_add, notes_list, services_add, services_list, workspace_init
    from nihil_db.validators import since_cutoff

    workspace_init("ws")
    old = hosts_add("10.0.0.1")
    services_add(old.id, 22)
    with get_session() as session:  # pretend 10.0.0.1 was found three hours ago
        session.get(Host, old.id).created_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=3)
        session.commit()
    new = hosts_add("10.0.0.2")
    services_add(new.id, 80)
    notes_add("10.0.0.2", "fresh")

    cutoff = since_cutoff("1h")
    assert [h.ip for h in hosts_list(since=cutoff)] == ["10.0.0.2"]
    assert [ip for _, ip in services_list(since=cutoff)] == ["10.0.0.1", "10.0.0.2"]  # port 22 itself is new
    assert len(notes_list(since=cutoff)) == 1
    assert CliRunner().invoke(app, ["hosts", "--since", "1h", "-f", "ips"]).output == "10.0.0.2\n"
    assert CliRunner().invoke(app, ["hosts", "--since", "soon"]).exit_code == 1
    with pytest.raises(ValueError):
        since_cutoff("1w")


def test_roles_from_scans_and_manual(db_home):
    import json

    from typer.testing import CliRunner

    from nihil_db.cli import app
    from nihil_db.exchange import export_workspace
    from nihil_db.import_bloodhound import import_bloodhound
    from nihil_db.import_nmap import import_nmap_xml
    from nihil_db.services import hosts_add, hosts_list, workspace_init

    workspace_init("ws")
    xml = db_home / "roles.xml"
    xml.write_text("""<nmaprun>
<host><address addr="10.0.0.5" addrtype="ipv4"/><hostnames><hostname name="dc01.corp.local"/></hostnames><ports>
<port protocol="tcp" portid="88"><state state="open"/><service name="kerberos-sec"/></port></ports></host>
<host><address addr="10.0.0.7" addrtype="ipv4"/><hostnames><hostname name="ca01.corp.local"/></hostnames><ports>
<port protocol="tcp" portid="1433"><state state="open"/><service name="ms-sql-s"/></port></ports></host>
</nmaprun>""")
    import_nmap_xml(str(xml))
    cas = db_home / "cas.json"
    cas.write_text(json.dumps({"meta": {"type": "enterprisecas"}, "data": [
        {"Properties": {"name": "CORP-CA@CORP.LOCAL", "dnshostname": "CA01.CORP.LOCAL"}}]}))
    computers = db_home / "computers.json"
    computers.write_text(json.dumps({"meta": {"type": "computers"}, "data": [
        {"ObjectIdentifier": "S-1", "Properties": {"name": "CA01.CORP.LOCAL", "domain": "CORP.LOCAL"}}]}))
    import_bloodhound([str(cas), str(computers)], resolve=False)
    hosts_add("10.0.0.7", roles="sccm, mssql")

    assert {h.ip: h.roles for h in hosts_list()} == {"10.0.0.5": "DC", "10.0.0.7": "MSSQL,ADCS,SCCM"}
    assert [h.ip for h in hosts_list(role="adcs")] == ["10.0.0.7"]
    assert CliRunner().invoke(app, ["hosts", "--role", "DC", "-f", "ips"]).output == "10.0.0.5\n"
    assert {h["ip"]: h["roles"] for h in export_workspace()["hosts"]}["10.0.0.5"] == "DC"


def test_concurrent_first_run_migrates_once(tmp_path):
    import os
    import sqlite3
    import subprocess
    import sys

    env = {**os.environ, "NIHIL_DB_HOME": str(tmp_path)}
    procs = [subprocess.Popen([sys.executable, "-m", "nihil_db.cli", "status"], env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) for _ in range(4)]
    errors = [p.communicate()[1].decode() for p in procs]
    assert all(p.returncode == 0 for p in procs), errors
    db = sqlite3.connect(tmp_path / "nihil-db.db")
    assert len(db.execute("select * from alembic_version").fetchall()) == 1


def test_apply_scope_checks_ranges_names_and_target_files(tmp_path, monkeypatch):
    import socket

    from nihil_db import run_nmap

    def fake_getaddrinfo(name, port):
        table = {"dc01.corp.local": "10.0.0.5", "web.evil.com": "8.8.8.8"}
        if name not in table:
            raise socket.gaierror(name)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (table[name], 0))]

    monkeypatch.setattr(run_nmap.socket, "getaddrinfo", fake_getaddrinfo)
    scope = ["10.0.0.0/16"]
    targets = tmp_path / "targets.txt"
    targets.write_text("10.0.0.9\n10.5.0.1\n")
    _, warnings = run_nmap.apply_scope(
        ["-p", "445", "--min-rate", "1000", "-oX", "out.xml", "10.0.1-3.*", "10.1.0.1-50",
         "dc01.corp.local", "web.evil.com", "ghost.invalid", "dc01.corp.local/24", "-iL", str(targets)],
        scope, [],
    )
    assert warnings == [
        "10.1.0.1-50 is not fully inside the scope.",
        "web.evil.com is not fully inside the scope.",
        "ghost.invalid: cannot resolve it, not checked against the scope.",
        "10.5.0.1 is not fully inside the scope.",
    ]


def test_nmap_pn_phantoms_and_filtered_ports_are_not_evidence(db_home):
    from nihil_db.import_nmap import import_nmap_xml
    from nihil_db.services import hosts_list, workspace_init

    workspace_init("ws")
    xml = db_home / "pn.xml"
    xml.write_text("""<nmaprun>
<host><status state="up" reason="user-set"/><address addr="10.0.0.22" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="1433"><state state="filtered"/><service name="ms-sql-s"/></port></ports></host>
<host><status state="up" reason="user-set"/><address addr="10.0.0.11" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="88"><state state="open"/><service name="kerberos-sec"/></port>
<port protocol="tcp" portid="1433"><state state="filtered"/><service name="ms-sql-s"/></port></ports></host>
</nmaprun>""")
    import_nmap_xml(str(xml))
    assert {h.ip: h.roles for h in hosts_list()} == {"10.0.0.11": "DC"}


def test_nxc_rows_drop_utf16_nul_bytes(tmp_path):
    import sqlite3

    from nihil_db.import_nxc import _rows

    db = tmp_path / "smb.db"
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE hosts (ip TEXT, os TEXT)")
        conn.execute("INSERT INTO hosts VALUES ('10.0.0.8', ?)", ("\x00".join("Windows 2003") + "\x00",))
    assert _rows(db) == [{"ip": "10.0.0.8", "os": "Windows 2003"}]


def test_import_certipy(db_home, tmp_path):
    import json

    import pytest

    from nihil_db.import_certipy import import_certipy
    from nihil_db.services import hosts_add, hosts_list, notes_list, workspace_init

    template = {"Template Name": "ESC1", "Enabled": True, "Certificate Authorities": ["essos-CA"],
                "[!] Vulnerabilities": {"ESC1": "Enrollee supplies subject and template allows client authentication."},
                "[+] User Enrollable Principals": ["ESSOS.LOCAL\\Domain Users"]}
    data = {
        "Certificate Authorities": {"0": {
            "CA Name": "essos-CA", "DNS Name": "braavos.essos.local", "User Specified SAN": "Enabled",
            "Web Enrollment": {"http": {"enabled": True}, "https": {"enabled": False}},
            "[!] Vulnerabilities": {"ESC8": "Web Enrollment is enabled over HTTP."}}},
        "Certificate Templates": {
            "0": template,
            "1": {**template, "Template Name": "Disabled", "Enabled": False},  # not offered: skipped
            "2": {**template, "Template Name": "User", "[!] Vulnerabilities": None},  # nothing to report
        },
    }
    path = tmp_path / "x_Certipy.json"
    path.write_text(json.dumps(data))
    workspace_init("goad")
    hosts_add("10.1.10.14", hostname="braavos")  # short name, as nxc reports it
    assert import_certipy(str(path), resolve=False) == {"cas": 1, "templates": 1, "unresolved": 0}
    assert [h.roles for h in hosts_list()] == ["ADCS"]
    notes = {n.ntype: n.data for n, *_ in notes_list()}
    assert notes["certipy.ca:essos-CA"] == (
        "CA essos-CA on braavos.essos.local\nweb enrollment: http\nuser specified SAN: enabled\n"
        "ESC8: Web Enrollment is enabled over HTTP."
    )
    assert notes["certipy.template:ESC1"].endswith("enrollable by: ESSOS.LOCAL\\Domain Users")
    assert set(notes) == {"certipy.ca:essos-CA", "certipy.template:ESC1"}
    assert {n.severity for n, *_ in notes_list()} == {"high"}
    from nihil_db.services import host_tags

    assert list(host_tags().values()) == [["esc1", "esc8"]]

    # A forest without AD CS: certipy writes strings instead of objects.
    path.write_text(json.dumps({"Certificate Authorities": "[!] Could not find any CAs",
                                "Certificate Templates": "[!] Could not find any certificate templates"}))
    assert import_certipy(str(path), resolve=False) == {"cas": 0, "templates": 0, "unresolved": 0}
    path.write_text("{}")
    with pytest.raises(ValueError):
        import_certipy(str(path))


def test_bloodhound_flags_access_for_nhi_credentials(db_home):
    import json
    import sqlite3

    from nihil_db.import_bloodhound import import_bloodhound
    from nihil_db.services import hosts_add, notes_list, workspace_init

    nhi = db_home / "nhi"
    nhi.mkdir()
    (nhi / "config.json").write_text(json.dumps({"db_path": str(nhi / "history.db"), "current_engagement": "goad"}))
    with sqlite3.connect(nhi / "history.db") as conn:
        conn.executescript("""
            CREATE TABLE engagements (id INTEGER PRIMARY KEY, name TEXT);
            CREATE TABLE credentials (id INTEGER PRIMARY KEY, engagement_id INTEGER, username TEXT, domain TEXT,
                                      password TEXT);
            INSERT INTO engagements VALUES (1, 'goad'), (2, 'other');
            INSERT INTO credentials VALUES (1, 1, 'jon.snow', 'NORTH', 'x'),
                                           (2, 1, 'brandon.stark', 'north.sevenkingdoms.local', 'x'),
                                           (3, 2, 'arya.stark', 'NORTH', 'x');  -- another engagement
        """)

    sid = "S-1-5-21-1"
    d = "NORTH.SEVENKINGDOMS.LOCAL"
    user = lambda rid, sam: {"ObjectIdentifier": f"{sid}-{rid}", "PrimaryGroupSID": f"{sid}-513",
                             "Properties": {"name": f"{sam.upper()}@{d}", "samaccountname": sam, "domain": d}}
    data = {
        "users": [user(1102, "jon.snow"), user(1103, "brandon.stark"), user(1104, "arya.stark")],
        "groups": [
            {"ObjectIdentifier": f"{sid}-512", "Properties": {"name": f"DOMAIN ADMINS@{d}"},
             "Members": [{"ObjectIdentifier": f"{sid}-1200", "ObjectType": "Group"}]},
            {"ObjectIdentifier": f"{sid}-1200", "Properties": {"name": f"STARKS@{d}"},
             "Members": [{"ObjectIdentifier": f"{sid}-1103"}, {"ObjectIdentifier": f"{sid}-1104"}]},
        ],
        "computers": [{"ObjectIdentifier": f"{sid}-1001", "Properties": {"name": f"CASTELBLACK.{d}", "domain": d},
                       "LocalGroups": [
                           {"ObjectIdentifier": "S-1-5-21-9-544", "Results": [{"ObjectIdentifier": f"{sid}-512"}]},
                           {"ObjectIdentifier": "S-1-5-21-9-555", "Results": [{"ObjectIdentifier": f"{sid}-1102"}]},
                           {"ObjectIdentifier": "S-1-5-21-9-580", "Results": [{"ObjectIdentifier": f"{d}-S-1-5-11"}]},
                       ],
                       "AllowedToAct": [{"ObjectIdentifier": f"{sid}-1102"}]}],
    }
    for kind, items in data.items():
        (db_home / f"{kind}.json").write_text(json.dumps({"meta": {"type": kind}, "data": items}))
    workspace_init("goad")
    hosts_add("10.1.10.12", hostname="castelblack.north.sevenkingdoms.local")
    import_bloodhound([str(db_home / f"{kind}.json") for kind in data], resolve=False)

    note = {n.ntype: n.data for n, *_ in notes_list()}["bloodhound.nhi"].splitlines()
    assert f"JON.SNOW@{d}: RDP users; WinRM users via {d}-S-1-5-11; RBCD" in note
    assert f"BRANDON.STARK@{d}: local admins via DOMAIN ADMINS@{d}; WinRM users via {d}-S-1-5-11" in note
    assert not any("ARYA" in line for line in note)

    from typer.testing import CliRunner

    from nihil_db.cli import app

    out = CliRunner().invoke(app, ["host", "show", "10.1.10.12"]).output
    assert out.index("Access with nhi credentials") < out.index("[bloodhound]")  # up front
    assert f"JON.SNOW@{d}: RDP users" in out and "[bloodhound.nhi]" not in out  # not repeated below

    (nhi / "config.json").write_text(json.dumps({"db_path": str(nhi / "history.db"), "current_engagement": "none"}))
    import_bloodhound([str(db_home / f"{kind}.json") for kind in data], resolve=False)
    assert "bloodhound.nhi" not in {n.ntype for n, *_ in notes_list()}  # nhi reaches nothing any more


def test_note_severity(db_home, tmp_path):
    import json

    import pytest

    from nihil_db.exchange import export_workspace, import_workspace
    from nihil_db.import_jsonl import import_jsonl
    from nihil_db.report import markdown_report
    from nihil_db.services import notes_add, notes_list, workspace_init

    lines = [
        {"template-id": tid, "ip": "10.0.0.5", "port": "80", "matched-at": "http://10.0.0.5",
         "info": {"name": tid, "severity": sev}}
        for tid, sev in (("cve-x", "critical"), ("weak-tls", "medium"), ("tech", "info"), ("odd", "unknown"))
    ]
    path = tmp_path / "nuclei.jsonl"
    path.write_text("\n".join(json.dumps(line) for line in lines))
    workspace_init("ws")
    import_jsonl(str(path), "nuclei")
    notes_add("10.0.0.5", "default creds admin/admin", severity="High")

    def types(**kwargs):
        return sorted(n.ntype for n, *_ in notes_list(**kwargs))

    assert {n.ntype: n.severity for n, *_ in notes_list()} == {
        "nuclei.cve-x": "critical", "nuclei.weak-tls": "medium", "nuclei.tech": "info", "nuclei.odd": None,
        "manual": "high"}
    assert types(severity="high") == ["manual", "nuclei.cve-x"]
    assert types(severity="medium") == ["manual", "nuclei.cve-x", "nuclei.weak-tls"]
    with pytest.raises(ValueError):
        notes_list(severity="urgent")
    with pytest.raises(ValueError):
        notes_add("10.0.0.5", "x", severity="urgent")

    report = markdown_report()
    findings = report.split("## Findings")[1].split("## Hosts")[0]
    assert findings.index("critical") < findings.index("| high") < findings.index("medium")
    assert "tech" not in findings  # info stays out of the summary

    exported = export_workspace()
    workspace_init("copy")
    import_workspace(exported)
    assert types(severity="critical") == ["nuclei.cve-x"]


def test_not_seen_lists_what_a_rescan_missed(db_home, tmp_path):
    from datetime import timedelta

    from sqlalchemy import update

    from nihil_db.db import get_session
    from nihil_db.import_nmap import import_nmap_xml
    from nihil_db.models import Note, Service, now_utc
    from nihil_db.services import notes_list, services_list, workspace_init

    def scan(ports):
        xml = tmp_path / "scan.xml"
        xml.write_text('<nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports>' + "".join(
            f'<port protocol="tcp" portid="{p}"><state state="open"/><service name="svc{p}"/>'
            f'<script id="banner" output="port {p}"/></port>' for p in ports) + "</ports></host></nmaprun>")
        import_nmap_xml(str(xml))

    workspace_init("ws")
    scan([22, 80])
    three_hours_ago = now_utc() - timedelta(hours=3)
    with get_session(write=True) as session:
        session.execute(update(Service).values(last_seen=three_hours_ago))
        session.execute(update(Note).values(last_seen=three_hours_ago))
        session.commit()
    scan([22])  # the rescan no longer sees port 80

    hour_ago = now_utc() - timedelta(hours=1)
    assert [s.port for s, _ in services_list(not_seen_since=hour_ago)] == [80]
    assert [port for _, _, port, _ in notes_list(not_seen_since=hour_ago)] == [80]
    assert [s.port for s, _ in services_list()] == [22, 80]  # nothing is deleted


def test_owned_hosts(db_home):
    import asyncio

    from typer.testing import CliRunner

    from nihil_db.cli import app
    from nihil_db.exchange import export_workspace, import_workspace
    from nihil_db.report import markdown_report
    from nihil_db.services import hosts_add, hosts_list, workspace_init
    from nihil_db.tui import NihilDbTUI

    workspace_init("ws")
    hosts_add("10.0.0.5")
    hosts_add("10.0.0.6")
    runner = CliRunner()
    assert runner.invoke(app, ["host", "owned", "10.0.0.5"]).exit_code == 0
    assert runner.invoke(app, ["hosts", "--owned", "-f", "ips"]).output == "10.0.0.5\n"
    assert runner.invoke(app, ["hosts", "--not-owned", "-f", "ips"]).output == "10.0.0.6\n"
    assert "- **Owned**" in markdown_report()
    assert runner.invoke(app, ["host", "owned", "10.0.0.9"]).exit_code != 0

    exported = export_workspace()
    workspace_init("copy")
    import_workspace(exported)
    assert [h.ip for h in hosts_list(owned=True)] == ["10.0.0.5"]

    async def toggle() -> None:  # o on the first row (10.0.0.5) takes the mark off
        app_ = NihilDbTUI()
        async with app_.run_test() as pilot:
            await pilot.pause()
            await pilot.press("o")
            await pilot.pause()

    asyncio.run(toggle())
    assert hosts_list(owned=True) == []
    assert runner.invoke(app, ["host", "owned", "10.0.0.6"]).exit_code == 0
    assert runner.invoke(app, ["host", "owned", "10.0.0.6", "--no"]).exit_code == 0
    assert hosts_list(owned=True) == []


def test_console_runs_commands_and_completes(db_home, capsys):
    import io

    from nihil_db.cli import app
    from nihil_db.console import Console
    from nihil_db.services import hosts_list, workspace_init

    workspace_init("goad")
    session = io.StringIO(
        "\n"  # an empty line must not repeat anything
        "host add 10.0.0.5 -n dc01.corp.local\n"
        "hosts -f ips\n"
        "hosts --bogus\n"  # a usage error is shown, the console goes on
        "note add 10.0.0.5 'two words'\n"
        "note add 10.0.0.5 'unclosed\n"
        "workspace add other\n"
        "exit\n"
        "hosts\n"  # after exit: never run
    )
    console = Console(app, stdin=session, stdout=io.StringIO())
    console.use_rawinput = False
    prompts = []
    original = console.postcmd
    console.postcmd = lambda stop, line: (original(stop, line), prompts.append(console.prompt))[0]
    console.cmdloop()

    out = capsys.readouterr()
    assert "10.0.0.5\n" in out.out
    assert "No such option" in out.err
    assert "No closing quotation" in console.stdout.getvalue()
    assert prompts[0] == "ndb(goad)> " and prompts[-1] == "ndb(other)> "  # workspace add switches to it
    workspace_init("goad")
    assert [h.ip for h in hosts_list()] == ["10.0.0.5"]

    assert "hosts " in console.completenames("ho")
    assert console.completedefault("sh", "host sh", 5, 7) == ["show "]
    assert "10.0.0.5 " in console.completedefault("10", "host show 10", 10, 12)
    assert "--owned " in console.completedefault("--ow", "hosts --ow", 6, 10)
    assert {"goad ", "other "} <= set(console.completedefault("", "workspace use ", 14, 14))


def test_host_show_lists_nhi_access(db_home):
    import json
    import sqlite3

    from typer.testing import CliRunner

    from nihil_db.cli import app
    from nihil_db.services import hosts_add, workspace_init

    nhi = db_home / "nhi"
    nhi.mkdir()
    (nhi / "config.json").write_text(json.dumps({"db_path": str(nhi / "history.db"), "current_engagement": "goad"}))
    with sqlite3.connect(nhi / "history.db") as conn:
        conn.executescript("""
            CREATE TABLE engagements (id INTEGER PRIMARY KEY, name TEXT);
            CREATE TABLE credentials (id INTEGER PRIMARY KEY, engagement_id INTEGER, username TEXT, domain TEXT);
            CREATE TABLE hosts (id INTEGER PRIMARY KEY, engagement_id INTEGER, ip TEXT);
            CREATE TABLE access_links (id INTEGER PRIMARY KEY, engagement_id INTEGER, cred_id INTEGER, host_id INTEGER,
                                       protocol TEXT, status TEXT, admin BOOLEAN);
            INSERT INTO engagements VALUES (1, 'goad'), (2, 'other');
            INSERT INTO credentials VALUES (1, 1, 'hodor', 'NORTH'), (2, 1, 'Administrator', 'CASTELBLACK'),
                                           (3, 2, 'arya.stark', 'NORTH');
            INSERT INTO hosts VALUES (1, 1, '10.1.10.12'), (2, 2, '10.1.10.12');
            INSERT INTO access_links VALUES (1, 1, 1, 1, 'smb', 'valid', 1), (2, 2, 3, 2, 'smb', 'valid', 0);
        """)
    workspace_init("goad")
    hosts_add("10.1.10.12", hostname="castelblack.north.sevenkingdoms.local")
    hosts_add("10.1.10.11", hostname="winterfell.north.sevenkingdoms.local")

    out = CliRunner().invoke(app, ["host", "show", "10.1.10.12"]).output
    assert "hodor@NORTH: smb valid, admin" in out
    assert "Administrator: local account of CASTELBLACK" in out
    assert "arya" not in out  # another engagement
    assert "nhi credentials" not in CliRunner().invoke(app, ["host", "show", "10.1.10.11"]).output
    assert out.index("Access with nhi credentials") < out.index("10.1.10.12") + 200  # right under the host


def test_findings_hide_tool_output(db_home):
    from typer.testing import CliRunner

    from nihil_db.cli import app
    from nihil_db.db import get_session
    from nihil_db.report import markdown_report
    from nihil_db.services import hosts_add, notes_add, notes_list, require_workspace, upsert_note, workspace_init

    workspace_init("ws")
    host = hosts_add("10.0.0.5")
    with get_session(write=True) as session:
        ws = require_workspace().id
        for ntype, severity in (("nmap.smb2-security-mode", None), ("nuclei.tech-detect", "info"),
                                ("nuclei.iis-shortname", "medium"), ("msf.ms17_010", None),
                                ("certipy.ca:CA", "info"), ("bloodhound", None)):
            upsert_note(session, ws, host.id, None, ntype, f"{ntype} first line\nsecond line", severity)
        session.commit()
    notes_add("10.0.0.5", "default creds on the iDRAC")
    notes_add("10.0.0.5", "hashes in loot/", ntype="loot")

    expected = ["loot", "manual", "msf.ms17_010", "nuclei.iis-shortname"]
    assert sorted(n.ntype for n, *_ in notes_list(findings=True)) == expected
    runner = CliRunner()
    assert sorted(r["type"] for r in __import__("json").loads(runner.invoke(app, ["findings", "-f", "json"]).output)) == expected
    assert len(__import__("json").loads(runner.invoke(app, ["notes", "-f", "json"]).output)) == 8  # every note
    assert runner.invoke(app, ["findings", "-t", "smb2", "-f", "ips"]).output == ""
    table = runner.invoke(app, ["findings"], env={"COLUMNS": "200"}).output
    assert "first line" in table and "second line" not in table  # one line per finding
    assert "second line" in runner.invoke(app, ["notes"], env={"COLUMNS": "200"}).output
    report = markdown_report()
    assert "iis-shortname" in report and "smb2-security-mode" not in report


def test_host_tags(db_home, tmp_path):
    import json
    import sqlite3

    from typer.testing import CliRunner

    from nihil_db.cli import app
    from nihil_db.exchange import export_workspace, import_workspace
    from nihil_db.import_nmap import import_nmap_xml
    from nihil_db.import_nxc import import_nxc
    from nihil_db.services import host_tags, hosts_list, workspace_init

    nxc = tmp_path / "nxc"
    nxc.mkdir()
    with sqlite3.connect(nxc / "smb.db") as conn:
        conn.execute("CREATE TABLE hosts (id INTEGER PRIMARY KEY, ip VARCHAR, hostname VARCHAR, signing BOOLEAN,"
                     " smbv1 BOOLEAN, spooler BOOLEAN)")
        conn.executemany("INSERT INTO hosts (ip, hostname, signing, smbv1, spooler) VALUES (?,?,?,?,?)",
                         [("10.0.0.5", "DC01", 1, 0, None), ("10.0.0.6", "WS01", 0, 1, 1)])
    with sqlite3.connect(nxc / "ldap.db") as conn:
        conn.execute("CREATE TABLE hosts (id INTEGER PRIMARY KEY, ip VARCHAR, signing_required BOOLEAN,"
                     " channel_binding VARCHAR)")
        conn.execute("INSERT INTO hosts (ip, signing_required, channel_binding) VALUES ('10.0.0.5', 0, 'Never')")

    workspace_init("ws")
    import_nxc(str(nxc))

    def tags():
        by_id = host_tags()
        return {h.ip: by_id.get(h.id, []) for h in hosts_list()}

    assert tags() == {"10.0.0.5": ["ldap-channel-binding-off", "ldap-signing-off"],
                      "10.0.0.6": ["smb-signing-off", "smbv1", "spooler"]}
    runner = CliRunner()
    assert runner.invoke(app, ["hosts", "--tag", "smb-signing-off", "-f", "ips"]).output == "10.0.0.6\n"
    assert runner.invoke(app, ["hosts", "-T", "smbv1,spooler", "-f", "ips"]).output == "10.0.0.6\n"  # all of them
    assert runner.invoke(app, ["hosts", "-T", "smbv1,ldap-signing-off", "-f", "ips"]).output == ""

    # nmap says signing is required on 10.0.0.6 too, but only nxc said it was off: each tool owns its tags.
    xml = tmp_path / "scan.xml"
    xml.write_text('<nmaprun><host><status state="up"/><address addr="10.0.0.6" addrtype="ipv4"/>'
                   '<hostscript><script id="smb2-security-mode" output="3:1:1: Message signing enabled but not required"/>'
                   '</hostscript></host></nmaprun>')
    import_nmap_xml(str(xml))
    with sqlite3.connect(nxc / "smb.db") as conn:  # the admin turned signing on
        conn.execute("UPDATE hosts SET signing = 1 WHERE ip = '10.0.0.6'")
    import_nxc(str(nxc))
    assert "smb-signing-off" in tags()["10.0.0.6"]  # nmap still says so
    xml.write_text(xml.read_text().replace("but not required", "and required"))
    import_nmap_xml(str(xml))
    assert "smb-signing-off" not in tags()["10.0.0.6"]

    assert runner.invoke(app, ["host", "tag", "10.0.0.5", "Priority,vpn-gw"]).exit_code == 0
    assert runner.invoke(app, ["host", "tag", "10.0.0.5", "bad tag!"]).exit_code != 0
    assert runner.invoke(app, ["host", "tag", "10.0.0.5", "ldap-signing-off", "--rm"]).exit_code == 0
    assert tags()["10.0.0.5"] == ["ldap-channel-binding-off", "priority", "vpn-gw"]
    counts = {r["tag"]: r["hosts"] for r in json.loads(runner.invoke(app, ["tags", "-f", "json"]).output)}
    assert counts == {"ldap-channel-binding-off": 1, "priority": 1, "vpn-gw": 1, "smbv1": 1, "spooler": 1}
    assert json.loads(runner.invoke(app, ["hosts", "-f", "json"]).output)[0]["tags"][0] == "ldap-channel-binding-off"

    exported = export_workspace()
    workspace_init("copy")
    import_workspace(exported)
    assert tags()["10.0.0.5"] == ["ldap-channel-binding-off", "priority", "vpn-gw"]
    assert runner.invoke(app, ["host", "rm", "10.0.0.5"]).exit_code == 0  # its tags go with it
    assert "priority" not in {r["tag"] for r in json.loads(runner.invoke(app, ["tags", "-f", "json"]).output)}


def test_tui_map(db_home):
    import asyncio

    from nihil_db.db import get_session
    from nihil_db.services import hosts_add, hosts_list, notes_add, require_workspace, sync_tags, upsert_note, workspace_init
    from nihil_db.tui import DetailScreen, NihilDbTUI
    from nihil_db.tui_map import MAX_NETS, SPLIT, MapView, Node, children, host_domain

    workspace_init("ws")
    kl = hosts_add("10.1.10.10", hostname="kingslanding.sevenkingdoms.local", roles="DC")
    wf = hosts_add("10.1.10.11", hostname="winterfell.north.sevenkingdoms.local, north.sevenkingdoms.local", roles="DC")
    hosts_add("10.1.10.12", hostname="castelblack.north.sevenkingdoms.local")
    hosts_add("10.1.10.13", hostname="meereen.essos.local", roles="DC")
    hosts_add("192.168.1.5")  # no domain: a subnet box
    notes_add("10.1.10.11", "zerologon", severity="critical")
    with get_session(write=True) as session:
        ws = require_workspace().id
        sync_tags(session, ws, wf.id, "nxc.smb", ["smb-signing-off"])
        upsert_note(session, ws, kl.id, None, "bloodhound.domain",
                    "domain sevenkingdoms.local\ntrusts: ESSOS.LOCAL (Forest, Bidirectional); NORTH.SEVENKINGDOMS.LOCAL (ParentChild, Bidirectional)")
        session.commit()
    assert host_domain(hosts_list()[1]) == "north.sevenkingdoms.local"

    async def scenario() -> None:
        app = NihilDbTUI()
        async with app.run_test(size=(160, 50)) as pilot:
            await pilot.press("5")
            view = app.query_one(MapView)
            assert app.focused is view
            boxes = {n.key: n for n in view.nodes}
            assert list(boxes) == ["essos.local", "north.sevenkingdoms.local", "sevenkingdoms.local", "192.168.1.0/24"]
            assert boxes["north.sevenkingdoms.local"].y > boxes["sevenkingdoms.local"].y  # child below its parent
            assert boxes["essos.local"].y == boxes["sevenkingdoms.local"].y  # forests side by side
            assert boxes["192.168.1.0/24"].y > boxes["north.sevenkingdoms.local"].y  # hosts without a domain last
            assert [style for _, style in view.links] == ["dim", "magenta"]  # parent-child, then the forest trust
            drawing = str(app.query_one("#map_canvas").render())
            assert "north.sevenkingdoms.local" in drawing and "1 crit" in drawing and "┬" not in drawing[:50]

            view.selected = list(boxes).index("north.sevenkingdoms.local")
            await pilot.press("enter")
            assert [n.key for n in view.nodes] == ["10.1.10.11", "10.1.10.12"]  # DC first
            assert "smb-signing-off" in str(app.query_one("#map_canvas").render())
            await pilot.press("right")
            assert view.selected_host.ip == "10.1.10.12"
            await pilot.press("left", "y")
            assert app.clipboard == "10.1.10.11"
            await pilot.press("enter")
            assert isinstance(app.screen, DetailScreen)
            await pilot.press("escape")
            await pilot.press("o", "r")  # owned, and a refresh stays where we were
            await pilot.pause()
            assert [n.key for n in view.path] == ["north.sevenkingdoms.local"] and view.selected_host.owned
            await pilot.press("d")  # never deletes from the map
            assert len(hosts_list()) == 5
            await pilot.press("backspace")
            assert not view.path and view.nodes[view.selected].key == "north.sevenkingdoms.local"
            await pilot.press("up")
            assert view.nodes[view.selected].key == "sevenkingdoms.local"

    asyncio.run(scenario())

    # Large workspaces: a big domain opens on its /24s, too many /24s gather in /16s, never thousands of boxes.
    def fake(i, hostname):
        return type("H", (), {"ip": f"10.{i // 25000}.{i // 100 % 250}.{i % 100 + 1}", "hostname": hostname,
                              "owned": False, "id": i, "roles": None})()

    domain = Node("domain", "big.corp", [fake(i, f"h{i}.big.corp") for i in range(SPLIT + 1)])
    assert [n.key for n in children(domain)] == ["10.0.0.0/24", "10.0.1.0/24"]
    wide = Node("domain", "wide.corp", [fake(i, f"h{i}.wide.corp") for i in range(0, 100 * (MAX_NETS + 1) * 260, 100)])
    level = children(wide)
    assert all(n.key.endswith("/16") for n in level) and len(level) == 68  # one box per /16, not 6,700 /24s
    assert all(len(children(n)) <= 256 for n in level)
