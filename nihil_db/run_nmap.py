from __future__ import annotations

import ipaddress
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


def xml_output_path(args: list[str]) -> str | None:
    """The XML file the user already asked nmap for (-oX FILE / -oA BASE), if any."""
    for i, arg in enumerate(args):
        for flag, suffix in (("-oX", ""), ("-oA", ".xml")):
            if arg == flag and i + 1 < len(args):
                return args[i + 1] + suffix
            if arg.startswith(flag) and len(arg) > len(flag):  # nmap also takes -oXfile
                return arg[len(flag):] + suffix
    return None


def run_nmap(args: list[str]) -> tuple[int, Path, bool]:
    """Run nmap with args, writing XML; return (exit code, xml path, whether it is a temp file).

    Ctrl-C stops nmap but not us, so the partial report can still be imported.
    """
    nmap = shutil.which("nmap")
    if nmap is None:
        raise FileNotFoundError("nmap is not installed or not in PATH.")
    user_xml = xml_output_path(args)
    if user_xml == "-":
        raise ValueError("ndb nmap needs the XML in a file: drop -oX - (stdout).")
    if user_xml:
        xml_path, temporary = Path(user_xml), False
    else:
        handle, name = tempfile.mkstemp(prefix="ndb-nmap-", suffix=".xml")
        os.close(handle)
        xml_path, temporary = Path(name), True
        args = [*args, "-oX", str(xml_path)]
    process = subprocess.Popen([nmap, *args])
    try:
        code = process.wait()
    except KeyboardInterrupt:
        code = process.wait()  # nmap got the SIGINT too; let it flush what it has
    return code, xml_path, temporary


def apply_scope(args: list[str], included: list[str], excluded: list[str]) -> tuple[list[str], list[str]]:
    """Return nmap args with the scope's exclusions added, and warnings for the operator.

    shortcut: only plain IP/CIDR targets are checked; hostnames and nmap ranges
    (10.0.0.1-50) pass unchecked, upgrade if scope enforcement must be strict.
    """
    warnings: list[str] = []
    if excluded:
        if any(arg.startswith(("--exclude", "--excludefile")) for arg in args):
            warnings.append(f"You passed your own --exclude; also keep out: {','.join(excluded)}")
        else:
            args = [*args, "--exclude", ",".join(excluded)]
    if included:
        nets = [ipaddress.ip_network(n) for n in included]
        for arg in args:
            try:
                target = ipaddress.ip_network(arg, strict=False)
            except ValueError:
                continue
            if not any(target.version == net.version and target.subnet_of(net) for net in nets):
                warnings.append(f"{arg} is not fully inside the scope.")
    return args, warnings
