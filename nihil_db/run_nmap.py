from __future__ import annotations

import ipaddress
import os
import re
import shutil
import socket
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


# nmap options whose value is the next argument: that value is not a target.
VALUE_OPTIONS = {
    "-p", "-e", "-S", "-D", "-g", "-b", "-sI", "-iL", "-iR", "-oX", "-oN", "-oG", "-oA", "-oS",
    "--exclude", "--excludefile", "--exclude-ports", "--top-ports", "--port-ratio", "--script",
    "--script-args", "--script-args-file", "--min-rate", "--max-rate", "--max-retries", "--host-timeout",
    "--scan-delay", "--max-scan-delay", "--min-hostgroup", "--max-hostgroup", "--min-parallelism",
    "--max-parallelism", "--min-rtt-timeout", "--max-rtt-timeout", "--initial-rtt-timeout",
    "--source-port", "--data", "--data-string", "--data-length", "--ttl", "--dns-servers",
    "--version-intensity", "--stylesheet", "--datadir", "--resume", "--spoof-mac", "--proxies",
    "--mtu", "--servicedb", "--versiondb", "--max-os-tries", "--ip-options",
}
NMAP_RANGE = re.compile(r"^[\d*,-]+(\.[\d*,-]+){3}$")


def _octet_bounds(part: str) -> tuple[int, int]:
    if part == "*":
        return 0, 255
    values = [int(v) for chunk in part.split(",") for v in chunk.split("-") if v]
    if not values or max(values) > 255:
        raise ValueError(part)
    return min(values), max(values)


def target_networks(target: str) -> list | None:
    """Networks covering an nmap target, or None when it cannot be checked (unresolvable name).

    10.0.1-3.* is covered by its lowest-to-highest span, a superset when several octets are ranges,
    so such a target may be reported outside a scope it fits; never the reverse.
    """
    try:
        return [ipaddress.ip_network(target, strict=False)]
    except ValueError:
        pass
    if NMAP_RANGE.match(target):
        try:
            bounds = [_octet_bounds(part) for part in target.split(".")]
        except ValueError:
            return None
        low = ipaddress.IPv4Address(".".join(str(b[0]) for b in bounds))
        high = ipaddress.IPv4Address(".".join(str(b[1]) for b in bounds))
        return list(ipaddress.summarize_address_range(low, high))
    name, _, bits = target.partition("/")  # nmap takes dc01.corp/24 too
    try:
        addresses = {info[4][0] for info in socket.getaddrinfo(name, None)}
        return [ipaddress.ip_network(f"{a}/{bits}" if bits else a, strict=False) for a in addresses]
    except (OSError, UnicodeError, ValueError):
        return None


def nmap_targets(args: list[str]) -> list[str]:
    """The targets in nmap args: not options, not option values; -iL files are read."""
    targets: list[str] = []
    skip_next = False
    for i, arg in enumerate(args):
        if skip_next:
            skip_next = False
            continue
        if arg in VALUE_OPTIONS:
            skip_next = True
            if arg == "-iL" and i + 1 < len(args) and args[i + 1] != "-":
                try:
                    targets += Path(args[i + 1]).read_text(encoding="utf-8", errors="replace").split()
                except OSError:
                    pass  # nmap reports the missing file itself
            continue
        if not arg.startswith("-"):
            targets.append(arg)
    return targets


def apply_scope(args: list[str], included: list[str], excluded: list[str]) -> tuple[list[str], list[str]]:
    """Return nmap args with the scope's exclusions added, and warnings for the operator."""
    warnings: list[str] = []
    if excluded:
        if any(arg.startswith(("--exclude", "--excludefile")) for arg in args):
            warnings.append(f"You passed your own --exclude; also keep out: {','.join(excluded)}")
        else:
            args = [*args, "--exclude", ",".join(excluded)]
    if included:
        nets = [ipaddress.ip_network(n) for n in included]
        for target in nmap_targets(args):
            covered = target_networks(target)
            if covered is None:
                warnings.append(f"{target}: cannot resolve it, not checked against the scope.")
            elif not all(any(t.version == n.version and t.subnet_of(n) for n in nets) for t in covered):
                warnings.append(f"{target} is not fully inside the scope.")
    return args, warnings
