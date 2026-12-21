Rootless, workspace-centric pentest database embedded in nihil containers. A lightweight stand-in for the msfdb workspace model: isolated workspaces, each holding hosts, services and notes, fed by nmap, masscan, Nessus, NetExec, BloodHound, Metasploit, naabu, httpx and nuclei, for the collaborative part of an engagement.

Unlike `msfdb`, it needs no PostgreSQL and no root: it stores everything in a single SQLite database under `~/.nihil-db`. Point `NIHIL_DB_HOME` at a shared path (for example a directory bind-mounted into several containers) to collaborate on the same database; the active workspace is stored there too, so teammates sharing it should each pick theirs with `NIHIL_DB_WORKSPACE=<name>` in their shell. SQLite's locking is unreliable on network filesystems (NFS, SMB), so across machines prefer `ndb export` / `ndb import json` (see below).

## Usage

```
ndb workspace add client-x        # create a workspace and switch to it
ndb workspace                     # list workspaces (active one is marked *); Tab completes names
ndb workspace use client-x        # switch workspaces
ndb status                        # active workspace, database path, record counts

ndb nmap -sC -sV 10.0.0.0/24      # run nmap and import the results (like db_nmap)
ndb import nmap scan.xml more/*.xml   # ingest nmap -oX reports (masscan -oX works too)
nmap -oX - -sV 10.0.0.5 | ndb import nmap -   # or from stdin
ndb import nxc                    # hosts NetExec reached, from its active workspace
ndb import nessus scan.nessus     # hosts, ports, and Low+ findings as nessus.<plugin-id> notes
ndb import naabu|httpx|nuclei out.json   # ProjectDiscovery JSON lines (- reads stdin)
ndb import msf msf.xml            # Metasploit db_export -f xml: hosts, services, vulns
ndb import bloodhound 2026_BloodHound.zip   # AD facts per host: delegation, LAPS, sessions, admins

ndb hosts                         # list hosts (-S to search IP, hostname, OS, note)
ndb services -p 445,8000-8100     # list open services (--proto udp, -S jetty)
ndb notes -t smb2-security-mode   # NSE script output and manual notes
ndb services --since 2h           # first seen in the last 2 hours (also hosts, notes; 30m, 1d...)
ndb host show 10.0.0.5            # one host: details, services, notes in full
ndb search jenkins                # hosts, services and notes matching a term
ndb report -o recon.md            # Markdown write-up: hosts, services, notes (in scope)
ndb host add 10.0.0.5 --os Linux  # add or update a host by hand (ndb host rm IP|ID)
ndb host add 10.0.0.5 -n dc01.corp.local --replace   # names accumulate; --replace drops a wrong one
ndb hosts --role DC -f ips        # roles: DC, ADCS, MSSQL set by imports; add your own with host add --role
ndb service add 10.0.0.5 8443 -n https
ndb note add 10.0.0.5 "admin:admin on the console" -p 8443
```

Run `ndbt` (or `ndb tui`) to browse the workspace interactively below the command line, using 90% of the terminal height; `ndbtf` or `--full` takes the whole screen. As in nihil-history's `nhit`, `1`–`3` switch tabs, `j`/`k` move, `/` searches the current tab and `?` lists every shortcut. `Enter` shows a row in full (multi-line script output included), `y` copies its IP or `ip:port`, `d` deletes it after confirmation and `Ctrl+E` switches workspace.

`nihil-db` and `ndb` are the same command. Use `-h` / `--help` on the command and its subcommands.

## Scope

Record what the engagement covers, and what it must not touch:

```
ndb scope add 10.0.0.0/16 172.16.5.0/24
ndb scope add -x 10.0.0.1         # excluded (e.g. production firewall)
ndb scope list
ndb hosts --out-of-scope          # hosts imported from outside the scope
ndb services -p 445 --in-scope -f ips
```

With no scope defined every host counts as in scope. `ndb nmap` adds the exclusions as `--exclude` and warns about IP/CIDR targets outside the scope, and imports warn when the workspace holds out-of-scope hosts. Hostnames and nmap ranges (`10.0.0.1-50`) are not checked. The scope travels with `ndb export`.

## Feeding other tools

`hosts`, `services` and `notes` take `-f table|ips|targets|urls|etchosts|csv|json`. `ips` prints one unique IP per line; on services, `targets` prints `ip:port` and `urls` prints `http(s)://ip:port` for web services (TLS from nmap's `ssl/` tunnel, an https name or the port). On hosts, `etchosts` prints `/etc/hosts` lines with every name a host was seen under (nmap's target name and PTR records, NSE, nxc, httpx):

```
ndb services -p 445 -f ips > smb.txt && nxc smb smb.txt
ndb etchosts --apply              # keep a "# nihil-db" block in /etc/hosts up to date (in scope)
ndb services -f urls | nuclei -jsonl -o nuclei.jsonl
ndb notes -t smb2-security-mode -S "not required" -f ips   # SMB signing not required
```

## nmap import

Each live host and its open ports are upserted, so importing the same scan twice changes nothing. Every NSE script result (`-sC`, `--script`) is kept as an `nmap.<script-id>` note on its host or service and replaced by newer runs. A report cut short (nmap killed with Ctrl-C) still imports every host it fully wrote. A later scan that reports a known port closed or filtered, or a known host down, updates its state: `ndb services` then hides it (`-a` shows it) and `ndb hosts --up` skips the host.

## Nessus import

`ndb import nessus` reads `.nessus` (v2) exports. Every host and port is upserted. Each finding of severity Low or above becomes a `nessus.<plugin-id>` note starting with its severity, name and CVEs, followed by the plugin output; a re-import replaces it. Info findings only contribute their ports.

```
ndb notes -t nessus -S "[Critical]"
```

## ProjectDiscovery import

`ndb import naabu` takes `naabu -json` output (open ports). `ndb import httpx` takes `httpx -json` output: the web service plus an `httpx` note with status, title, server and detected tech. `ndb import nuclei` takes `nuclei -jsonl` output: each finding is a `nuclei.<template-id>` note with severity, name, matched URL and extracted values. Lines without an IP (DNS findings, unresolved names) are skipped and counted.

```
httpx -l hosts.txt -json | ndb import httpx -
nuclei -l urls.txt -jsonl -o nuclei.jsonl && ndb import nuclei nuclei.jsonl
ndb notes -t nuclei -S "[High]"
```

## NetExec import

`ndb import nxc [DIR]` reads nxc's per-protocol databases (default: the workspace active in `~/.nxc/nxc.conf`) read-only. Every host nxc reached is upserted with the service it used (SMB, LDAP, WinRM, MSSQL, RDP, SSH, FTP, WMI, VNC, NFS), and security flags such as `signing`, `smbv1`, `signing_required` or `nla` are kept as an `nxc.<protocol>` note:

```
ndb import nxc && ndb notes -t nxc.smb -S signing=False -f ips > relay-targets.txt
```

Credentials stay in nihil-history (`nhi`), which syncs them from nxc.

## BloodHound import

`ndb import bloodhound` takes collector output (SharpHound or bloodhound-python `.zip`, a directory, or the `*.json` files; rusthound and BashHound-CE work too). BloodHound knows computers by name only, so each computer is matched to a host already named that way (nmap, nxc and the other importers record names), or resolved through the system resolver (`--no-resolve` to skip); the rest are counted and skipped. Each host gets a `bloodhound` note: OS, DC, unconstrained or constrained delegation, LAPS, sessions and local admins with SIDs turned into names. DCs also get a `bloodhound.domain` note listing kerberoastable and AS-REP roastable accounts.

```
ndb import nxc && ndb import bloodhound *_BloodHound.zip
ndb notes -t bloodhound -S "unconstrained"
ndb host show 10.1.10.11
```

## Merging with teammates

Without a shared `NIHIL_DB_HOME`, exchange JSON instead. `ndb import json` merges into the active workspace: hosts and services are upserted, notes already present word for word are skipped, and a malformed file changes nothing.

```
ndb export -o alice.json          # on Alice's box
ndb import json alice.json        # on Bob's box, into his active workspace
```
