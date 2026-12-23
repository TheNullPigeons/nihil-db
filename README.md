nihil-db (`ndb`) is the rootless pentest database for Nihil containers, a lightweight stand-in for the msfdb workspace model. It keeps isolated workspaces of hosts, services, and notes in a single SQLite file, feeds them from nmap, masscan, Nessus, NetExec, BloodHound, Certipy, Metasploit, naabu, httpx, and nuclei, and hands them back to your tools as target lists. It ships with an interactive console (`ndb` alone) and a terminal interface for browsing a workspace during an engagement.

Want to know more? Go to the [project website](https://thenullpigeons.org).

## Getting started

Install Nihil from the [getting started guide](https://thenullpigeons.org/docs/installation/linux).

The documentation for commands, imports, the interface, and shortcuts is available on the [documentation site](https://thenullpigeons.org/docs/nihil-db).

## License

nihil-db is licensed under the GNU General Public License v3.0 or later (GPL-3.0-or-later). See [LICENSE](LICENSE) and [NOTICE](NOTICE). Versions published before this change remain available under the MIT License they were released with.
