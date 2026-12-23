"""Interactive ndb console, msfconsole style: every ndb command without the ndb prefix.

Each line runs through the same Typer app as the shell command, so the console has no logic of its own.
"""

from __future__ import annotations

import cmd
import shlex
import subprocess

try:
    import readline
except ImportError:  # Windows without pyreadline: no history or Tab, the console still works
    readline = None

from nihil_db.config import home_dir
from nihil_db.services import current_workspace_name, hosts_list, workspace_list

INTRO = "nihil-db console. Commands are ndb's without the prefix (hosts, nmap -sV IP...); help, !cmd for the shell, exit to leave."
HOST_ARGUMENT = {("host", "show"), ("host", "rm"), ("host", "owned"), ("host", "add")}
WORKSPACE_ARGUMENT = {("workspace", "use"), ("workspace", "rm"), ("workspace", "rename")}


class Console(cmd.Cmd):
    def __init__(self, app, **kwargs) -> None:
        super().__init__(**kwargs)
        import typer.main

        self.command = typer.main.get_command(app)
        self.intro = INTRO
        self._update_prompt()

    def _update_prompt(self) -> None:
        try:
            name = current_workspace_name() or "?"
        except Exception:  # an unreadable config must not close the console
            name = "?"
        self.prompt = f"ndb({name})> "

    def run(self, args: list[str]) -> None:
        """Run one ndb command line, as the shell would."""
        try:
            self.command.main(args=args, prog_name="ndb")
        except SystemExit:  # every command ends with one, success included
            pass
        except KeyboardInterrupt:
            self.stdout.write("\n")
        except Exception as exc:  # a bug in one command must not close the console
            self.stdout.write(f"Error: {exc}\n")

    def default(self, line: str) -> None:
        try:
            args = shlex.split(line)
        except ValueError as exc:  # an unclosed quote
            self.stdout.write(f"Error: {exc}\n")
            return
        if args[:1] == ["console"]:
            self.stdout.write("Already in the console.\n")
            return
        self.run(args)

    def emptyline(self) -> None:
        pass  # cmd repeats the last command by default: ndb nmap twice by accident would hurt

    def postcmd(self, stop, line):
        self._update_prompt()  # workspace use changes it
        return stop

    def do_help(self, arg: str) -> None:
        self.run([*shlex.split(arg), "--help"])

    def do_shell(self, line: str) -> None:
        """!cmd runs cmd in the shell."""
        subprocess.run(line, shell=True)

    def do_exit(self, _arg: str) -> bool:
        return True

    do_quit = do_exit

    def do_EOF(self, _arg: str) -> bool:
        self.stdout.write("\n")
        return True

    # -- Tab completion -----------------------------------------------------

    def candidates(self, words: list[str]) -> list[str]:
        """What may follow words: subcommands, options, then host IPs or workspace names where they fit."""
        command, path = self.command, []
        for word in words:
            sub = getattr(command, "commands", {}).get(word)
            if sub is not None:
                command, path = sub, [*path, word]
        out = list(getattr(command, "commands", {}))
        for param in getattr(command, "params", []):
            out += [o for o in [*param.opts, *param.secondary_opts] if o.startswith("-")]
        last = words[-1] if words else ""
        if tuple(path) in HOST_ARGUMENT or last in ("-H", "--host"):
            out += [h.ip for h in hosts_list()]
        if tuple(path) in WORKSPACE_ARGUMENT:
            out += [w.name for w in workspace_list()]
        if not words:
            out += ["help", "exit", "quit"]
        return out

    def completenames(self, text, *ignored):
        return [c + " " for c in self.candidates([]) if c.startswith(text)]

    def completedefault(self, text, line, begidx, endidx):
        try:
            words = shlex.split(line[:begidx])
            return [c + " " for c in self.candidates(words) if c.startswith(text)]
        except Exception:  # Tab must never raise into readline
            return []

    complete_help = completedefault


def run_console(app) -> None:
    history = home_dir() / "console_history"
    if readline is not None:
        readline.set_completer_delims(" \t\n")  # options and IPs hold - and .
        try:
            readline.read_history_file(history)
        except OSError:
            pass
        readline.set_history_length(1000)
    console = Console(app)
    try:
        while True:
            try:
                console.cmdloop()
                break
            except KeyboardInterrupt:  # Ctrl-C at the prompt clears the line, like a shell
                console.stdout.write("^C\n")
                console.intro = None
    finally:
        if readline is not None:
            try:
                history.parent.mkdir(parents=True, exist_ok=True)
                readline.write_history_file(history)
            except OSError:
                pass
