"""Accepted ports list: /etc/sectop/ports-known.txt (docs/modules/ports.md).

One line per port the admin accepted, six words:

    in tcp 53 loopback systemd-resolved systemd-resolve
    out tcp 443 - brave-browser alice

direction, protocol, port, open to (in) or - (out), program, user. The user is part of
the line: a program name comes from a unit name, and any user can name a unit of its own
like a system service. The module (modules/ports) uses the same line as the row id.

Written only by the admin: sudo ./install.sh --ports-accept (accept() below). Root reads
the rows from the collector's state file, validated like the UI does, and asks. Nothing
is ever accepted without that answer. root:sectop 0640: the collector reads it.
"""

import grp
import os
import pwd
import re
import sys
import time

from core import statefile, vmnet
from core.config import ConfigError, read_file
from core.sanitize import display

KNOWN = "/etc/sectop/ports-known.txt"
KNOWN_GROUP = "sectop"           # the collector reads it
STATE = "/run/sectop/state.json"
STATE_USER = "sectop"
MAX_SIZE = 256 * 1024
MAX_LINES = 2000
MAX_AGE = 60.0                   # older state: collector stopped
MODULE = "ports"
RANDOM = "random"                # in: a port the kernel picked (ephemeral range)
HIGH = "1024+"                   # out, udp: any remote port from 1024 up
LINE_RE = re.compile(
    r"(?:in (?:tcp|udp) (?:[0-9]{1,5}|random) (?:any(?:%[A-Za-z0-9_.-]{1,15})?|addr|loopback)"
    r"|out (?:tcp|udp) (?:[0-9]{1,5}|1024\+) -) [\x21-\x7e]{1,64} [\x21-\x7e]{1,40}")


def word(text: str, limit: int) -> str:
    """One word of a line: printable ASCII without spaces, else '_' in their place."""
    return re.sub(r"[^\x21-\x7e]", "_", text)[:limit] or "?"


def parse(text: str) -> tuple:
    """-> (set of lines, number of lines that are not one)."""
    out, bad = set(), 0
    for raw in text.splitlines()[:MAX_LINES]:
        line = " ".join(raw.split())
        if not line or line.startswith("#"):
            continue
        if LINE_RE.fullmatch(line):
            out.add(line)
        else:
            bad += 1
    return out, bad


def covers(lines, key: str) -> bool:
    """key is on the list, or its line for any VM is (program `vm`: what was accepted before
    sectop knew the names, or for every VM on purpose). Not for browsevm: a name of its own."""
    w = key.split(" ")
    return key in lines or (len(w) == 6 and w[4].startswith(vmnet.PREFIX)
                            and " ".join((*w[:4], vmnet.ANY, w[5])) in lines)


def load(path: str = KNOWN, owner: int = 0):
    """-> (lines, bad), None when there is no list yet. Unsafe file -> ConfigError."""
    data = read_file(path, owner, MAX_SIZE)
    return None if data is None else parse(data.decode("ascii", "replace"))


def render(lines, when: str) -> str:
    return ("# ports the admin accepted (sectop ports screen, docs/modules/ports.md)\n"
            f"# written by install.sh --ports-accept, {when}\n"
            "# direction, protocol, port, open to, program, user. Not expected any more:\n"
            "# delete its line\n"
            + "".join(f"{x}\n" for x in sorted(lines)))


def seen(doc: dict) -> list:
    """Lines of the rows in a validated state document, in screen order."""
    out = []
    for mod in doc["modules"]:
        if mod["name"] != MODULE:
            continue
        for panel in mod["panels"]:
            for row in panel.get("rows", ()):
                key = row.get("id", "")
                if LINE_RE.fullmatch(key) and key not in out:
                    out.append(key)
    return out


def pick(answer: str, n: int):
    """'a' -> all, '1 3' or '1,3' -> those (0-based), anything else -> None."""
    words = answer.replace(",", " ").split()
    if words in (["a"], ["A"]):
        return list(range(n))
    if not words or not all(w.isascii() and w.isdigit() and 1 <= int(w) <= n for w in words):
        return None
    return sorted({int(w) - 1 for w in words})


def _write(path: str, text: str, gid: int) -> None:
    tmp = os.path.join(os.path.dirname(path), ".ports-known.tmp")
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o640)
    try:
        os.fchown(fd, 0, gid)
        os.fchmod(fd, 0o640)
        view = memoryview(text.encode("ascii"))
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def accept(state: str = STATE, known_path: str = KNOWN, tty: str = "/dev/tty",
           wall=time.time, getpw=pwd.getpwnam, getgr=grp.getgrnam) -> int:
    """List the rows not on the list, add the ones the admin names."""
    if os.geteuid() != 0:
        print("sectop-ports --accept: run as root (sudo ./install.sh --ports-accept)",
              file=sys.stderr)
        return 2
    try:
        doc = statefile.load(state, getpw(STATE_USER).pw_uid)
        if doc is None:
            raise ValueError(f"{state} missing: is sectop.service running?")
        doc = statefile.check_state(doc)
        if not -MAX_AGE < wall() - doc["ts"] < MAX_AGE:
            raise ValueError(f"{state} is old: is sectop.service running?")
        if not any(m["name"] == MODULE and m["panels"] and not m["stale"]
                   for m in doc["modules"]):
            raise ValueError("no fresh data from the ports module: wait a few seconds")
        known, bad = load(known_path) or (set(), 0)
    except (KeyError, ValueError, ConfigError) as e:     # StateError is a ValueError
        print(f"sectop-ports --accept: {display(str(e), mask=False)}", file=sys.stderr)
        return 1
    if bad:
        print(f"{known_path}: {bad} line(s) not understood, dropped when the list is written")
    new = [k for k in seen(doc) if not covers(known, k)]
    if not new:
        print(f"ports: nothing new ({len(known)} accepted)")
        return 0
    print(f"ports seen, not accepted yet: {len(new)} ({len(known)} accepted before)")
    print("  nr  dir proto port    open to   program  (user)")
    for i, key in enumerate(new, 1):
        d, proto, port, scope, prog, user = key.split(" ")
        print(f"  {i:>2}  {d:3} {proto:5} {port:7} {scope:9} {prog}  ({user})")
    try:
        with open(tty) as t:
            print("accept: a = all, or numbers (1 3), Enter = none: ", end="", flush=True)
            chosen = pick(t.readline().strip(), len(new))
    except OSError:
        chosen = None
    if not chosen:
        print("ports list: not changed")
        return 0
    lines = known | {new[i] for i in chosen}
    if len(lines) > MAX_LINES - 10:
        print(f"ports list: more than {MAX_LINES - 10} lines, not changed", file=sys.stderr)
        return 1
    try:
        gid = getgr(KNOWN_GROUP).gr_gid
    except KeyError:
        gid = 0
    when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(wall()))
    _write(known_path, render(lines, when), gid)
    print(f"ports list: {known_path} written (+{len(chosen)}, {len(lines)} in all; sectop "
          "reads it within seconds)")
    return 0


def main(argv: list | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv != ["--accept"]:
        print("usage: sectop-ports --accept   (as root: sudo ./install.sh --ports-accept)",
              file=sys.stderr)
        return 2
    return accept()


if __name__ == "__main__":
    sys.exit(main())
