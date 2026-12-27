"""Accepted lists of the system watch and the kernel settings (core/sysd.py,
core/sysctls.py): `entry<TAB>name<TAB>value` lines in /etc/sectop, root-owned, 0640
root:sectop, written only by the admin after a y on the terminal (install.sh --...-accept).
A name may have more than one accepted value (one line each). Never file content."""

import grp
import os
import time

from core.config import read_file
from core.sanitize import display

GROUP = "sectop"
MAX_SIZE = 2 * 1024 * 1024
MAX_LINES = 20000


class Old(ValueError):
    """The report was made before the accept command started."""


def fresh(load, interval: float, wall=time.time, sleep=time.sleep):
    """load(newer) of a report whose look at the files began after this call: a report made
    just before a change would put the state from before it into the list (2026-12-27).
    Waits for the service's next look, three intervals at most. ValueError."""
    start = wall()
    told = False
    while True:
        try:
            return load(start)
        except Old:
            if wall() - start > 3 * interval:
                raise ValueError("no new report from the service (stuck?)") from None
            if not told:
                print(f"waiting for a new look at the files (up to {interval:.0f} s)", flush=True)
                told = True
            sleep(0.5)


def parse(text: str) -> dict:
    """-> {name: (value, ...)}. ValueError."""
    out = {}
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        f = line.split("\t")
        if n > MAX_LINES or len(f) != 3 or f[0] != "entry" or not f[1]:
            raise ValueError(f"line {n}: not understood")
        out[f[1]] = out.get(f[1], ()) + (f[2],)
    return out


def render(head: list, entries: dict) -> str:
    lines = [f"# {h}" for h in head]
    lines += [f"entry\t{k}\t{v}" for k in sorted(entries) for v in entries[k]]
    return "\n".join(lines) + "\n"


def load(path: str, owner: int = 0) -> dict | None:
    """None = no list yet. ConfigError (not root-owned, writable by others) / ValueError."""
    data = read_file(path, owner, MAX_SIZE)
    return None if data is None else parse(data.decode("ascii", errors="replace"))


def ask(question: str, tty: str = "/dev/tty") -> bool:
    try:
        with open(tty) as t:
            print(question + " [y/N]", flush=True)       # whole line: admin scripts filter by line
            return t.readline().strip() in ("y", "Y")
    except OSError:
        return False


def show(lines: list) -> None:
    for line in lines:
        print("  " + display(line))


def write(path: str, text: str, getgr=grp.getgrnam) -> None:
    """A new file next to it, then rename: never half a list. 0640 root:sectop."""
    try:
        gid = getgr(GROUP).gr_gid
    except KeyError:
        gid = 0
    tmp = os.path.join(os.path.dirname(path), f".{os.path.basename(path)}.tmp")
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
