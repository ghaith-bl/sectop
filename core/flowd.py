"""Flow events of the kernel part (flows/, docs/flows.md): reader and program names.

What is wrong goes to the journal too, without any address: the report and the screens are
gone with a reboot, `journalctl -u sectop.service -g "network watch:"` is not.

sectop-flows.service writes /run/sectop-flows/flows.json: every connect, first datagram,
bind and listen of the last minute, with the socket's cookie, its cgroup and the program
file (device and inode) as the kernel had them. Reader() gives each event once and says
what is wrong with the watch itself.

Names: a program file is known by device and inode, never by the process's own word (its
comm: any program can write there).
- a file of the OS image (IMAGE_DIRS, read here): its name, `curl`
- else the audit log's PATH records of program starts (name, inode, device): the whole path,
  `~/bin/curl`. The same path can be another file in a sandbox: only the image's own file
  gets the short name.
- one inode with two paths (btrfs subvolumes, hard links): both are said, none is picked.
"""

import collections
import hashlib
import ipaddress
import os
import posixpath
import pwd
import re
import sys
import time
from dataclasses import dataclass

from core import audit, statefile
from core.module import _is_num
from core.sanitize import display

RUN_DIR = "/run/sectop-flows"
FILE = "flows.json"
OWNER = "sectop-flows"
PROGRAM = "/usr/local/sbin/sectop-flows"
VERSION = 1
MAX_SIZE = 4 * 1024 * 1024
MAX_FLOWS = 5000
MAX_AGE = 20.0                   # it writes every 5 s
MAX_ALIVE = 30.0                 # last complete self test (every 5 s)
PATIENCE = 3                     # reads in a row with a problem before it is said
CONNECT, SEND, BIND, LISTEN = 1, 2, 3, 4
TAMPER = {34: "take a hook out", 29: "replace a hook", 1001: "delete a pin",
          1002: "rename a pin", 1003: "unmount the pins"}
JOURNAL_GROUP = ["_TRANSPORT=audit", "_AUDIT_TYPE=1302", "_AUDIT_TYPE=1307"]
JOURNAL_FIELDS = ["MESSAGE", "_AUDIT_ID", "_AUDIT_TYPE", "_AUDIT_TYPE_NAME"]
PATH, CWD = 1302, 1307
MAX_FILES = 20000
MAX_CWD = 2000
IMAGE_DIRS = ("/usr/bin", "/usr/sbin", "/usr/libexec", "/usr/lib/systemd")
IMAGE_AGAIN = 600.0              # not found: the folders are read again after this long
MAX_NAME = 48
HEX_RE = re.compile(r"[0-9a-f]{1,16}")
HOME_RE = re.compile(r"(?:/var)?/home/[^/]+/")


@dataclass(frozen=True)
class Flow:
    seq: int
    ts: float
    kind: int
    proto: str
    addr: str
    port: int
    lport: int
    host: bool                   # in the host's network namespace
    uid: int
    pid: int
    cookie: str
    cgroup: str
    file: tuple                  # (inode, major, minor); inode 0 = not read
    comm: str


def _int(x, most: int = 1 << 64) -> bool:
    return type(x) is int and 0 <= x < most


def _text(x, limit: int) -> bool:
    return isinstance(x, str) and len(x) <= limit and x.isascii() and (not x or x.isprintable())


def _flow(f) -> Flow | None:
    """One event; another protocol than TCP and UDP -> None. Wrong -> ValueError."""
    if not isinstance(f, list) or len(f) != 16:
        raise ValueError("16 fields required")
    seq, ts, kind, proto, addr, port, lport, host, uid, pid, cookie, cg, ino, ma, mi, comm = f
    if not (_int(seq) and _is_num(ts) and _int(kind, 5) and _int(proto, 256)
            and _int(port, 65536) and _int(lport, 65536) and _int(host, 2)
            and _int(uid, 1 << 32) and _int(pid, 1 << 32) and _int(ino) and _int(ma, 4096)
            and _int(mi, 1 << 20) and isinstance(cookie, str) and HEX_RE.fullmatch(cookie)
            and _text(cg, 4096) and _text(comm, 16) and _text(addr, 45)):
        raise ValueError("a field of the wrong kind")
    if kind == 0 or proto not in (6, 17):
        return None
    return Flow(seq, float(ts), kind, "tcp" if proto == 6 else "udp",
                str(ipaddress.ip_address(addr)), port, lport, bool(host), uid, pid, cookie,
                cg, (ino, ma, mi), comm)


@dataclass(frozen=True)
class Report:
    ts: float
    load: int                    # which kernel part: another one starts its numbers again
    next: int
    lost: int
    early: int
    guard: bool
    alive: float
    dead: tuple
    tamper: tuple                # (ts, what, refused, pid, uid, comm)
    flows: tuple


def check(d) -> Report:
    """flows.json -> Report. Wrong -> ValueError."""
    if not isinstance(d, dict) or type(d.get("v")) is not int or d["v"] != VERSION:
        raise ValueError(f"v: {VERSION} required")
    if not all(_is_num(d.get(k)) and d[k] >= 0 for k in ("ts", "alive")):
        raise ValueError("ts, alive: seconds required")
    if not all(_int(d.get(k)) for k in ("load", "next", "lost", "early")):
        raise ValueError("load, next, lost, early: numbers required")
    if not isinstance(d.get("guard"), bool):
        raise ValueError("guard: true or false required")
    dead, tamper, flows = d.get("dead"), d.get("tamper"), d.get("flows")
    if not isinstance(dead, list) or len(dead) > 32 or not all(
            isinstance(x, str) and re.fullmatch(r"[a-z0-9]{1,16}", x) for x in dead):
        raise ValueError("dead: names required")
    if not isinstance(tamper, list) or len(tamper) > 50 or not all(
            isinstance(t, list) and len(t) == 6 and _is_num(t[0])
            and all(_int(x, 1 << 32) for x in t[1:5]) and _text(t[5], 16) for t in tamper):
        raise ValueError("tamper: up to 50 notes required")
    if not isinstance(flows, list) or len(flows) > MAX_FLOWS:
        raise ValueError(f"flows: list of max {MAX_FLOWS} required")
    out = []
    for i, f in enumerate(flows):
        try:
            got = _flow(f)
        except ValueError as e:
            raise ValueError(f"flows[{i}]: {e}") from None
        if got is not None:
            out.append(got)
    return Report(float(d["ts"]), d["load"], d["next"], d["lost"], d["early"], d["guard"],
                  float(d["alive"]), tuple(dead), tuple(map(tuple, tamper)), tuple(out))


def _log(msg: str) -> None:
    print(f"network watch: {display(msg)}", file=sys.stderr, flush=True)


class Reader:
    """read() -> the events that are new since the last read. Not installed (no PROGRAM):
    active False, no events, nothing wrong. problems: [(key, title, detail)] of this read."""

    def __init__(self, base: str = RUN_DIR, program: str = PROGRAM, wall=time.time,
                 getpw=pwd.getpwnam, log=_log):
        self.base, self.program, self.wall, self.getpw = base, program, wall, getpw
        self.log = log
        self._ill_said = None            # key of the _ill() that is in the journal
        self.active = self.up = self.guard = False
        self.since = None                # of the oldest event sectop could have seen
        self.problems = []
        self._bad = 0
        self._starting = None            # since when no self test was complete yet
        self._part = None                # the kernel part of the last report
        self._next = None                # number of the next event not given out yet
        self._lost = self._early = None
        self._tamper = 0.0               # time of the newest guard note given out

    def _load(self) -> Report:
        try:
            uid = self.getpw(OWNER).pw_uid
        except KeyError:
            raise ValueError(f"no user {OWNER}") from None
        path = os.path.join(self.base, FILE)
        d = statefile.load(path, uid, MAX_SIZE)          # StateError is a ValueError
        if d is None:
            raise ValueError(f"{path}: not there")
        r = check(d)
        age = self.wall() - r.ts
        if not -MAX_AGE < age < MAX_AGE:
            raise ValueError(f"last report {int(age)} s ago")
        return r

    def read(self) -> tuple:
        self.problems, self.up = [], False
        self.active = os.path.exists(self.program)
        if not self.active:
            return ()
        try:
            r = self._load()
        except ValueError as e:
            self._ill("flows_down", "the kernel's network watch does not report", str(e))
            return ()
        self.up, self.guard = True, r.guard
        # alive 0: the watch has just started. Its first self test takes some seconds
        self._starting = None if r.alive else self._starting or r.ts
        if r.dead or r.ts - (r.alive or self._starting) > MAX_ALIVE:
            what = ", ".join(r.dead) or "no complete self test"
            self._ill("flows_dead", "the kernel's network watch misses events",
                      f"self test failed: {what}")
        else:
            self._bad = 0
            if self._ill_said is not None:
                self._ill_said = None
                self.log("works again")
        return self._new(r)

    def _ill(self, key: str, title: str, detail: str) -> None:
        """Said from the PATIENCE-th read on: a restart of the reader takes a second."""
        self._bad += 1
        if self._bad >= PATIENCE:
            self.problems.append((key, title, detail))
            if self._ill_said != key:                     # once, not at every read
                self._ill_said = key
                self.log(f"{title}: {detail}")

    def _new(self, r: Report) -> tuple:
        if r.load != self._part or r.next < self._next:   # first read, or loaded again
            self._part, self._next, self._lost, self._early = r.load, 0, 0, r.early
        if self.since is None:
            self.since = min([r.ts] + [f.ts for f in r.flows])
        if r.lost > self._lost:
            self.problems.append((
                "flows_lost", "network events lost",
                f"{r.lost - self._lost} events the kernel saw did not reach sectop "
                f"({r.lost} since the boot)"))
            self.log(f"events lost: {r.lost - self._lost}, since the boot {r.lost}")
        first = min((f.seq for f in r.flows), default=r.next)
        if r.early > self._early and first > self._next:
            self.problems.append((
                "flows_early", "more network events than sectop could read",
                f"up to {first - self._next} events of a burst are not on the ports screen"))
        notes = [t for t in r.tamper if t[0] > self._tamper]
        if notes:
            self._tamper = max(t[0] for t in notes)
            for ts, what, refused, pid, uid, comm in notes:
                at = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))
                self.log(f"guard {'refused' if refused else 'noted'}: "
                         f"{TAMPER.get(what, what)}, by {comm or '?'}, pid {pid}, uid {uid}, {at}")
            ts, what, refused, pid, uid, comm = notes[-1]
            self.problems.append((
                "flows_guard", "somebody tried to switch the network watch off"
                if refused else "the network watch was touched",
                f"{len(notes)} time(s), last: {TAMPER.get(what, what)}, by {comm or '?'} "
                f"(pid {pid}, uid {uid}), " + ("refused" if refused else
                                               "not refused: the guard only notes")))
        new = tuple(f for f in r.flows if f.seq >= self._next)
        self._next, self._lost, self._early = r.next, r.lost, r.early
        return new


def short(path: str) -> str:
    """A path as one word of a ports line: home as ~, the middle of a long one as a hash."""
    text = HOME_RE.sub("~/", path, count=1) if HOME_RE.match(path) else path
    text = re.sub(r"[^\x21-\x7e]", "_", text)
    if len(text) <= MAX_NAME and text.isascii():
        return text
    tag = hashlib.sha256(path.encode("utf-8", "surrogateescape")).hexdigest()[:8]
    return f"{text[:12]}..{tag}..{text[-(MAX_NAME - 24):]}"


class Files:
    """(inode, major, minor) -> what the program file is called."""

    def __init__(self, dirs=IMAGE_DIRS, clock=time.monotonic):
        self.dirs, self.clock = dirs, clock
        self.image = {}                                 # file -> [paths]
        self.image_at = None
        self.paths = collections.OrderedDict()          # file -> {path: None}, newest last
        self.cwd = collections.OrderedDict()            # audit id -> folder

    def feed(self, entries) -> None:
        """Audit entries (JOURNAL_GROUP). A PATH record comes after the CWD one of its event."""
        for e in entries:
            if e.get("_TRANSPORT") != "audit":
                continue
            r = audit.record(e)
            if r is None:
                continue
            if r.type == CWD:
                self.cwd[e.get("_AUDIT_ID")] = audit.text(r.raw, "cwd")
                while len(self.cwd) > MAX_CWD:
                    self.cwd.popitem(last=False)
            elif r.type == PATH:
                self._path(r.raw, self.cwd.get(e.get("_AUDIT_ID")))

    def _path(self, f: dict, cwd: str | None) -> None:
        name, (ma, sep, mi) = audit.text(f, "name"), f.get("dev", "").partition(":")
        if f.get("nametype", "NORMAL") != "NORMAL" or not name or not sep:
            return
        try:
            file = (int(f.get("inode", "")), int(ma, 16), int(mi, 16))
        except ValueError:
            return
        if not name.startswith("/"):
            if not cwd:
                return
            name = posixpath.join(cwd, name)
        got = self.paths.pop(file, None) or {}
        if len(got) < 8:
            got[posixpath.normpath(name)] = None
        self.paths[file] = got
        while len(self.paths) > MAX_FILES:
            self.paths.popitem(last=False)

    def _scan(self) -> None:
        """The image's programs. A folder's st_dev is the file system's own device; a file's
        can differ on overlayfs, its st_ino is the kernel's i_ino."""
        self.image, self.image_at = {}, self.clock()
        for top in self.dirs:
            for d, _subs, names in os.walk(top):
                try:
                    dev = os.stat(d).st_dev
                    with os.scandir(d) as it:
                        for x in it:
                            if x.is_file(follow_symlinks=False):
                                key = (x.stat(follow_symlinks=False).st_ino, os.major(dev),
                                       os.minor(dev))
                                self.image.setdefault(key, []).append(x.path)
                except OSError:
                    continue

    def _of_image(self, file: tuple, path: str) -> bool:
        """Is this path, here, that very file, and part of the image?"""
        try:
            if not os.path.realpath(path).startswith("/usr/"):
                return False
            dev = os.stat(os.path.dirname(path)).st_dev
            return (os.stat(path).st_ino, os.major(dev), os.minor(dev)) == file
        except (OSError, ValueError):
            return False

    def look(self, file: tuple) -> tuple:
        """-> (name for a line or None, what is known about it)."""
        if not file[0]:
            return None, "the kernel could not read the program file"
        if self.image_at is None or file not in self.image and file not in self.paths \
                and self.clock() - self.image_at > IMAGE_AGAIN:
            self._scan()
        got = sorted(self.image.get(file, ()))
        if got:
            return posixpath.basename(got[0])[:MAX_NAME], f"{', '.join(got[:4])} (OS image)"
        got = sorted(self.paths.get(file, ()))
        if not got:
            return None, ("a program file no start of which is in the audit log "
                          f"(inode {file[0]}, device {file[1]}:{file[2]})")
        if len(got) == 1 and self._of_image(file, got[0]):
            return posixpath.basename(got[0])[:MAX_NAME], f"{got[0]} (OS image)"
        if len(got) > 1:
            return "?", f"one of: {', '.join(got[:8])} (same file number)"
        return short(got[0]), f"{got[0]} (not a file of the OS image)"


def main(argv: list | None = None, base: str = RUN_DIR, wall=time.time, sleep=time.sleep,
         getpw=pwd.getpwnam, wait: float = 30.0) -> int:
    """--check (install.sh --flows): is there, within half a minute, a report with a self
    test of every hook that is newer than this command?"""
    if (sys.argv[1:] if argv is None else argv) != ["--check"]:
        print("usage: sectop-flowcheck --check   (install.sh --flows)", file=sys.stderr)
        return 2
    begin, why = wall(), ""
    while wall() - begin < wait:
        try:
            d = statefile.load(os.path.join(base, FILE), getpw(OWNER).pw_uid, MAX_SIZE)
            if d is None:
                raise ValueError("no report yet")
            r = check(d)
            if r.alive >= begin and not r.dead:
                print(f"network watch: every hook answers, {r.next} events so far, {r.lost} "
                      f"lost, guard {'on' if r.guard else 'only notes'}")
                return 0
            why = f"self test: {', '.join(r.dead) or 'none complete yet'}"
        except (KeyError, ValueError) as e:                # StateError is a ValueError
            why = str(e)
        sleep(1.0)
    print(f"network watch: not complete: {display(why)}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
