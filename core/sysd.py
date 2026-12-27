"""sectop system watch: sectop-system.service (2026-12-27).

What: the places outside the homes where a file makes a program run by itself, most of them
as root (units, timers, cron, udev, PAM, polkit, modprobe, the dynamic linker, ...:
MITRE ATT&CK TA0003, Elastic Security Labs persistence series). Every entry's type, mode,
owner and sha256 (link: its target). Never file content.

/etc on an ostree system: a file equal to the one the booted image ships (/usr/etc, read
only) is left out, so an OS update changes nothing here. What stays is what this machine
has on its own: that list is accepted once by the admin and any difference shows.

Who reads: system user sectop-system, CAP_DAC_READ_SEARCH only (some of these files are
root-only), no network, no write access. Report: /run/sectop-system/report.json, 0640
sectop-system:sectop-feed (core/statefile.py), every INTERVAL. Collector: posture kind
system-watch compares it with /etc/sectop/system-known.txt (core/accepted.py), written only
by the admin: sudo ./install.sh --system-accept.

Limits: a file that is there for less than INTERVAL can be missed (the audit rules
"persistence" of silverblue-privacy-hardening log who wrote it). root can change everything
here, the list too: AIDE, the audit log and its seals are the other layers.

systemd: /usr/bin/python3 -I -B /usr/local/lib/sectop/bin/sectop-system, or the same look
written in Rust (watch/, install.sh --watch-rust): ROOT, OTHER, SKIP and the report must stay
the same in both (tests/test_sysd_rust.py). Reader and accept are here for both.
"""

import grp
import hashlib
import os
import pwd
import re
import signal
import stat
import sys
import time

from core import accepted, statefile
from core.config import ConfigError
from core.homed import esc, prepare
from core.module import _is_num
from core.sanitize import display

RUN_DIR = "/run/sectop-system"
FILE = "report.json"
OWNER = "sectop-system"
GROUP = "sectop-feed"
KNOWN = "/etc/sectop/system-known.txt"
VERSION = 1
INTERVAL = 10.0                  # one look: 3 ms of CPU for 180 entries
MAX_AGE = 120.0
MAX_SIZE = 2 * 1024 * 1024
MAX_ENTRIES = 6000
MAX_PATH = 512
MAX_SIG = 700
MAX_FILE = 64 * 1024 * 1024
ABSENT, UNREADABLE = "absent", "unreadable"
IMAGE = "/usr/etc"               # the booted image's /etc (ostree)
TYPES = {"f": "file", "d": "folder", "l": "link", "o": "other"}

# (path, levels below it). ROOT: code or rules that run as, or decide about, root: red.
ROOT = (
    ("/etc/systemd", 5),
    ("/etc/crontab", 0), ("/etc/anacrontab", 0), ("/etc/cron.d", 1), ("/etc/cron.hourly", 1),
    ("/etc/cron.daily", 1), ("/etc/cron.weekly", 1), ("/etc/cron.monthly", 1),
    ("/etc/cron.allow", 0), ("/etc/cron.deny", 0), ("/var/spool/cron", 1), ("/var/spool/at", 1),
    ("/etc/profile", 0), ("/etc/profile.d", 1), ("/etc/bashrc", 0), ("/etc/bash_completion.d", 1),
    ("/etc/environment", 0), ("/etc/zshrc", 0), ("/etc/zshenv", 0), ("/etc/zprofile", 0),
    ("/etc/csh.cshrc", 0), ("/etc/csh.login", 0),
    ("/etc/sudoers", 0), ("/etc/sudoers.d", 1), ("/etc/sudo.conf", 0),
    ("/etc/pam.d", 1), ("/etc/security", 2), ("/etc/polkit-1", 3), ("/etc/ssh", 2),
    ("/etc/passwd", 0), ("/etc/group", 0), ("/etc/shadow", 0), ("/etc/gshadow", 0),
    ("/etc/subuid", 0), ("/etc/subgid", 0), ("/etc/login.defs", 0),
    ("/etc/nsswitch.conf", 0), ("/etc/hosts", 0),
    ("/etc/udev", 2), ("/etc/modprobe.d", 1), ("/etc/modules-load.d", 1), ("/etc/depmod.d", 1),
    ("/etc/ld.so.preload", 0), ("/etc/ld.so.conf", 0), ("/etc/ld.so.conf.d", 1),
    ("/etc/dracut.conf", 0), ("/etc/dracut.conf.d", 1), ("/etc/default", 1), ("/etc/grub.d", 1),
    ("/etc/kernel", 3), ("/etc/sysctl.conf", 0), ("/etc/sysctl.d", 1), ("/etc/tmpfiles.d", 1),
    ("/etc/NetworkManager/dispatcher.d", 2), ("/etc/NetworkManager/conf.d", 1),
    ("/etc/dbus-1", 2), ("/etc/yum.repos.d", 1), ("/etc/pki/rpm-gpg", 1), ("/etc/ostree", 2),
    ("/etc/rpm-ostreed.conf", 0), ("/etc/dnf", 3), ("/etc/rc.local", 0), ("/etc/rc.d", 3),
    ("/etc/gitconfig", 0), ("/etc/audit", 2), ("/etc/selinux/config", 0),
    ("/etc/selinux/semanage.conf", 0), ("/etc/firewalld", 2), ("/etc/nftables", 2),
    ("/etc/hostfw", 2), ("/etc/sectop", 1), ("/etc/fstab", 0), ("/etc/crypttab", 0),
    ("/var/usrlocal", 8),
    ("/var/roothome/.bashrc", 0), ("/var/roothome/.bash_profile", 0),
    ("/var/roothome/.bash_login", 0), ("/var/roothome/.profile", 0),
    ("/var/roothome/.bash_logout", 0), ("/var/roothome/.bashrc.d", 1),
    ("/var/roothome/.ssh", 1), ("/var/roothome/.config/systemd", 4),
    ("/var/roothome/.config/autostart", 1), ("/var/roothome/.local/bin", 2),
)
# the desktop session's start files, and what is gone after a reboot (systemd and its
# generators write some of it themselves): yellow
OTHER = (
    ("/etc/xdg/autostart", 1), ("/etc/containers", 3), ("/etc/flatpak", 2),
    ("/run/systemd/system", 3), ("/run/systemd/transient", 2), ("/run/systemd/generator", 2),
    ("/run/systemd/generator.early", 2), ("/run/systemd/generator.late", 2),
    ("/run/systemd/system.control", 2), ("/run/udev/rules.d", 1), ("/run/sysctl.d", 1),
    ("/run/tmpfiles.d", 1), ("/run/modprobe.d", 1), ("/run/modules-load.d", 1),
    ("/run/polkit-1/rules.d", 1),
)
GROUPS = {"root": ROOT, "other": OTHER}
# left out, each for a reason: resource weights the login manager sets per session; the udev
# hardware database (data, built from /usr); audit.rules, built again from rules.d at every
# boot; this tool's own lists (written by the accept commands) and code (install.sh --verify,
# AIDE); a scope holds processes that run already; the units dbus-broker makes for a
# D-Bus service without a unit (a new number every time; its start is in the audit log);
# Python's compiled files
SKIP = re.compile(
    r"/(etc|run)/systemd/system\.control(/.*)?/50-(CPUWeight|IOWeight|MemoryLow|MemoryMin)\.conf"
    r"|/run/systemd/system\.control/[^/]+\.d"
    r"|/etc/systemd/system\.control/user[-@.][^/]*\.d"
    r"|/etc/udev/hwdb\.bin"
    r"|/etc/audit/audit\.rules(\.prev)?"
    r"|/etc/sectop/(\.?[a-z-]+-known\.txt(\.tmp)?|lan-devices\.txt|lan\.key)"
    r"|/var/usrlocal/lib/sectop(\..*)?"
    r"|/run/systemd/transient/[^/]+\.scope(\.d)?"
    r"|/run/systemd/transient/dbus-:[0-9.]+-[A-Za-z0-9_.-]+@[0-9]+\.service"
    r"|.*/__pycache__")


class Quit(BaseException):
    """Raised by the SIGTERM handler."""


def digest(path: str) -> str:
    """sha256 of a regular file, never through a link. OSError."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(0, "not a regular file any more")
        if st.st_size > MAX_FILE:
            return f"size-{st.st_size}"
        h, left = hashlib.sha256(), MAX_FILE + 1
        while left > 0 and (data := f.read(min(left, 1024 * 1024))):
            h.update(data)
            left -= len(data)
        return h.hexdigest()


def sig(path: str, st) -> str:
    """One entry: `type mode uid:gid [sha256 | -> target]`."""
    m = st.st_mode
    if stat.S_ISLNK(m):
        try:
            return f"l -> {esc(os.readlink(path))}"[:MAX_SIG]
        except OSError:
            return UNREADABLE
    head = f"{stat.S_IMODE(m):o} {st.st_uid}:{st.st_gid}"
    if stat.S_ISDIR(m):
        return f"d {head}"
    if not stat.S_ISREG(m):
        return f"o {head}"
    try:
        return f"f {head} {digest(path)}"
    except OSError:
        return UNREADABLE


def _walk(root: str, rel: str, depth: int, out: dict) -> None:
    """rel (absolute, below root) and what is in it -> out {rel: sig}."""
    if SKIP.fullmatch(rel) or len(out) > MAX_ENTRIES:
        return
    path = root + rel
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return
    except OSError:
        out[rel] = UNREADABLE
        return
    out[rel] = sig(path, st)
    if depth <= 0 or not stat.S_ISDIR(st.st_mode):
        return
    try:
        names = sorted(os.listdir(path))
    except OSError:
        out[rel + "/*"] = UNREADABLE
        return
    for name in names:
        _walk(root, f"{rel}/{name}", depth - 1, out)


def scan(spots, root: str = "", image: str = IMAGE) -> dict:
    """{path: sig} of what differs from the image. A file the image ships and /etc does
    not have: absent. Places outside /etc: everything, but no folders under /run (systemd
    makes them on first use: /run/systemd/transient)."""
    now, ships = {}, {}
    has_image = os.path.isdir(root + image)
    for path, depth in spots:
        _walk(root, path, depth, now)
        if has_image and path.startswith("/etc/"):
            _walk(root + image[:-len("/etc")], path, depth, ships)
    out = {p: s for p, s in now.items() if ships.get(p) != s
           and not (p.startswith("/run/") and s.startswith("d "))}
    out.update({p: ABSENT for p in ships if p not in now})
    return {esc(p): s for p, s in sorted(out.items())}


def doc(ts: float, groups: dict) -> dict:
    return {"v": VERSION, "ts": ts,
            "groups": {g: [[p, s] for p, s in e.items()] for g, e in groups.items()}}


def _log(msg: str) -> None:
    print(f"sectop-system: {display(msg)}", file=sys.stderr, flush=True)


def loop(path: str, write=statefile.write, wall=time.time, sleep=time.sleep, log=_log,
         stop=lambda: False, scan=scan) -> None:
    problem = None
    while not stop():
        try:
            write(path, doc(wall(), {g: scan(s) for g, s in GROUPS.items()}), 0o640)
            err = None
        except (OSError, statefile.StateError) as e:
            err = f"{path}: {type(e).__name__}: {e}"
        if err != problem:
            log(err or "writing again")
            problem = err
        sleep(INTERVAL)


def _term(signum, frame):
    raise Quit


def main(argv: list | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv == ["--accept"]:
        return accept()
    if len(argv) == 2 and argv[0] == "--compare":
        return compare(argv[1])
    if argv:
        print("usage: sectop-system   (run by sectop-system.service)\n"
              "       sectop-system --accept  (root: install.sh --system-accept)\n"
              "       sectop-system --compare DIR  (root: install.sh --watch-rust)",
              file=sys.stderr)
        return 2
    if os.geteuid() == 0:
        _log("refusing to run as root: runs as user sectop-system (sectop-system.service)")
        return 2
    try:
        me = pwd.getpwuid(os.getuid()).pw_name
        gid = grp.getgrnam(GROUP).gr_gid
    except KeyError as e:
        _log(str(e))
        return 2
    if me != OWNER or gid != os.getgid():
        _log(f"runs as {OWNER}:{GROUP} (User= / Group= of sectop-system.service)")
        return 2
    try:
        prepare(RUN_DIR, os.getuid(), gid)
    except (OSError, ValueError) as e:
        _log(f"{RUN_DIR}: {e} (RuntimeDirectory=sectop-system in the unit)")
        return 2
    signal.signal(signal.SIGTERM, _term)
    try:
        loop(os.path.join(RUN_DIR, FILE))
    except (KeyboardInterrupt, Quit):
        pass
    return 0


# --- reader side (collector posture, accept) ------------------------------------------

def check(d) -> tuple:
    """report.json -> ({group: {path: sig}}, ts). Wrong -> ValueError."""
    if not isinstance(d, dict) or type(d.get("v")) is not int or d["v"] != VERSION:
        raise ValueError(f"v: {VERSION} required")
    ts, groups = d.get("ts"), d.get("groups")
    if not _is_num(ts) or ts < 0:
        raise ValueError("ts: epoch seconds required")
    if not isinstance(groups, dict) or set(groups) != set(GROUPS):
        raise ValueError(f"groups: {', '.join(GROUPS)} required")
    out = {}
    for g, entries in groups.items():
        if not isinstance(entries, list) or len(entries) > 2 * MAX_ENTRIES:
            raise ValueError(f"groups.{g}: list required")
        out[g] = {}
        for i, e in enumerate(entries):
            if (not isinstance(e, list) or len(e) != 2 or not all(isinstance(x, str) for x in e)
                    or not e[0].startswith("/") or len(e[0]) > 4 * MAX_PATH
                    or len(e[1]) > MAX_SIG or "\t" in e[0] + e[1]
                    or not (e[0] + e[1]).isascii() or not (e[0] + e[1]).isprintable()):
                raise ValueError(f"groups.{g}[{i}]: [path, sig] printable ASCII required")
            out[g][e[0]] = e[1]
    return out, float(ts)


def load_report(base: str = RUN_DIR, wall=time.time, getpw=pwd.getpwnam,
                newer: float = 0.0) -> dict:
    """-> {group: {path: sig}}. Missing, unsafe, wrong or old -> ValueError; the look at the
    files began before `newer`: accepted.Old."""
    path = os.path.join(base, FILE)
    try:
        uid = getpw(OWNER).pw_uid
        d = statefile.load(path, uid, MAX_SIZE)
    except KeyError:
        raise ValueError(f"no user {OWNER} (sectop install.sh makes it)") from None
    except statefile.StateError as e:
        raise ValueError(str(e)) from None
    if d is None:
        raise ValueError(f"{path}: no report (sectop-system.service running?)")
    groups, ts = check(d)
    age = wall() - ts
    if age > MAX_AGE:
        raise ValueError(f"report {int(age)} s old (sectop-system.service stuck?)")
    if ts < newer:
        raise accepted.Old(path)
    return groups


def compare(other: str, base: str = RUN_DIR, wall=time.time, getpw=pwd.getpwnam,
            sleep=time.sleep) -> int:
    """The running service's report and the one of another program in `other`: the same
    entries, letter for letter? Looks that began after this command. What changes between
    the two looks may differ once: three tries, one equal pair is enough."""
    if os.geteuid() != 0:
        print("sectop-system --compare: run as root", file=sys.stderr)
        return 2
    out = []
    for _ in range(3):
        try:
            a, b = (accepted.fresh(lambda t, d=d: load_report(d, wall, getpw, t), INTERVAL,
                                   wall, sleep) for d in (base, other))
        except ValueError as e:
            print(f"system watch: not compared: {display(str(e))}")
            return 1
        out = [(g, p) for g in GROUPS for p in sorted(set(a[g]) | set(b[g]))
               if a[g].get(p) != b[g].get(p)]
        if not out:
            print(f"system watch: both programs report the same {sum(map(len, a.values()))} "
                  "entries")
            return 0
    print(f"system watch: {len(out)} entries differ")
    accepted.show([f"{g} {p}: {a[g].get(p, '-')} | {b[g].get(p, '-')}" for g, p in out])
    return 1


def _word(s: str) -> str:
    return s if " " not in s else TYPES.get(s[0], "other")


def what_changed(old: str, new: str) -> str:
    if " " not in old or " " not in new or old[0] != new[0] or old[0] == "l":
        return "link target" if old[:1] == new[:1] == "l" else f"{_word(old)} -> {_word(new)}"
    a, b = old.split(" "), new.split(" ")
    names = ("type", "mode", "owner", "content")
    return ", ".join(f"mode {x} -> {y}" if n == "mode" else n
                     for n, x, y in zip(names, a, b) if x != y) or "same"


def diff(known: dict, now: dict) -> list:
    """known {path: (sig, ...)}, now {path: sig} -> [(kind, path, detail)]. gone = no longer
    different from the image, or not there any more; not said under /run, where units come
    and go with what runs."""
    out = []
    for p in sorted(set(known) | set(now)):
        old, new = known.get(p), now.get(p)
        if old is None:
            out.append(("new", p, "removed, the image has it" if new == ABSENT else _word(new)))
        elif new is None:
            if not p.startswith("/run/"):
                out.append(("gone", p, ""))
        elif new not in old:
            out.append(("changed", p, what_changed(old[-1], new)))
    return out


def in_group(known: dict, group: str) -> dict:
    """The accepted entries of one group: `group:path` names."""
    pre = group + ":"
    return {k[len(pre):]: v for k, v in known.items() if k.startswith(pre)}


def line(kind: str, path: str, detail: str) -> str:
    return f"{kind:7} {path}" + (f"  ({detail})" if detail else "")


def accept(base: str = RUN_DIR, known_path: str = KNOWN, tty: str = "/dev/tty",
           wall=time.time, getpw=pwd.getpwnam, getgr=grp.getgrnam, owner: int = 0,
           sleep=time.sleep) -> int:
    """Show what differs from the accepted list, y = the list is what a look at the
    files that began after this command found."""
    if os.geteuid() != 0:
        print("sectop-system --accept: run as root (sudo ./install.sh --system-accept)",
              file=sys.stderr)
        return 2
    try:
        now = accepted.fresh(lambda t: load_report(base, wall, getpw, t), INTERVAL, wall, sleep)
        known = accepted.load(known_path, owner)
    except (ValueError, ConfigError) as e:
        print(f"sectop-system --accept: {display(str(e))}", file=sys.stderr)
        return 1
    n = sum(len(e) for e in now.values())
    changes = [(g, c) for g in GROUPS for c in diff(in_group(known or {}, g), now[g])]
    if known is not None and not changes:
        print(f"system watch: nothing new ({n} entries as accepted)")
        return 0
    print("system watch: " + (f"{len(changes)} difference(s)" if known is not None else
                              "first list, everything that is not as the OS image ships it"))
    accepted.show([line(*c) + ("" if g == "root" else "  [yellow]") for g, c in changes])
    if not accepted.ask(f"accept: the list = these {n} entries?", tty):
        print("system watch list: not changed")
        return 0
    when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(wall()))
    accepted.write(known_path, accepted.render(
        ["sectop system watch: accepted state of the places where a file makes a program run,",
         f"only what differs from the OS image (posture system-watch). {when}",
         "Written by: sudo ./install.sh --system-accept (admin)",
         "Fields: group:path, type mode uid:gid [sha256 | -> target]"],
        {f"{g}:{p}": (s,) for g, e in now.items() for p, s in e.items()}), getgr)
    print(f"system watch list: {known_path} written ({n} entries; sectop reads it within a "
          "minute)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
