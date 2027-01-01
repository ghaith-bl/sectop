"""sectop's own program starts, apart from everything else (2026-12-27, asked by the user:
every program start is in the audit log now, and sectop's own commands were two thirds of
them). Told apart by the account the kernel wrote in the audit record, not by the program's
name: only root can start something as one of these accounts. Counted here, never hidden
from the audit log. A program that is not one of sectop's commands is yellow: someone uses
its account."""

import collections
import os
import re

ACCOUNTS = ("sectop", "sectop-net", "sectop-home", "sectop-system", "sectop-ids",
            "sectop-lanwatch", "sectop-whois", "sectop-flows", "sectop-starts")
DIRS = ("/usr/bin", "/usr/sbin", "/usr/lib/systemd")
COMMANDS = re.compile(r"python3(\.\d+)?|nft|wg|ss|journalctl|systemctl|nmcli|rpm-ostree|"
                      r"firewall-cmd|hostnamectl|resolvectl|whois|systemd-executor")
# sectop's own programs that are not Python (docs/flows.md, docs/starts.md, the Rust system
# watch). Only root writes to these folders; /var/usrlocal is where /usr/local is on an
# rpm-ostree system, and the kernel writes that path in the record
OWN_DIRS = tuple(f"{base}/{d}" for base in ("/usr/local", "/var/usrlocal") for d in ("sbin", "bin"))
OWN = ("sectop-flows", "sectop-flows-load", "sectop-starts", "sectop-starts-load", "sectop-system")
MAX_ROWS = 60
COLUMNS = ["last", "n", "account", "program", "what"]
TYPES = ["age", "num", "text", "text", "text"]


class Starts:
    def __init__(self):
        self.total = self.own = 0
        self.rows = collections.OrderedDict()       # (account, exe) -> [n, first, last, pid]


def event(s: Starts, ev, ts: float, name) -> None:
    """One program start (execve / execveat that worked)."""
    if ev.get("success") != "yes":
        return
    s.total += 1
    who = name(ev.get("uid"))
    if who not in ACCOUNTS:
        return
    s.own += 1
    key = (who, ev.get("exe") or "?")
    r = s.rows.pop(key, None) or [0, ts, ts, "-"]
    r[0], r[2], r[3] = r[0] + 1, max(r[2], ts), ev.get("pid") or "-"
    s.rows[key] = r
    while len(s.rows) > MAX_ROWS:
        s.rows.popitem(last=False)


def known(exe: str) -> bool:
    d, base = os.path.split(exe)
    return d in DIRS and COMMANDS.fullmatch(base) is not None \
        or d in OWN_DIRS and base in OWN


def panel(s: Starts, stamp) -> dict:
    rows = []
    for (who, exe), (n, first, last, pid) in s.rows.items():
        ok = known(exe)
        rows.append({"cells": [f"{last:.3f}", str(n), who, os.path.basename(exe) or exe,
                               "sectop's own command" if ok else
                               "not a command of sectop: who uses its account?"],
                     "sev": "ok" if ok else "warn", "id": f"{who}\x1f{exe}",
                     "detail": [{"k": k, "v": v} for k, v in (
                         ("exe", exe), ("account", who), ("first", stamp(first)),
                         ("pid", pid))]})
    rows.sort(key=lambda r: (r["sev"] == "ok", -int(r["cells"][1])))
    part = f", {100 * s.own / s.total:.0f} %" if s.total else ""
    return {"id": "own", "title": f"sectop itself  ({s.own} of {s.total} program starts{part})",
            "type": "table", "columns": list(COLUMNS), "types": list(TYPES), "rows": rows,
            "width": "full"}
