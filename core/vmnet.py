"""Which VM is it: the names the hardening's harden-vmnet writes for sectop
(silverblue-privacy-hardening docs/vmnet.md), /run/harden-vmnet/view.json, root:sectop 0640.

    {"v": 1,
     "names": {"<port or MAC address>": "<VM>"},        this boot, VMs that are gone too
     "networks": {"<network>": {"bridge": "virbr0", "routed": true, "pair": false}}}

A forwarded log line has the MAC address of the VM that sent the packet (kernel field MAC=).
It is the VM's own: the table "bridge harden_vmnet" drops every other one. That table's own
lines have the port (IN=vnet3); there the address may be a forged one.

harden-vmnet writes the file before the rules let the VM send: a name is there before the
first packet. No file (section vmnet not installed, no VM since the boot): no names, "vm".
"""

import os
import re

from core import statefile
from core.netd import IFACE_RE
from core.oui import parts

VIEW = "/run/harden-vmnet/view.json"
VERSION = 1
MAX_SIZE = 256 * 1024
MAX_NAMES, MAX_NETWORKS = 1000, 200
MAX_LABEL = 40
# a VM sectop has a name of its own for: silverblue-privacy-hardening browsevm
OWN = ("browsevm",)
ANY = "vm"                       # a VM whose name is not known
PREFIX = "vm:"                   # a VM is never mistaken for a program of the same name
_ODD = re.compile(r"[^A-Za-z0-9_.+-]")


def label(name: str) -> str:
    """VM name -> what the prog cells show: browsevm, vm:<name>."""
    return name if name in OWN else PREFIX + _ODD.sub("_", name)[:MAX_LABEL]


def is_vm(text: str) -> bool:
    return text == ANY or text in OWN or text.startswith(PREFIX)


def domain(text: str) -> str:
    """label -> the program its QEMU process has on this host (core/proc.py), "" if the
    VM is not known. For the card (c) and the user of the process."""
    return "" if text == ANY else text.removeprefix(PREFIX)


def check(doc) -> dict:
    """The file's content, every field checked. ValueError."""
    if not isinstance(doc, dict) or doc.get("v") != VERSION:
        raise ValueError(f"version {VERSION} required")
    names, nets = doc.get("names"), doc.get("networks")
    if not isinstance(names, dict) or len(names) > MAX_NAMES or not all(
            isinstance(v, str) and v for v in names.values()):
        raise ValueError("names: port or MAC address -> VM required")
    if not isinstance(nets, dict) or len(nets) > MAX_NETWORKS:
        raise ValueError("networks: table required")
    for n, v in nets.items():
        if not isinstance(v, dict) or not isinstance(v.get("bridge"), str) \
                or not IFACE_RE.fullmatch(v["bridge"]) \
                or not all(isinstance(v.get(k), bool) for k in ("routed", "pair")):
            raise ValueError(f"networks.{n[:40]}: bridge, routed, pair required")
    return {"names": dict(names), "networks": {n: dict(v) for n, v in nets.items()}}


def load(path: str = VIEW, owner: int = 0) -> dict | None:
    """-> checked content, None without the file. StateError (a ValueError), OSError."""
    doc = statefile.load(path, owner, MAX_SIZE)
    if doc is None:
        return None
    try:
        return check(doc)
    except ValueError as e:
        raise ValueError(f"{path}: {e}") from None


class Names:
    """VM label of a log line. The file is read again when it is another one (stat)."""

    def __init__(self, path: str = VIEW, owner: int = 0):
        self.path, self.owner = path, owner
        self.names = {}
        self.there = False             # the file is there: section vmnet is in use
        self.note = ""                 # why there are no names
        self._seen = None

    def refresh(self) -> None:
        try:
            s = os.stat(self.path, follow_symlinks=False)
            seen = (s.st_ino, s.st_mtime_ns, s.st_size)
        except FileNotFoundError:
            self.names, self.there, self.note, self._seen = {}, False, "", None
            return
        except OSError as e:           # the folder: not in group sectop
            self.names, self.there, self.note, self._seen = {}, False, str(e), None
            return
        if seen == self._seen:
            return
        self.there, self._seen = True, seen
        try:
            self.names, self.note = (load(self.path, self.owner) or {"names": {}})["names"], ""
        except (OSError, ValueError) as e:
            self.names, self.note = {}, str(e)

    def of(self, fields: dict, port: bool = False) -> str:
        """Fields of a kernel log line -> label, "" if not known. port: the line is from
        the bridge table, its IN is the VM's port."""
        if port:
            key = fields.get("IN", "")
        else:
            mac = parts(fields.get("MAC", ""))
            key = mac[1].lower() if mac else ""
        name = self.names.get(key)
        return label(name) if name else ""
