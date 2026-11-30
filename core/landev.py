"""My devices on the LAN: the lan listener's list read and checked, device ids, the list
of my devices per network, and its accept (step L2, 2026-11-30). docs/modules/lan.md

- /run/sectop-lanwatch/devices.json: written by sectop-lanwatch.service (core/lanwatch.py),
  a less trusted process that parses frames from any device on the LAN. Read with the
  state file checks (owner sectop-lanwatch, not group / other writable, no symlink,
  size), every field checked again here (check_devices): bad devices dropped, text
  cleaned and capped.
- device id = core/lan.mac_id(lan.key, MAC): HMAC-SHA256, the same key as the router ids.
- /etc/sectop/lan-devices.txt (root:sectop 0640): `<network id> <device id> <date>` per
  line, ids only (no MAC, no name, no address). Written only by root:
  `sudo ./install.sh --lan-devices-accept` (accept_devices below, a numbered question).
Used by the collector (modules/lan, user sectop) and by the accept (root).
"""

import grp
import ipaddress
import os
import pwd
import sys
import time

from core import lan, lanrules, statefile
from core.config import read_file
from core.sanitize import display

DEVICES = "/run/sectop-lanwatch/devices.json"
DEVICES_OWNER = "sectop-lanwatch"
DEVICES_MAX = 2 << 20
KNOWN_DEVICES = "/etc/sectop/lan-devices.txt"
KNOWN_DEVICES_MAX = 256 << 10
MAX_KNOWN_DEVICES = 4000
MAX_DEVICES = 256
STALE = 90.0                     # the listener writes every 30 s at least
PROTOS = ("arp", "dhcp", "mdns", "llmnr", "nbns", "ssdp", "wsd", "icmp6", "igmp", "mld", "udp",
          "ip", "l2")
INFO_KEYS = ("model", "server", "location", "vendor", "prl", "workgroup", "wsd", "ssdp")
# the name shown in a table: the friendliest first
NAME_ORDER = ("mdns name", "mdns service", "dhcp host name", "netbios", "mdns host",
              "dhcp fqdn", "llmnr host")
ACCEPT_DEVICES = "sudo ./install.sh --lan-devices-accept"


class Devices:
    """The listener's file, checked."""
    __slots__ = ("ts", "since", "up", "note", "stats", "devices", "dropped", "rules")


def _num(v, what: str) -> float:
    if not isinstance(v, (int, float)) or isinstance(v, bool) or not 0 <= v < 1e11:
        raise ValueError(f"{what}: number required")
    return float(v)


def _text(v, n: int) -> str:
    """Printable text (any script), at most n characters; '' for anything else."""
    if not isinstance(v, str):
        return ""
    return "".join(c for c in v if c.isprintable())[:n].strip()


def _ip4s(v, n: int = 8) -> list:
    out = []
    for x in v if isinstance(v, list) else []:
        try:
            out.append(str(ipaddress.IPv4Address(x)))
        except (ValueError, TypeError):
            continue
    return out[:n]


def _ip6s(v, n: int = 8) -> list:
    out = []
    for x in v if isinstance(v, list) else []:
        try:
            out.append(str(ipaddress.IPv6Address(x)))
        except (ValueError, TypeError):
            continue
    return out[:n]


def check_device(d) -> dict:
    """One device of the file -> clean fields, or None."""
    if not isinstance(d, dict):
        return None
    mac = d.get("mac")
    if not isinstance(mac, str) or not lan.MAC_RE.fullmatch(mac):
        return None
    try:
        first, last = _num(d.get("first"), "first"), _num(d.get("last"), "last")
        n = int(_num(d.get("n"), "n"))
    except ValueError:
        return None
    how = d.get("how") if isinstance(d.get("how"), dict) else {}
    how = {k: int(v) for k, v in how.items() if k in PROTOS and type(v) is int and 0 <= v < 10 ** 12}
    names = []
    for x in d.get("names") if isinstance(d.get("names"), list) else []:
        if isinstance(x, list) and len(x) == 2:
            name, src = _text(x[0], 64), _text(x[1], 20)
            if name and src and (name, src) not in names:
                names.append((name, src))
    info = d.get("info") if isinstance(d.get("info"), dict) else {}
    info = {k: _text(info.get(k), 120) for k in INFO_KEYS if _text(info.get(k), 120)}
    tags = [_text(t, 80) for t in (d.get("tags") if isinstance(d.get("tags"), list) else [])]
    asks = [_text(t, 64) for t in (d.get("asks") if isinstance(d.get("asks"), list) else [])]
    return {"mac": mac, "random": bool(int(mac[:2], 16) & 2), "first": first, "last": last,
            "n": n, "how": how, "ips": _ip4s(d.get("ips")), "ip6": _ip6s(d.get("ip6")),
            "names": names[:16], "info": info, "tags": [t for t in tags if t][:16],
            "asks": [a for a in asks if a][:8]}


def check_devices(doc) -> Devices:
    """devices.json -> Devices. Not the listener's format -> ValueError."""
    if not isinstance(doc, dict) or doc.get("v") != 1:
        raise ValueError("not version 1 of the listener's file")
    out = Devices()
    out.ts = _num(doc.get("ts"), "ts")
    out.note = _text(doc.get("note"), 160)
    up = doc.get("up")
    if up is None:
        out.up, out.since = None, None
    else:
        if not isinstance(up, dict) or not lan.IFNAME_RE.fullmatch(str(up.get("dev", ""))):
            raise ValueError("up: dev / gw / subnet required")
        try:
            gw = str(ipaddress.IPv4Address(up.get("gw")))
            subnet = str(ipaddress.IPv4Network(up.get("subnet"))) if up.get("subnet") else ""
        except (ValueError, TypeError):
            raise ValueError("up: gw / subnet not an IPv4 address / network") from None
        out.up = lan.Uplink(up["dev"], gw, subnet)
        out.since = _num(doc.get("since"), "since")
    st = doc.get("stats") if isinstance(doc.get("stats"), dict) else {}
    out.stats = {k: int(v) for k, v in st.items()
                 if k in ("frames", "parsed", "bad", "skipped", "kernel", "kernel_drops",
                          "evicted") and type(v) is int and 0 <= v < 10 ** 15}
    devs = doc.get("devices")
    if not isinstance(devs, list):
        raise ValueError("devices: list required")
    good = [x for x in (check_device(d) for d in devs[:MAX_DEVICES]) if x]
    out.dropped = min(len(devs), MAX_DEVICES) - len(good)
    out.devices = good
    out.rules = lanrules.check_rules(doc.get("rules"))     # step L3: bad parts dropped
    return out


def devices_owner() -> int:
    try:
        return pwd.getpwnam(DEVICES_OWNER).pw_uid
    except KeyError:
        raise ValueError(f"no user {DEVICES_OWNER} (sectop-lanwatch not installed)") from None


def load_devices(path: str = DEVICES, owner=None):
    """-> Devices, None when the file is missing. Unsafe / bad -> ValueError."""
    try:
        doc = statefile.load(path, devices_owner() if owner is None else owner, DEVICES_MAX)
    except statefile.StateError as e:
        raise ValueError(str(e)) from None
    return None if doc is None else check_devices(doc)


# --- names --------------------------------------------------------------------------------

def best_name(d: dict) -> str:
    for how in NAME_ORDER:
        for name, src in d["names"]:
            if src == how:
                return name
    return d["info"].get("model", "")


# --- my devices per network ---------------------------------------------------------------

def parse_known(text: str) -> dict:
    """lan-devices.txt -> {(network id, device id): date}."""
    out = {}
    for line in text.splitlines():
        f = line.split("#", 1)[0].split()
        if len(f) < 2 or not lan.HEX64.fullmatch(f[0]) or not lan.HEX64.fullmatch(f[1]):
            continue
        out[(f[0], f[1])] = f[2] if len(f) > 2 and lan.DATE_RE.fullmatch(f[2]) else ""
        if len(out) >= MAX_KNOWN_DEVICES:
            break
    return out


def load_known(path: str = KNOWN_DEVICES, owner: int = 0) -> dict:
    data = read_file(path, owner, KNOWN_DEVICES_MAX)
    return {} if data is None else parse_known(data.decode("ascii", errors="replace"))


def render_known(known: dict) -> str:
    lines = ["# sectop lan: my devices per network (sudo ./install.sh --lan-devices-accept).",
             "# <network id> <device id> <date>: HMAC-SHA256 with /etc/sectop/lan.key.",
             "# No MAC, name or address in this file (core/landev.py)."]
    for (nid, did), date in sorted(known.items(), key=lambda kv: (kv[0][0], kv[1], kv[0][1])):
        lines.append(f"{nid} {did} {date}".rstrip())
    return "\n".join(lines) + "\n"


def accept_devices(key_path: str = lan.KEY, known_path: str = KNOWN_DEVICES,
                   devices_path: str = DEVICES, tty: str = "/dev/tty", look_fn=lan.look,
                   wall=time.time, getgr=None, euid=os.geteuid, out=print, owner: int = 0,
                   devices_uid=None) -> int:
    """The devices the listener sees now on this network -> my devices (ids only).
    owner: uid of the files (root; tests: the test user)."""
    getgr = getgr or grp.getgrnam
    if euid() != 0:
        out("sectop-lan --devices-accept: run as root (sudo ./install.sh --lan-devices-accept)",
            file=sys.stderr)
        return 2
    try:
        gid = getgr(lan.KNOWN_GROUP).gr_gid
    except KeyError:
        out(f"sectop-lan --devices-accept: no group {lan.KNOWN_GROUP}: install first",
            file=sys.stderr)
        return 1
    s = look_fn()
    if s.up is None:
        out("no default route (not connected?): nothing to accept")
        return 1
    try:
        key = lan.load_key(key_path, owner)
        if key is None:
            out(f"no {key_path} yet: accept this network's router first: "
                "sudo ./install.sh --lan-accept")
            return 1
        devs = load_devices(devices_path, devices_uid)
        known = load_known(known_path, owner)
    except (ValueError, OSError) as e:
        out(f"sectop-lan --devices-accept: {display(str(e))}", file=sys.stderr)
        return 1
    if devs is None:
        out(f"no {devices_path}: is sectop-lanwatch.service running?")
        return 1
    if devs.up != s.up:
        out(f"the listener's list is for another network ({devs.up}): wait a few seconds")
        return 1
    if wall() - devs.ts > STALE:
        out(f"the listener's list is {wall() - devs.ts:.0f} s old: is sectop-lanwatch running?")
        return 1
    nid = lan.net_id(key, s.kind, s.ssid, s.up.subnet, s.up.gw)
    mine = {did for (n, did) in known if n == nid}
    new = []
    out("sectop lan: my devices on this network")
    out(f"  network: {lan.KIND_TEXT.get(s.kind, s.kind)}, id {nid[:8]}, router {s.up.gw}; "
        f"devices seen since {time.strftime('%H:%M', time.localtime(devs.since))}: "
        f"{len(devs.devices)}")
    for k, d in enumerate(devs.devices, 1):
        did = lan.mac_id(key, d["mac"])
        state = "mine" if did in mine else "NEW"
        if did not in mine:
            new.append(did)
        addr = (d["ips"] or d["ip6"] or ["-"])[0]
        role = ""
        if s.up.gw in d["ips"]:          # another MAC with the router's address: ARP spoofing?
            role = (" (router)" if s.gw_mac and d["mac"] == s.gw_mac.lower() else
                    " (CLAIMS the router's address: not the router, do not accept)")
        name = best_name(d) or "-"
        out(f"  {k:3}  {state:4}  {display(addr, width=39):15}  "
            f"{display(name, width=30):30}  {','.join(sorted(d['how']))}{role}")
    if not new:
        out("  nothing new: every device seen is already in the list")
        return 0
    out("Only devices you know (your own). A device you do not know: do not accept it,")
    out("look at the router's client list first.")
    out(f"  1  accept the {len(new)} NEW device(s) above as mine on this network")
    out("  0  stop, change nothing")
    if lan.ask(tty, out) != "1":
        out("my devices list: not changed")
        return 0
    date = time.strftime("%Y-%m-%d", time.localtime(wall()))
    for did in new:
        known[(nid, did)] = date
    lan._write(known_path, render_known(known), owner, gid)
    out(f"my devices list: {known_path} written ({len(new)} added; sectop reads it at its "
        "next collect, 5 s)")
    return 0
