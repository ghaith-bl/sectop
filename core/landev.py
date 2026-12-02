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
- /var/lib/lan-scan/router-devices.json (root:sectop 0640, step R4 2026-12-02): the
  devices the router itself lists as connected (the hardening repo's
  `tools/lan-scan.py --router-tool`, its last run per network): address, MAC, the name
  set on the router, link, a letter per Wi-Fi network (never its name), counts. Written
  by root, checked again here (check_router). Matched to this network like the port scan
  summary: the router's address + a tag of its MAC (router_tag).
Used by the collector (modules/lan, user sectop) and by the accept (root).
"""

import grp
import hashlib
import ipaddress
import re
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
ROUTER_DEVICES = "/var/lib/lan-scan/router-devices.json"
ROUTER_MAX = 1 << 20
ROUTER_NETS = 40
ROUTER_PER_NET = 64
LINKS = ("2.4GHz", "5GHz", "6GHz", "wifi", "lan", "-")
ROUTER_TOOL = "sudo tools/lan-scan.py --router-tool"
_TAG = re.compile(r"[0-9a-f]{16}")
_NET = re.compile(r"[A-Z]?")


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


# --- the router's own list (step R4) -------------------------------------------------------

def router_tag(mac: str) -> str:
    """Same as lan-scan.py's router_tag(): which network a lan-scan file is for."""
    return hashlib.sha256(b"lan-scan-router1:" + mac.lower().encode()).hexdigest()[:16]


def _count_or_none(v):
    return v if type(v) is int and 0 <= v <= 100000 else None


def check_router_device(d, net) -> dict:
    """One device of router-devices.json -> clean fields, or None. net: the network's
    subnet (an address outside it is dropped)."""
    if not isinstance(d, dict):
        return None
    mac = d.get("mac")
    if not isinstance(mac, str) or not lan.MAC_RE.fullmatch(mac):
        return None
    try:
        ip = ipaddress.IPv4Address(d.get("ip"))
    except (ValueError, TypeError):
        return None
    if net is None or ip not in net:
        return None
    link = d.get("link") if d.get("link") in LINKS else "-"
    letter = d.get("net") if isinstance(d.get("net"), str) and _NET.fullmatch(d["net"]) else ""
    return {"ip": str(ip), "mac": mac, "name": _text(d.get("name"), 32), "link": link,
            "net": letter}


def check_router(doc) -> list:
    """router-devices.json -> [{tag, gw, subnet, when, active, remembered, devices: {MAC:
    device}}]; bad networks / devices dropped. Not the format -> ValueError."""
    if not isinstance(doc, dict) or doc.get("v") != 1 or not isinstance(doc.get("networks"),
                                                                        dict):
        raise ValueError("not version 1 of lan-scan's router devices file")
    out = []
    for n in list(doc["networks"].values())[:ROUTER_NETS]:
        if not isinstance(n, dict) or not _TAG.fullmatch(str(n.get("router_tag", ""))):
            continue
        try:
            gw = str(ipaddress.IPv4Address(n.get("gw")))
            net = ipaddress.IPv4Network(n.get("subnet"))
            when = _num(n.get("when"), "when")
        except (ValueError, TypeError):
            continue
        devs = {}
        for d in n.get("devices")[:ROUTER_PER_NET] if isinstance(n.get("devices"), list) else []:
            d = check_router_device(d, net)
            if d is not None and d["mac"] not in devs:
                devs[d["mac"]] = d
        out.append({"tag": n["router_tag"], "gw": gw, "subnet": str(net), "when": when,
                    "active": _count_or_none(n.get("active")),
                    "remembered": _count_or_none(n.get("remembered")), "devices": devs})
    return out


def load_router(path: str = ROUTER_DEVICES, owner: int = 0) -> list:
    """-> check_router() of the file, [] when it is missing. Unsafe / bad -> ValueError."""
    try:
        doc = statefile.load(path, owner, ROUTER_MAX)
    except statefile.StateError as e:
        raise ValueError(str(e)) from None
    return [] if doc is None else check_router(doc)


def router_for(nets: list, gw_mac, gw: str):
    """The entry of the network this laptop is on now (the router's MAC and address), or
    None."""
    if not gw_mac:
        return None
    tag = router_tag(gw_mac)
    return next((n for n in nets if n["tag"] == tag and n["gw"] == gw), None)


def router_line(r: dict) -> str:
    """How the router names a device: '<name> | <link> | net <letter>' (no Wi-Fi name)."""
    return " | ".join(x for x in (r["name"] or "no name", r["link"],
                                  f"net {r['net']}" if r["net"] else "") if x)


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
                   devices_uid=None, router_path: str = ROUTER_DEVICES) -> int:
    """The devices the listener sees now on this network, and those in the router's own
    list (lan-scan --router-tool, step R4) -> my devices (ids only). The router's name for
    a device and its MAC are shown to help tell them apart; the file keeps ids only.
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
    try:
        rtr = router_for(load_router(router_path, owner), s.gw_mac, s.up.gw)
    except (ValueError, OSError) as e:
        rtr = None
        out(f"  router list not used: {display(str(e))}")
    rdevs = rtr["devices"] if rtr else {}
    mine = {did for (n, did) in known if n == nid}
    new = []
    out("sectop lan: my devices on this network")
    out(f"  network: {lan.KIND_TEXT.get(s.kind, s.kind)}, id {nid[:8]}, router {s.up.gw}; "
        f"devices seen since {time.strftime('%H:%M', time.localtime(devs.since))}: "
        f"{len(devs.devices)}")
    if rtr:
        out(f"  the router's own list ({ROUTER_TOOL}, "
            f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(rtr['when']))}): "
            f"{len(rdevs)} connected then")
    seen_macs = set()
    lines = []
    for d in devs.devices:
        seen_macs.add(d["mac"])
        addr = (d["ips"] or d["ip6"] or ["-"])[0]
        role = ""
        if s.up.gw in d["ips"]:          # another MAC with the router's address: ARP spoofing?
            role = (" (router)" if s.gw_mac and d["mac"] == s.gw_mac.lower() else
                    " (CLAIMS the router's address: not the router, do not accept)")
        r = rdevs.get(d["mac"])
        name = (r["name"] if r and r["name"] else best_name(d)) or "-"
        how = sorted(d["how"]) + (["router"] if r else [])
        lines.append((d["mac"], addr, name, ",".join(how) + role))
    for mac, r in rdevs.items():
        if mac in seen_macs:
            continue
        role = " (CLAIMS the router's address)" if r["ip"] == s.up.gw else ""
        lines.append((mac, r["ip"], r["name"] or "-", "router list only" + role))
    for k, (mac, addr, name, how) in enumerate(lines, 1):
        did = lan.mac_id(key, mac)
        state = "mine" if did in mine else "NEW"
        if did not in mine:
            new.append(did)
        out(f"  {k:3}  {state:4}  {display(addr, width=39):15}  {mac}  "
            f"{display(name, width=30):30}  {how}")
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
