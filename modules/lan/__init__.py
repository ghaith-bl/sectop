"""lan: the network this laptop is on, on screen 1 (firewall). docs/modules/lan.md

2026-11-27 (design 2026-11-24): two of the four red alerts asked for.
- Router MAC (ARP spoofing, a fake router): per network, the router's MAC compared with
  the routers accepted for that network (`sudo ./install.sh --lan-accept`). A network
  not accepted yet: compared with the first MAC seen for it since sectop started (trust
  on first use, this run only). Another MAC = red.
- The router's MAC on another address of the LAN (one device answering for two
  addresses, the other sign of ARP spoofing) = red.
- Rogue DHCP: a DHCP server answering on the uplink that is not the router, or on a VM
  bridge one that is not this host = red. From Suricata's DHCP records, counted by
  sectop-ids (core/idsd.py, the summary's dhcp part). On the uplink only answers since
  this network came up count (minus 60 s: the answer that brought it up comes first).

Port scan results: the last `tools/lan-scan.py --ports` of
this network (hardening repo), from /var/lib/lan-scan/summary.json (root:sectop 0640, no
MAC): row "port scan" in the lan box and the ports box, one row per device, enter =
open ports, OS guess, what changed since the scan before, risky services with what to
do. The network is matched by the router's address and a tag of its MAC (SHA-256 of a
fixed prefix + the MAC from the ARP table). A high-risk service = yellow (worth fixing),
no alert: the scan is a snapshot the owner runs, not a live event.

Devices (2026-11-30): the devices sectop-lanwatch.service sees on this network
(core/lanwatch.py: what they broadcast), from /run/sectop-lanwatch/devices.json (core/
landev.py checks every field): row "devices" in the lan box and the devices box, enter =
MAC, addresses, names, model, how seen, its port scan, the scan commands for its address.
My devices per network: /etc/sectop/lan-devices.txt (ids only, root:sectop 0640,
`sudo ./install.sh --lan-devices-accept`): a device not in it on a network that has a
list = yellow (new; one alert per network). MACs only in the devices box (local,
decided 2026-11-29); never the router's MAC elsewhere, never a Wi-Fi name.

The router's own list (2026-12-02): the devices the router lists as connected
when the hardening repo's `tools/lan-scan.py --router-tool` last ran on this network,
from /var/lib/lan-scan/router-devices.json (root:sectop 0640, core/landev.py checks every
field): row "router list" in the lan box (shown once the file exists). Merged into the
devices box by MAC: the name set on the router comes first, "router" in the how column,
the router's line (name, link, Wi-Fi network letter) in the detail. A device only the
router lists (quiet, or on another Wi-Fi of the same router) gets its own row, and on a
network with my devices list it is NEW like any other device (2026-12-02). The
router's count of devices it remembers but that are not connected: a number only. The
MAC is a column of the devices box and in its detail (2026-12-02: local devices).

Attack rules (2026-11-30): core/lanrules.py turns the listener's counters into
signs of an attack (MITRE ATT&CK mapped): ARP spoofing of the router or of a device, a
DHCP server that is not the router, DHCP starvation, name poisoning (Responder-type),
rogue IPv6 router adverts, a flood of MACs; here also new devices on a network with my
list, Suricata alerts whose source is a LAN device, risky open services from the last
port scan. Red = act now (alert), yellow = look at it (alert, or row only where said).
The rules box lists every hit (enter: why, what to check, source), the devices box marks
the device (column signs), the help (?) lists every rule.

Sources: core/lan.py (/proc/net/route, /proc/net/arp, /proc/net/fib_trie, the Wi-Fi name
through nl80211), /etc/sectop/lan.key + lan-known.txt (root-owned, read again when they
change), /run/sectop-ids/summary.json. Networks: HMAC-SHA256 with the local key, the box
shows the first 8 hex digits of a network id; never a Wi-Fi name. MACs only in the
devices box (column + detail), never in another box, a row of the lan box or an alert.

Options ([modules.lan] in /etc/sectop/config.toml): `dhcp_ok` = list of IPv4 addresses of
DHCP servers that are fine besides the router (a Pi-hole, a second router).
"""

import ipaddress
import os
import pwd
import re
import time

from core import lan, landev, lanrules, oui, statefile
from core.config import ConfigError
from core.module import box_ref
from modules import ids as idsmod

NAME = "lan"
INTERVAL = 5.0
SUMMARY = "/run/sectop-ids/summary.json"
SUMMARY_OWNER = "sectop-ids"
SUMMARY_MAX = 1 << 20
HOLD = 3600.0
MARGIN = 60.0                    # a network's first DHCP answer comes before its route
LIVE_DHCP = 300.0                # a DHCP answer this new is judged against the addresses now
MAX_SESSIONS = 20
MAX_DHCP = 50
MAX_OK = 20
ACCEPT = "sudo ./install.sh --lan-accept"
DHCP_COLUMNS = ["last", "24 h", "hour", "where", "server", "is"]
DHCP_TYPES = ["age", "num", "num", "text", "text", "text"]
PORTS = "/var/lib/lan-scan/summary.json"       # written by the hardening repo's lan-scan.py
PORTS_MAX = 4 << 20
PORTS_DEVICES = 64
PORTS_OPEN = 64
SCAN_CMD = "sudo tools/lan-scan.py --ports"
SCAN_DAYS = 30                 # accepted network: yellow this long after its last port scan
PORT_COLUMNS = ["scanned", "address", "device", "open", "risky"]
PORT_TYPES = ["age", "text", "text", "num", "text"]
RISK_SEV = {"high": "warn", "medium": "info", "info": "ok"}
_TAG = re.compile(r"[0-9a-f]{16}")
_PORT = re.compile(r"(tcp|udp)/\d{1,5}")
RANK = {"crit": 3, "warn": 2, "info": 1, "ok": 0}
DEV_COLUMNS = ["last", "address", "MAC", "name", "maker", "how", "is", "signs"]
DEV_TYPES = ["age", "text", "text", "text", "text", "text", "text", "text"]
DEV_IS = DEV_COLUMNS.index("is")
THOROUGH_CMD = "sudo tools/lan-scan.py --thorough"
RULE_COLUMNS = ["last", "rule", "ATT&CK", "what"]
RULE_TYPES = ["age", "text", "text", "text"]
RULE_HOLD = 600.0                # a rule's state check: its counters look back an hour
MAX_RULE_CHECKS = 30
MAX_GROUPS = 200
SHORT = {"arp_router": "arp", "arp_flip": "arp", "arp_claims": "arp", "garp_burst": "arp",
         "arp_forged": "arp", "dhcp_server": "dhcp", "dhcp_starve": "dhcp",
         "name_poison": "names", "ra_rogue": "ipv6", "name_change": "name",
         "ids_signs": "ids", "new_device": "new", "risky_ports": "ports"}


class Session:
    """One network since sectop started: the router MACs seen (as ids, first seen)."""
    __slots__ = ("first", "first_mid", "macs")

    def __init__(self, now: float):
        self.first, self.first_mid, self.macs = now, None, {}


class State:
    def __init__(self, key_path=lan.KEY, known_path=lan.KNOWN, summary=SUMMARY,
                 etc_owner=0, summary_owner=None, look=lan.look, wall=time.time,
                 dhcp_ok=(), ports=PORTS, devices=landev.DEVICES, devices_owner=None,
                 known_devices=landev.KNOWN_DEVICES, oui_paths=oui.PATHS,
                 router=landev.ROUTER_DEVICES,
                 iface_up=lambda name: os.path.exists(f"/sys/class/net/{name}"),
                 clock=lambda ts: time.strftime("%H:%M", time.localtime(ts)),
                 stamp=lambda ts: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))):
        self.key_path, self.known_path, self.summary = key_path, known_path, summary
        self.etc_owner, self.summary_owner = etc_owner, summary_owner
        self.look, self.wall, self.clock, self.stamp = look, wall, clock, stamp
        self.dhcp_ok = set(dhcp_ok)
        self.run_key = os.urandom(32)   # no key file yet: ids for this run only
        self.key, self.known, self.files_note = None, {}, ""
        self.key_m = self.known_m = ()
        self.sessions = {}              # network id -> Session
        self.net, self.since = None, wall()
        self.sum_m, self.dhcp, self.sum_note = None, [], ""
        self.dhcp_seen = {}             # (iface, server) -> (last, n24) reported
        # (iface, server) -> (last, "own" | "foreign"): judged when the answer was new (a
        # VM bridge exists only while its VMs run: later its address is gone, 2026-12-03)
        self.dhcp_own, self.iface_up = {}, iface_up
        self.ports, self.ports_m, self.scans, self.ports_note = ports, None, [], ""
        self.devices, self.devices_owner, self.oui_paths = devices, devices_owner, oui_paths
        self.devs, self.devs_m, self.devs_note = None, None, ""
        self.known_devices, self.kdev, self.kdev_m, self.kdev_note = known_devices, {}, (), ""
        self.groups = []                # ids alert groups (sources: LAN devices' signs)
        self.rule_n = {}                # check key -> count reported (n = new ones)
        self.new_seen = {}              # network id -> NEW device ids already counted
        self.router, self.router_m, self.routers, self.router_note = router, None, [], ""


def _ips(v) -> set:
    if not isinstance(v, list) or len(v) > MAX_OK:
        raise ValueError(f"dhcp_ok: list of max {MAX_OK} IPv4 addresses required")
    out = set()
    for a in v:
        try:
            out.add(str(ipaddress.IPv4Address(a)))
        except (ValueError, TypeError):
            raise ValueError(f"dhcp_ok: {a!r} is not an IPv4 address") from None
    return out


def init(cfg: dict) -> State:
    cfg = dict(cfg)
    ok = _ips(cfg.pop("dhcp_ok", []))
    if cfg:
        raise ValueError(f"unknown option(s): {', '.join(sorted(cfg))}")
    return State(dhcp_ok=ok)


def close(st: State) -> None:
    pass


# --- files ----------------------------------------------------------------------------------

def _mtime(path: str) -> tuple:
    try:
        s = os.stat(path)
        return (s.st_mtime_ns, s.st_ino, s.st_size)
    except FileNotFoundError:
        return ()
    except OSError as e:
        return ("error", e.errno)


def reload(st: State) -> None:
    """Key + accepted list, read again when either file changed."""
    km, nm = _mtime(st.key_path), _mtime(st.known_path)
    if (km, nm) == (st.key_m, st.known_m):
        return
    st.key_m, st.known_m = km, nm
    old = st.key
    try:
        data = lan.read_file(st.key_path, st.etc_owner, lan.KEY_MAX)
        st.key = None if data is None else lan.parse_key(data)
        data = lan.read_file(st.known_path, st.etc_owner, lan.KNOWN_MAX) if st.key else None
        st.known = {} if data is None else lan.parse_known(data.decode("ascii", "replace"))
        st.files_note = ""
    except (ConfigError, ValueError, OSError) as e:
        st.key, st.known = None, {}
        st.files_note = f"lan key / list not used: {e}"[:200]
    if st.key != old:
        st.sessions.clear()             # other ids from here on
        st.kdev_m = None                # device ids: read again with the new key


def reload_devices(st: State) -> None:
    """My devices list, read again when it (or the key) changed. No key: not used."""
    m = _mtime(st.known_devices)
    if m == st.kdev_m:
        return
    st.kdev_m = m
    try:
        st.kdev = landev.load_known(st.known_devices, st.etc_owner) if st.key else {}
        st.kdev_note = ""
    except (ConfigError, ValueError, OSError) as e:
        st.kdev, st.kdev_note = {}, f"my devices list not used: {e}"[:200]


def load_devs(st: State) -> None:
    """The listener's file, read again when it changed (every 2 s while devices talk)."""
    m = _mtime(st.devices)
    if m == st.devs_m:
        return
    st.devs_m = m
    if not m:
        st.devs, st.devs_note = None, ""
        return
    try:
        st.devs = landev.load_devices(st.devices, st.devices_owner)
        st.devs_note = ""
    except (ValueError, OSError) as e:
        st.devs, st.devs_note = None, f"device list not used: {e}"[:200]


def _summary_owner(st: State) -> int:
    if st.summary_owner is not None:
        return st.summary_owner
    try:
        return pwd.getpwnam(SUMMARY_OWNER).pw_uid
    except KeyError:
        raise ValueError(f"no user {SUMMARY_OWNER}") from None


def _num(d: dict, key: str) -> float:
    v = d.get(key)
    if not isinstance(v, (int, float)) or isinstance(v, bool) or not 0 <= v < 1e11:
        raise ValueError(f"dhcp.{key}: number required")
    return float(v)


def _count(d: dict, key: str) -> int:
    v = d.get(key)
    if type(v) is not int or not 0 <= v <= 10 ** 9:
        raise ValueError(f"dhcp.{key}: count required")
    return v


def check_dhcp(items) -> list:
    """The summary's dhcp part (core/idsd.py doc()) -> checked list. Wrong -> ValueError."""
    if items is None:
        return []                       # an older sectop-ids
    if not isinstance(items, list) or len(items) > MAX_DHCP:
        raise ValueError(f"dhcp: list of max {MAX_DHCP} required")
    out = []
    for d in items:
        if not isinstance(d, dict):
            raise ValueError("dhcp: objects required")
        iface, server, types = d.get("iface"), d.get("server"), d.get("types")
        if not isinstance(iface, str) or (iface and not lan.IFNAME_RE.fullmatch(iface)):
            raise ValueError("dhcp.iface: interface name required")
        try:
            server = str(ipaddress.IPv4Address(server))
        except (ValueError, TypeError):
            raise ValueError("dhcp.server: IPv4 address required") from None
        if not isinstance(types, list) or len(types) > 4 or not all(
                isinstance(t, str) and (t == "?" or t.isalpha() and t.islower()) and len(t) <= 12
                for t in types):
            raise ValueError("dhcp.types: max 4 short words required")
        out.append({"iface": iface, "server": server, "types": list(types),
                    "first": _num(d, "first"), "last": _num(d, "last"),
                    "n24": _count(d, "n24"), "nh": _count(d, "nh")})
    return out


def load_summary(st: State) -> None:
    m = _mtime(st.summary)
    if not m:
        st.sum_m, st.dhcp, st.groups = None, [], []
        st.sum_note = "no ids summary: DHCP not watched (Suricata / sectop-ids off?)"
        return
    if m == st.sum_m:
        return
    try:
        d = statefile.load(st.summary, _summary_owner(st), SUMMARY_MAX)
        if not isinstance(d, dict):
            raise ValueError("not an object")
        st.dhcp, st.sum_note, st.sum_m = check_dhcp(d.get("dhcp")), "", m
        st.groups = check_groups(d.get("groups"))
    except (statefile.StateError, ValueError) as e:
        st.sum_m, st.dhcp, st.groups = None, [], []
        st.sum_note = f"ids summary (dhcp): {e}"[:200]


def check_groups(items) -> list:
    """The summary's alert groups (modules/ids checks): only what the devices box needs.
    A bad group is dropped (the ids box reports the file)."""
    out = []
    for i, g in enumerate(items[:MAX_GROUPS] if isinstance(items, list) else []):
        try:
            g = idsmod.check_group(g, f"groups[{i}]")
        except ValueError:
            continue
        if g["src"] and g["n24"]:
            out.append(g)
    return out


def router_tag(mac: str) -> str:
    """Same as lan-scan.py's router_tag(): which network a scan summary is for."""
    return landev.router_tag(mac)


def _text(v, n: int = 80) -> str:
    return "".join(c for c in v if " " <= c <= "~")[:n] if isinstance(v, str) else ""


def _strs(v, n: int) -> list:
    """A list of "tcp/80" items, or None (no scan before)."""
    if v is None:
        return None
    if not isinstance(v, list):
        return []
    return [x for x in v if isinstance(x, str) and _PORT.fullmatch(x)][:n]


def check_scan_device(d) -> dict:
    """One device of the summary -> clean fields, or None."""
    if not isinstance(d, dict):
        return None
    try:
        ip = str(ipaddress.IPv4Address(d.get("ip", "")))
    except ValueError:
        return None
    opened = []
    for o in d.get("open") if isinstance(d.get("open"), list) else []:
        if (isinstance(o, list) and len(o) == 4 and o[0] in ("tcp", "udp")
                and isinstance(o[1], int) and not isinstance(o[1], bool) and 0 < o[1] < 65536):
            opened.append((o[0], o[1], _text(o[2], 20), _text(o[3], 40)))
    risks = []
    for r in d.get("risks") if isinstance(d.get("risks"), list) else []:
        if isinstance(r, list) and len(r) == 4 and r[0] in RISK_SEV:
            risks.append((r[0], _text(r[1], 40), _text(r[2], 160), _text(r[3], 160)))
    when = _num(d, "when")
    maybe = _count(d, "maybe")
    return {"ip": ip, "role": _text(d.get("role"), 10), "maker": _text(d.get("maker"), 40),
            "os": _text(d.get("os"), 60), "when": when, "kind": _text(d.get("kind"), 10),
            "maybe": maybe, "open": opened[:PORTS_OPEN], "risks": risks[:20],
            "new": _strs(d.get("new"), PORTS_OPEN), "closed": _strs(d.get("closed"), PORTS_OPEN)}


def check_scans(d) -> list:
    """summary.json -> [(router tag, gw, subnet, when, [devices])]; bad parts dropped."""
    nets = d.get("networks") if isinstance(d, dict) else None
    out = []
    for n in list(nets.values() if isinstance(nets, dict) else [])[:40]:
        if not isinstance(n, dict) or not _TAG.fullmatch(str(n.get("router_tag", ""))):
            continue
        try:
            gw = str(ipaddress.IPv4Address(n.get("gw", "")))
        except ValueError:
            continue
        devs = [x for x in (check_scan_device(v) for v in (n.get("devices") or [])
                            [:PORTS_DEVICES] if isinstance(n.get("devices"), list)) if x]
        out.append((n["router_tag"], gw, _text(n.get("subnet"), 20), _num(n, "when"), devs))
    return out


def load_ports(st: State) -> None:
    m = _mtime(st.ports)
    if m == st.ports_m:
        return
    st.ports_m = m
    if not m:
        st.scans, st.ports_note = [], ""
        return
    try:
        d = statefile.load(st.ports, st.etc_owner, PORTS_MAX)
        st.scans, st.ports_note = check_scans(d), ""
    except (statefile.StateError, ValueError) as e:
        st.scans, st.ports_note = [], f"port scan summary not used: {e}"[:200]


def load_router(st: State) -> None:
    """lan-scan's router devices file (root-owned), read again when it changed."""
    m = _mtime(st.router)
    if m == st.router_m:
        return
    st.router_m = m
    try:
        st.routers, st.router_note = landev.load_router(st.router, st.etc_owner), ""
    except (ValueError, OSError) as e:
        st.routers, st.router_note = [], f"router list not used: {e}"[:200]


def router_item(st: State, s, rtr) -> dict:
    """Row "router list" of the lan box, or None (no file: no router tool here)."""
    if rtr is None:
        if not st.routers:
            return None
        return {"k": "router list", "v": "none for this network (the router list is from "
                                         f"another network; at home: {landev.ROUTER_TOOL}, "
                                         "hardening repo, tty3)", "sev": "info"}
    v = f"{st.stamp(rtr['when'])}: {len(rtr['devices'])} connected (devices box)"
    if rtr["remembered"] is not None:
        v += f", {rtr['remembered']} remembered, not connected (not listed)"
    return {"k": "router list", "v": v}


def scan_for(st: State, s):
    """The summary entry of the network this laptop is on now, or None."""
    if s.up is None or not s.gw_mac:
        return None
    tag = router_tag(s.gw_mac)
    for t, gw, subnet, when, devs in st.scans:
        if t == tag and gw == s.up.gw:
            return when, subnet, devs
    return None


def port_rows(devs: list, stamp) -> list:
    rows = []
    for d in devs:
        worst = min((r[0] for r in d["risks"]), key=["high", "medium", "info"].index,
                    default=None)
        n = {k: sum(1 for r in d["risks"] if r[0] == k) for k in ("high", "medium")}
        risky = (f"{n['high']} high, {n['medium']} medium" if n["high"] or n["medium"]
                 else "none")
        name = " ".join(x for x in (d["role"], d["maker"]) if x) or "unknown"
        detail = [{"k": "device", "v": name},
                  {"k": "OS guess", "v": d["os"] or "not known"},
                  {"k": "scanned", "v": f"{stamp(d['when'])} ({d['kind'] or 'quick'})"}]
        for proto, port, svc, prod in d["open"][:16]:
            detail.append({"k": f"{proto} {port}", "v": " ".join(x for x in (svc, prod) if x)
                           or "open"})
        if len(d["open"]) > 16:
            detail.append({"k": "open", "v": f"+{len(d['open']) - 16} more (the report on the "
                                             "host: /var/lib/hardening/lan-scan/)"})
        if not d["open"]:
            detail.append({"k": "open", "v": "no open port found"})
        if d["maybe"]:
            detail.append({"k": "udp", "v": f"{d['maybe']} open|filtered (no answer: not known)"})
        if d["new"] is None:
            detail.append({"k": "change", "v": "first port scan of this device"})
        elif d["new"] or d["closed"]:
            detail.append({"k": "change", "v": "new open " + (" ".join(d["new"]) or "-")
                           + " | closed " + (" ".join(d["closed"]) or "-"),
                           "sev": "warn" if d["new"] else "info"})
        else:
            detail.append({"k": "change", "v": "none since the scan before"})
        for level, where, what, do in d["risks"][:8]:
            detail.append({"k": f"{level} {where}", "v": what, "sev": RISK_SEV[level]})
            detail.append({"k": "  what to do", "v": do})
        rows.append({"cells": [f"{d['when']:.3f}", d["ip"], name[:30], str(len(d["open"])),
                               risky],
                     "sev": RISK_SEV.get(worst, "ok"), "id": d["ip"], "detail": detail})
    return rows


# --- devices ----------------------------------------------------------------------

def _in(ip: str, net) -> bool:
    return net is not None and ipaddress.IPv4Address(ip) in net


def _maker(st: State, mac: str) -> tuple:
    """-> (table cell, detail line)."""
    if oui.kind(mac) == "local":
        return "random MAC", "random (locally administered): changes per network, no maker"
    name = oui.maker(mac, st.oui_paths)
    return (oui.short(name) if name else "?"), oui.describe(mac, st.oui_paths)


def _worse(a: str, b: str) -> str:
    return a if RANK.get(a, 0) >= RANK.get(b, 0) else b


def ids_signs(st: State, d: dict) -> list:
    """Suricata alert groups whose source is one of this device's addresses, worst first."""
    mine = set(d["ips"]) | set(d["ip6"])
    gs = [g for g in st.groups if g["src"] in mine]
    return sorted(gs, key=lambda g: (-RANK.get(g["sev"], 0), -g["last"]))


def _status(did: str, mine: dict) -> tuple:
    """-> (is, sev, status detail line) of a device against my devices list."""
    if did in mine:
        return "mine", "ok", {"k": "status", "v": f"in my devices list ({mine[did] or 'no date'})"}
    if mine:
        return "NEW", "warn", {"k": "status", "v": "NEW on this network: not in my devices "
                               "list. Mine: " + landev.ACCEPT_DEVICES + " (tty3); not mine: "
                               "the router's client list (block it there)", "sev": "warn"}
    return "seen", "ok", {"k": "status", "v": "no devices list for this network yet: "
                          + landev.ACCEPT_DEVICES + " (tty3)", "sev": "info"}


def _scan_detail(st: State, addr: str, here: list, other: list, scanned: dict) -> list:
    """The port scan of the device + the scan commands for its address."""
    out = []
    sc = scanned.get(addr)
    if sc is not None:
        high = sum(1 for r in sc["risks"] if r[0] == "high")
        out.append({"k": "port scan", "v": f"{st.stamp(sc['when'])}: {len(sc['open'])} open, "
                    f"{len(sc['risks'])} risk(s) (ports box)", "sev": "warn" if high else "ok"})
        for level, where, what, _ in sc["risks"][:3]:
            out.append({"k": f"  {level} {where}", "v": what, "sev": RISK_SEV[level]})
    else:
        out.append({"k": "port scan", "v": "not scanned yet"})
    if here:
        out.append({"k": "scan quick", "v": f"{SCAN_CMD} {here[0]}"})
        out.append({"k": "  what", "v": "common tcp + udp ports, services, OS guess; a "
                                        "few minutes (hardening repo, tty3, asks first)"})
        out.append({"k": "scan full", "v": f"{THOROUGH_CMD} {here[0]}"})
        out.append({"k": "  what", "v": "all 65535 tcp ports of this device, up to 45 min"})
    elif other:
        out.append({"k": "scan", "v": "not from here (another network, isolated): join "
                                      "that Wi-Fi first, then the scan commands"})
    else:
        out.append({"k": "scan", "v": "no IPv4 address seen yet"})
    return out


def _router_detail(st: State, r: dict, rtr: dict, only: bool) -> list:
    v = landev.router_line(r) + f" ({st.stamp(rtr['when'])})"
    out = [{"k": "router list", "v": v}]
    if only:
        out.append({"k": "  why here", "v": "connected to the router then, not heard by the "
                    "listener since sectop started: a quiet device, or on another Wi-Fi of "
                    "the router (net letter)", "sev": "info"})
    return out


def device_rows(st: State, s, key: bytes, nid: str, scan_devs: list, signs=None,
                router_mac=None, rtr=None) -> tuple:
    """-> (rows, counts {seen, mine, new, router}, has list, ids findings, NEW device ids).
    signs: MAC -> rule findings on that device (core/lanrules.py). router_mac: the
    router's trusted MAC; another device with the router's address is not the router.
    rtr: the router's own list of this network (step R4), merged by MAC; its devices the
    listener has not heard get their own rows (counts["router"])."""
    signs = signs or {}
    rdevs = rtr["devices"] if rtr else {}
    try:
        net = ipaddress.IPv4Network(s.up.subnet) if s.up.subnet else None
    except ValueError:
        net = None
    mine = {did: date for (n, did), date in st.kdev.items() if n == nid}
    scanned = {d["ip"]: d for d in scan_devs}
    rows, n_mine, n_new, ids_found, new_ids = [], 0, 0, [], []
    for d in sorted(st.devs.devices, key=lambda d: d["last"], reverse=True):
        did = lan.mac_id(key, d["mac"])
        claims_gw = s.up.gw in d["ips"]
        router = claims_gw and (router_mac is None or d["mac"] == router_mac)
        here = [ip for ip in d["ips"] if _in(ip, net)]
        other = [ip for ip in d["ips"] if not _in(ip, net)]
        addr = (here or other or d["ip6"] or ["-"])[0]
        cell_maker, maker_line = _maker(st, d["mac"])
        rd = rdevs.get(d["mac"])
        name = (rd["name"] if rd and rd["name"] else landev.best_name(d)) or "-"
        is_, sev, status = _status(did, mine)
        n_mine += is_ == "mine"
        if is_ == "NEW":
            n_new += 1
            new_ids.append(did)
        if router:
            is_ = "router" + ("" if is_ in ("seen", "mine") else f", {is_}")
        elif claims_gw:
            is_ += ", claims router"
        if other and not here:
            is_ += ", other net"
        detail = [status]
        tags = set()                     # the signs column: rules that hit this device
        for f in signs.get(d["mac"], [])[:6]:
            detail.append({"k": f"sign {SHORT.get(f['rule'], f['rule'])}",
                           "v": f"{lanrules.RULES[f['rule']]['title']}: {f['what']} "
                                "(rules box)", "sev": f["sev"]})
            tags.add(SHORT.get(f["rule"], f["rule"]))
            sev = _worse(f["sev"], sev)
        gs = ids_signs(st, d)
        if gs:
            worst = gs[0]["sev"]
            n24 = sum(g["n24"] for g in gs)
            ids_found.append((d, did, gs))
            detail.append({"k": "sign ids", "v": f"{n24} Suricata alert(s) in 24 h from "
                           f"this device, {len(gs)} rule(s) (ids box, w = whois)",
                           "sev": worst if worst in ("crit", "warn") else "info"})
            for g in gs[:3]:
                detail.append({"k": f"  {g['sev']}", "v": f"{g['sig']} ({g['n24']}x)"[:120],
                               "sev": g["sev"] if g["sev"] in ("crit", "warn") else "info"})
            if worst in ("crit", "warn"):
                tags.add("ids")
                sev = _worse(worst, sev)
        detail += [{"k": "device id", "v": did[:8] + " (HMAC of the MAC with lan.key)"},
                   {"k": "MAC", "v": d["mac"]},
                   {"k": "maker", "v": maker_line}]
        if rd:
            detail += _router_detail(st, rd, rtr, False)
        if here or other:
            detail.append({"k": "addresses", "v": ", ".join(here + other)})
        if other:
            detail.append({"k": "other net", "v": ", ".join(other) + f" not in {s.up.subnet}: "
                           "another network whose broadcasts reach this one (a guest Wi-Fi?)",
                           "sev": "info"})
        if d["ip6"]:
            detail.append({"k": "IPv6", "v": ", ".join(d["ip6"][:4])})
        for nm, how in d["names"][:6]:
            detail.append({"k": "name", "v": f"{nm} ({how})"})
        labels = {"model": "model", "server": "server", "location": "web page",
                  "vendor": "dhcp vendor", "workgroup": "workgroup", "wsd": "ws-discovery",
                  "prl": "dhcp options", "ssdp": "ssdp"}
        for k, label in labels.items():
            if d["info"].get(k):
                detail.append({"k": label, "v": d["info"][k]})
        if d["tags"]:
            detail.append({"k": "announces", "v": ", ".join(d["tags"][:6])
                           + (f" +{len(d['tags']) - 6}" if len(d["tags"]) > 6 else "")})
        if d["asks"]:
            detail.append({"k": "asks for", "v": ", ".join(d["asks"][:4])})
        detail.append({"k": "seen", "v": f"{d['n']}x: " + ", ".join(
            f"{p} {c}" for p, c in sorted(d["how"].items()))})
        detail.append({"k": "first / last", "v": f"{st.stamp(d['first'])} / {st.stamp(d['last'])}"})
        detail += _scan_detail(st, addr, here, other, scanned)
        how = sorted(d["how"]) + (["router"] if rd else [])
        rows.append({"cells": [f"{d['last']:.3f}", addr, d["mac"], name[:40], cell_maker[:24],
                               ",".join(how), is_, ",".join(sorted(tags)) or "-"],
                     "sev": sev, "id": did[:16], "detail": detail[:48]})
    heard = {d["mac"] for d in st.devs.devices}
    n_router = 0
    for mac, rd in sorted(rdevs.items(), key=lambda kv: ipaddress.IPv4Address(kv[1]["ip"])):
        if mac in heard:
            continue
        n_router += 1
        did = lan.mac_id(key, mac)
        is_, sev, status = _status(did, mine)
        n_mine += is_ == "mine"
        if is_ == "NEW":
            n_new += 1
            new_ids.append(did)
        if rd["ip"] == s.up.gw and mac != router_mac:
            is_ += ", claims router"
        here = [rd["ip"]] if _in(rd["ip"], net) else []
        cell_maker, maker_line = _maker(st, mac)
        detail = [status, {"k": "device id", "v": did[:8] + " (HMAC of the MAC with lan.key)"},
                  {"k": "MAC", "v": mac}, {"k": "maker", "v": maker_line}]
        detail += _router_detail(st, rd, rtr, True)
        detail.append({"k": "addresses", "v": rd["ip"]})
        detail += _scan_detail(st, rd["ip"], here, [] if here else [rd["ip"]], scanned)
        rows.append({"cells": [f"{rtr['when']:.3f}", rd["ip"], mac, (rd["name"] or "-")[:40],
                               cell_maker[:24], "router", is_, "-"],
                     "sev": sev, "id": did[:16], "detail": detail[:48]})
    return (rows, {"seen": len(rows), "mine": n_mine, "new": n_new, "router": n_router},
            bool(mine), ids_found, new_ids)


# --- the look -------------------------------------------------------------------------------

def own_at_answer(st: State, s, g: dict, now: float):
    """A VM bridge's DHCP server: was it this host when it answered? Judged once per new
    answer while it is new (LIVE_DHCP), against this host's addresses then; a foreign
    answer stays foreign. -> "own", "foreign" or None (never seen new: not known)."""
    k = (g["iface"], g["server"])
    last, verdict = st.dhcp_own.get(k, (None, None))
    if (last is None or g["last"] > last) and now - g["last"] <= LIVE_DHCP:
        here = "own" if g["server"] in s.local else "foreign"
        verdict = "foreign" if verdict == "foreign" else here
        st.dhcp_own[k] = (g["last"], verdict)
    return verdict


def judge(g: dict, s, since: float, ok: set, own=None, bridge_up=True) -> tuple:
    """A DHCP server -> (what it is, sev). own: own_at_answer() for a VM bridge; bridge_up:
    its interface exists now."""
    if g["server"] in s.local:
        return "this host", "ok"
    if g["server"] in ok:
        return "fine (config dhcp_ok)", "ok"
    if g["iface"].startswith("virbr"):
        if own == "own":
            return "this host (its VM bridge, checked when it answered)", "ok"
        if own == "foreign" or bridge_up:
            return "NOT this host: rogue DHCP on a VM bridge?", "crit"
        return "VM bridge down now, answered before sectop started (not checked)", "info"
    if s.up is not None and g["iface"] == s.up.dev:
        if g["server"] == s.up.gw:
            return "the router", "ok"
        if g["last"] < since - MARGIN:
            return "before this network (not checked)", "info"
        return "NOT the router: rogue DHCP?", "crit"
    return "another network (not checked)", "info"


def own_item(s) -> dict:
    """This laptop on the LAN: its own address(es) in the router's subnet + the device
    (2026-11-28; a local address is fine to show, his privacy rule). From fib_trie."""
    try:
        net = ipaddress.IPv4Network(s.up.subnet) if s.up.subnet else None
    except ValueError:
        net = None
    mine = sorted((ip for ip in s.local if net is not None
                   and ipaddress.IPv4Address(ip) in net), key=ipaddress.IPv4Address)
    if not mine:
        where = f" in {s.up.subnet}" if s.up.subnet else ""
        return {"k": "this laptop", "v": f"no own address{where} found ({s.up.dev})",
                "sev": "info"}
    more = f" +{len(mine) - 2}" if len(mine) > 2 else ""
    return {"k": "this laptop", "v": f"{', '.join(mine[:2])}{more} on {s.up.dev}"}


def who_of(st: State, s, key: bytes, router_mac=None):
    """who(mac) -> "device <id8> (<address>)": how rules name a device (never its MAC).
    The router's address only for the router's MAC (another one may claim it)."""
    try:
        net = ipaddress.IPv4Network(s.up.subnet) if s.up.subnet else None
    except ValueError:
        net = None
    addrs = {}
    for d in st.devs.devices:
        ips = [ip for ip in d["ips"] if ip != s.up.gw or d["mac"] == router_mac]
        here = [ip for ip in ips if _in(ip, net)]
        a = (here or ips or d["ip6"] or [""])[0]
        if a:
            addrs[d["mac"]] = a

    def who(mac: str) -> str:
        a = addrs.get(mac)
        return f"device {lan.mac_id(key, mac)[:8]}" + (f" ({a})" if a else "")
    return who


def devices_item(st: State, s, key: bytes, nid: str, scan_devs: list, now: float,
                 router_mac=None, rogue=(), rtr=None) -> tuple:
    """Row "devices" of the lan box + the devices box rows + the rule parts (None when the
    listener's list is not usable): (findings, ids findings, NEW device ids, has list)."""
    d = st.devs
    if d is None:
        if st.devs_note:
            return {"k": "devices", "v": "list not read (note below)", "sev": "warn"}, [], None
        return {"k": "devices", "v": "no list: sectop-lanwatch.service not running "
                                     "(sudo ./install.sh)", "sev": "info"}, [], None
    if now - d.ts > landev.STALE:
        return {"k": "devices", "v": f"list {now - d.ts:.0f} s old: systemctl status "
                                     "sectop-lanwatch", "sev": "warn"}, [], None
    if d.up != s.up:
        return {"k": "devices", "v": "the listener is still on the network before "
                                     "(a few seconds)", "sev": "info"}, [], None
    mine = {did for (n, did) in st.kdev if n == nid}
    mine_macs = {x["mac"] for x in d.devices if lan.mac_id(key, x["mac"]) in mine}
    findings = lanrules.evaluate(d.rules, d.devices, s.up, router_mac, now,
                                 who_of(st, s, key, router_mac), dhcp_ok=st.dhcp_ok,
                                 skip_servers=rogue,
                                 mine=mine_macs, since=d.since,
                                 evicted=d.stats.get("evicted", 0))
    signs = {}
    for f in findings:
        for m in f["macs"]:
            signs.setdefault(m, []).append(f)
    rows, c, has_list, ids_found, new_ids = device_rows(st, s, key, nid, scan_devs, signs,
                                                        router_mac, rtr)
    since = st.clock(d.since) if d.since else "?"
    v = f"{c['seen']} seen since {since}"
    if c["router"]:
        v += f" ({c['router']} from the router list only)"
    if has_list:
        v += f": {c['mine']} mine, {c['new']} NEW" if c["new"] else f": all {c['mine']} mine"
        sev = "warn" if c["new"] else "ok"
    else:
        v += f" (my devices: {landev.ACCEPT_DEVICES}, tty3)"
        sev = "info"
    if d.note:
        v += f"; listener: {d.note}"
    return {"k": "devices", "v": v, "sev": sev}, rows, (findings, ids_found, new_ids, has_list)


def _subject(f: dict, key: bytes, id8: str) -> str:
    if f["subject"] == "net":
        return id8
    if lan.MAC_RE.fullmatch(f["subject"]):
        return lan.mac_id(key, f["subject"])[:8]
    return f["subject"]


def _rule_detail(rule: str, what: str, sev: str, lines, alert: bool) -> list:
    r = lanrules.RULES[rule]
    out = [{"k": "rule", "v": f"{r['title']} ({r['attack']})"},
           {"k": "what", "v": what, "sev": sev}]
    out += [{"k": k, "v": v} for k, v in lines]
    out += [{"k": "colour", "v": r["colour"]}, {"k": "why", "v": r["why"]},
            {"k": "check", "v": r["check"]}, {"k": "source", "v": r["source"]},
            {"k": "alert", "v": "yes (alerts view)" if alert else "no: row only"}]
    return out


def rule_rows(st: State, key: bytes, nid: str, parts: tuple, scan_devs: list) -> tuple:
    """The rules box rows + the checks of the rules. -> (rows, checks)."""
    findings, ids_found, new_ids, has_list = parts
    id8 = nid[:8]
    rows, checks, live = [], [], set()

    def add(ck: str, f: dict, attack: str):
        rows.append({"cells": [f"{f['last']:.3f}", f["rule"], attack, f["what"][:100]],
                     "sev": f["sev"], "id": ck,
                     "detail": _rule_detail(f["rule"], f["what"], f["sev"], f["lines"],
                                            f["alert"])[:40]})

    def alert(ck: str, f: dict, n: int):
        r = lanrules.RULES[f["rule"]]
        if len(checks) >= MAX_RULE_CHECKS:
            return
        text = "; ".join(f"{k}: {v}" for k, v in f["lines"])
        checks.append({"key": ck, "sev": f["sev"], "title": f"LAN: {f['what']}"[:160],
                       "detail": f"{r['title']} ({r['attack']}). {text}"[:300], "n": n,
                       "hold": RULE_HOLD, **box_ref("rules", ck), "why": r["why"],
                       "check": r["check"]})

    for f in findings:
        ck = f"{f['rule']}:{_subject(f, key, id8)}"
        if ck in live:
            continue                                # same rule + subject: the worst kept
        live.add(ck)
        add(ck, f, lanrules.RULES[f["rule"]]["attack"])
        if f["alert"]:
            prev = st.rule_n.get(ck, 0)
            st.rule_n[ck] = f["n"]
            alert(ck, f, f["n"] - prev if f["n"] >= prev else f["n"])
    for d, did, gs in ids_found:                    # alerts: the ids box has them
        worst = gs[0]["sev"]
        addr = next((g["src"] for g in gs), "")
        f = {"rule": "ids_signs", "sev": worst if worst in ("crit", "warn") else "info",
             "what": f"device {did[:8]} ({addr}): {sum(g['n24'] for g in gs)} Suricata "
                     f"alert(s) in 24 h, {len(gs)} rule(s)",
             "lines": [(g["sev"], f"{g['sig']} ({g['n24']}x)"[:120]) for g in gs[:5]],
             "last": max(g["last"] for g in gs), "alert": False}
        add(f"ids_signs:{did[:8]}", f, lanrules.RULES["ids_signs"]["attack"])
    if has_list and new_ids:
        ck = f"new_device:{id8}"
        live.add(ck)
        before = st.new_seen.get(nid, set())
        f = {"rule": "new_device", "sev": "warn",
             "what": f"{len(new_ids)} new device(s) on network {id8} (devices box: NEW)",
             "lines": [("device ids", ", ".join(x[:8] for x in new_ids[:8]))],
             "last": max((x["last"] for x in st.devs.devices), default=0.0), "alert": True}
        add(ck, f, "inventory")
        alert(ck, f, len(set(new_ids) - before))
        st.new_seen[nid] = set(new_ids)
    else:
        st.new_seen.pop(nid, None)
    high = [(d["ip"], r) for d in scan_devs for r in d["risks"] if r[0] == "high"]
    if high:
        f = {"rule": "risky_ports", "sev": "warn",
             "what": f"{len(high)} high-risk open service(s) in the last port scan "
                     "(ports box)",
             "lines": [(ip, f"{where}: {what}"[:120]) for ip, (_, where, what, _) in high[:5]],
             "last": max(d["when"] for d in scan_devs), "alert": False}
        add(f"risky_ports:{id8}", f, lanrules.RULES["risky_ports"]["attack"])
    st.rule_n = {k: v for k, v in st.rule_n.items() if k in live}
    rows.sort(key=lambda r: (-RANK.get(r["sev"], 0), -float(r["cells"][0])))
    return rows, checks


def rules_detail(rule_panel: list, watched: bool, router_known: bool) -> list:
    """The attack rules item's detail (enter on the row, like hostfw's rules item;
    2026-12-01): every rule, its state now, why it exists and what to check."""
    hits = {}
    for r in rule_panel:
        rid = r["id"].split(":", 1)[0]
        n, sev = hits.get(rid, (0, "ok"))
        hits[rid] = (n + 1, r["sev"] if RANK.get(r["sev"], 0) > RANK.get(sev, 0) else sev)
    n_watched = len(lanrules.RULES) - 1
    head = (f"{len(lanrules.RULES)} rules, {n_watched} watched; red = act now, "
            "yellow = look at it")
    if not watched:
        head += "; NOT watched now: no usable device list (row devices)"
    elif not router_known:
        head += "; router MAC not known yet: the router rules wait"
    out = [{"k": "rules", "v": head}]
    for rid, r in lanrules.RULES.items():
        if rid == "evil_twin":
            state, sev = "not watched yet", None
        elif not watched:
            state, sev = "not watched", None
        elif rid in hits:
            n, sev = hits[rid]
            state = f"HIT {n}x (rules box)"
        else:
            state, sev = "quiet", None
        line = {"k": rid, "v": f"{state} | {r['title']} ({r['attack']}) | {r['colour']}"}
        if sev in ("crit", "warn", "info"):
            line["sev"] = sev
        out.append(line)
        out.append({"k": "", "v": f"why: {r['why']}. check: {r['check']}"})
    out.append({"k": "more", "v": "a hit: the rules box (enter: what, why, what to check); "
                                  "the full table: docs/modules/lan.md"})
    return out


def rules_help() -> dict:
    """The rules for the help (?): every rule, its colour and ATT&CK technique."""
    items = []
    for rid, r in lanrules.RULES.items():
        c = r["colour"]
        sev = "crit" if c.startswith("red") else ("warn" if c.startswith("yellow") else "info")
        items.append({"k": rid, "v": f"{r['title']} ({r['attack']}): {c}", "sev": sev})
    return {"id": "lan_rules", "title": "lan rules  attack signs on this network (MITRE "
                                        "ATT&CK); red = act now, yellow = look at it",
            "type": "kv", "items": items, "width": "help"}


def _session(st: State, nid: str, now: float) -> Session:
    sess = st.sessions.get(nid)
    if sess is None:
        if len(st.sessions) >= MAX_SESSIONS:
            del st.sessions[min(st.sessions, key=lambda k: st.sessions[k].first)]
        sess = st.sessions[nid] = Session(now)
    return sess


def collect(st: State, ctx) -> dict:
    now = st.wall()
    s = st.look()
    reload(st)
    reload_devices(st)
    load_summary(st)
    load_ports(st)
    load_devs(st)
    load_router(st)
    key = st.key or st.run_key
    nid = "" if s.up is None else lan.net_id(key, s.kind, s.ssid, s.up.subnet, s.up.gw)
    if nid != st.net:
        st.net, st.since = nid, now
    checks, items = [], []
    notes = [n for n in s.notes + [st.files_note, st.sum_note, st.kdev_note, st.devs_note] if n]
    status_sev = "ok"
    accepted = {}
    router_mac = None                   # the router's MAC when trusted (rules need it)

    if s.up is None:
        items.append({"k": "network", "v": "none: no default route", "sev": "info"})
        summary = "no network"
    else:
        id8 = nid[:8]
        kind = lan.KIND_TEXT.get(s.kind, s.kind)
        accepted = {m: d for (n, m), d in st.known.items() if n == nid}
        items.append({"k": "network", "v": f"{kind}, id {id8} (no name shown)"})
        items.append({"k": "router", "v": f"{s.up.gw} on {s.up.dev}"
                      + (f", {s.up.subnet}" if s.up.subnet else "")})
        items.append(own_item(s))
        sess = _session(st, nid, now)
        if s.gw_mac is None:
            items.append({"k": "router MAC", "v": "not in the ARP table yet", "sev": "info"})
            state = "no MAC yet"
        else:
            mid = lan.mac_id(key, s.gw_mac)
            sess.macs.setdefault(mid, now)
            if sess.first_mid is None:
                sess.first_mid = mid
            trusted = set(accepted) or {sess.first_mid}
            if mid in trusted:
                if accepted:
                    v, sev, state = f"accepted {accepted[mid] or ''}".rstrip(), "ok", "accepted"
                else:
                    v = f"not accepted yet; same since {st.clock(sess.macs[mid])}"
                    sev, state = "info", "not accepted"
            else:
                why = "an accepted one" if accepted else \
                    f"the one seen first (since {st.clock(sess.first)})"
                v, sev, state = "CHANGED: ARP spoofing / a new router?", "crit", "CHANGED"
                checks.append({
                    "key": f"gw_changed:{id8}", "sev": "crit",
                    "title": f"LAN: router MAC changed on network {id8} (ARP spoofing?)",
                    "detail": (f"router {s.up.gw} on {s.up.dev}: its MAC is not {why}. A new "
                               f"router of your own: {ACCEPT} (tty3)")[:300],
                    "hold": HOLD, **box_ref("lan", "router MAC"),
                    "why": "the router's MAC is not the trusted one: a device may pretend "
                           "to be the router (ARP spoofing), or it is a new router",
                    "check": "the MAC on the router's label or its web page; a new router "
                             f"of your own: {ACCEPT} (tty3)"})
            items.append({"k": "router MAC", "v": v, "sev": sev})
        # trusted now: accepted for this network, else the first one seen (an accept during
        # the run turns a changed one white)
        trusted = set(accepted) or {sess.first_mid}
        if s.gw_mac and lan.mac_id(key, s.gw_mac) in trusted:
            router_mac = s.gw_mac.lower()
        bad = sum(1 for m in sess.macs if m not in trusted)
        items.append({"k": "MACs seen", "v": f"{len(sess.macs)} this session, {bad} not trusted",
                      "sev": "crit" if bad else "ok"})
        dups = sorted({ip for ip, mac, dev in s.arp
                       if s.gw_mac and dev == s.up.dev and mac == s.gw_mac and ip != s.up.gw},
                      key=ipaddress.IPv4Address)
        if dups:
            items.append({"k": "same MAC", "v": "also " + ", ".join(dups[:3])
                          + (f" +{len(dups) - 3}" if len(dups) > 3 else ""), "sev": "crit"})
            for ip in dups[:10]:
                checks.append({
                    "key": f"mac_dup:{ip}", "sev": "crit",
                    "title": f"LAN: the router's MAC also answers for {ip} (ARP spoofing?)",
                    "detail": (f"router {s.up.gw} on {s.up.dev}: the same MAC is in the ARP "
                               f"table for {ip}")[:300], "hold": HOLD,
                    **box_ref("lan", "same MAC"),
                    "why": "one MAC answers for the router and another address: a sign of "
                           "ARP spoofing",
                    "check": f"ip neigh (the ARP table); which device has {ip} (router page)"})
        else:
            items.append({"k": "same MAC", "v": "no other address"})
        if not accepted:
            items.append({"k": "accept", "v": f"{ACCEPT} (tty3)", "sev": "info"})
            status_sev = "info"
        summary = f"{kind} {id8}: router {state}"

    rows, rogue, rogue_ips = [], 0, set()
    for g in sorted(st.dhcp, key=lambda g: g["last"], reverse=True):
        own = up = None
        if g["iface"].startswith("virbr"):
            own, up = own_at_answer(st, s, g, now), bool(st.iface_up(g["iface"]))
        what, sev = judge(g, s, st.since, st.dhcp_ok, own, up)
        k = (g["iface"], g["server"])
        last, n24 = st.dhcp_seen.get(k, (None, 0))
        if sev == "crit":
            rogue += 1
            rogue_ips.add(g["server"])          # the listener's rule: no second alert
            if last is None or g["last"] > last:
                checks.append({
                    "key": f"dhcp_rogue:{g['iface'] or 'none'}:{g['server']}", "sev": "crit",
                    "title": f"LAN: DHCP server {g['server']} on {g['iface'] or '?'}: "
                             f"{'not this host' if what.endswith('bridge?') else 'not the router'}"
                             " (rogue DHCP?)",
                    "detail": (f"{g['n24']} answer(s) in 24 h ({', '.join(g['types'])}), "
                               f"{g['nh']} this hour. Fine (a Pi-hole, a second router): "
                               "[modules.lan] dhcp_ok in /etc/sectop/config.toml")[:300],
                    "n": max(1, g["n24"] - n24), "at": g["last"], "hold": HOLD,
                    **box_ref("dhcp", f"{g['iface']}|{g['server']}"),
                    "why": "a DHCP server that should not answer did: it can hand out a "
                           "false router or DNS",
                    "check": f"which device has {g['server']} (router page); fine (a Pi-hole, "
                             "a second router): dhcp_ok in /etc/sectop/config.toml"})
        st.dhcp_seen[k] = (g["last"], g["n24"])
        rows.append({"cells": [f"{g['last']:.3f}", str(g["n24"]), str(g["nh"]),
                               g["iface"] or "?", g["server"], what], "sev": sev,
                     "id": f"{g['iface']}|{g['server']}",
                     "detail": [{"k": "types", "v": ", ".join(g["types"]) or "-"},
                                {"k": "first", "v": st.stamp(g["first"])},
                                {"k": "rule", "v": "uplink: the router only; VM bridge: this "
                                                   "host only (its address when the answer "
                                                   "came); dhcp_ok in config"}]})
    live = {(g["iface"], g["server"]) for g in st.dhcp}
    st.dhcp_seen = {k: v for k, v in st.dhcp_seen.items() if k in live}
    st.dhcp_own = {k: v for k, v in st.dhcp_own.items() if k in live}
    scan = scan_for(st, s)
    port_panel = []
    if s.up is not None:
        if scan is None:
            items.append({"k": "port scan", "v": f"none for this network: {SCAN_CMD} "
                                                 "(hardening repo, tty3)", "sev": "info"})
        else:
            when, _, devs = scan
            port_panel = port_rows(devs, st.stamp)
            nh = sum(1 for d in devs for r in d["risks"] if r[0] == "high")
            nm = sum(1 for d in devs for r in d["risks"] if r[0] == "medium")
            items.append({"k": "port scan",
                          "v": f"{st.stamp(when)}: {len(devs)} device(s), "
                               f"{sum(len(d['open']) for d in devs)} open, {nh} high / {nm} "
                               "medium risk (ports box)",
                          "sev": "warn" if nh else ("info" if nm else "ok")})
            days = int(max(0.0, now - when) // 86400)
            if accepted and days >= SCAN_DAYS:      # my network only; nothing scans by itself
                items.append({"k": "scan due", "v": f"last one {days} days ago: {SCAN_CMD} "
                                                    "(hardening repo, tty3)", "sev": "warn"})
                checks.append({
                    "key": "scan_due", "sev": "warn",
                    "title": f"LAN port scan due (last one {days} days ago)",
                    "detail": f"network {nid[:8]}, last scan {st.stamp(when)}",
                    **box_ref("lan", "scan due"),
                    "why": f"a reminder: more than {SCAN_DAYS} days since the last scan of "
                           "this network (sectop never scans by itself)",
                    "check": f"{SCAN_CMD} (hardening repo, tty3)"})
    if st.ports_note:
        notes.append(st.ports_note)
    rtr = None
    if s.up is not None:
        rtr = landev.router_for(st.routers, s.gw_mac, s.up.gw)
        ritem = router_item(st, s, rtr)
        if ritem:
            items.append(ritem)
    if st.router_note:
        notes.append(st.router_note)
    dev_panel, dev_new, rule_panel = [], 0, []
    if s.up is not None:
        item, dev_panel, parts = devices_item(st, s, key, nid, scan[2] if scan else [], now,
                                              router_mac, rogue_ips, rtr)
        items.append(item)
        dev_new = sum(1 for r in dev_panel if "NEW" in r["cells"][DEV_IS])
        if parts is None:
            items.append({"k": "attack rules", "v": "not watched: no usable device list "
                                                    "(row devices)", "sev": "info",
                          "detail": rules_detail([], False, router_mac is not None)})
        else:
            rule_panel, rchecks = rule_rows(st, key, nid, parts, scan[2] if scan else [])
            checks += rchecks
            nc = sum(1 for r in rule_panel if r["sev"] == "crit")
            nw = sum(1 for r in rule_panel if r["sev"] == "warn")
            v = (f"{nc} red, {nw} yellow (rules box)" if nc or nw else
                 f"{len(lanrules.RULES) - 1} watched, none hit (enter: the list)")
            if router_mac is None:
                v += "; router MAC not known yet: router rules wait"
            items.append({"k": "attack rules", "v": v,
                          "sev": "crit" if nc else ("warn" if nw else "ok"),
                          "detail": rules_detail(rule_panel, True, router_mac is not None)})
    items.append({"k": "DHCP 24 h", "v": f"{len(st.dhcp)} server(s), {rogue} rogue"
                  if not st.sum_note else "not watched (no ids summary)",
                  "sev": "crit" if rogue else ("info" if st.sum_note else "ok")})
    for n in notes:
        items.append({"k": "note", "v": n, "sev": "warn"})

    worst = max((RANK[c["sev"]] for c in checks), default=0)
    rule_warn = any(r["sev"] == "warn" for r in rule_panel)
    if worst >= RANK["crit"]:
        status = "crit"
    elif worst >= RANK["warn"] or any(n for n in s.notes + [st.files_note]) or dev_new \
            or rule_warn:
        status = "warn"
    elif status_sev == "info" or st.sum_note:
        status = "info"
    else:
        status = "ok"
    summary += f" | DHCP {len(st.dhcp)} server(s)" + (f", {rogue} ROGUE" if rogue else "")
    if dev_panel:
        summary += f" | {len(dev_panel)} device(s)" + (f", {dev_new} NEW" if dev_new else "")
    if rule_panel:
        nc = sum(1 for r in rule_panel if r["sev"] == "crit")
        nw = sum(1 for r in rule_panel if r["sev"] == "warn")
        if nc or nw:
            summary += f" | rules {nc} red, {nw} yellow"
    panels = [
        {"id": "lan", "title": "lan  this network: router, its MAC, DHCP", "type": "kv",
         "items": items},
        {"id": "dhcp", "title": f"dhcp  servers that answered, last 24 h: {len(rows)}",
         "type": "table", "columns": list(DHCP_COLUMNS), "types": list(DHCP_TYPES),
         "rows": rows},
    ]
    if dev_panel:
        panels.append({"id": "devices", "title": f"devices  on this network, from what they "
                                                 f"broadcast and the router's list: "
                                                 f"{len(dev_panel)} (enter: names, router, "
                                                 "ports, scan commands)",
                       "type": "table", "columns": list(DEV_COLUMNS),
                       "types": list(DEV_TYPES), "rows": dev_panel})
    if rule_panel:
        panels.append({"id": "rules", "title": f"rules  attack signs on this network: "
                                               f"{len(rule_panel)} (enter: why, what to "
                                               "check)",
                       "type": "table", "columns": list(RULE_COLUMNS),
                       "types": list(RULE_TYPES), "rows": rule_panel})
    if port_panel:
        panels.append({"id": "ports", "title": f"ports  last port scan of this network: "
                                               f"{len(port_panel)} device(s) (enter: what is "
                                               "open, what to do)",
                       "type": "table", "columns": list(PORT_COLUMNS),
                       "types": list(PORT_TYPES), "rows": port_panel})
    panels.append(rules_help())
    return {"v": 2, "status": status, "summary": summary, "panels": panels, "events": [],
            "checks": checks[:50]}
