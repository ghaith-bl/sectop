"""sectop lan listener: sectop-lanwatch.service (step L1, 2026-11-30). docs/modules/lan.md

What: the devices on the LAN, from what they say to everyone (passive discovery, NIST SP
800-115 section 4: the precedent is arpwatch / passive asset discovery). Listen only:
this process never sends a frame (its socket is a receive-only packet socket; the unit
allows no IP socket at all, IPAddressDeny=any).

How:
- one AF_PACKET socket bound to the uplink only (core/lan.py uplink(): never a tunnel,
  never a VM bridge), opened with protocol 0 (nothing queued) and bound only after a
  classic BPF filter is attached and locked (SO_LOCK_FILTER): the kernel passes only
  ARP, frames sent to a group address (broadcast / multicast: what every device on the
  LAN receives anyway: mDNS, SSDP, NetBIOS, LLMNR, WS-Discovery, IGMP / MLD, a vendor's
  discovery port, LLDP ...) and DHCP sent to this host (udp 67 / 68). Frames this host
  sends are dropped in the filter and by PACKET_IGNORE_OUTGOING; everything else sent to
  this host is dropped too. So this host's own traffic (the tunnel, the browser) never
  reaches this process. (2026-11-30: first filter kept 7 group ports only; a TV that sent
  none of them was not seen.)
- each frame: core/lanparse.py (headers + names only, no payload kept)
- per network (uplink device, router address, subnet, Wi-Fi name in memory only): a
  device list keyed by MAC, since this network came up; the answer-side counters for the
  detection rules (step L3, core/lanrules.py): ARP (an address with two MACs, a MAC with
  many addresses, gratuitous ARP bursts, ARP sender != frame sender), DHCP servers and DISCOVER rates, who answers which names
  (mDNS / LLMNR / NBNS), IPv6 router advertisements
- every INTERVAL s (when something changed, else every ALIVE s):
  /run/sectop-lanwatch/devices.json, dir 0750 sectop-lanwatch:sectop-feed, file 0640
  (core/statefile.py). The collector reads it through group sectop-feed.

Privacy: the MACs and names of devices on my own LAN, kept on this machine only (tmpfs,
gone at reboot): Ghaith 2026-11-29, MAC shown in sectop's device detail. No Wi-Fi name
in the file. Nothing is written to disk.

Who: system user sectop-lanwatch, group sectop-feed, CAP_NET_RAW only (ambient, bounding
set), no other capability, AF_PACKET + AF_NETLINK only (nl80211: the Wi-Fi name, the
question `iw dev` asks), no IP address, read-only file system.

systemd: /usr/bin/python3 -I -B /usr/local/lib/sectop/bin/sectop-lanwatch
"""

import array
import collections
import hashlib
import ipaddress
import os
import select
import signal
import socket
import stat
import struct
import sys
import time

from core import lan, lanparse, statefile
from core.sanitize import display

RUN_DIR = "/run/sectop-lanwatch"
FILE = "devices.json"
OWNER = "sectop-lanwatch"        # the unit's User=
GROUP = "sectop-feed"            # unit Group=: helper -> collector only
VERSION = 1
INTERVAL = 2.0                   # write at most this often
ALIVE = 30.0                     # and at least this often (the collector: MAX_AGE)
UPLINK_EVERY = 5.0               # uplink + Wi-Fi name checked
BATCH = 512                      # frames read per wake-up
RATE = 2000                      # frames parsed per second at most (a broadcast storm)
FRAME_MAX = 9216
MAX_DEVICES = 256
MAX_IPS = 8
MAX_NAMES = 16
MAX_TAGS = 16
MAX_ASKS = 8
MAX_IP_MACS = 4
MAX_SERVERS = 16
MAX_ANSWERERS = 32
MAX_ANSWER_NAMES = 32
MAX_RA = 8
GARP_KEEP = 256                  # gratuitous ARP times kept per MAC
HOUR = 3600.0

ETH_P_ALL = 0x0003
SOL_PACKET = 263
PACKET_STATISTICS = 6
PACKET_IGNORE_OUTGOING = 23
SO_ATTACH_FILTER = 26
SO_LOCK_FILTER = 44
PACKET_OUTGOING = 4


class Quit(BaseException):
    pass


# --- classic BPF --------------------------------------------------------------------------
# struct sock_filter { u16 code; u8 jt; u8 jf; u32 k; }  (linux/filter.h)
LD_W_ABS, LD_H_ABS, LD_B_ABS = 0x20, 0x28, 0x30
LD_H_IND = 0x48
LDX_B_MSH = 0xB1
JEQ, JSET, JGE, JGT = 0x15, 0x45, 0x35, 0x25
RET = 0x06
SKF_AD_PKTTYPE = 0xFFFFF000 + 4  # SKF_AD_OFF + SKF_AD_PKTTYPE: the frame's packet type

DHCP_PORTS = (67, 68)


def _program() -> list:
    """The filter as (code, jt, jf, k) with jt / jf as label names or None (next).
    Kept: ARP; any frame sent to a group address (broadcast / multicast: every device on
    the LAN gets it); IPv4 UDP 67 / 68 (DHCP, also sent to this host only). Dropped: this
    host's own frames, and everything else sent to this host (its own traffic)."""
    p = [
        (LD_W_ABS, None, None, SKF_AD_PKTTYPE),
        (JEQ, "drop", None, PACKET_OUTGOING),       # this host's own frames
        (LD_H_ABS, None, None, 12),                 # ethertype
        (JEQ, "keep", None, 0x0806),                # ARP
        (LD_B_ABS, None, None, 0),
        (JSET, "keep", None, 1),                    # sent to a group address
        (LD_H_ABS, None, None, 12),
        (JEQ, None, "drop", 0x0800),
        # sent to this host: only DHCP (IPv4 UDP, not a fragment, port 67 / 68)
        (LD_B_ABS, None, None, 23),
        (JEQ, None, "drop", 17),
        (LD_H_ABS, None, None, 20),
        (JSET, "drop", None, 0x3FFF),
        (LDX_B_MSH, None, None, 14),
        (LD_H_IND, None, None, 14),                 # source port
    ]
    p += [(JEQ, "keep", None, port) for port in DHCP_PORTS]
    p += [(LD_H_IND, None, None, 16)]               # destination port
    p += [(JEQ, "keep", None, DHCP_PORTS[0]), (JEQ, "keep", "drop", DHCP_PORTS[1])]
    p += [("keep", RET, None, None, 0xFFFF),
          ("drop", RET, None, None, 0)]
    return p


def assemble(prog: list) -> list:
    """Labels -> relative jumps. -> [(code, jt, jf, k)]. ValueError on a bad label or a
    jump that does not fit in 8 bits (or goes backwards)."""
    labels, rows = {}, []
    for ins in prog:
        if isinstance(ins[0], str):
            if ins[0] in labels:
                raise ValueError(f"label {ins[0]} twice")
            labels[ins[0]] = len(rows)
            ins = ins[1:]
        rows.append(ins)
    out = []
    for n, (code, jt, jf, k) in enumerate(rows):
        def rel(target):
            if target is None:
                return 0
            if target not in labels:
                raise ValueError(f"no label {target}")
            off = labels[target] - n - 1
            if not 0 <= off <= 255:
                raise ValueError(f"jump {n} -> {target}: {off}")
            return off
        out.append((code, rel(jt), rel(jf), k))
    return out


FILTER = assemble(_program())


def attach_filter(sock, rows: list) -> None:
    """SO_ATTACH_FILTER (struct sock_fprog: u16 len, pointer) + SO_LOCK_FILTER. The
    instructions live in an array: its buffer_info() gives the address, no ctypes."""
    buf = array.array("B", b"".join(struct.pack("=HBBI", *r) for r in rows))
    addr, _ = buf.buffer_info()
    fprog = struct.pack("@HP", len(rows), addr)
    sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)
    sock.setsockopt(socket.SOL_SOCKET, SO_LOCK_FILTER, 1)
    del buf                                          # the kernel has its own copy now


def open_capture(dev: str):
    """Receive-only packet socket on dev: nothing queued before the filter (protocol 0),
    filter attached + locked, outgoing frames ignored, then bound to dev for all types."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW | socket.SOCK_CLOEXEC, 0)
    try:
        attach_filter(s, FILTER)
        try:
            s.setsockopt(SOL_PACKET, PACKET_IGNORE_OUTGOING, 1)
        except OSError:
            pass                                     # kernel < 4.20: the filter drops them
        s.bind((dev, ETH_P_ALL))
        s.setblocking(False)
    except BaseException:
        s.close()
        raise
    return s


def stats(sock) -> tuple:
    """(packets, drops) since the last call (the kernel resets them on read)."""
    try:
        return struct.unpack("=II", sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
    except OSError:
        return (0, 0)


# --- the network --------------------------------------------------------------------------

def own_mac(dev: str, root: str = "/sys/class/net") -> str:
    try:
        with open(os.path.join(root, dev, "address"), encoding="ascii") as f:
            mac = f.read(64).strip().lower()
    except (OSError, UnicodeDecodeError):
        return ""
    return mac if lan.MAC_RE.fullmatch(mac) else ""


def network(route=lan.ROUTE, ssid_of=lan.wifi_ssid):
    """-> (Uplink or None, session key). The key changes when the uplink device, router,
    subnet or Wi-Fi name changes; the Wi-Fi name only as a hash, in memory."""
    try:
        up = lan.uplink(lan.parse_route(lan.read_proc(route)))
    except OSError:
        up = None
    if up is None:
        return None, ""
    try:
        ssid = ssid_of(up.dev) or b""
    except (OSError, ValueError):
        ssid = b"?"
    h = hashlib.sha256(b"\0".join((up.dev.encode(), up.gw.encode(), up.subnet.encode(), ssid)))
    return up, h.hexdigest()[:16]


# --- what was seen ------------------------------------------------------------------------

class Device:
    __slots__ = ("mac", "first", "last", "n", "how", "ips", "ip6", "names", "info", "tags",
                 "asks")

    def __init__(self, mac: str, now: float):
        self.mac, self.first, self.last, self.n = mac, now, now, 0
        self.how = {}                    # proto -> count
        self.ips, self.ip6, self.names = {}, {}, {}      # value -> last seen
        self.info, self.tags, self.asks = {}, set(), []


def _put(d: dict, key, now: float, cap: int) -> None:
    if key in d or len(d) < cap:
        d[key] = now
    else:                                # full: the oldest goes
        old = min(d, key=d.get)
        del d[old]
        d[key] = now


class Inventory:
    """One network since it came up: devices + the counters the rules need."""

    def __init__(self, now: float, self_mac: str = "", subnet: str = ""):
        self.since, self.self_mac = now, self_mac
        try:
            self.net = ipaddress.IPv4Network(subnet) if subnet else None
        except ValueError:
            self.net = None
        self.devices = {}                # mac -> Device
        self.evicted = 0
        self.ip_macs = {}                # ip -> {mac: [first, last, n]}
        self.garp = {}                   # mac -> deque of times
        self.mismatch = {}               # frame mac -> {"sha": .., "n": .., "last": ..}
        self.servers = {}                # (mac, ip) -> {...}: DHCP servers
        self.discover = collections.deque()   # (minute, chaddr)
        self.answers = {}                # (mac, proto) -> {"names": {name: addr}, "n", "last"}
        self.ra = {}                     # mac -> {...}
        self.counts = collections.Counter()

    def device(self, mac: str, now: float):
        if mac == self.self_mac or not lan.MAC_RE.fullmatch(mac) or mac == "00:00:00:00:00:00":
            return None
        d = self.devices.get(mac)
        if d is None:
            if len(self.devices) >= MAX_DEVICES:
                old = min(self.devices.values(), key=lambda x: x.last)
                del self.devices[old.mac]
                self.evicted += 1
            d = self.devices[mac] = Device(mac, now)
        return d

    def usable(self, ip: str) -> bool:
        """A device's own IPv4 address: not 0.0.0.0, a group, a broadcast or loopback.
        Outside this subnet is fine: a guest network's devices whose broadcasts the router
        passes to this one (2026-11-29) have their own subnet (the collector marks them)."""
        try:
            a = ipaddress.IPv4Address(ip)
        except ValueError:
            return False
        if a.is_unspecified or a.is_multicast or a.is_loopback or a.packed == b"\xff" * 4:
            return False
        return self.net is None or a != self.net.broadcast_address

    def bind(self, ip: str, mac: str, now: float) -> None:
        """address <-> MAC, for "an address that flips between MACs"."""
        if not self.usable(ip) or mac == self.self_mac:
            return
        m = self.ip_macs.get(ip)
        if m is None:
            if len(self.ip_macs) >= 4 * MAX_DEVICES:
                return
            m = self.ip_macs[ip] = {}
        e = m.get(mac)
        if e is None:
            if len(m) >= MAX_IP_MACS:
                old = min(m, key=lambda k: m[k][1])
                del m[old]
            e = m[mac] = [now, now, 0]
        e[1], e[2] = now, e[2] + 1

    def add(self, s, now: float) -> None:
        self.counts[s.proto] += 1
        if s.mac == self.self_mac:
            return
        if s.arp is not None:
            self._arp(s, now)
        if s.dhcp is not None:
            self._dhcp(s, now)
            if s.dhcp["type"] in lanparse.DHCP_CLIENT:
                d = self.device(s.dhcp["chaddr"], now)      # the client, not a relay
                self._fill(d, s, now, ip=s.ip)
                return
            if s.dhcp["type"] == "ack" and self.usable(s.dhcp["yiaddr"]):
                c = self.device(s.dhcp["chaddr"], now)
                if c is not None:
                    _put(c.ips, s.dhcp["yiaddr"], now, MAX_IPS)
                    self.bind(s.dhcp["yiaddr"], c.mac, now)
        if s.ra is not None:
            self._ra(s, now)
        if s.answers:
            self._answers(s, now)
        d = self.device(s.mac, now)
        self._fill(d, s, now, ip=s.ip)

    def _fill(self, d, s, now: float, ip: str) -> None:
        if d is None:
            return
        d.last, d.n = now, d.n + 1
        d.how[s.proto] = d.how.get(s.proto, 0) + 1
        if self.usable(ip):
            _put(d.ips, ip, now, MAX_IPS)
            if s.proto != "dhcp":
                self.bind(ip, d.mac, now)
        if s.ip6:
            _put(d.ip6, s.ip6, now, MAX_IPS)
        for name, how in s.names:
            _put(d.names, (name, how), now, MAX_NAMES)
        for k, v in s.info.items():
            if v:
                d.info[k] = v
        for t in s.tags:
            if len(d.tags) < MAX_TAGS:
                d.tags.add(t)
        for a in s.asks:
            if a not in d.asks:
                if len(d.asks) >= MAX_ASKS:
                    d.asks.pop(0)
                d.asks.append(a)

    def _arp(self, s, now: float) -> None:
        op, sha, spa, _, _, grat, mism = s.arp
        if mism:
            e = self.mismatch.get(s.mac)
            if e is None and len(self.mismatch) < MAX_DEVICES:   # a flood of frame MACs
                e = self.mismatch[s.mac] = {"sha": sha, "n": 0, "last": now}
            if e is not None:
                e["sha"], e["n"], e["last"] = sha, e["n"] + 1, now
        if grat:
            q = self.garp.get(sha)
            if q is None:
                if len(self.garp) >= MAX_DEVICES:
                    return
                q = self.garp[sha] = collections.deque(maxlen=GARP_KEEP)
            q.append(now)
        if sha != s.mac and spa != "0.0.0.0":
            self.bind(spa, sha, now)     # what the ARP claims, even when the frame differs

    def _dhcp(self, s, now: float) -> None:
        x = s.dhcp
        if x["type"] in lanparse.DHCP_SERVER:
            key = (s.mac, s.ip)
            e = self.servers.get(key)
            if e is None:
                if len(self.servers) >= MAX_SERVERS:
                    return
                e = self.servers[key] = {"server_id": x["server_id"], "types": set(),
                                         "first": now, "last": now, "n": 0}
            e["types"].add(x["type"])
            e["last"], e["n"] = now, e["n"] + 1
            if x["server_id"]:
                e["server_id"] = x["server_id"]
        elif x["type"] == "discover":
            self.discover.append((int(now // 60), x["chaddr"]))
            lo = int(now // 60) - 60
            while self.discover and (self.discover[0][0] < lo or len(self.discover) > 20000):
                self.discover.popleft()

    def _answers(self, s, now: float) -> None:
        key = (s.mac, s.proto)
        e = self.answers.get(key)
        if e is None:
            if len(self.answers) >= MAX_ANSWERERS:
                return
            e = self.answers[key] = {"ip": s.ip or s.ip6, "names": {}, "n": 0, "last": now}
        e["n"], e["last"] = e["n"] + 1, now
        for name, addr in s.answers:
            if name in e["names"] or len(e["names"]) < MAX_ANSWER_NAMES:
                e["names"][name] = addr

    def _ra(self, s, now: float) -> None:
        e = self.ra.get(s.mac)
        if e is None:
            if len(self.ra) >= MAX_RA:
                return
            e = self.ra[s.mac] = {"first": now, "n": 0}
        e.update(ip6=s.ip6, lifetime=s.ra["lifetime"], flags=s.ra["flags"],
                 prefixes=s.ra["prefixes"], rdnss=s.ra["rdnss"], last=now)
        e["n"] += 1

    # --- the summary ----------------------------------------------------------------------

    def doc_devices(self) -> list:
        out = []
        for d in sorted(self.devices.values(), key=lambda d: d.last, reverse=True):
            names = sorted(d.names.items(), key=lambda kv: kv[1], reverse=True)
            out.append({
                "mac": d.mac, "random": bool(int(d.mac[:2], 16) & 2),
                "first": d.first, "last": d.last, "n": d.n,
                "how": dict(sorted(d.how.items())),
                "ips": sorted(d.ips, key=d.ips.get, reverse=True),
                "ip6": sorted(d.ip6, key=d.ip6.get, reverse=True),
                "names": [[n, how] for (n, how), _ in names],
                "info": dict(sorted(d.info.items())),
                "tags": sorted(d.tags), "asks": list(d.asks)})
        return out

    def doc_rules(self, now: float) -> dict:
        flips = [{"ip": ip, "macs": [[mac, *e] for mac, e in
                                     sorted(m.items(), key=lambda kv: kv[1][1], reverse=True)]}
                 for ip, m in sorted(self.ip_macs.items()) if len(m) > 1]
        garp = []
        for mac, q in self.garp.items():
            recent = [t for t in q if t > now - HOUR]
            if not recent:
                continue
            j, top = 0, 0
            for i, t in enumerate(recent):           # most in any 60 s window
                while recent[j] < t - 60:
                    j += 1
                top = max(top, i - j + 1)
            garp.append({"mac": mac, "n1h": len(recent), "max60": top, "last": recent[-1]})
        minute = int(now // 60)
        per = {}
        for mnt, chaddr in self.discover:
            per.setdefault(mnt, []).append(chaddr)
        disc = {"now": len(per.get(minute, [])), "now_macs": len(set(per.get(minute, []))),
                "max": max((len(v) for v in per.values()), default=0),
                "max_macs": max((len(set(v)) for v in per.values()), default=0)}
        per_mac = {}                                  # mac -> {ip: last}, last hour
        for ip, m in self.ip_macs.items():
            for mac, e in m.items():
                if e[1] > now - HOUR:
                    per_mac.setdefault(mac, {})[ip] = e[1]
        claims = [{"mac": mac, "ips": sorted(ips, key=ips.get, reverse=True)[:MAX_IPS],
                   "last": max(ips.values())}
                  for mac, ips in sorted(per_mac.items()) if len(ips) > 1][:MAX_DEVICES]
        return {
            "flips": flips,
            "claims": claims,
            "garp": sorted(garp, key=lambda g: g["last"], reverse=True),
            "mismatch": [{"mac": mac, **e} for mac, e in sorted(self.mismatch.items())],
            "dhcp_servers": [{"mac": mac, "ip": ip, "server_id": e["server_id"],
                              "types": sorted(e["types"]), "first": e["first"],
                              "last": e["last"], "n": e["n"]}
                             for (mac, ip), e in sorted(self.servers.items())],
            "dhcp_discover": disc,
            "answers": [{"mac": mac, "proto": proto, "ip": e["ip"], "n": e["n"],
                         "last": e["last"], "names": [[k, v] for k, v in sorted(e["names"].items())]}
                        for (mac, proto), e in sorted(self.answers.items())],
            "ra": [{"mac": mac, **e} for mac, e in sorted(self.ra.items())],
        }


def make_doc(now: float, started: float, up, inv, note: str, st: dict) -> dict:
    d = {"v": VERSION, "ts": now, "started": started, "note": note, "up": None,
         "since": None, "stats": dict(st), "devices": [], "rules": None}
    if up is not None and inv is not None:
        d["up"] = {"dev": up.dev, "gw": up.gw, "subnet": up.subnet}
        d["since"] = inv.since
        d["stats"]["by"] = dict(sorted(inv.counts.items()))
        d["stats"]["evicted"] = inv.evicted
        d["devices"] = inv.doc_devices()
        d["rules"] = inv.doc_rules(now)
    return d


# --- the loop -----------------------------------------------------------------------------

def _log(msg: str) -> None:
    print(f"sectop-lanwatch: {display(msg)}", file=sys.stderr, flush=True)


class Watch:
    """The listener: uplink checks, the socket, the inventory, the summary file."""

    def __init__(self, out: str, opener=open_capture, net=network, mac_of=own_mac,
                 write=statefile.write, wall=time.time, mono=time.monotonic, log=_log):
        self.out, self.opener, self.net, self.mac_of = out, opener, net, mac_of
        self.write, self.wall, self.mono, self.log = write, wall, mono, log
        self.started = wall()
        self.sock, self.dev, self.key, self.up, self.inv = None, None, None, None, None
        self.note, self.problem = "", None
        self.st = {"frames": 0, "parsed": 0, "bad": 0, "skipped": 0, "kernel": 0,
                   "kernel_drops": 0}
        self.checked = -1e9
        self.written, self.last_doc = 0.0, None
        self.window, self.in_window = 0.0, 0

    def close(self) -> None:
        if self.sock is not None:
            self.sock.close()
            self.sock = None

    def check_uplink(self) -> None:
        now = self.mono()
        if now - self.checked < UPLINK_EVERY:
            return
        self.checked = now
        up, key = self.net()
        if key == self.key and (self.sock is not None or up is None):
            self.up = up
            return
        self.close()
        self.key, self.up, self.inv = key, up, None
        if up is None:
            self.note = "no uplink (not connected)"
            return
        try:
            self.sock = self.opener(up.dev)
            self.dev = up.dev
            self.note = ""
        except OSError as e:
            self.note = f"capture on {up.dev}: {e.strerror or e}"
            self.key = None                          # try again at the next check
            return
        self.inv = Inventory(self.wall(), self.mac_of(up.dev), up.subnet)
        self.log(f"listening on {up.dev} (router {up.gw}, subnet {up.subnet or '?'})")

    def read(self, parse=lanparse.parse) -> int:
        """Frames waiting on the socket (at most BATCH). -> frames read."""
        n = 0
        while n < BATCH and self.sock is not None:
            try:
                frame, addr = self.sock.recvfrom(FRAME_MAX)
            except (BlockingIOError, InterruptedError):
                break
            except OSError as e:                     # ENETDOWN / ENXIO: the device went
                self.note = f"capture on {self.dev}: {e.strerror or e}"   # down or away
                self.log(self.note)
                self.close()
                self.key, self.inv = None, None
                self.checked = -1e9                  # look again at once
                break
            n += 1
            self.st["frames"] += 1
            if len(addr) > 2 and addr[2] == PACKET_OUTGOING:
                continue
            t = self.mono()
            if t - self.window >= 1.0:
                self.window, self.in_window = t, 0
            self.in_window += 1
            if self.in_window > RATE:
                self.st["skipped"] += 1
                continue
            s = parse(frame)
            if s is None:
                self.st["bad"] += 1
                continue
            self.st["parsed"] += 1
            if self.inv is not None:
                self.inv.add(s, self.wall())
        return n

    def flush(self) -> None:
        if self.sock is not None:
            p, d = stats(self.sock)
            self.st["kernel"] += p
            self.st["kernel_drops"] += d
        now = self.wall()
        doc = make_doc(now, self.started, self.up, self.inv, self.note, self.st)
        same = self.last_doc is not None and {**doc, "ts": 0} == {**self.last_doc, "ts": 0}
        if same and now - self.written < ALIVE:
            return
        try:
            self.write(self.out, doc, 0o640)
            self.written, self.last_doc, err = now, doc, None
        except (OSError, statefile.StateError) as e:
            err = f"{self.out}: {type(e).__name__}: {e}"
        if err != self.problem:
            self.log(err or "writing again")
            self.problem = err

    def run(self, stop=lambda: False, wait=select.select) -> None:
        last_flush = -1e9
        while not stop():
            self.check_uplink()
            timeout = 1.0
            if self.sock is not None:
                r, _, _ = wait([self.sock], [], [], timeout)
                if r:
                    self.read()
            else:
                wait([], [], [], timeout)
            if self.mono() - last_flush >= INTERVAL:
                last_flush = self.mono()
                self.flush()


def prepare(path: str, uid: int, gid: int) -> None:
    """The runtime dir systemd made (RuntimeDirectory=, User= / Group=): mine, my group,
    0750. OSError / ValueError."""
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid:
        raise ValueError(f"{path}: not a directory owned by uid {uid}")
    if st.st_gid != gid:
        raise ValueError(f"{path}: group {st.st_gid}, not my group {gid}: check Group=")
    os.chmod(path, 0o750, follow_symlinks=False)


def _term(signum, frame):
    raise Quit


def main(argv: list | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv:
        print("usage: sectop-lanwatch   (run by sectop-lanwatch.service)", file=sys.stderr)
        return 2
    if os.geteuid() == 0:
        _log(f"refusing to run as root: runs as user {OWNER} (sectop-lanwatch.service)")
        return 2
    # no user / group name lookup: NSS may want an AF_UNIX socket, which the unit does not
    # allow. The runtime dir systemd made for User= / Group= is the check.
    try:
        prepare(RUN_DIR, os.getuid(), os.getgid())
    except (OSError, ValueError) as e:
        _log(f"{RUN_DIR}: {e} (RuntimeDirectory=sectop-lanwatch in the unit)")
        return 2
    signal.signal(signal.SIGTERM, _term)
    w = Watch(os.path.join(RUN_DIR, FILE))
    try:
        w.run()
    except (KeyboardInterrupt, Quit):
        pass
    finally:
        w.close()
    return 0
