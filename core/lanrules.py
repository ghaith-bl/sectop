"""LAN attack rules (step L3, 2026-11-30): what the lan listener counted -> signs of an
attack on this network. docs/modules/lan.md (Rules).

Red = act now (an attack technique is plainly at work), yellow = look at it (unusual, can
be harmless). Each rule: the MITRE ATT&CK technique, why it matters, what to check, and
the source of its data. Mapped from the plan of 2026-11-29 (claude notes: most used
techniques per security vendors' guidance).

Input: the `rules` part of /run/sectop-lanwatch/devices.json (core/lanwatch.py doc_rules),
written by a less trusted process from frames any device can forge: check_rules() checks
every field again (types, MACs, addresses, caps). evaluate() is pure: no I/O, no clock,
no key (the caller names devices: `who(mac)`), so every rule is tested on its own.

Thresholds: a number is the rule's own design (sectop), unless a source is named.
"""

import ipaddress
import re

from core import lan

HOUR = 3600.0
FRESH = 300.0                    # two devices active "at the same time": within 5 min
GARP_BURST = 10                  # gratuitous ARPs from one MAC in 60 s. RFC 5227 2.3: a
                                 # host announces twice (ANNOUNCE_NUM), 2 s apart; ARP
                                 # spoofing tools repeat every 1-2 s
CLAIMS = 3                       # addresses of this subnet one MAC claims in the last hour
STARVE_WARN, STARVE_CRIT = 20, 60    # DHCP DISCOVERs from distinct MACs in one minute
NAMES_MANY = {"mdns": 10, "llmnr": 3, "nbns": 3}    # distinct names one device answers for
FLOOD_NEW, FLOOD_WINDOW = 20, 600.0  # new MACs within 10 min (a list older than that)
OWN_KINDS = ("mdns host", "netbios", "dhcp host name", "llmnr host")
CHANGE_KINDS = ("dhcp host name", "mdns host", "netbios")
ANSWER_PROTOS = ("mdns", "llmnr", "nbns")

MAX_FLIPS = 1024
MAX_LIST = 256
MAX_SERVERS = 16
MAX_ANSWERERS = 32
MAX_NAMES = 32
MAX_RA = 8
MAX_FINDINGS = 40

# id -> title, ATT&CK, colour, why, check, source. Order = the rules box / help order.
RULES = {
    "arp_router": {
        "title": "a second MAC claims the router's address", "attack": "T1557.002",
        "colour": "red",
        "why": "two devices answer for the router at the same time: one pretends to be "
               "the router (ARP spoofing), so others send it their traffic",
        "check": "the router's MAC on its label / page; the device id in the devices box "
                 "(enter: MAC, maker); not yours: block it in the router's client list",
        "source": "lan listener: ARP (who claims which address)"},
    "arp_flip": {
        "title": "an address claimed by two MACs at the same time", "attack": "T1557.002",
        "colour": "yellow (red: one is the router's MAC)",
        "why": "two devices use one address together: an address conflict, or ARP "
               "spoofing of that device",
        "check": "which device has that address (router page); both device ids in the "
                 "devices box",
        "source": "lan listener: ARP + DHCP ACK"},
    "arp_claims": {
        "title": "one MAC claims many addresses", "attack": "T1557.002",
        "colour": f"yellow at {CLAIMS} (red: the router's MAC, 2)",
        "why": "one device answers for several addresses: ARP spoofing of several "
               "devices, or a device that changed its address a few times",
        "check": "the device in the devices box (addresses, maker); the router's client list",
        "source": "lan listener: ARP + DHCP ACK, last hour"},
    "garp_burst": {
        "title": "gratuitous ARP burst", "attack": "T1557.002",
        "colour": f"yellow at {GARP_BURST} in 60 s",
        "why": "a device announces its address again and again: ARP spoofing tools do "
               "this every 1-2 s (a normal device: twice, RFC 5227)",
        "check": "the device in the devices box; together with a red ARP rule: act",
        "source": "lan listener: ARP (sender address = target address)"},
    "arp_forged": {
        "title": "ARP sender is not the frame's sender", "attack": "T1557.002",
        "colour": "yellow",
        "why": "an ARP message names another MAC than the one that sent it: a forged ARP, "
               "or a Wi-Fi extender / mesh node that translates MACs",
        "check": "an extender or mesh node of yours: fine; else the device in the devices box",
        "source": "lan listener: ARP"},
    "dhcp_server": {
        "title": "DHCP server that is not the router", "attack": "T1557.003",
        "colour": "red (yellow: another network's server)",
        "why": "a DHCP server that should not answer did: it can hand out a false router "
               "or DNS, so traffic goes through it",
        "check": "which device has that address (router page); fine (a Pi-hole, a second "
                 "router): dhcp_ok in /etc/sectop/config.toml",
        "source": "lan listener: DHCP OFFER / ACK / NAK (frame MAC, address, option 54)"},
    "dhcp_starve": {
        "title": "DHCP starvation (many DISCOVERs from new MACs)", "attack": "T1557.003",
        "colour": f"yellow at {STARVE_WARN} MACs in a minute, red at {STARVE_CRIT}",
        "why": "a device asks for addresses with many made-up MACs to empty the router's "
               "pool, the first step before a rogue DHCP server takes over",
        "check": "the router's client list (many unknown entries); the dhcp row",
        "source": "lan listener: DHCP DISCOVER (client MAC), per minute, last hour"},
    "name_poison": {
        "title": "name poisoning (LLMNR / NBT-NS / mDNS)", "attack": "T1557.001",
        "colour": "red (yellow: many names)",
        "why": "a device answers for names that are not its own (or for wpad) and points "
               "them to itself: Responder-type attacks catch logins and passwords this way",
        "check": "the device in the devices box; Windows: LLMNR / NetBIOS off (group policy)",
        "source": "lan listener: mDNS / LLMNR / NBNS answers sent to everyone"},
    "ra_rogue": {
        "title": "IPv6 router advertisement not from the router", "attack": "T1557",
        "colour": "red (yellow: DNS only, or a MAC next to the router's)",
        "why": "a device offers itself as an IPv6 router or DNS server (mitm6-type): "
               "devices with IPv6 on send it their traffic or DNS questions",
        "check": "the device in the devices box; a Thread hub (smart lights, sensors) sends lifetime 0 "
                 "adverts without DNS: not counted",
        "source": "lan listener: ICMPv6 router advertisements"},
    "new_device": {
        "title": "new device on a network with my devices list", "attack": "inventory",
        "colour": "yellow",
        "why": "a device I have not accepted is on my network (or a device of mine "
               "changed its MAC)",
        "check": "mine: sudo ./install.sh --lan-devices-accept (tty3); not mine: the "
                 "router's client list, block it there",
        "source": "lan listener + /etc/sectop/lan-devices.txt"},
    "name_change": {
        "title": "a device of mine announces another name", "attack": "inventory",
        "colour": "yellow (row only, no alert)",
        "why": "one MAC with two host names: renamed, or another device using its MAC",
        "check": "the device in the devices box (names, maker)",
        "source": "lan listener: names (DHCP, mDNS, NetBIOS)"},
    "mac_flood": {
        "title": "many new MACs / device list full", "attack": "T1557",
        "colour": f"yellow at {FLOOD_NEW} new in 10 min, or list full",
        "why": "a flood of made-up MACs (MAC flooding, DHCP starvation) can push real "
               "devices out of the list and hide an attacker",
        "check": "the router's client list; the dhcp starvation rule",
        "source": "lan listener: device list (first seen, evicted)"},
    "ids_signs": {
        "title": "Suricata alerts from a LAN device", "attack": "T1046 T1190 T1210 T1110",
        "colour": "the alert's own (ids box)",
        "why": "a device on the LAN scans, attacks or shows malware traffic toward this "
               "laptop: signs it may be infected or used by someone",
        "check": "the ids box (its alerts, w = whois); the device's port scan",
        "source": "sectop-ids (Suricata ET + local rules), source = the device's address"},
    "risky_ports": {
        "title": "risky open service (last port scan)", "attack": "T1190 surface",
        "colour": "yellow (no alert: a scan is a snapshot)",
        "why": "telnet, UPnP, SMB, RDP, VNC, open databases: what attackers try first",
        "check": "the ports box (what to do per service)",
        "source": "/var/lib/lan-scan/summary.json (tools/lan-scan.py --ports)"},
    "evil_twin": {
        "title": "evil twin / rogue Wi-Fi", "attack": "T1557.004",
        "colour": "not watched yet (needs a Wi-Fi scan)",
        "why": "a fake access point with my Wi-Fi name",
        "check": "-", "source": "-"},
}


# --- the listener's counters, checked -----------------------------------------------------

def _num(v) -> float:
    if not isinstance(v, (int, float)) or isinstance(v, bool) or not 0 <= v < 1e11:
        raise ValueError("number required")
    return float(v)


def _int(v) -> int:
    if type(v) is not int or not 0 <= v <= 10 ** 12:
        raise ValueError("count required")
    return v


def _mac(v) -> str:
    if not isinstance(v, str) or not lan.MAC_RE.fullmatch(v):
        raise ValueError("MAC required")
    return v.lower()


def _ip4(v, empty: bool = False) -> str:
    if empty and v == "":
        return ""
    return str(ipaddress.IPv4Address(v if isinstance(v, str) else ""))


def _ip(v) -> str:
    if v == "":
        return ""
    return str(ipaddress.ip_address(v if isinstance(v, str) else ""))


_NAME_BAD = re.compile(r"[\x00-\x1f\x7f]")


def _name(v) -> str:
    if not isinstance(v, str):
        raise ValueError("name required")
    v = "".join(c for c in v if c.isprintable())[:64].strip()
    if not v or _NAME_BAD.search(v):
        raise ValueError("name required")
    return v


def _items(v, cap: int, one) -> list:
    """A list of objects, each checked by one(); bad ones dropped."""
    out = []
    for x in v[:cap] if isinstance(v, list) else []:
        try:
            if isinstance(x, dict):
                out.append(one(x))
        except (ValueError, TypeError, KeyError):
            continue
    return out


def _flip(x: dict) -> dict:
    macs = []
    for m in x["macs"][:4] if isinstance(x.get("macs"), list) else []:
        if isinstance(m, list) and len(m) == 4:
            try:
                macs.append((_mac(m[0]), _num(m[1]), _num(m[2]), _int(m[3])))
            except ValueError:
                continue
    return {"ip": _ip4(x["ip"]), "macs": macs}


def _claim(x: dict) -> dict:
    ips = [_ip4(i) for i in (x["ips"] if isinstance(x.get("ips"), list) else [])[:8]]
    return {"mac": _mac(x["mac"]), "ips": ips, "last": _num(x["last"])}


def _garp(x: dict) -> dict:
    return {"mac": _mac(x["mac"]), "n1h": _int(x["n1h"]), "max60": _int(x["max60"]),
            "last": _num(x["last"])}


def _mism(x: dict) -> dict:
    return {"mac": _mac(x["mac"]), "sha": _mac(x["sha"]), "n": _int(x["n"]),
            "last": _num(x["last"])}


def _server(x: dict) -> dict:
    types = [t for t in (x["types"] if isinstance(x.get("types"), list) else [])
             if t in ("offer", "ack", "nak")]
    return {"mac": _mac(x["mac"]), "ip": _ip4(x["ip"], empty=True),
            "server_id": _ip4(x["server_id"], empty=True), "types": types,
            "first": _num(x["first"]), "last": _num(x["last"]), "n": _int(x["n"])}


def _answer(x: dict) -> dict:
    if x.get("proto") not in ANSWER_PROTOS:
        raise ValueError("proto")
    names = []
    for n in x["names"][:MAX_NAMES] if isinstance(x.get("names"), list) else []:
        if isinstance(n, list) and len(n) == 2:
            try:
                names.append((_name(n[0]), _ip(n[1])))
            except ValueError:
                continue
    return {"mac": _mac(x["mac"]), "proto": x["proto"], "ip": _ip(x.get("ip", "")),
            "n": _int(x["n"]), "last": _num(x["last"]), "names": names}


def _ra(x: dict) -> dict:
    lifetime = x["lifetime"]
    if type(lifetime) is not int or not 0 <= lifetime <= 65535:
        raise ValueError("lifetime")
    rdnss = [str(ipaddress.IPv6Address(a)) for a in
             (x["rdnss"] if isinstance(x.get("rdnss"), list) else [])[:3]]
    prefixes = [str(ipaddress.IPv6Network(p, strict=False)) for p in
                (x["prefixes"] if isinstance(x.get("prefixes"), list) else [])[:4]]
    return {"mac": _mac(x["mac"]), "ip6": _ip(x.get("ip6", "")), "lifetime": lifetime,
            "rdnss": rdnss, "prefixes": prefixes, "first": _num(x["first"]),
            "last": _num(x["last"]), "n": _int(x["n"])}


def check_rules(r) -> dict:
    """The `rules` part of the listener's file -> checked counters ({} parts when missing).
    Bad items are dropped, never an error: the device list stays usable."""
    r = r if isinstance(r, dict) else {}
    disc = r.get("dhcp_discover") if isinstance(r.get("dhcp_discover"), dict) else {}
    try:
        disc = {k: _int(disc.get(k, 0)) for k in ("now", "now_macs", "max", "max_macs")}
    except ValueError:
        disc = {"now": 0, "now_macs": 0, "max": 0, "max_macs": 0}
    return {"flips": _items(r.get("flips"), MAX_FLIPS, _flip),
            "claims": _items(r.get("claims"), MAX_LIST, _claim),
            "garp": _items(r.get("garp"), MAX_LIST, _garp),
            "mismatch": _items(r.get("mismatch"), MAX_LIST, _mism),
            "dhcp_servers": _items(r.get("dhcp_servers"), MAX_SERVERS, _server),
            "dhcp_discover": disc,
            "answers": _items(r.get("answers"), MAX_ANSWERERS, _answer),
            "ra": _items(r.get("ra"), MAX_RA, _ra)}


# --- the rules ----------------------------------------------------------------------------

def norm(name: str) -> str:
    """Name compared across protocols: lower case, no trailing dot, no '.local'."""
    n = name.lower().rstrip(".")
    return n[:-6] if n.endswith(".local") else n


def _f(rule: str, sev: str, subject: str, macs, ip: str, what: str, lines, last: float,
       n: int = 1, alert: bool = True) -> dict:
    return {"rule": rule, "sev": sev, "subject": subject, "macs": list(macs), "ip": ip,
            "what": what, "lines": list(lines), "last": last, "n": n, "alert": alert}


def sibling(mac: str, router_mac) -> bool:
    """A MAC next to the router's (same first 5 bytes): likely the router's other interface
    (a guest Wi-Fi bridge). Anyone can forge one: yellow, not white."""
    return bool(router_mac) and mac != router_mac and mac[:14] == router_mac[:14]


def _overlap(macs: list) -> set:
    """MACs whose [first, last] overlaps another's (both used the address together)."""
    out = set()
    for i, a in enumerate(macs):
        for b in macs[i + 1:]:
            if a[1] <= b[2] + FRESH and b[1] <= a[2] + FRESH:
                out.update((a[0], b[0]))
    return out


def evaluate(r: dict, devices: list, up, router_mac, now: float, who, dhcp_ok=(),
             skip_servers=(), mine=frozenset(), since=None, evicted: int = 0) -> list:
    """Checked counters + checked devices (core/landev.py) -> findings, worst first.
    up: lan.Uplink of this network; router_mac: the router's MAC when trusted, else None
    (rules that need it then say so); who(mac) -> "device <id8> (<address>)", never the
    MAC; mine: MACs in my devices list (name_change); since: the listener's list start."""
    try:
        net = ipaddress.IPv4Network(up.subnet) if up.subnet else None
    except ValueError:
        net = None

    def here(ip: str) -> bool:
        try:
            return net is not None and ipaddress.IPv4Address(ip) in net
        except ValueError:
            return False

    by_mac = {d["mac"]: d for d in devices}
    out, fresh = [], now - HOUR

    # ARP: an address with two MACs at the same time
    for f in r["flips"]:
        macs = [m for m in f["macs"] if m[2] > fresh]
        both = _overlap(macs)
        if not both:
            continue
        last = max(m[2] for m in macs if m[0] in both)
        lines = [("claimed by", ", ".join(who(m) for m in sorted(both)))]
        if f["ip"] == up.gw:
            bad = sorted(both - {router_mac}) if router_mac in both else sorted(both)
            if router_mac is None:
                lines.append(("router MAC", "not trusted yet (lan box: router MAC)"))
            for m in bad:
                out.append(_f("arp_router", "crit", m, [m], f["ip"],
                              f"{who(m)} claims the router's address {f['ip']}", lines, last))
        else:
            sev = "crit" if router_mac in both else "warn"
            what = (f"the router's MAC also claims {f['ip']}" if sev == "crit"
                    else f"{f['ip']} claimed by {len(both)} MACs at the same time")
            out.append(_f("arp_flip", sev, f["ip"], sorted(both), f["ip"], what, lines, last))

    # ARP: one MAC, many addresses of this subnet
    for c in r["claims"]:
        ips = [ip for ip in c["ips"] if here(ip)]
        router = c["mac"] == router_mac
        if c["last"] <= fresh or len(ips) < (2 if router else CLAIMS):
            continue
        what = (f"the router's MAC claims {len(ips)} addresses" if router
                else f"{who(c['mac'])} claims {len(ips)} addresses")
        out.append(_f("arp_claims", "crit" if router else "warn", c["mac"], [c["mac"]],
                      ips[0], what, [("addresses", ", ".join(ips))], c["last"]))

    for g in r["garp"]:
        if g["max60"] >= GARP_BURST and g["last"] > fresh:
            out.append(_f("garp_burst", "warn", g["mac"], [g["mac"]], "",
                          f"{who(g['mac'])}: {g['max60']} gratuitous ARPs in 60 s",
                          [("last hour", f"{g['n1h']} gratuitous ARP(s), most in 60 s: "
                                         f"{g['max60']}")], g["last"]))

    for m in r["mismatch"]:
        if m["last"] > fresh:
            out.append(_f("arp_forged", "warn", m["mac"], [m["mac"], m["sha"]], "",
                          f"{who(m['mac'])} sends ARP in the name of {who(m['sha'])}",
                          [("ARP messages", str(m["n"]))], m["last"], n=m["n"]))

    # DHCP: a server that is not the router
    for s in r["dhcp_servers"]:
        addr = s["server_id"] or s["ip"]
        if s["last"] <= fresh or addr in dhcp_ok or s["ip"] in dhcp_ok or addr in skip_servers:
            continue
        if router_mac is not None and s["mac"] == router_mac:
            continue
        if router_mac is None and addr == up.gw:
            continue                            # cannot tell: the lan box says why
        if addr == up.gw or here(addr) or addr in ("", "0.0.0.0"):
            sev, what = "crit", f"DHCP server {addr or '?'} ({who(s['mac'])}) is not the router"
        else:
            sev, what = "warn", (f"DHCP server {addr} of another network ({who(s['mac'])}) "
                                 "answers here")
        out.append(_f("dhcp_server", sev, addr or s["mac"], [s["mac"]], addr, what,
                      [("answers", f"{s['n']} ({', '.join(s['types']) or '?'})")],
                      s["last"], n=s["n"]))

    d = r["dhcp_discover"]
    if d["max_macs"] >= STARVE_WARN:
        sev = "crit" if d["max_macs"] >= STARVE_CRIT else "warn"
        out.append(_f("dhcp_starve", sev, "net", [], "",
                      f"DHCP DISCOVERs from {d['max_macs']} MACs in one minute",
                      [("last hour", f"most in a minute: {d['max']} from {d['max_macs']} "
                                     f"MACs; this minute: {d['now']} from {d['now_macs']}")],
                      now))

    # names: who owns which name (other devices, active in the last hour)
    owners = {}
    for dv in devices:
        if dv["last"] <= fresh:
            continue
        for name, how in dv["names"]:
            if how in OWN_KINDS:
                owners.setdefault(norm(name), set()).add(dv["mac"])
    for a in r["answers"]:
        if a["last"] <= fresh:
            continue
        dv = by_mac.get(a["mac"])
        own = {a["ip"], ""} | set(dv["ips"] if dv else []) | set(dv["ip6"] if dv else [])
        wpad = sorted({n for n, _ in a["names"] if norm(n) == "wpad"
                       or norm(n).startswith("wpad.")})
        stolen = sorted({n for n, addr in a["names"] if addr in own
                         and owners.get(norm(n), set()) - {a["mac"]}})
        distinct = {norm(n) for n, _ in a["names"]}
        lines = [("protocol", a["proto"]), ("answers", str(a["n"])),
                 ("names", ", ".join(sorted(distinct)[:8])
                  + (f" +{len(distinct) - 8}" if len(distinct) > 8 else ""))]
        if wpad or stolen:
            what = (f"{who(a['mac'])} answers for wpad ({a['proto']})" if wpad else
                    f"{who(a['mac'])} answers for {stolen[0]}, a name of another device "
                    f"({a['proto']})")
            out.append(_f("name_poison", "crit", a["mac"], [a["mac"]], a["ip"], what,
                          lines + [("not its own", ", ".join((wpad + stolen)[:6]))], a["last"]))
        elif len(distinct) >= NAMES_MANY[a["proto"]]:
            out.append(_f("name_poison", "warn", a["mac"], [a["mac"]], a["ip"],
                          f"{who(a['mac'])} answers for {len(distinct)} names ({a['proto']})",
                          lines, a["last"]))

    for e in r["ra"]:
        if e["last"] <= fresh or router_mac is None or e["mac"] == router_mac:
            continue
        lines = [("router lifetime", f"{e['lifetime']} s"),
                 ("prefixes", ", ".join(e["prefixes"]) or "-"),
                 ("DNS servers", ", ".join(e["rdnss"]) or "-"), ("adverts", str(e["n"]))]
        if e["lifetime"] > 0:
            near = sibling(e["mac"], router_mac)
            out.append(_f("ra_rogue", "warn" if near else "crit", e["mac"], [e["mac"]],
                          e["ip6"], f"{who(e['mac'])} advertises itself as an IPv6 router"
                          + (" (the router's other interface? MAC next to the router's)"
                             if near else ""), lines, e["last"]))
        elif e["rdnss"]:
            out.append(_f("ra_rogue", "warn", e["mac"], [e["mac"]], e["ip6"],
                          f"{who(e['mac'])} offers an IPv6 DNS server", lines, e["last"]))

    # inventory: a device of mine with two names of one kind (row only)
    for dv in devices:
        if dv["mac"] not in mine:
            continue
        for kind in CHANGE_KINDS:
            names = []
            for name, how in dv["names"]:                # newest first
                if how == kind and norm(name) not in [norm(x) for x in names]:
                    names.append(name)
            if len(names) > 1:
                out.append(_f("name_change", "warn", dv["mac"], [dv["mac"]], "",
                              f"{who(dv['mac'])}: {kind} {names[0]} (was {names[1]})",
                              [(kind, ", ".join(names[:4]) + " (newest first)")],
                              dv["last"], alert=False))
                break

    # inventory: a flood of MACs
    if since is not None and since < now - FLOOD_WINDOW:
        new = sum(1 for dv in devices if dv["first"] > now - FLOOD_WINDOW)
        if new >= FLOOD_NEW or evicted:
            parts = []
            if new >= FLOOD_NEW:
                parts.append(f"{new} new MACs in 10 min")
            if evicted:
                parts.append(f"list full: {evicted} pushed out")
            out.append(_f("mac_flood", "warn", "net", [], "", ", ".join(parts),
                          [("devices", f"{len(devices)} in the list")], now))
    elif evicted:
        out.append(_f("mac_flood", "warn", "net", [], "",
                      f"list full: {evicted} pushed out", [], now))

    rank = {"crit": 2, "warn": 1}
    out.sort(key=lambda x: (-rank.get(x["sev"], 0), -x["last"]))
    return out[:MAX_FINDINGS]
