"""What LAN devices say to everyone: parsers for broadcast / multicast frames (step L1,
2026-11-30). Used by sectop-lanwatch.service (core/lanwatch.py). docs/modules/lan.md

Pure: bytes in, a Seen (or None) out. No socket, no file, no clock.

The frames come from any device on the LAN, so every byte is hostile:
- every length and offset is checked against the frame before it is used; a short or odd
  frame -> None (counted as bad by the caller), never an exception
- DNS names: compression pointers only backwards, at most 16 jumps, 255 bytes
- counts (questions, records, options, headers) capped; text fields capped
- names: control and format characters (bidi overrides, zero-width) removed, at most
  NAME_MAX characters (clean_name)
- XML (WS-Discovery): never given to an XML parser (entity expansion), a few fixed
  regular expressions on at most 4 KiB of text

What is kept of a frame: addresses (MAC, IPv4, IPv6), names a device gives itself or
answers for, model / maker / server strings, the service types it announces, DHCP
fields. No other payload.

Protocols (the classic BPF filter in core/lanwatch.py: ARP, DHCP, and frames sent to a group
address; nothing else sent to this host):
  ARP                      who has which address; gratuitous ARP; ARP sender != frame sender
  DHCP      udp 67 / 68    client: host name (12, 81), vendor class (60), parameter list
                           (55); server: who answers (54), the address given (yiaddr)
  mDNS      udp 5353       A / AAAA / PTR / SRV / TXT: host name, instance names, model
  LLMNR     udp 5355       names asked; names answered (poisoning: Responder)
  NBNS      udp 137        NetBIOS name registrations, queries, answers
  SSDP      udp 1900       SERVER header, LOCATION host:port, device / service types
  WSD       udp 3702       WS-Discovery Hello / Probe(Match): Types, XAddrs
  ICMPv6    133..136       router advertisements (rogue RA: mitm6), NS / NA addresses
  anything else sent to a group address: the sender + a tag (IGMP / MLD groups it joins,
  udp/<port>, ip proto, a layer 2 ethertype such as LLDP or IEEE 1905)
"""

import ipaddress
import re
import struct
import unicodedata

NAME_MAX = 64
TEXT_MAX = 120
MAX_NAMES = 16          # per frame
MAX_RR = 64             # DNS records per message
MAX_QD = 32
MAX_JUMPS = 16
MAX_OPTS = 96           # DHCP options per message
WSD_MAX = 4096
SSDP_MAX = 2048
SSDP_HEADERS = 32

ETH_ARP, ETH_IP4, ETH_IP6 = 0x0806, 0x0800, 0x86DD
UDP, ICMP6 = 17, 58
PORTS = {67: "dhcp", 68: "dhcp", 137: "nbns", 1900: "ssdp", 3702: "wsd", 5353: "mdns",
         5355: "llmnr"}
DHCP_TYPES = {1: "discover", 2: "offer", 3: "request", 4: "decline", 5: "ack", 6: "nak",
              7: "release", 8: "inform"}
DHCP_CLIENT = ("discover", "request", "decline", "release", "inform")
DHCP_SERVER = ("offer", "ack", "nak")
DHCP_COOKIE = b"\x63\x82\x53\x63"
# mDNS TXT keys with a model / friendly name (Chromecast md / fn, Apple am / model,
# printers ty / usb_MDL / product)
TXT_MODEL = ("md", "model", "am", "ty", "usb_mdl", "product", "mdl")
TXT_NAME = ("fn", "n", "name")


class Seen:
    """One frame: who sent it and what it says. Fields not in a protocol stay empty.

    mac     frame sender (Ethernet source), lower case
    proto   arp dhcp mdns llmnr nbns ssdp wsd icmp6
    ip/ip6  the sender's address (IPv4 source, ARP sender, DHCP client's address)
    names   [(name, how)]: names the device gives itself (how = protocol + what)
    info    {key: text}: model, server, location, vendor, prl, workgroup, wsd ...
    tags    set of short strings: service types (mDNS), device types (SSDP / WSD)
    asks    names this device asked for (LLMNR / NBNS / mDNS queries)
    answers [(name, address or "")]: names this device answered for (responses)
    arp     (op, sha, spa, tha, tpa, gratuitous, mismatch) or None
    dhcp    {type, chaddr, server_id, yiaddr, requested, xid} or None
    ra      {lifetime, flags, prefixes, rdnss} or None
    """
    __slots__ = ("mac", "dst", "proto", "ip", "ip6", "names", "info", "tags", "asks",
                 "answers", "arp", "dhcp", "ra")

    def __init__(self, mac: str, dst: str, proto: str):
        self.mac, self.dst, self.proto = mac, dst, proto
        self.ip = self.ip6 = ""
        self.names, self.info, self.tags = [], {}, set()
        self.asks, self.answers = [], []
        self.arp = self.dhcp = self.ra = None

    def name(self, name: str, how: str) -> None:
        if name and len(self.names) < MAX_NAMES and (name, how) not in self.names:
            self.names.append((name, how))


# --- text ---------------------------------------------------------------------------------

def clean_name(raw, limit: int = NAME_MAX) -> str:
    """Bytes / str from the network -> printable text: control / format / private-use /
    unassigned characters dropped, white space collapsed, at most limit characters."""
    s = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    s = s[:limit * 4]
    out = []
    for ch in s:
        cat = unicodedata.category(ch)
        if cat in ("Zs", "Zl", "Zp") or ch in "\t\r\n":
            out.append(" ")
        elif not cat.startswith("C") and ch != "\ufffd":
            out.append(ch)
    return " ".join("".join(out).split())[:limit]


def mac_str(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def is_group(mac: bytes) -> bool:
    return bool(mac[0] & 1)


def ip4(b: bytes) -> str:
    return str(ipaddress.IPv4Address(bytes(b)))


def ip6(b: bytes) -> str:
    return str(ipaddress.IPv6Address(bytes(b)))


# --- layers -------------------------------------------------------------------------------

def ether(frame: bytes):
    """-> (dst bytes, src bytes, type, payload) or None."""
    if len(frame) < 14:
        return None
    etype = struct.unpack_from("!H", frame, 12)[0]
    return frame[0:6], frame[6:12], etype, frame[14:]


def ipv4(p: bytes):
    """-> (src, dst, proto, data) or None (short, not v4, options too long, fragment)."""
    if len(p) < 20 or p[0] >> 4 != 4:
        return None
    ihl = (p[0] & 0x0F) * 4
    total = struct.unpack_from("!H", p, 2)[0]
    if ihl < 20 or total < ihl or total > len(p):
        return None
    if struct.unpack_from("!H", p, 6)[0] & 0x3FFF:       # MF set or offset: a fragment
        return None
    return ip4(p[12:16]), ip4(p[16:20]), p[9], p[ihl:total]


def ipv6(p: bytes):
    """-> (src, dst, next header, data) or None. No extension headers (none of the
    protocols here uses one)."""
    if len(p) < 40 or p[0] >> 4 != 6:
        return None
    plen = struct.unpack_from("!H", p, 4)[0]
    if 40 + plen > len(p):
        return None
    return ip6(p[8:24]), ip6(p[24:40]), p[6], p[40:40 + plen]


def udp(d: bytes):
    """-> (sport, dport, body) or None."""
    if len(d) < 8:
        return None
    sport, dport, ulen = struct.unpack_from("!HHH", d, 0)
    if ulen < 8 or ulen > len(d):
        return None
    return sport, dport, d[8:ulen]


# --- ARP ----------------------------------------------------------------------------------

def parse_arp(s: Seen, src: bytes, dst: bytes, p: bytes):
    if len(p) < 28:
        return None
    htype, ptype, hlen, plen, op = struct.unpack_from("!HHBBH", p, 0)
    if (htype, ptype, hlen, plen) != (1, ETH_IP4, 6, 4) or op not in (1, 2):
        return None
    sha, spa, tha, tpa = p[8:14], p[14:18], p[18:24], p[24:28]
    zero = b"\0\0\0\0"
    # gratuitous: the sender announces its own address (request or reply with spa == tpa),
    # or a reply sent to everyone
    grat = spa != zero and (spa == tpa or (op == 2 and is_group(dst)))
    s.arp = (op, mac_str(sha), ip4(spa), mac_str(tha), ip4(tpa), grat, sha != src)
    if spa != zero:
        s.ip = ip4(spa)
    return s


# --- DHCP ---------------------------------------------------------------------------------

def dhcp_options(b: bytes) -> dict:
    """code -> first value (bytes). Pad 0, end 255; a cut option ends the list."""
    out, i, n = {}, 0, 0
    while i < len(b) and n < MAX_OPTS:
        code = b[i]
        if code == 0:
            i += 1
            continue
        if code == 255 or i + 1 >= len(b):
            break
        ln = b[i + 1]
        if i + 2 + ln > len(b):
            break
        out.setdefault(code, b[i + 2:i + 2 + ln])
        i += 2 + ln
        n += 1
    return out


def parse_dhcp(s: Seen, src_ip: str, body: bytes):
    if len(body) < 240 or body[236:240] != DHCP_COOKIE:
        return None
    op, htype, hlen = body[0], body[1], body[2]
    if op not in (1, 2) or htype != 1 or hlen != 6:
        return None
    xid = struct.unpack_from("!I", body, 4)[0]
    ciaddr, yiaddr = body[12:16], body[16:20]
    chaddr = mac_str(body[28:34])
    o = dhcp_options(body[240:])
    t = DHCP_TYPES.get(o.get(53, b"\0")[:1][0] if o.get(53) else 0)
    if t is None:
        return None
    d = {"type": t, "chaddr": chaddr, "xid": xid, "server_id": "", "yiaddr": "",
         "requested": ""}
    if len(o.get(54, b"")) == 4:
        d["server_id"] = ip4(o[54])
    if t in DHCP_SERVER:
        if op != 2:
            return None
        if yiaddr != b"\0\0\0\0":
            d["yiaddr"] = ip4(yiaddr)
        s.ip = src_ip
    else:
        if op != 1:
            return None
        if len(o.get(50, b"")) == 4:
            d["requested"] = ip4(o[50])
        if ciaddr != b"\0\0\0\0":
            s.ip = ip4(ciaddr)
        if 12 in o:
            s.name(clean_name(o[12]), "dhcp host name")
        if len(o.get(81, b"")) > 3:                 # client FQDN: flags, rcode1, rcode2, name
            fq = o[81]
            name = dns_name_wire(fq, 3) if fq[0] & 0x04 else clean_name(fq[3:])
            if name:
                s.name(name, "dhcp fqdn")
        if 60 in o:
            s.info["vendor"] = clean_name(o[60], TEXT_MAX)
        if 55 in o:                                 # parameter request list: OS fingerprint
            s.info["prl"] = ",".join(str(x) for x in o[55][:40])
    s.dhcp = d
    return s


def dns_name_wire(b: bytes, off: int) -> str:
    """Uncompressed wire-format name at off (DHCP option 81) -> text, '' when odd."""
    labels, i = [], off
    while i < len(b) and len(labels) < 32:
        ln = b[i]
        if ln == 0:
            break
        if ln > 63 or i + 1 + ln > len(b):
            return ""
        labels.append(clean_name(b[i + 1:i + 1 + ln]))
        i += 1 + ln
    return clean_name(".".join(labels))


# --- DNS wire format (mDNS, LLMNR, NBNS) --------------------------------------------------

def dns_name(msg: bytes, off: int):
    """-> (labels as raw bytes list, offset after the name) or None. Pointers only
    backwards, at most MAX_JUMPS; 255 bytes in all."""
    labels, total, jumps, end = [], 0, 0, None
    i = off
    while True:
        if i >= len(msg):
            return None
        ln = msg[i]
        if ln == 0:
            i += 1
            break
        if ln & 0xC0 == 0xC0:
            if i + 1 >= len(msg):
                return None
            ptr = ((ln & 0x3F) << 8) | msg[i + 1]
            if end is None:
                end = i + 2
            if ptr >= i or jumps >= MAX_JUMPS:
                return None
            jumps += 1
            i = ptr
            continue
        if ln & 0xC0:
            return None
        if i + 1 + ln > len(msg):
            return None
        total += ln + 1
        if total > 255:
            return None
        labels.append(msg[i + 1:i + 1 + ln])
        i += 1 + ln
    return labels, (end if end is not None else i)


def text_name(labels: list) -> str:
    return clean_name(b".".join(labels), 255)


class Rec:
    __slots__ = ("labels", "type", "data", "doff", "sect")


def dns_message(msg: bytes):
    """-> (flags, questions [(labels, qtype)], records [Rec]) or None."""
    if len(msg) < 12:
        return None
    _, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", msg, 0)
    if qd > MAX_QD or an + ns + ar > 4 * MAX_RR:
        return None
    i, qs, rrs = 12, [], []
    for _ in range(qd):
        r = dns_name(msg, i)
        if r is None or r[1] + 4 > len(msg):
            return None
        labels, i = r
        qs.append((labels, struct.unpack_from("!H", msg, i)[0]))
        i += 4
    sects = ["an"] * an + ["ns"] * ns + ["ar"] * ar
    for sect in sects[:MAX_RR]:
        r = dns_name(msg, i)
        if r is None or r[1] + 10 > len(msg):
            break
        labels, i = r
        rtype, _, _, rdlen = struct.unpack_from("!HHIH", msg, i)
        i += 10
        if i + rdlen > len(msg):
            break
        rec = Rec()
        rec.labels, rec.type, rec.data, rec.doff, rec.sect = labels, rtype, msg[i:i + rdlen], i, sect
        rrs.append(rec)
        i += rdlen
    return flags, qs, rrs


def _local(labels: list) -> str:
    """'host.local' -> 'host' (mDNS names end in .local)."""
    if labels and labels[-1].lower() == b"local":
        labels = labels[:-1]
    return text_name(labels)


def _service(labels: list) -> str:
    """'<instance>._googlecast._tcp.local' -> '_googlecast._tcp' (a tag)."""
    for k in range(len(labels) - 1):
        if labels[k].startswith(b"_") and labels[k + 1].lower() in (b"_tcp", b"_udp"):
            return clean_name(labels[k] + b"." + labels[k + 1].lower(), 40)
    return ""


def _instance(labels: list) -> str:
    """The instance label in front of '_svc._tcp' ('Living Room TV'), or ''."""
    for k in range(1, len(labels) - 1):
        if labels[k].startswith(b"_") and labels[k + 1].lower() in (b"_tcp", b"_udp"):
            return clean_name(b".".join(labels[:k]))
    return ""


def txt_pairs(data: bytes) -> dict:
    out, i = {}, 0
    while i < len(data) and len(out) < 32:
        ln = data[i]
        item = data[i + 1:i + 1 + ln]
        i += 1 + ln
        k, sep, v = item.partition(b"=")
        if sep:
            out.setdefault(clean_name(k, 20).lower(), clean_name(v, TEXT_MAX))
    return out


def parse_mdns(s: Seen, msg: bytes, proto: str = "mdns"):
    m = dns_message(msg)
    if m is None:
        return None
    flags, qs, rrs = m
    response = bool(flags & 0x8000)
    if not response:
        for labels, _ in qs[:8]:
            n = _local(labels) if proto == "mdns" else text_name(labels)
            if n and n not in s.asks:
                s.asks.append(n)
            tag = _service(labels)
            if tag:
                s.tags.add("asks " + tag)
    for r in rrs:
        # in a query only the authority section counts (probing: the records it claims)
        if not response and r.sect != "ns":
            continue
        owner = _local(r.labels) if proto == "mdns" else text_name(r.labels)
        if r.type in (1, 28) and len(r.data) in (4, 16):
            addr = ip4(r.data) if r.type == 1 else ip6(r.data)
            if (owner, addr) not in s.answers and len(s.answers) < MAX_NAMES:
                s.answers.append((owner, addr))
            if addr in (s.ip, s.ip6):
                s.name(owner, proto + " host")
        elif r.type == 12 and proto == "mdns":               # PTR -> instance name
            t = dns_name(msg, r.doff)
            if t is not None:
                tag = _service(t[0])
                inst = _instance(t[0])
                if tag:
                    s.tags.add(tag)
                if inst:
                    s.name(inst, "mdns service")
        elif r.type == 33 and proto == "mdns" and len(r.data) > 6:   # SRV
            tag, inst = _service(r.labels), _instance(r.labels)
            if tag:
                s.tags.add(tag)
            if inst:
                s.name(inst, "mdns service")
            t = dns_name(msg, r.doff + 6)
            if t is not None and t[0]:
                s.name(_local(t[0]), "mdns host")
        elif r.type == 16 and proto == "mdns":               # TXT
            kv = txt_pairs(r.data)
            for k in TXT_MODEL:
                if kv.get(k) and "model" not in s.info:
                    s.info["model"] = kv[k]
            for k in TXT_NAME:
                if kv.get(k):
                    s.name(kv[k][:NAME_MAX], "mdns name")
                    break
    return s


# --- NetBIOS name service -----------------------------------------------------------------

def nb_decode(label: bytes):
    """First-level encoded NetBIOS name (32 bytes 'A'..'P') -> (name, suffix) or None."""
    if len(label) != 32 or any(c < 0x41 or c > 0x50 for c in label):
        return None
    raw = bytes(((label[k] - 0x41) << 4) | (label[k + 1] - 0x41) for k in range(0, 32, 2))
    return clean_name(raw[:15].rstrip(b" \0"), 15), raw[15]


def parse_nbns(s: Seen, msg: bytes):
    m = dns_message(msg)
    if m is None:
        return None
    flags, qs, rrs = m
    opcode, response = (flags >> 11) & 0x0F, bool(flags & 0x8000)
    if not response and opcode in (5, 8, 9, 15) and qs:   # registration / refresh
        n = nb_decode(qs[0][0][0]) if qs[0][0] else None
        if n is None:
            return None
        group = any(r.type == 32 and len(r.data) >= 2 and r.data[0] & 0x80 for r in rrs)
        if group:
            s.info["workgroup"] = n[0]
        elif n[1] in (0x00, 0x20):
            s.name(n[0], "netbios")
    elif not response and opcode == 0:
        for labels, _ in qs[:4]:
            n = nb_decode(labels[0]) if labels else None
            if n and n[0] not in s.asks:
                s.asks.append(n[0])
    elif response and opcode == 0 and flags & 0x000F == 0:   # positive query answer
        for r in rrs:
            n = nb_decode(r.labels[0]) if r.labels else None
            if n is None:
                continue
            addr = ip4(r.data[2:6]) if r.type == 32 and len(r.data) >= 6 else ""
            if (n[0], addr) not in s.answers and len(s.answers) < MAX_NAMES:
                s.answers.append((n[0], addr))
    else:
        return None
    return s


# --- SSDP ---------------------------------------------------------------------------------

# http://<IPv4>[:port]/... or http://[<IPv6>][:port]/... (a name instead of an address:
# not kept)
_LOC = re.compile(r"(?i)^https?://(?:\[([0-9A-Fa-f:.]{2,45})\]|(\d{1,3}(?:\.\d{1,3}){3}))"
                  r"(?::(\d{1,5}))?(?:/|$)")


def location(url: str) -> str:
    """URL -> 'address:port' ('[v6]:port'), '' when not an address URL."""
    m = _LOC.match(url.strip())
    if not m:
        return ""
    try:
        a = ipaddress.ip_address(m.group(1) or m.group(2))
    except ValueError:
        return ""
    port = int(m.group(3) or 80)
    if not 0 < port < 65536:
        return ""
    return f"[{a}]:{port}" if a.version == 6 else f"{a}:{port}"


def parse_ssdp(s: Seen, body: bytes):
    text = body[:SSDP_MAX].decode("latin-1")
    lines = text.split("\r\n") if "\r\n" in text else text.split("\n")
    first = lines[0].strip().upper()
    if first.startswith("NOTIFY "):
        kind = "notify"
    elif first.startswith("M-SEARCH "):
        kind = "search"
    elif first.startswith("HTTP/1.1 200"):
        kind = "answer"
    else:
        return None
    h = {}
    for line in lines[1:1 + SSDP_HEADERS]:
        k, sep, v = line.partition(":")
        if sep:
            h.setdefault(k.strip().upper(), v.strip())
    if h.get("NTS", "").lower() == "ssdp:byebye":
        s.info["ssdp"] = "byebye"
    for key in ("SERVER", "USER-AGENT"):
        if h.get(key):
            s.info["server"] = clean_name(h[key], TEXT_MAX)
            break
    loc = location(h.get("LOCATION", ""))
    if loc:
        s.info["location"] = loc
    t = h.get("NT") or h.get("ST") or ""
    if kind != "search" and t.lower().startswith("urn:"):
        s.tags.add(clean_name(t, 80))
    elif kind == "search" and t:
        s.tags.add("asks " + clean_name(t, 80))
    return s


# --- WS-Discovery -------------------------------------------------------------------------

_WSD_ACTION = re.compile(r"/(Hello|Bye|Probe|ProbeMatches|Resolve|ResolveMatches)\s*<")
_WSD_TYPES = re.compile(r"<(?:[A-Za-z0-9_]+:)?Types>([^<]{1,512})</")
_WSD_XADDRS = re.compile(r"<(?:[A-Za-z0-9_]+:)?XAddrs>([^<]{1,512})</")


def parse_wsd(s: Seen, body: bytes):
    text = body[:WSD_MAX].decode("utf-8", errors="replace")
    if "Envelope" not in text:
        return None
    a = _WSD_ACTION.search(text)
    if a:
        s.info["wsd"] = a.group(1)
    t = _WSD_TYPES.search(text)
    if t:
        for typ in t.group(1).split()[:8]:
            s.tags.add("wsd " + clean_name(typ.split(":")[-1], 40))
    x = _WSD_XADDRS.search(text)
    if x and x.group(1).split():
        loc = location(x.group(1).split()[0])
        if loc:
            s.info["location"] = loc
    return s


# --- ICMPv6 -------------------------------------------------------------------------------

def parse_icmp6(s: Seen, src6: str, d: bytes):
    if len(d) < 8:
        return None
    t = d[0]
    if t == 134:                                     # router advertisement
        if len(d) < 16:
            return None
        ra = {"lifetime": struct.unpack_from("!H", d, 6)[0], "flags": d[5] & 0xC0,
              "prefixes": [], "rdnss": []}
        i = 16
        while i + 2 <= len(d) and len(ra["prefixes"]) + len(ra["rdnss"]) < 16:
            otype, olen = d[i], d[i + 1] * 8
            if olen == 0 or i + olen > len(d):
                break
            o = d[i:i + olen]
            if otype == 3 and olen == 32 and len(ra["prefixes"]) < 4:
                ra["prefixes"].append(f"{ip6(o[16:32])}/{min(o[2], 128)}")
            elif otype == 25 and olen >= 24:
                for k in range(8, olen - 15, 16):
                    if len(ra["rdnss"]) < 3:
                        ra["rdnss"].append(ip6(o[k:k + 16]))
            i += olen
        s.ra = ra
    elif t in (135, 136):                            # neighbor solicitation / advert
        if len(d) < 24:
            return None
        target = ip6(d[8:24])
        if t == 136 or src6 == "::":                 # its own address (NA, or DAD probe)
            s.ip6 = target
    elif t != 133:
        return None
    return s


# --- a whole frame ------------------------------------------------------------------------

# other traffic sent to everyone (a group address): the sender is a device too, even when
# its protocol is not one of the above (step L1 fix, 2026-11-30: a TV that only sends IGMP
# reports or a vendor's UDP discovery port). Kept: who, its address, a short tag.
ETHERTYPES = {0x88CC: "lldp", 0x893A: "ieee1905 (mesh / easymesh)", 0x888E: "eapol",
              0x88E1: "homeplug av", 0x8912: "homeplug", 0x8899: "realtek rrcp",
              0x0842: "wake-on-lan", 0x9000: "loopback test", 0x8100: "vlan", 0x88A8: "vlan",
              0x8863: "pppoe discovery", 0x88F7: "ptp", 0x22F0: "avb", 0x890D: "802.11r"}
IGMP, HOPOPT = 2, 0
MLD = (130, 131, 132, 143)
IP_PROTOS = {1: "icmp", 2: "igmp", 6: "tcp", 17: "udp", 47: "gre", 89: "ospf", 103: "pim",
             112: "vrrp"}


def igmp_groups(d: bytes) -> list:
    """IGMP v1 / v2 report (0x12 / 0x16): its group; v3 report (0x22): the records' groups."""
    if len(d) < 8:
        return []
    if d[0] in (0x12, 0x16):
        return [ip4(d[4:8])]
    if d[0] != 0x22:
        return []
    out, i = [], 8
    for _ in range(min(struct.unpack_from("!H", d, 6)[0], 8)):
        if i + 8 > len(d):
            break
        aux, nsrc = d[i + 1], struct.unpack_from("!H", d, i + 2)[0]
        out.append(ip4(d[i + 4:i + 8]))
        i += 8 + 4 * nsrc + 4 * aux
    return out


def _other4(s: Seen, p: bytes):
    """Any other IPv4 frame sent to a group address: sender, address, a tag."""
    if len(p) < 20 or p[0] >> 4 != 4:
        return None
    s.ip = ip4(p[12:16])
    proto = p[9]
    v = ipv4(p)
    if proto == IGMP:
        s.proto = "igmp"
        for g in (igmp_groups(v[3]) if v else [])[:4]:
            s.tags.add("joins " + g)
    elif proto == UDP and v is not None and udp(v[3]) is not None:
        s.proto = "udp"
        s.tags.add(f"udp/{udp(v[3])[1]} to {v[1]}")
    else:
        s.proto = "ip"
        s.tags.add(f"ip proto {IP_PROTOS.get(proto, proto)}")
    return s


def _other6(s: Seen, v):
    src6, dst6, nh, d = v
    if nh == HOPOPT and len(d) >= 8:                 # MLD comes behind a hop-by-hop header
        n = (d[1] + 1) * 8
        nh, d = d[0], d[n:]
    if nh == ICMP6 and d and d[0] in MLD:
        s.proto = "mld"
        if d[0] == 143 and len(d) >= 28:             # MLDv2 report: the first record's group
            s.tags.add("joins " + ip6(d[12:28]))
        elif d[0] in (131, 132) and len(d) >= 24:
            s.tags.add("joins " + ip6(d[8:24]))
    elif nh == UDP and udp(d) is not None:
        s.proto = "udp"
        s.tags.add(f"udp/{udp(d)[1]} to {dst6}")
    elif nh == ICMP6 and d:
        s.proto = "icmp6"
        s.tags.add(f"icmp6 type {d[0]}")
    else:
        s.proto = "ip"
        s.tags.add(f"ip proto {IP_PROTOS.get(nh, nh)}")
    return s


def parse(frame: bytes):
    """One Ethernet frame -> Seen, or None (odd, or unicast that is not ARP / DHCP)."""
    e = ether(frame)
    if e is None:
        return None
    dst, src, etype, p = e
    if is_group(src):
        return None                                  # a group address never sends
    s_mac, d_mac = mac_str(src), mac_str(dst)
    group = is_group(dst)
    try:
        if etype == ETH_ARP:
            return parse_arp(Seen(s_mac, d_mac, "arp"), src, dst, p)
        if etype == ETH_IP4:
            v = ipv4(p)
            u = udp(v[3]) if v is not None and v[2] == UDP else None
            proto = None if u is None else (PORTS.get(u[1]) or PORTS.get(u[0]))
            if proto is not None and (group or proto == "dhcp"):
                s = Seen(s_mac, d_mac, proto)
                if proto != "dhcp":
                    s.ip = v[0]
                r = _udp_body(s, proto, v[0], u[2])
                if r is not None or proto == "dhcp":
                    return r
            return _other4(Seen(s_mac, d_mac, "ip"), p) if group else None
        if etype == ETH_IP6:
            v = ipv6(p)
            if v is None or not group:
                return None
            s = Seen(s_mac, d_mac, "icmp6")
            if v[0] != "::":
                s.ip6 = v[0]
            if v[2] == ICMP6 and v[3] and v[3][0] in (133, 134, 135, 136):
                return parse_icmp6(s, v[0], v[3])
            if v[2] == UDP:
                u = udp(v[3])
                proto = None if u is None else (PORTS.get(u[1]) or PORTS.get(u[0]))
                if proto is not None and proto != "dhcp":
                    s.proto = proto
                    r = _udp_body(s, proto, "", u[2])
                    if r is not None:
                        return r
                    s = Seen(s_mac, d_mac, "udp")
                    if v[0] != "::":
                        s.ip6 = v[0]
            return _other6(s, v)
        if group:                                    # not IP: a layer 2 protocol
            s = Seen(s_mac, d_mac, "l2")
            s.tags.add("802.3 llc (stp ...)" if etype < 0x0600 else
                       ETHERTYPES.get(etype, f"ethertype 0x{etype:04x}"))
            return s
    except (ValueError, IndexError, struct.error):
        return None
    return None


def _udp_body(s: Seen, proto: str, src_ip: str, body: bytes):
    if proto == "dhcp":
        return parse_dhcp(s, src_ip, body)
    if proto in ("mdns", "llmnr"):
        return parse_mdns(s, body, proto)
    if proto == "nbns":
        return parse_nbns(s, body)
    if proto == "ssdp":
        return parse_ssdp(s, body)
    return parse_wsd(s, body)
