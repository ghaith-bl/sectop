"""Frames for the lan listener tests (tests/test_lanparse.py, tests/test_lanwatch.py).

Made-up addresses only: MACs 02:00:00:00:00:0N (locally administered) and
00:00:5e:00:53:NN (RFC 7042 documentation block), private IPv4, fe80:: / fd00:: IPv6.
Group MACs are built from the IP group address (RFC 1112 / RFC 2464), not written out.
"""

import ipaddress
import struct

BCAST = "ff:ff:ff:ff:ff:ff"


def mac_b(mac: str) -> bytes:
    return bytes(int(x, 16) for x in mac.split(":"))


def group_mac(ip: str) -> str:
    """IPv4 / IPv6 multicast address -> its Ethernet group address."""
    a = ipaddress.ip_address(ip)
    if a.version == 4:
        b = a.packed
        raw = bytes((0x01, 0x00, 0x5E, b[1] & 0x7F, b[2], b[3]))
    else:
        raw = b"\x33\x33" + a.packed[12:]
    return ":".join(f"{x:02x}" for x in raw)


def eth(dst: str, src: str, etype: int, payload: bytes) -> bytes:
    return mac_b(dst) + mac_b(src) + struct.pack("!H", etype) + payload


def ip4(src: str, dst: str, proto: int, data: bytes, frag: int = 0) -> bytes:
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(data), 1, frag, 64, proto, 0,
                      ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    return hdr + data


def ip6(src: str, dst: str, nh: int, data: bytes) -> bytes:
    return (struct.pack("!IHBB", 0x60000000, len(data), nh, 255)
            + ipaddress.IPv6Address(src).packed + ipaddress.IPv6Address(dst).packed + data)


def udp(sport: int, dport: int, body: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(body), 0) + body


def udp4_frame(src_mac, src_ip, dst_ip, sport, dport, body, dst_mac=None) -> bytes:
    if dst_mac is None:
        dst_mac = BCAST if dst_ip.endswith(".255") or dst_ip == "255.255.255.255" else \
            group_mac(dst_ip)
    return eth(dst_mac, src_mac, 0x0800, ip4(src_ip, dst_ip, 17, udp(sport, dport, body)))


def arp(src_mac, op, sha, spa, tha, tpa, dst_mac=BCAST) -> bytes:
    body = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, op, mac_b(sha),
                       ipaddress.IPv4Address(spa).packed, mac_b(tha),
                       ipaddress.IPv4Address(tpa).packed)
    return eth(dst_mac, src_mac, 0x0806, body)


def dhcp(op, mtype, chaddr, xid=0x1234, ciaddr="0.0.0.0", yiaddr="0.0.0.0", options=b"") -> bytes:
    b = struct.pack("!BBBBIHH4s4s4s4s", op, 1, 6, 0, xid, 0, 0x8000,
                    ipaddress.IPv4Address(ciaddr).packed, ipaddress.IPv4Address(yiaddr).packed,
                    b"\0" * 4, b"\0" * 4)
    b += mac_b(chaddr) + b"\0" * 10 + b"\0" * 192 + b"\x63\x82\x53\x63"
    b += bytes((53, 1, mtype)) + options + b"\xff"
    return b


def opt(code: int, value: bytes) -> bytes:
    return bytes((code, len(value))) + value


def dname(name: str) -> bytes:
    out = b""
    for label in name.split("."):
        raw = label.encode()
        out += bytes((len(raw),)) + raw
    return out + b"\0"


def rr(name: bytes, rtype: int, rdata: bytes, ttl: int = 120) -> bytes:
    return name + struct.pack("!HHIH", rtype, 0x8001, ttl, len(rdata)) + rdata


def dns(flags: int, questions=(), answers=(), authority=(), additional=()) -> bytes:
    hdr = struct.pack("!HHHHHH", 0, flags, len(questions), len(answers), len(authority),
                      len(additional))
    return hdr + b"".join(questions) + b"".join(answers) + b"".join(authority) + \
        b"".join(additional)


def question(name: str, qtype: int = 255) -> bytes:
    return dname(name) + struct.pack("!HH", qtype, 1)


def txt(*items: str) -> bytes:
    return b"".join(bytes((len(i.encode()),)) + i.encode() for i in items)


def nb_encode(name: str, suffix: int) -> bytes:
    raw = name.upper().encode().ljust(15, b" ")[:15] + bytes((suffix,))
    enc = b"".join(bytes((0x41 + (c >> 4), 0x41 + (c & 0x0F))) for c in raw)
    return b"\x20" + enc + b"\0"
