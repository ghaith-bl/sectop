"""core/lanwatch.py: the kernel filter, the device list, the counters for the rules, the
listener loop (fake socket), the runtime dir checks."""

import errno
import os
import socket
import struct
import tempfile
import time
import unittest
from unittest import mock

from core import lan, lanparse, lanwatch as W, statefile
from tests.lanframes import (BCAST, arp, dhcp, dname, dns, eth, group_mac, ip4, ip6, opt, rr,
                             txt, udp, udp4_frame)
from tests.test_lan import ROUTE

A, B, C = "02:00:00:00:00:01", "02:00:00:00:00:02", "00:00:5e:00:53:01"
SELF = "02:00:00:00:00:09"
GW, TV, ME = "192.168.8.1", "192.168.8.40", "192.168.8.23"
T0 = 1_800_000_000.0
TV_MDNS = dns(0x8400, answers=[rr(dname("tv.local"), 1, bytes((192, 168, 8, 40))),
                               rr(dname("Living Room._googlecast._tcp.local"), 16,
                                  txt("md=Chromecast"))])
SSDP = (b"NOTIFY * HTTP/1.1\r\nNT: urn:schemas-upnp-org:device:MediaRenderer:1\r\n"
        b"SERVER: Linux UPnP/1.0\r\nLOCATION: http://192.168.8.40:8008/d.xml\r\n\r\n")


# --- a classic BPF interpreter (only the instructions the filter uses) ---------------------

def bpf_run(rows, frame: bytes, pkttype: int) -> int:
    a = x = 0
    pc = 0

    def load(off, size):
        if off == W.SKF_AD_PKTTYPE:
            return pkttype
        if off < 0 or off + size > len(frame):
            raise IndexError
        return int.from_bytes(frame[off:off + size], "big")

    try:
        while True:
            code, jt, jf, k = rows[pc]
            pc += 1
            if code == W.LD_W_ABS:
                a = load(k, 4)
            elif code == W.LD_H_ABS:
                a = load(k, 2)
            elif code == W.LD_B_ABS:
                a = load(k, 1)
            elif code == W.LD_H_IND:
                a = load(x + k, 2)
            elif code == W.LDX_B_MSH:
                x = (load(k, 1) & 0x0F) * 4
            elif code in (W.JEQ, W.JSET, W.JGE, W.JGT):
                ok = {W.JEQ: a == k, W.JSET: bool(a & k), W.JGE: a >= k, W.JGT: a > k}[code]
                pc += jt if ok else jf
            elif code == W.RET:
                return k
            else:
                raise AssertionError(f"opcode {code:#x}")
    except IndexError:
        return 0                     # the kernel: a load past the end drops the frame


def frames():
    """name -> (frame, kept?) for an incoming frame."""
    mdns = udp4_frame(A, TV, "224.0.0.251", 5353, 5353, TV_MDNS)
    ra = bytes((134, 0, 0, 0, 64, 0, 0x07, 0x08)) + b"\0" * 8
    return {
        "arp request": (arp(A, 1, A, TV, "00:00:00:00:00:00", GW), True),
        "arp reply to me": (arp(A, 2, A, TV, SELF, ME, dst_mac=SELF), True),
        "mdns": (mdns, True),
        "mdns to me only": (udp4_frame(A, TV, ME, 5353, 5353, TV_MDNS, dst_mac=SELF), False),
        "ssdp": (udp4_frame(A, TV, "239.255.255.250", 1900, 1900, SSDP), True),
        "ssdp answer to me": (udp4_frame(A, TV, ME, 1900, 50000, SSDP, dst_mac=SELF), False),
        "llmnr": (udp4_frame(A, TV, "224.0.0.252", 50000, 5355, b"\0" * 12), True),
        "nbns broadcast": (udp4_frame(A, TV, "192.168.8.255", 137, 137, b"\0" * 12), True),
        "wsd": (udp4_frame(A, TV, "239.255.255.250", 3702, 3702, b"<Envelope/>"), True),
        "dhcp broadcast": (udp4_frame(A, "0.0.0.0", "255.255.255.255", 68, 67, dhcp(1, 1, A)),
                           True),
        "dhcp ack to me": (udp4_frame(C, GW, ME, 67, 68, dhcp(2, 5, SELF, yiaddr=ME),
                                      dst_mac=SELF), True),
        "udp 15600 to a group": (udp4_frame(A, TV, "239.255.255.250", 50000, 15600, b"x" * 20),
                                  True),
        "my https": (udp4_frame(C, "203.0.113.7", ME, 443, 50000, b"x" * 40, dst_mac=SELF),
                     False),
        "tcp to a group": (eth(group_mac("224.0.0.251"), A, 0x0800,
                               ip4(TV, "224.0.0.251", 6, b"\0" * 20)), True),
        "igmp report": (eth(group_mac("224.0.0.22"), A, 0x0800,
                            ip4(TV, "224.0.0.22", 2, bytes((0x16, 0, 0, 0, 239, 255, 255, 250)))),
                        True),
        "udp to me, not dhcp": (udp4_frame(A, TV, ME, 50000, 15600, b"x" * 20, dst_mac=SELF),
                                False),
        "arp-less non-ip to me": (eth(SELF, A, 0x88CC, b"\0" * 40), False),
        "ipv6 to me": (eth(SELF, A, 0x86DD, ip6("fe80::1", "fe80::2", 17,
                                               udp(5353, 5353, TV_MDNS))), False),
        "fragment": (eth(group_mac("224.0.0.251"), A, 0x0800,
                         ip4(TV, "224.0.0.251", 17, udp(5353, 5353, TV_MDNS), frag=0x2000)),
                     True),
        "dhcp fragment to me": (eth(SELF, C, 0x0800, ip4(GW, ME, 17, udp(67, 68, b"\0" * 20),
                                                         frag=0x2000)), False),
        "lldp": (eth(BCAST, A, 0x88CC, b"\0" * 40), True),
        "ra": (eth(group_mac("ff02::1"), A, 0x86DD, ip6("fe80::1", "ff02::1", 58, ra)), True),
        "ns": (eth(group_mac("ff02::1:ff00:1"), A, 0x86DD,
                   ip6("::", "ff02::1:ff00:1", 58, bytes((135, 0, 0, 0)) + b"\0" * 20)), True),
        "icmp6 echo": (eth(group_mac("ff02::1"), A, 0x86DD,
                           ip6("fe80::1", "ff02::1", 58, bytes((128, 0, 0, 0)) + b"\0" * 4)),
                       True),
        "mdns v6": (eth(group_mac("ff02::fb"), A, 0x86DD,
                        ip6("fe80::1", "ff02::fb", 17, udp(5353, 5353, TV_MDNS))), True),
        "dhcpv6": (eth(group_mac("ff02::1:2"), A, 0x86DD,
                       ip6("fe80::1", "ff02::1:2", 17, udp(546, 547, b"\0" * 8))), True),
        "short": (b"\xff" * 13, False),
    }


class TestFilter(unittest.TestCase):
    def test_assembled(self):
        self.assertLessEqual(len(W.FILTER), 255)
        self.assertEqual(W.FILTER[-2:], [(W.RET, 0, 0, 0xFFFF), (W.RET, 0, 0, 0)])
        with self.assertRaises(ValueError):
            W.assemble([(W.JEQ, "nowhere", None, 1)])
        with self.assertRaises(ValueError):
            W.assemble([("x", W.RET, None, None, 0), (W.JEQ, "x", None, 1)])   # backwards
        with self.assertRaises(ValueError):
            W.assemble([("x", W.RET, None, None, 0), ("x", W.RET, None, None, 0)])

    def test_what_passes(self):
        for name, (f, keep) in frames().items():
            got = bpf_run(W.FILTER, f, 0)
            self.assertEqual(bool(got), keep, name)
            if keep:
                self.assertEqual(got, 0xFFFF, name)

    def test_outgoing_dropped(self):
        for name, (f, keep) in frames().items():
            self.assertEqual(bpf_run(W.FILTER, f, W.PACKET_OUTGOING), 0, name)
            self.assertEqual(bool(bpf_run(W.FILTER, f, 2)), keep, name)   # multicast

    def test_kept_frames_parse(self):
        for name, (f, keep) in frames().items():
            if keep and name not in ("llmnr", "nbns broadcast"):     # empty bodies there
                self.assertIsNotNone(lanparse.parse(f), name)


class TestKernel(unittest.TestCase):
    """The filter in the real kernel, on lo: needs CAP_NET_RAW (CI: the root run)."""

    def setUp(self):
        try:
            self.cap = W.open_capture("lo")
        except PermissionError:
            self.skipTest("no CAP_NET_RAW")
        except OSError as e:
            self.skipTest(f"no packet socket on lo: {e}")
        self.addCleanup(self.cap.close)
        self.tx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
        self.addCleanup(self.tx.close)
        self.tx.bind(("lo", 0))

    def test_lo(self):
        for name, (f, keep) in frames().items():
            if len(f) < 14:
                continue
            self.tx.send(f)
            got, deadline = [], time.monotonic() + 1.0
            while time.monotonic() < deadline:
                try:
                    got.append(self.cap.recvfrom(W.FRAME_MAX))
                except BlockingIOError:
                    if got or not keep:
                        if not keep:
                            time.sleep(0.05)
                            try:
                                got.append(self.cap.recvfrom(W.FRAME_MAX))
                            except BlockingIOError:
                                pass
                        break
                    time.sleep(0.01)
            self.assertEqual(len(got), 1 if keep else 0, name)       # never the sent copy
            if keep:
                self.assertEqual(got[0][0], f, name)
                self.assertNotEqual(got[0][1][2], W.PACKET_OUTGOING, name)
        packets, _ = W.stats(self.cap)
        self.assertGreater(packets, 0)

    def test_filter_locked(self):
        with self.assertRaises(OSError):
            W.attach_filter(self.cap, W.FILTER)


class TestNetwork(unittest.TestCase):
    def test_uplink_and_key(self):
        with tempfile.TemporaryDirectory() as d:
            route = os.path.join(d, "route")
            with open(route, "w", encoding="ascii") as f:
                f.write(ROUTE)
            up, k1 = W.network(route, ssid_of=lambda dev: b"home")
            self.assertEqual(up, lan.Uplink("wlo1", GW, "192.168.8.0/24"))
            _, k2 = W.network(route, ssid_of=lambda dev: b"guest")
            _, k3 = W.network(route, ssid_of=lambda dev: b"home")
            self.assertEqual(len(k1), 16)
            self.assertNotEqual(k1, k2)
            self.assertEqual(k1, k3)
            self.assertNotIn("home", k1)

            def boom(dev):
                raise OSError(errno.EPERM, "no")
            up2, k4 = W.network(route, ssid_of=boom)
            self.assertEqual(up2, up)
            self.assertNotEqual(k4, k1)
            self.assertEqual(W.network(os.path.join(d, "none")), (None, ""))

    def test_own_mac(self):
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, "wlo1"))
            with open(os.path.join(d, "wlo1", "address"), "w", encoding="ascii") as f:
                f.write(SELF.upper() + "\n")
            self.assertEqual(W.own_mac("wlo1", d), SELF)
            self.assertEqual(W.own_mac("eth9", d), "")


def feed(inv, *frames_, now=T0):
    for f in frames_:
        s = lanparse.parse(f)
        assert s is not None, f
        inv.add(s, now)


class TestInventory(unittest.TestCase):
    def inv(self):
        return W.Inventory(T0, SELF, "192.168.8.0/24")

    def test_devices(self):
        inv = self.inv()
        feed(inv, udp4_frame(A, TV, "224.0.0.251", 5353, 5353, TV_MDNS),
             udp4_frame(A, TV, "239.255.255.250", 1900, 1900, SSDP),
             arp(C, 1, C, GW, "00:00:00:00:00:00", ME))
        feed(inv, arp(A, 1, A, TV, "00:00:00:00:00:00", GW), now=T0 + 5)
        doc = inv.doc_devices()
        self.assertEqual([d["mac"] for d in doc], [A, C])           # newest first
        tv = doc[0]
        self.assertEqual((tv["first"], tv["last"], tv["n"]), (T0, T0 + 5, 3))
        self.assertEqual(tv["how"], {"arp": 1, "mdns": 1, "ssdp": 1})
        self.assertEqual(tv["ips"], [TV])
        self.assertEqual([n for n, _ in tv["names"]], ["tv"])
        self.assertEqual(tv["info"], {"location": "192.168.8.40:8008", "model": "Chromecast",
                                      "server": "Linux UPnP/1.0"})
        self.assertIn("urn:schemas-upnp-org:device:MediaRenderer:1", tv["tags"])
        self.assertTrue(tv["random"])
        self.assertFalse(doc[1]["random"])
        self.assertEqual(inv.counts, {"mdns": 1, "ssdp": 1, "arp": 2})

    def test_self_and_bad_ignored(self):
        inv = self.inv()
        feed(inv, arp(SELF, 1, SELF, ME, "00:00:00:00:00:00", GW),
             udp4_frame(B, "0.0.0.0", "255.255.255.255", 68, 67, dhcp(1, 3, SELF)))
        self.assertEqual(inv.doc_devices(), [])
        self.assertFalse(inv.usable("0.0.0.0"))
        self.assertFalse(inv.usable("224.0.0.251"))
        self.assertFalse(inv.usable("192.168.8.255"))           # this subnet's broadcast
        self.assertTrue(inv.usable("192.168.9.20"))             # a guest subnet: kept

    def test_dhcp_client_by_chaddr(self):
        inv = self.inv()
        req = dhcp(1, 3, A, options=opt(12, b"phone") + opt(60, b"android-dhcp-14"))
        ack = dhcp(2, 5, A, yiaddr="192.168.8.61", options=opt(54, bytes((192, 168, 8, 1))))
        feed(inv, udp4_frame(B, "0.0.0.0", "255.255.255.255", 68, 67, req),
             udp4_frame(C, GW, "255.255.255.255", 67, 68, ack))
        devs = {d["mac"]: d for d in inv.doc_devices()}
        self.assertEqual(devs[A]["names"], [["phone", "dhcp host name"]])
        self.assertEqual(devs[A]["info"], {"vendor": "android-dhcp-14"})
        self.assertEqual(devs[A]["ips"], ["192.168.8.61"])
        self.assertNotIn(B, devs)                               # the relay: not a device
        self.assertEqual(devs[C]["ips"], [GW])
        r = inv.doc_rules(T0)
        self.assertEqual(r["dhcp_servers"], [{"mac": C, "ip": GW, "server_id": GW,
                                              "types": ["ack"], "first": T0, "last": T0,
                                              "n": 1}])

    def test_flips_garp_mismatch(self):
        inv = self.inv()
        feed(inv, arp(C, 1, C, GW, "00:00:00:00:00:00", ME))
        for k in range(12):                                      # 12 gratuitous in 11 s
            feed(inv, arp(A, 2, A, GW, BCAST, GW), now=T0 + k)
        r = inv.doc_rules(T0 + 20)
        self.assertEqual([f["ip"] for f in r["flips"]], [GW])
        self.assertEqual([m[0] for m in r["flips"][0]["macs"]], [A, C])   # newest first
        self.assertEqual(r["garp"], [{"mac": A, "n1h": 12, "max60": 12, "last": T0 + 11}])
        self.assertEqual(r["mismatch"], [])
        feed(inv, arp(B, 1, A, TV, "00:00:00:00:00:00", GW), now=T0 + 30)  # sha A, frame B
        r = inv.doc_rules(T0 + 30)
        self.assertEqual(r["mismatch"], [{"mac": B, "sha": A, "n": 1, "last": T0 + 30}])
        self.assertEqual(inv.doc_rules(T0 + 3700)["garp"], [])  # older than an hour

    def test_claims_one_mac_many_addresses(self):
        """step L3: a MAC with 2+ addresses in the last hour (core/lanrules.py arp_claims)."""
        inv = self.inv()
        feed(inv, arp(A, 1, A, TV, "00:00:00:00:00:00", GW))
        for k, ip in enumerate(("192.168.8.50", "192.168.8.51")):
            feed(inv, arp(B, 2, B, ip, BCAST, ip), now=T0 + k)
        r = inv.doc_rules(T0 + 10)
        self.assertEqual(r["claims"], [{"mac": B, "ips": ["192.168.8.51", "192.168.8.50"],
                                        "last": T0 + 1}])
        self.assertEqual(inv.doc_rules(T0 + 3700)["claims"], [])   # older than an hour

    def test_mismatch_capped(self):
        """A flood of forged frame MACs cannot grow the mismatch table without end."""
        inv = self.inv()
        with mock.patch.object(W, "MAX_DEVICES", 4):
            for k in range(10):
                feed(inv, arp(f"00:00:03:00:01:{k:02x}", 1, A, TV, "00:00:00:00:00:00", GW))
        self.assertEqual(len(inv.mismatch), 4)
        feed(inv, arp("00:00:03:00:01:00", 1, A, TV, "00:00:00:00:00:00", GW), now=T0 + 5)
        self.assertEqual(inv.mismatch["00:00:03:00:01:00"]["n"], 2)   # a known one still counts

    def test_discover_rate(self):
        inv = self.inv()
        self.assertEqual(T0 % 60, 0)                            # T0 starts a minute
        for k in range(30):                                     # 30 in one minute, 8 MACs
            mac = f"02:00:00:00:00:0{k % 8}"
            feed(inv, udp4_frame(mac, "0.0.0.0", "255.255.255.255", 68, 67, dhcp(1, 1, mac)),
                 now=T0 + k)
        d = inv.doc_rules(T0 + 30)["dhcp_discover"]
        self.assertEqual(d, {"now": 30, "now_macs": 8, "max": 30, "max_macs": 8})
        self.assertEqual(inv.doc_rules(T0 + 90)["dhcp_discover"]["now"], 0)
        feed(inv, udp4_frame(A, "0.0.0.0", "255.255.255.255", 68, 67, dhcp(1, 1, A)),
             now=T0 + 3 * 3600)
        self.assertEqual(len(inv.discover), 1)                  # an hour kept
        self.assertEqual(inv.doc_rules(T0 + 3 * 3600)["dhcp_discover"]["max"], 1)

    def test_answers_and_ra(self):
        inv = self.inv()
        resp = dns(0x8000, answers=[rr(dname("fileserver"), 1, bytes((192, 168, 8, 66)))])
        feed(inv, udp4_frame(B, "192.168.8.66", "224.0.0.252", 5355, 5355, resp))
        ra = bytes((134, 0, 0, 0, 64, 0, 0x07, 0x08)) + b"\0" * 8
        feed(inv, eth(group_mac("ff02::1"), A, 0x86DD, ip6("fe80::1", "ff02::1", 58, ra)))
        r = inv.doc_rules(T0)
        self.assertEqual(r["answers"], [{"mac": B, "proto": "llmnr", "ip": "192.168.8.66",
                                         "n": 1, "last": T0,
                                         "names": [["fileserver", "192.168.8.66"]]}])
        self.assertEqual(r["ra"], [{"mac": A, "first": T0, "n": 1, "ip6": "fe80::1",
                                    "lifetime": 1800, "flags": 0, "prefixes": [], "rdnss": [],
                                    "last": T0}])
        self.assertEqual({d["mac"]: d["ip6"] for d in inv.doc_devices()}[A], ["fe80::1"])

    def test_caps(self):
        inv = self.inv()
        with mock.patch.object(W, "MAX_DEVICES", 3):
            for k in range(5):
                mac = f"02:00:00:00:00:0{k}"
                feed(inv, arp(mac, 1, mac, f"192.168.8.{10 + k}", "00:00:00:00:00:00", GW),
                     now=T0 + k)
        self.assertEqual([d["mac"] for d in inv.doc_devices()],
                         ["02:00:00:00:00:04", "02:00:00:00:00:03", "02:00:00:00:00:02"])
        self.assertEqual(inv.evicted, 2)
        inv = self.inv()
        for k in range(20):                                      # one device, many addresses
            feed(inv, arp(A, 1, A, f"192.168.8.{100 + k}", "00:00:00:00:00:00", GW), now=T0 + k)
        self.assertEqual(len(inv.doc_devices()[0]["ips"]), W.MAX_IPS)
        self.assertEqual(inv.doc_devices()[0]["ips"][0], "192.168.8.119")

    def test_doc_is_state_json(self):
        inv = self.inv()
        feed(inv, udp4_frame(A, TV, "224.0.0.251", 5353, 5353, TV_MDNS),
             arp(A, 2, A, GW, BCAST, GW))
        up = lan.Uplink("wlo1", GW, "192.168.8.0/24")
        d = W.make_doc(T0 + 1, T0, up, inv, "", {"frames": 2})
        self.assertEqual(d["up"], {"dev": "wlo1", "gw": GW, "subnet": "192.168.8.0/24"})
        self.assertEqual((d["since"], d["stats"]["by"]), (T0, {"arp": 1, "mdns": 1}))
        statefile.encode(d)                                      # JSON, ASCII, no NaN
        empty = W.make_doc(T0, T0, None, None, "no uplink (not connected)", {})
        self.assertEqual((empty["up"], empty["devices"], empty["rules"]), (None, [], None))


class FakeSock:
    def __init__(self, items=()):
        self.items, self.closed = list(items), False

    def recvfrom(self, n):
        if not self.items:
            raise BlockingIOError
        x = self.items.pop(0)
        if isinstance(x, Exception):
            raise x
        return x

    def getsockopt(self, *a):
        return struct.pack("=II", 3, 1)

    def close(self):
        self.closed = True


class TestWatch(unittest.TestCase):
    def setUp(self):
        self.t = [T0]
        self.written, self.logs, self.opened = [], [], []
        self.up = lan.Uplink("wlo1", GW, "192.168.8.0/24")
        self.key = "k1"
        self.socks = []

    def opener(self, dev):
        self.opened.append(dev)
        s = self.socks.pop(0)
        if isinstance(s, Exception):
            raise s
        return s

    def watch(self, write=None):
        return W.Watch("/x/devices.json", opener=self.opener,
                       net=lambda: (self.up, self.key if self.up else ""),
                       mac_of=lambda dev: SELF,
                       write=write or (lambda p, d, m: self.written.append((p, d, m))),
                       wall=lambda: self.t[0], mono=lambda: self.t[0], log=self.logs.append)

    def test_listen_and_write(self):
        mdns = udp4_frame(A, TV, "224.0.0.251", 5353, 5353, TV_MDNS)
        self.socks = [FakeSock([(mdns, ("wlo1", 3, 2, 1, b"")),
                                (mdns, ("wlo1", 3, W.PACKET_OUTGOING, 1, b"")),
                                (b"junk", ("wlo1", 3, 0, 1, b""))])]
        w = self.watch()
        w.check_uplink()
        self.assertEqual(self.opened, ["wlo1"])
        self.assertEqual(w.read(), 3)
        w.flush()
        path, doc, mode = self.written[-1]
        self.assertEqual((path, mode), ("/x/devices.json", 0o640))
        self.assertEqual(doc["stats"]["frames"], 3)
        self.assertEqual((doc["stats"]["parsed"], doc["stats"]["bad"]), (1, 1))
        self.assertEqual((doc["stats"]["kernel"], doc["stats"]["kernel_drops"]), (3, 1))
        self.assertEqual([d["mac"] for d in doc["devices"]], [A])
        self.assertEqual(doc["up"]["dev"], "wlo1")
        self.assertIn("listening on wlo1", self.logs[0])
        w.flush()
        self.assertEqual(len(self.written), 2)          # kernel counters moved: written
        w.st["kernel"] = w.st["kernel_drops"] = 0
        n = len(self.written)

        class Quiet(FakeSock):
            def getsockopt(self, *a):
                return struct.pack("=II", 0, 0)
        w.sock = Quiet()
        w.flush()
        w.flush()
        self.assertEqual(len(self.written), n + 1)      # same doc: not written again ...
        self.t[0] += W.ALIVE
        w.flush()
        self.assertEqual(len(self.written), n + 2)      # ... until ALIVE

    def test_uplink_change_new_inventory(self):
        self.socks = [FakeSock([(arp(A, 1, A, TV, "00:00:00:00:00:00", GW), ("wlo1",))]),
                      FakeSock()]
        w = self.watch()
        w.check_uplink()
        w.read()
        first = w.sock
        self.t[0] += 1
        w.check_uplink()                                  # too soon: not checked
        self.assertIs(w.sock, first)
        self.key = "k2"                                   # another Wi-Fi name
        self.t[0] += W.UPLINK_EVERY
        w.check_uplink()
        self.assertTrue(first.closed)
        self.assertEqual(self.opened, ["wlo1", "wlo1"])
        self.assertEqual(w.inv.devices, {})

    def test_no_uplink_and_open_error(self):
        self.up = None
        w = self.watch()
        w.check_uplink()
        w.flush()
        self.assertEqual(self.written[-1][1]["note"], "no uplink (not connected)")
        self.up = lan.Uplink("wlo1", GW, "192.168.8.0/24")
        self.socks = [PermissionError(errno.EPERM, "Operation not permitted"), FakeSock()]
        self.t[0] += W.UPLINK_EVERY
        w.check_uplink()
        self.assertEqual(w.note, "capture on wlo1: Operation not permitted")
        self.assertIsNone(w.sock)
        self.t[0] += W.UPLINK_EVERY
        w.check_uplink()                                  # tried again
        self.assertIsNotNone(w.sock)
        self.assertEqual(w.note, "")

    def test_device_gone(self):
        self.socks = [FakeSock([OSError(errno.ENETDOWN, "Network is down")]), FakeSock()]
        w = self.watch()
        w.check_uplink()
        w.read()
        self.assertIsNone(w.sock)
        self.assertEqual(w.note, "capture on wlo1: Network is down")
        self.assertIn("capture on wlo1: Network is down", self.logs)
        w.check_uplink()                                  # at once, not after 5 s
        self.assertEqual(len(self.opened), 2)

    def test_rate_limit(self):
        f = arp(A, 1, A, TV, "00:00:00:00:00:00", GW)
        self.socks = [FakeSock([(f, ("wlo1", 3, 0))] * 40)]
        w = self.watch()
        w.check_uplink()
        with mock.patch.object(W, "RATE", 10):
            w.read()
        self.assertEqual((w.st["parsed"], w.st["skipped"]), (10, 30))

    def test_write_error_logged_once(self):
        def bad(p, d, m):
            raise OSError(errno.ENOSPC, "No space left on device")
        self.up = None
        w = self.watch(write=bad)
        w.check_uplink()
        w.flush()
        self.t[0] += W.ALIVE
        w.flush()
        self.assertEqual(sum("No space" in x for x in self.logs), 1)

    def test_run_loop(self):
        mdns = udp4_frame(A, TV, "224.0.0.251", 5353, 5353, TV_MDNS)
        self.socks = [FakeSock([(mdns, ("wlo1", 3, 2))])]
        w = self.watch()
        rounds = []

        def wait(r, wr, x, timeout):
            self.t[0] += 1
            return (r, [], [])
        w.run(stop=lambda: rounds.append(1) or len(rounds) > 3, wait=wait)
        self.assertEqual(self.written[-1][1]["devices"][0]["mac"], A)


class TestService(unittest.TestCase):
    def test_prepare(self):
        with tempfile.TemporaryDirectory() as d:
            run = os.path.join(d, "run")
            os.mkdir(run, 0o700)
            W.prepare(run, os.getuid(), os.stat(run).st_gid)
            self.assertEqual(os.stat(run).st_mode & 0o777, 0o750)
            with self.assertRaises(ValueError):
                W.prepare(run, os.getuid() + 1, os.stat(run).st_gid)
            with self.assertRaises(ValueError):
                W.prepare(run, os.getuid(), os.stat(run).st_gid + 1)
            link = os.path.join(d, "link")
            os.symlink(run, link)
            with self.assertRaises(ValueError):
                W.prepare(link, os.getuid(), os.stat(run).st_gid)

    def test_main_refuses(self):
        with mock.patch("sys.stderr"):
            self.assertEqual(W.main(["x"]), 2)
            with mock.patch.object(W.os, "geteuid", return_value=0):
                self.assertEqual(W.main([]), 2)
            with mock.patch.object(W.os, "geteuid", return_value=999), \
                    mock.patch.object(W, "RUN_DIR", "/nonexistent/sectop-lanwatch"):
                self.assertEqual(W.main([]), 2)

    def test_names_match_unit(self):
        self.assertEqual((W.RUN_DIR, W.FILE, W.OWNER, W.GROUP),
                         ("/run/sectop-lanwatch", "devices.json", "sectop-lanwatch",
                          "sectop-feed"))


if __name__ == "__main__":
    unittest.main()
