"""core/lanparse.py: what LAN devices broadcast, parsed; odd frames refused."""

import random
import struct
import unittest

from core import lanparse as P
from tests.lanframes import (BCAST, arp, dhcp, dname, dns, eth, group_mac, ip4, ip6, nb_encode,
                             opt, question, rr, txt, udp, udp4_frame)

A, B, C = "02:00:00:00:00:01", "02:00:00:00:00:02", "00:00:5e:00:53:01"
GW, TV, ME = "192.168.8.1", "192.168.8.40", "192.168.8.23"


def mdns_frame(src_mac, src_ip, msg):
    return udp4_frame(src_mac, src_ip, "224.0.0.251", 5353, 5353, msg)


class TestText(unittest.TestCase):
    def test_clean_name(self):
        self.assertEqual(P.clean_name(b"Living\x1b[31mRoom\x00"), "Living[31mRoom")
        self.assertEqual(P.clean_name("a\u202eb\u200bc"), "abc")          # bidi, zero width
        self.assertEqual(P.clean_name(b"  two\t\nwords  "), "two words")
        self.assertEqual(P.clean_name(b"\xff\xfeok"), "ok")              # bad UTF-8 dropped
        self.assertEqual(P.clean_name("\u0647\u0627\u062a\u0641"), "\u0647\u0627\u062a\u0641")
        self.assertEqual(len(P.clean_name(b"x" * 1000)), P.NAME_MAX)

    def test_location(self):
        self.assertEqual(P.location("http://192.168.8.40:8008/ssdp/x"), "192.168.8.40:8008")
        self.assertEqual(P.location("HTTP://192.168.8.1/"), "192.168.8.1:80")
        self.assertEqual(P.location("http://[fe80::1]:5000/d"), "[fe80::1]:5000")
        for bad in ("http://tv.local:80/", "http://192.168.8.1:99999/", "ftp://192.168.8.1/",
                    "http://192.168.8.1:80evil", ""):
            self.assertEqual(P.location(bad), "", bad)


class TestArp(unittest.TestCase):
    def test_request(self):
        s = P.parse(arp(A, 1, A, ME, "00:00:00:00:00:00", GW))
        self.assertEqual((s.proto, s.mac, s.ip), ("arp", A, ME))
        self.assertEqual(s.arp, (1, A, ME, "00:00:00:00:00:00", GW, False, False))

    def test_gratuitous_and_mismatch(self):
        g = P.parse(arp(A, 1, A, TV, "00:00:00:00:00:00", TV))
        self.assertTrue(g.arp[5])
        r = P.parse(arp(B, 2, A, GW, BCAST, GW))           # reply to all, sha != frame sender
        self.assertTrue(r.arp[5])
        self.assertTrue(r.arp[6])

    def test_probe_has_no_sender_address(self):
        s = P.parse(arp(A, 1, A, "0.0.0.0", "00:00:00:00:00:00", TV))
        self.assertEqual(s.ip, "")
        self.assertFalse(s.arp[5])

    def test_odd(self):
        f = arp(A, 1, A, ME, "00:00:00:00:00:00", GW)
        self.assertIsNone(P.parse(f[:30]))                  # cut
        self.assertIsNone(P.parse(f[:20] + b"\x00\x09" + f[22:]))   # op 9
        self.assertIsNone(P.parse(f[:14] + b"\x00\x06" + f[16:]))   # hardware type 6


class TestDhcp(unittest.TestCase):
    def test_request_names(self):
        d = dhcp(1, 3, A, options=opt(12, b"Living-Room-TV") + opt(60, b"android-dhcp-14") +
                 opt(55, bytes((1, 3, 6, 15))) + opt(50, bytes((192, 168, 8, 40))) +
                 opt(81, b"\x04\x00\x00" + dname("tv.example")))
        s = P.parse(udp4_frame(B, "0.0.0.0", "255.255.255.255", 68, 67, d))
        self.assertEqual(s.proto, "dhcp")
        self.assertEqual(s.mac, B)                          # frame sender (a relay / bridge)
        self.assertEqual(s.dhcp["chaddr"], A)               # the client
        self.assertEqual((s.dhcp["type"], s.dhcp["requested"]), ("request", TV))
        self.assertEqual(s.names, [("Living-Room-TV", "dhcp host name"),
                                   ("tv.example", "dhcp fqdn")])
        self.assertEqual(s.info, {"vendor": "android-dhcp-14", "prl": "1,3,6,15"})
        self.assertEqual(s.ip, "")

    def test_server_ack(self):
        d = dhcp(2, 5, A, yiaddr=TV, options=opt(54, bytes((192, 168, 8, 1))))
        s = P.parse(udp4_frame(C, GW, "255.255.255.255", 67, 68, d))
        self.assertEqual((s.dhcp["type"], s.dhcp["server_id"], s.dhcp["yiaddr"], s.ip),
                         ("ack", GW, TV, GW))
        self.assertEqual(s.names, [])

    def test_odd(self):
        good = dhcp(1, 1, A)
        for body in (good[:200], good[:236] + b"\0\0\0\0" + good[240:],   # no cookie
                     dhcp(2, 1, A),                                         # server op, client type
                     dhcp(1, 5, A),                                         # client op, server type
                     dhcp(1, 99, A),
                     good[:240] + b"\x35\x05\x01"):                          # cut option
            self.assertIsNone(P.parse(udp4_frame(A, "0.0.0.0", "255.255.255.255", 68, 67, body)))

    def test_options_cut_and_many(self):
        self.assertEqual(P.dhcp_options(b"\x0c\x05ab"), {})
        self.assertEqual(P.dhcp_options(b"\x00\x00\x0c\x01a\xff\x0c\x01b"), {12: b"a"})
        many = b"".join(opt(100 + (k % 50), b"x") for k in range(500))
        self.assertLessEqual(len(P.dhcp_options(many)), P.MAX_OPTS)


class TestMdns(unittest.TestCase):
    def tv_answer(self):
        inst = "Living Room TV._googlecast._tcp.local"
        return dns(0x8400, answers=[
            rr(dname("_googlecast._tcp.local"), 12, dname(inst)),
            rr(dname(inst), 16, txt("md=Chromecast Ultra", "fn=Living Room", "junk")),
            rr(dname(inst), 33, struct.pack("!HHH", 0, 0, 8009) + dname("tv-1234.local")),
            rr(dname("tv-1234.local"), 1, bytes((192, 168, 8, 40))),
            rr(dname("other.local"), 1, bytes((192, 168, 8, 77)))])

    def test_response(self):
        s = P.parse(mdns_frame(A, TV, self.tv_answer()))
        self.assertEqual((s.proto, s.ip), ("mdns", TV))
        names = [n for n, _ in s.names]
        self.assertEqual(names, ["Living Room TV", "Living Room", "tv-1234"])
        self.assertEqual(s.info, {"model": "Chromecast Ultra"})
        self.assertEqual(s.tags, {"_googlecast._tcp"})
        self.assertEqual(s.answers, [("tv-1234", TV), ("other", "192.168.8.77")])

    def test_query_and_probe(self):
        q = dns(0, questions=[question("_airplay._tcp.local", 12), question("phone.local")],
                authority=[rr(dname("phone.local"), 1, bytes((192, 168, 8, 61)))])
        s = P.parse(mdns_frame(B, "192.168.8.61", q))
        self.assertEqual(s.asks, ["_airplay._tcp", "phone"])
        self.assertIn("asks _airplay._tcp", s.tags)
        self.assertEqual(s.names, [("phone", "mdns host")])  # its own claim (probe)
        self.assertEqual(s.answers, [("phone", "192.168.8.61")])

    def test_compression(self):
        # header + question "tv.local" at 12; the answer name is a pointer to it
        msg = dns(0x8400, questions=[question("tv.local", 1)],
                  answers=[b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 120, 4) + bytes((192, 168, 8, 40))])
        s = P.parse(mdns_frame(A, TV, msg))
        self.assertEqual(s.names, [("tv", "mdns host")])

    def test_pointer_loops_refused(self):
        self.assertIsNone(P.dns_name(b"\0" * 12 + b"\xc0\x0c", 12))       # to itself
        self.assertIsNone(P.dns_name(b"\0" * 12 + b"\xc0\x0e\xc0\x0c", 12))  # forward
        self.assertIsNone(P.dns_name(b"\x3f" + b"a" * 10, 0))              # cut label
        self.assertIsNone(P.dns_name(b"\x80abc", 0))                       # reserved bits
        long = b"".join(b"\x3f" + b"a" * 63 for _ in range(5)) + b"\0"
        self.assertIsNone(P.dns_name(long, 0))                             # > 255 bytes

    def test_counts_capped(self):
        msg = struct.pack("!HHHHHH", 0, 0x8400, 0, 60000, 0, 0)
        self.assertIsNone(P.dns_message(msg))
        many = dns(0x8400, answers=[rr(dname(f"h{k}.local"), 1, bytes((192, 168, 8, k % 250)))
                                    for k in range(200)])
        s = P.parse(mdns_frame(A, TV, many))
        self.assertLessEqual(len(s.answers), P.MAX_NAMES)

    def test_llmnr(self):
        q = dns(0, questions=[question("wpad", 1)])
        s = P.parse(udp4_frame(A, "192.168.8.50", "224.0.0.252", 50000, 5355, q))
        self.assertEqual((s.proto, s.asks), ("llmnr", ["wpad"]))
        r = dns(0x8000, questions=[question("fileserver", 1)],
                answers=[rr(dname("fileserver"), 1, bytes((192, 168, 8, 66)))])
        s = P.parse(udp4_frame(B, "192.168.8.66", "224.0.0.252", 5355, 5355, r))
        self.assertEqual(s.answers, [("fileserver", "192.168.8.66")])


class TestNbns(unittest.TestCase):
    def reg(self, name, suffix, group=False):
        flags = b"\x80\x00" if group else b"\x00\x00"
        return dns(0x2910, questions=[nb_encode(name, suffix) + struct.pack("!HH", 32, 1)],
                   additional=[b"\xc0\x0c" + struct.pack("!HHIH", 32, 1, 300, 6) + flags +
                               bytes((192, 168, 8, 50))])

    def frame(self, msg, mac=C):
        return udp4_frame(mac, "192.168.8.50", "192.168.8.255", 137, 137, msg)

    def test_registration(self):
        s = P.parse(self.frame(self.reg("desktop-1", 0x00)))
        self.assertEqual((s.proto, s.names), ("nbns", [("DESKTOP-1", "netbios")]))
        s = P.parse(self.frame(self.reg("workgroup", 0x00, group=True)))
        self.assertEqual((s.names, s.info), ([], {"workgroup": "WORKGROUP"}))
        s = P.parse(self.frame(self.reg("desktop-1", 0x1D)))   # a browser name: not a host
        self.assertEqual(s.names, [])

    def test_query_and_answer(self):
        q = dns(0x0110, questions=[nb_encode("printer", 0x20) + struct.pack("!HH", 32, 1)])
        self.assertEqual(P.parse(self.frame(q)).asks, ["PRINTER"])
        a = dns(0x8500, answers=[nb_encode("printer", 0x20) + struct.pack("!HHIH", 32, 1, 300, 6)
                                 + b"\0\0" + bytes((192, 168, 8, 99))])
        self.assertEqual(P.parse(self.frame(a, B)).answers, [("PRINTER", "192.168.8.99")])

    def test_bad_encoding(self):
        bad = dns(0x2910, questions=[b"\x20" + b"z" * 32 + b"\0" + struct.pack("!HH", 32, 1)])
        s = P.parse(self.frame(bad))
        self.assertEqual((s.proto, s.names), ("udp", []))
        self.assertIsNone(P.nb_decode(b"A" * 31))


class TestSsdp(unittest.TestCase):
    def test_notify(self):
        body = (b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                b"NT: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nNTS: ssdp:alive\r\n"
                b"SERVER: Linux/3.10 UPnP/1.0 router/1.0\r\n"
                b"LOCATION: http://192.168.8.1:49152/rootDesc.xml\r\n\r\n")
        s = P.parse(udp4_frame(C, GW, "239.255.255.250", 1900, 1900, body))
        self.assertEqual(s.info, {"server": "Linux/3.10 UPnP/1.0 router/1.0",
                                  "location": "192.168.8.1:49152"})
        self.assertEqual(s.tags, {"urn:schemas-upnp-org:device:InternetGatewayDevice:1"})

    def test_search_and_byebye(self):
        body = b"M-SEARCH * HTTP/1.1\r\nST: urn:dial-multiscreen-org:service:dial:1\r\n\r\n"
        s = P.parse(udp4_frame(A, "192.168.8.61", "239.255.255.250", 50000, 1900, body))
        self.assertEqual(s.tags, {"asks urn:dial-multiscreen-org:service:dial:1"})
        body = b"NOTIFY * HTTP/1.1\nNTS: ssdp:byebye\nNT: upnp:rootdevice\n\n"
        s = P.parse(udp4_frame(A, TV, "239.255.255.250", 1900, 1900, body))
        self.assertEqual((s.info, s.tags), ({"ssdp": "byebye"}, set()))

    def test_not_ssdp(self):
        """Not SSDP: the sender is still a device (a generic udp entry)."""
        s = P.parse(udp4_frame(A, TV, "239.255.255.250", 1900, 1900, b"\x00\x01junk"))
        self.assertEqual((s.proto, s.ip, s.tags, s.info), ("udp", TV,
                                                         {"udp/1900 to 239.255.255.250"}, {}))


class TestWsd(unittest.TestCase):
    def test_hello(self):
        body = (b'<?xml version="1.0"?><soap:Envelope xmlns:soap="x"><soap:Header>'
                b"<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello</wsa:Action>"
                b"</soap:Header><soap:Body><wsd:Hello><wsd:Types>dn:NetworkVideoTransmitter "
                b"tds:Device</wsd:Types><wsd:XAddrs>http://192.168.8.70:8899/onvif/device_service"
                b"</wsd:XAddrs></wsd:Hello></soap:Body></soap:Envelope>")
        s = P.parse(udp4_frame(A, "192.168.8.70", "239.255.255.250", 3702, 3702, body))
        self.assertEqual(s.info, {"wsd": "Hello", "location": "192.168.8.70:8899"})
        self.assertEqual(s.tags, {"wsd NetworkVideoTransmitter", "wsd Device"})

    def test_entities_not_expanded(self):
        body = (b'<!DOCTYPE x [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><Envelope>'
                b"<Types>&b;</Types></Envelope>")
        s = P.parse(udp4_frame(A, "192.168.8.70", "239.255.255.250", 3702, 3702, body))
        self.assertEqual(s.tags, {"wsd &b;"})


class TestIcmp6(unittest.TestCase):
    def frame(self, src, data, mac=A, dst="ff02::1"):
        return eth(group_mac(dst), mac, 0x86DD, ip6(src, dst, 58, data))

    def test_router_advertisement(self):
        prefix = bytes((3, 4, 64, 0xC0)) + b"\0" * 12 + bytes.fromhex("fd000000000000010000000000000000")
        rdnss = bytes((25, 3, 0, 0, 0, 0, 0, 60)) + bytes.fromhex("fd000000000000010000000000000001")
        ra = bytes((134, 0, 0, 0, 64, 0x80, 0x07, 0x08)) + b"\0" * 8 + prefix + rdnss
        s = P.parse(self.frame("fe80::1", ra))
        self.assertEqual((s.proto, s.ip6), ("icmp6", "fe80::1"))
        self.assertEqual(s.ra, {"lifetime": 1800, "flags": 0x80, "prefixes": ["fd00:0:0:1::/64"],
                                "rdnss": ["fd00:0:0:1::1"]})

    def test_neighbor(self):
        target = bytes.fromhex("fe800000000000000000000000000042")
        s = P.parse(self.frame("::", bytes((135, 0, 0, 0)) + b"\0" * 4 + target,
                               dst="ff02::1:ff00:42"))
        self.assertEqual(s.ip6, "fe80::42")                 # DAD: the address it wants
        s = P.parse(self.frame("fe80::42", bytes((136, 0, 0, 0)) + b"\0" * 4 + target))
        self.assertEqual(s.ip6, "fe80::42")

    def test_other_types_and_zero_option(self):
        s = P.parse(self.frame("fe80::1", bytes((128, 0, 0, 0)) + b"\0" * 4))
        self.assertEqual((s.proto, s.tags, s.ra), ("icmp6", {"icmp6 type 128"}, None))
        ra = bytes((134, 0, 0, 0, 64, 0, 0, 30)) + b"\0" * 8 + b"\x03\x00" + b"\0" * 30
        self.assertEqual(P.parse(self.frame("fe80::1", ra)).ra["prefixes"], [])


class TestFrames(unittest.TestCase):
    def test_other_group_traffic(self):
        """Anything sent to a group address names its sender (2026-11-30: a TV that sent
        none of the known protocols); headers only."""
        m = dns(0x8400)
        s = P.parse(udp4_frame(A, TV, "224.0.0.251", 53, 53, m))
        self.assertEqual((s.proto, s.ip, s.tags), ("udp", TV, {"udp/53 to 224.0.0.251"}))
        tcp = eth(group_mac("224.0.0.251"), A, 0x0800, ip4(TV, "224.0.0.251", 6, b"\0" * 20))
        self.assertEqual(P.parse(tcp).tags, {"ip proto tcp"})
        frag = eth(group_mac("224.0.0.251"), A, 0x0800,
                   ip4(TV, "224.0.0.251", 17, udp(5353, 5353, m), frag=0x2000))
        self.assertEqual((P.parse(frag).proto, P.parse(frag).ip), ("ip", TV))
        lldp = P.parse(eth(BCAST, A, 0x88CC, b"\0" * 40))
        self.assertEqual((lldp.proto, lldp.tags, lldp.ip), ("l2", {"lldp"}, ""))
        self.assertEqual(P.parse(eth(BCAST, A, 0x0026, b"\0" * 40)).tags, {"802.3 llc (stp ...)"})
        self.assertEqual(P.parse(eth(BCAST, A, 0x1234, b"\0" * 40)).tags, {"ethertype 0x1234"})
        v6 = eth(group_mac("ff02::1:2"), A, 0x86DD, ip6("fe80::1", "ff02::1:2", 17,
                                                         udp(546, 547, b"\0" * 8)))
        self.assertEqual((P.parse(v6).proto, P.parse(v6).tags, P.parse(v6).ip6),
                         ("udp", {"udp/547 to ff02::1:2"}, "fe80::1"))

    def test_igmp_mld(self):
        v2 = ip4(TV, "239.255.255.250", 2, bytes((0x16, 0, 0, 0, 239, 255, 255, 250)))
        s = P.parse(eth(group_mac("239.255.255.250"), A, 0x0800, v2))
        self.assertEqual((s.proto, s.ip, s.tags), ("igmp", TV, {"joins 239.255.255.250"}))
        rec = bytes((4, 0, 0, 0, 224, 0, 0, 251))           # v3: one record, mDNS group
        v3 = ip4(TV, "224.0.0.22", 2, bytes((0x22, 0, 0, 0, 0, 0, 0, 1)) + rec)
        self.assertEqual(P.parse(eth(group_mac("224.0.0.22"), A, 0x0800, v3)).tags,
                         {"joins 224.0.0.251"})
        grp = bytes.fromhex("ff0200000000000000000000000000fb")
        mld2 = bytes((143, 0, 0, 0, 0, 0, 0, 1, 4, 0, 0, 0)) + grp
        hbh = bytes((58, 0, 5, 2, 0, 0, 1, 0))             # hop-by-hop: router alert
        f = eth(group_mac("ff02::16"), A, 0x86DD, ip6("fe80::42", "ff02::16", 0, hbh + mld2))
        s = P.parse(f)
        self.assertEqual((s.proto, s.ip6, s.tags), ("mld", "fe80::42", {"joins ff02::fb"}))
        self.assertEqual(P.igmp_groups(b"\x22\0\0\0\0\0\xff\xff"), [])   # cut records

    def test_not_ours(self):
        m = dns(0x8400)
        self.assertIsNone(P.parse(b"\0" * 13))
        src_group = udp4_frame(group_mac("224.0.0.251"), TV, "224.0.0.251", 5353, 5353, m)
        self.assertIsNone(P.parse(src_group))               # a group address never sends
        me = "02:00:00:00:00:09"
        self.assertIsNone(P.parse(udp4_frame(A, TV, ME, 5353, 5353, m, dst_mac=me)))
        self.assertIsNone(P.parse(udp4_frame(A, TV, ME, 443, 50000, b"x" * 30, dst_mac=me)))
        self.assertIsNone(P.parse(eth(me, A, 0x88CC, b"\0" * 40)))
        self.assertIsNone(P.parse(eth(me, A, 0x86DD, ip6("fe80::1", "fe80::2", 17,
                                                          udp(5353, 5353, m)))))

    def test_ip_length_checks(self):
        good = udp4_frame(A, TV, "224.0.0.251", 5353, 5353, dns(0x8400))
        self.assertEqual(P.parse(good).proto, "mdns")
        for bad in (good[:14 + 20 + 4],                     # udp header cut
                    good[:16] + b"\xff\xff" + good[18:],     # ip total length > frame
                    good[:14] + b"\x44" + good[15:]):         # header length 16
            s = P.parse(bad)
            self.assertEqual((s.proto, s.ip), ("ip", TV))   # the sender, nothing parsed
        self.assertIsNone(P.parse(good[:14 + 19]))           # not even an IPv4 header

    def test_fuzz_never_raises(self):
        """Random and mutated frames: None or a Seen, never an exception."""
        rnd = random.Random(20261130)
        base = [arp(A, 1, A, ME, "00:00:00:00:00:00", GW),
                udp4_frame(A, "0.0.0.0", "255.255.255.255", 68, 67,
                           dhcp(1, 3, A, options=opt(12, b"tv") + opt(81, b"\x04\0\0\x02tv\0"))),
                mdns_frame(A, TV, TestMdns().tv_answer()),
                udp4_frame(C, "192.168.8.50", "192.168.8.255", 137, 137,
                           TestNbns().reg("desktop", 0)),
                udp4_frame(A, TV, "239.255.255.250", 1900, 1900,
                           b"NOTIFY * HTTP/1.1\r\nLOCATION: http://192.168.8.40:1/\r\n\r\n"),
                eth(group_mac("ff02::1"), A, 0x86DD, ip6("fe80::1", "ff02::1", 58,
                                                         bytes((134, 0, 0, 0, 64, 0, 0, 30)) +
                                                         b"\0" * 8 + b"\x03\x04" + b"\0" * 30))]
        for _ in range(4000):
            f = bytearray(rnd.choice(base))
            for _ in range(rnd.randint(1, 8)):
                f[rnd.randrange(len(f))] = rnd.randrange(256)
            if rnd.random() < 0.3:
                f = f[:rnd.randrange(len(f) + 1)]
            r = P.parse(bytes(f))
            self.assertTrue(r is None or isinstance(r, P.Seen))
        for _ in range(500):
            P.parse(bytes(rnd.randrange(256) for _ in range(rnd.randrange(80))))


if __name__ == "__main__":
    unittest.main()
