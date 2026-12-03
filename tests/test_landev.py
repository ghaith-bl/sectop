"""Step L2: the lan listener's list in the lan box and the devices box (modules/lan,
core/landev.py), my devices list and its accept."""

import json
import os
import tempfile
import unittest

from core import lan, landev, lanparse, lanwatch, statefile
from tests.lanframes import arp, dhcp, dname, dns, opt, rr, txt, udp4_frame
from tests.test_lan import GW, MAC_A, T0, Rig, items, notes, seen

TV_MAC, PHONE_MAC, GUEST_MAC = "02:00:00:00:00:05", "00:00:01:00:00:07", "02:00:00:00:00:06"
TV, PHONE, GUEST = "192.168.8.40", "192.168.8.61", "192.168.9.20"
UP = lan.Uplink("wlo1", GW, "192.168.8.0/24")


def inventory(now=T0, extra=()):
    """A real lan listener list: the router (ARP), a TV (mDNS), a phone (DHCP + ARP), a
    device of another network (mDNS)."""
    inv = lanwatch.Inventory(now - 100, "02:00:00:00:00:09", UP.subnet)
    tv = dns(0x8400, answers=[rr(dname("tv-1.local"), 1, bytes((192, 168, 8, 40))),
                              rr(dname("Living Room._googlecast._tcp.local"), 16,
                                 txt("md=Chromecast", "fn=Living Room"))])
    guest = dns(0x8400, answers=[rr(dname("cam.local"), 1, bytes((192, 168, 9, 20)))])
    frames = [arp(MAC_A, 1, MAC_A, GW, "00:00:00:00:00:00", TV),
              udp4_frame(TV_MAC, TV, "224.0.0.251", 5353, 5353, tv),
              udp4_frame(PHONE_MAC, "0.0.0.0", "255.255.255.255", 68, 67,
                         dhcp(1, 3, PHONE_MAC, options=opt(12, b"my-phone"))),
              arp(PHONE_MAC, 1, PHONE_MAC, PHONE, "00:00:00:00:00:00", GW),
              udp4_frame(GUEST_MAC, GUEST, "224.0.0.251", 5353, 5353, guest), *extra]
    for k, f in enumerate(frames):
        inv.add(lanparse.parse(f), now - 50 + k)
    return inv


def write_devices(r, inv=None, now=None, up=UP, note=""):
    doc = lanwatch.make_doc(now or r.now, T0 - 200, up, inv or inventory(r.now), note,
                            {"frames": 5})
    statefile.write(r.st.devices, doc, 0o640)


PRINTER_MAC, PRINTER = "02:00:00:00:00:03", "192.168.8.70"
HOSTILE_MAC = "02:00:00:00:00:07"
ARABIC = "\u0647\u0627\u062a\u0641 \u063a\u064a\u062b"


def router_doc(tag="02572c2e8f186b74", gw=GW, when=T0 - 50, remembered=126):
    """lan-scan's router-devices.json for this network (tag = router_tag(MAC_A))."""
    good = [{"ip": TV, "mac": TV_MAC, "name": "Salon TV", "link": "2.4GHz", "net": "A"},
            {"ip": PHONE, "mac": PHONE_MAC, "name": ARABIC, "link": "5GHz", "net": "B"},
            {"ip": PRINTER, "mac": PRINTER_MAC, "name": "", "link": "lan", "net": ""}]
    bad = [{"ip": "10.1.1.1", "mac": "02:00:00:00:00:08", "name": "x"},        # other net
           {"ip": "192.168.8.71", "mac": ":".join(["02", "00", "00", "00", "00", "0E"]),
            "name": "x"},                                                    # upper case
           {"ip": "192.168.8.72", "mac": "x", "name": "x"}, "junk",
           {"ip": "192.168.8.73", "mac": HOSTILE_MAC, "name": "a\x1b[31m\u202eb",
            "link": "radio", "net": "AB"}]
    return {"v": 1, "networks": {"aaaa1111": {
        "router_tag": tag, "gw": gw, "subnet": UP.subnet, "when": when, "active": 3,
        "remembered": remembered, "devices": good + bad}}}


def write_router(r, doc=None, mode=0o640):
    statefile.write(r.st.router, doc or router_doc(), mode)


def panel(snap, pid="devices"):
    return next((p for p in snap["panels"] if p["id"] == pid), None)


def rows(snap) -> dict:
    p = panel(snap)
    return {} if p is None else {r["cells"][1]: r for r in p["rows"]}


def detail(row) -> dict:
    out = {}
    for it in row["detail"]:
        out.setdefault(it["k"], it["v"])
    return out


class DevicesBoxTest(unittest.TestCase):
    def test_no_listener(self):
        r = Rig(self)
        snap = r.collect()
        self.assertEqual(items(snap)["devices"],
                         ("no list: sectop-lanwatch.service not running (sudo ./install.sh)",
                          "info"))
        self.assertIsNone(panel(snap))

    def test_devices_box_without_a_list(self):
        r = Rig(self)
        write_devices(r)
        snap = r.collect()
        v, sev = items(snap)["devices"]
        self.assertTrue(v.startswith("4 seen since C"), v)
        self.assertIn(landev.ACCEPT_DEVICES, v)
        self.assertEqual(sev, "info")
        rs = rows(snap)
        self.assertEqual(set(rs), {GW, TV, PHONE, GUEST})
        self.assertEqual(rs[GW]["cells"][6], "router")
        self.assertEqual(rs[TV]["cells"][2:6], [TV_MAC, "Living Room", "random MAC", "mdns"])
        self.assertEqual(rs[PHONE]["cells"][3:6], ["my-phone", "Example Maker", "arp,dhcp"])
        self.assertEqual(rs[GUEST]["cells"][6], "seen, other net")
        self.assertTrue(all(x["sev"] == "ok" for x in rs.values()))
        d = detail(rs[TV])
        self.assertEqual(d["MAC"], TV_MAC)
        self.assertEqual(d["model"], "Chromecast")
        self.assertEqual(d["scan quick"], f"sudo tools/lan-scan.py --ports {TV}")
        self.assertEqual(d["scan full"], f"sudo tools/lan-scan.py --thorough {TV}")
        self.assertEqual(d["port scan"], "not scanned yet")
        self.assertIn("no devices list", d["status"])
        g = detail(rs[GUEST])
        self.assertIn("not from here", g["scan"])
        self.assertIn("not in 192.168.8.0/24", g["other net"])
        self.assertIn("4 device(s)", snap["summary"])

    def test_mine_and_new(self):
        r = Rig(self)
        key = r.write_key()
        nid = r.accept(key)                                   # the router: accepted
        with open(r.st.known_devices, "w") as f:
            f.write(landev.render_known({(nid, lan.mac_id(key, MAC_A)): "2026-11-30",
                                         (nid, lan.mac_id(key, TV_MAC)): "2026-11-30"}))
        os.chmod(r.st.known_devices, 0o640)
        write_devices(r)
        snap = r.collect()
        self.assertEqual(items(snap)["devices"][1], "warn")
        self.assertIn(": 2 mine, 2 NEW", items(snap)["devices"][0])
        rs = rows(snap)
        self.assertEqual((rs[TV]["cells"][6], rs[TV]["sev"]), ("mine", "ok"))
        self.assertEqual((rs[PHONE]["cells"][6], rs[PHONE]["sev"]), ("NEW", "warn"))
        self.assertEqual(rs[GW]["cells"][6], "router")
        self.assertEqual(rs[GUEST]["cells"][6], "NEW, other net")
        self.assertEqual(snap["status"], "warn")
        # step L3: one yellow alert per network with NEW devices, n = the new ones
        self.assertEqual([(c["key"][:11], c["sev"], c["n"]) for c in snap["checks"]],
                         [("new_device:", "warn", 2)])
        self.assertEqual(r.collect()["checks"][0]["n"], 0)    # the same ones: nothing new
        self.assertIn("2 NEW", snap["summary"])
        self.assertEqual(detail(rs[TV])["device id"][:8], lan.mac_id(key, TV_MAC)[:8])

    def test_another_network_list_is_not_mine(self):
        r = Rig(self)
        key = r.write_key()
        nid = r.accept(key, ssid=b"cafe")
        with open(r.st.known_devices, "w") as f:
            f.write(landev.render_known({(nid, lan.mac_id(key, TV_MAC)): "2026-11-30"}))
        os.chmod(r.st.known_devices, 0o640)
        write_devices(r)
        rs = rows(r.collect())
        self.assertEqual(rs[TV]["cells"][6], "seen")         # no list for this network

    def test_stale_other_network_bad_file(self):
        r = Rig(self)
        write_devices(r, now=r.now - 200)
        self.assertIn("s old: systemctl status sectop-lanwatch", items(r.collect())["devices"][0])
        write_devices(r, now=r.now, up=lan.Uplink("enp44s0", "192.168.1.1", "192.168.1.0/24"))
        self.assertEqual(items(r.collect())["devices"][1], "info")
        statefile.write(r.st.devices, {"v": 2}, 0o640)
        snap = r.collect()
        self.assertEqual(items(snap)["devices"], ("list not read (note below)", "warn"))
        self.assertTrue(any("device list not used" in n for n in notes(snap)), notes(snap))
        statefile.write(r.st.devices, {"v": 1, "ts": r.now, "up": None, "devices": []}, 0o660)
        snap = r.collect()                                    # group writable
        self.assertTrue(any("device list not used" in n for n in notes(snap)), notes(snap))

    def test_hostile_fields_cleaned(self):
        r = Rig(self)
        doc = lanwatch.make_doc(r.now, T0, UP, inventory(r.now), "", {})
        doc["devices"].append({"mac": "02:00:00:00:00:04", "first": T0, "last": r.now + 1,
                               "n": 1, "how": {"mdns": 1, "evil": 5},
                               "ips": ["192.168.8.77", "not an ip"], "ip6": ["x"],
                               "names": [["bad\x1b[31m\u202ename", "mdns host"], "junk"],
                               "info": {"model": "\x00m", "other": "x"},
                               "tags": [1, "ok"], "asks": []})
        doc["devices"].append({"mac": "not a mac"})
        statefile.write(r.st.devices, doc, 0o640)
        snap = r.collect()
        row = rows(snap)["192.168.8.77"]
        self.assertEqual(row["cells"][3], "bad[31mname")
        self.assertEqual(row["cells"][5], "mdns")
        d = detail(row)
        self.assertEqual(d["model"], "m")
        self.assertEqual(d["announces"], "ok")
        self.assertEqual(len(rows(snap)), 5)                  # the bad MAC dropped

    def test_mac_only_in_the_devices_box(self):
        """2026-11-29: MACs in the devices box only (2026-12-02: a column and the
        detail); never a Wi-Fi name."""
        r = Rig(self)
        write_devices(r)
        snap = r.collect()
        others = dict(snap, panels=[p for p in snap["panels"] if p["id"] != "devices"])
        text = json.dumps(others)
        for secret in (MAC_A, TV_MAC, PHONE_MAC, GUEST_MAC, "home"):
            self.assertNotIn(secret, text)
        dev = panel(snap)
        for row in dev["rows"]:
            self.assertTrue(lan.MAC_RE.fullmatch(row["cells"][2]))     # the MAC column
            self.assertNotIn(":", "".join(row["cells"][3:]))
            self.assertNotIn(row["detail"][2]["v"], row["id"])
        self.assertNotIn("home", json.dumps(dev))

    def test_scan_result_in_the_detail(self):
        r = Rig(self)
        tag = "02572c2e8f186b74"                              # router_tag of MAC_A
        statefile.write(r.ports, {"v": 1, "networks": {"x": {
            "router_tag": tag, "gw": GW, "subnet": UP.subnet, "when": T0 - 100,
            "devices": [{"ip": TV, "role": "", "maker": "", "os": "", "when": T0 - 100,
                         "kind": "quick", "maybe": 0, "open": [["tcp", 8008, "http", ""]],
                         "risks": [["high", "tcp/8008", "web page open", "close it"]],
                         "new": None, "closed": None}]}}}, 0o640)
        write_devices(r)
        snap = r.collect()
        row = rows(snap)[TV]
        d = [it for it in row["detail"] if it["k"] in ("port scan", "  high tcp/8008")]
        self.assertEqual(d[0]["sev"], "warn")
        self.assertIn("1 open, 1 risk(s)", d[0]["v"])
        self.assertEqual(d[1]["v"], "web page open")


class RouterListTest(unittest.TestCase):
    """Step R4 (2026-12-02): the router's own list merged into the devices box by MAC."""

    def test_no_file_no_row(self):
        r = Rig(self)
        write_devices(r)
        snap = r.collect()
        self.assertNotIn("router list", items(snap))
        self.assertNotIn("router", rows(snap)[TV]["cells"][5])

    def test_merged_names_mac_and_router_only_device(self):
        r = Rig(self)
        write_devices(r)
        write_router(r)
        snap = r.collect()
        self.assertEqual(items(snap)["router list"],
                         (f"T{T0 - 50:.0f}: 4 connected (devices box), 126 remembered, not "
                          "connected (not listed)", "ok"))
        v, _ = items(snap)["devices"]
        self.assertIn("6 seen since", v)                      # 4 heard + 2 router only
        self.assertIn("(2 from the router list only)", v)
        rs = rows(snap)
        tv = rs[TV]
        self.assertEqual(tv["cells"][2:6], [TV_MAC, "Salon TV", "random MAC", "mdns,router"])
        d = detail(tv)
        self.assertEqual(d["router list"], f"Salon TV | 2.4GHz | net A (T{T0 - 50:.0f})")
        self.assertIn({"k": "name", "v": "Living Room (mdns name)"}, tv["detail"])   # kept
        self.assertEqual(rs[PHONE]["cells"][3], ARABIC)               # any script
        self.assertEqual(rs[PHONE]["cells"][5], "arp,dhcp,router")
        pr = rs[PRINTER]
        self.assertEqual(pr["cells"][1:], [PRINTER, PRINTER_MAC, "-", "random MAC", "router",
                                           "seen", "-"])
        self.assertEqual(pr["cells"][0], f"{T0 - 50:.3f}")
        d = detail(pr)
        self.assertEqual(d["MAC"], PRINTER_MAC)
        self.assertEqual(d["router list"], f"no name | lan (T{T0 - 50:.0f})")
        self.assertIn("quiet device", d["  why here"])
        self.assertEqual(d["scan quick"], f"sudo tools/lan-scan.py --ports {PRINTER}")
        hostile = rs.get("192.168.8.73")
        self.assertEqual(hostile["cells"][3], "a[31mb")               # cleaned
        self.assertEqual(detail(hostile)["router list"], f"a[31mb | - (T{T0 - 50:.0f})")
        for bad in ("10.1.1.1", "192.168.8.71", "192.168.8.72"):
            self.assertNotIn(bad, rs)
        others = dict(snap, panels=[p for p in snap["panels"] if p["id"] != "devices"])
        self.assertNotIn(PRINTER_MAC, json.dumps(others))

    def test_router_only_device_is_new_with_my_list(self):
        r = Rig(self)
        key = r.write_key()
        nid = r.accept(key)
        with open(r.st.known_devices, "w") as f:
            f.write(landev.render_known({(nid, lan.mac_id(key, MAC_A)): "2026-11-30",
                                         (nid, lan.mac_id(key, TV_MAC)): "2026-11-30"}))
        os.chmod(r.st.known_devices, 0o640)
        write_devices(r)
        write_router(r)
        snap = r.collect()
        rs = rows(snap)
        self.assertEqual((rs[PRINTER]["cells"][6], rs[PRINTER]["sev"]), ("NEW", "warn"))
        self.assertEqual(rs[TV]["cells"][6], "mine")
        self.assertIn(": 2 mine, 4 NEW", items(snap)["devices"][0])
        self.assertEqual([(c["key"][:11], c["n"]) for c in snap["checks"]],
                         [("new_device:", 4)])
        self.assertIn("4 NEW", snap["summary"])

    def test_other_network_old_or_bad_file(self):
        r = Rig(self)
        write_devices(r)
        write_router(r, router_doc(tag="0" * 16))
        snap = r.collect()
        self.assertEqual(items(snap)["router list"][1], "info")
        self.assertIn("none for this network (the router list is from another network; "
                      "at home: sudo tools/lan-scan.py --router-tool",
                      items(snap)["router list"][0])
        self.assertNotIn(PRINTER, rows(snap))
        write_router(r, router_doc(gw="192.168.8.254"))              # same tag, other address
        self.assertIn("none for this network", items(r.collect())["router list"][0])
        write_router(r, router_doc(remembered=None))
        self.assertEqual(items(r.collect())["router list"][0],
                         f"T{T0 - 50:.0f}: 4 connected (devices box)")
        statefile.write(r.st.router, {"v": 2}, 0o640)
        snap = r.collect()
        self.assertTrue(any("router list not used" in n for n in notes(snap)), notes(snap))
        self.assertNotIn(PRINTER, rows(snap))
        write_router(r, mode=0o660)                                  # group writable
        snap = r.collect()
        self.assertTrue(any("router list not used" in n for n in notes(snap)), notes(snap))

    def test_check_router(self):
        nets = landev.check_router(router_doc())
        self.assertEqual(len(nets), 1)
        self.assertEqual(sorted(nets[0]["devices"]),
                         sorted([TV_MAC, PHONE_MAC, PRINTER_MAC, HOSTILE_MAC]))
        self.assertEqual(nets[0]["devices"][HOSTILE_MAC]["link"], "-")
        self.assertEqual(nets[0]["devices"][HOSTILE_MAC]["net"], "")
        self.assertEqual(landev.router_tag(MAC_A), "02572c2e8f186b74")
        self.assertIs(landev.router_for(nets, MAC_A.upper(), GW), nets[0])
        self.assertIsNone(landev.router_for(nets, None, GW))
        for bad in ({"v": 1}, {"v": 1, "networks": []}, [], {"v": 2, "networks": {}}):
            with self.assertRaises(ValueError):
                landev.check_router(bad)
        doc = router_doc()
        doc["networks"]["b"] = {"router_tag": "x", "gw": GW}         # bad network dropped
        doc["networks"]["c"] = {"router_tag": "1" * 16, "gw": GW, "subnet": "x", "when": 1}
        self.assertEqual(len(landev.check_router(doc)), 1)


class AcceptDevicesTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        os.chmod(d.name, 0o755)
        self.dir = d.name
        self.key = os.path.join(d.name, "lan.key")
        self.known = os.path.join(d.name, "lan-devices.txt")
        self.devices = os.path.join(d.name, "devices.json")
        self.router = os.path.join(d.name, "router-devices.json")
        self.tty = os.path.join(d.name, "tty")
        self.lines = []
        self.view = seen()
        self.now = T0

    def write_key(self):
        k = b"k" * 32
        with open(self.key, "w") as f:
            f.write(k.hex() + "\n")
        os.chmod(self.key, 0o640)
        return k

    def write_devices(self, up=UP, ts=None):
        doc = lanwatch.make_doc(ts or self.now, T0 - 200, up, inventory(self.now), "", {})
        statefile.write(self.devices, doc, 0o640)

    def do_accept(self, answer="1\n", euid=0):
        with open(self.tty, "w") as f:
            f.write(answer)

        class G:
            gr_gid = os.getgid()
        return landev.accept_devices(self.key, self.known, self.devices, self.tty,
                                     look_fn=lambda: self.view, wall=lambda: self.now,
                                     getgr=lambda name: G, euid=lambda: euid,
                                     out=lambda *a, **k: self.lines.append(" ".join(map(str, a))),
                                     owner=os.getuid(), devices_uid=os.getuid(),
                                     router_path=self.router)

    def test_accept_then_nothing_new(self):
        key = self.write_key()
        self.write_devices()
        self.assertEqual(self.do_accept(), 0)
        known = landev.load_known(self.known, os.getuid())
        nid = lan.net_id(key, "wifi", b"home", UP.subnet, GW)
        self.assertEqual(set(known), {(nid, lan.mac_id(key, m))
                                      for m in (MAC_A, TV_MAC, PHONE_MAC, GUEST_MAC)})
        self.assertEqual(os.stat(self.known).st_mode & 0o777, 0o640)
        text = "\n".join(self.lines)
        self.assertIn("NEW", text)
        self.assertIn("(router)", text)
        self.assertIn("Living Room", text)
        with open(self.known, encoding="ascii") as f:
            stored = f.read()
        for secret in (MAC_A, TV_MAC, TV, "Living Room", "home"):
            self.assertNotIn(secret, stored)
        self.lines.clear()
        self.assertEqual(self.do_accept(), 0)
        self.assertIn("nothing new", self.lines[-1])

    def test_router_list_names_macs_and_router_only(self):
        """Step R4: the router's names and the MACs shown, its quiet devices added."""
        key = self.write_key()
        self.write_devices()
        statefile.write(self.router, router_doc(), 0o640)
        self.assertEqual(self.do_accept(), 0)
        text = "\n".join(self.lines)
        self.assertIn("the router's own list (sudo tools/lan-scan.py --router-tool", text)
        self.assertIn("4 connected then", text)
        tv = next(x for x in self.lines if TV_MAC in x)
        self.assertIn("Salon TV", tv)
        self.assertIn("mdns,router", tv)
        pr = next(x for x in self.lines if PRINTER_MAC in x)
        self.assertIn("NEW", pr)
        self.assertIn("router list only", pr)
        self.assertIn("accept the 6 NEW device(s)", text)
        known = landev.load_known(self.known, os.getuid())
        nid = lan.net_id(key, "wifi", b"home", UP.subnet, GW)
        self.assertIn((nid, lan.mac_id(key, PRINTER_MAC)), known)
        with open(self.known, encoding="ascii") as f:
            stored = f.read()
        for secret in (PRINTER_MAC, "Salon TV", PRINTER):
            self.assertNotIn(secret, stored)

    def test_bad_router_list_is_a_note(self):
        self.write_key()
        self.write_devices()
        statefile.write(self.router, {"v": 2}, 0o640)
        self.assertEqual(self.do_accept("0\n"), 0)
        self.assertTrue(any("router list not used" in x for x in self.lines), self.lines)

    def test_router_impostor_marked(self):
        """step L3: a device that claims the router's address is not shown as the router."""
        self.write_key()
        fake = arp("00:00:02:00:00:0b", 2, "00:00:02:00:00:0b", GW, "ff:ff:ff:ff:ff:ff", GW)
        doc = lanwatch.make_doc(self.now, T0 - 200, UP, inventory(self.now, extra=[fake]), "",
                                {})
        statefile.write(self.devices, doc, 0o640)
        self.assertEqual(self.do_accept("0\n"), 0)
        text = "\n".join(self.lines)
        self.assertEqual(text.count("(router)"), 1)
        self.assertIn("(CLAIMS the router's address: not the router, do not accept)", text)

    def test_no_changes_on_no(self):
        self.write_key()
        self.write_devices()
        for answer in ("0\n", "", "x\ny\nz\n"):
            self.assertEqual(self.do_accept(answer), 0)
            self.assertFalse(os.path.exists(self.known), answer)

    def test_refusals(self):
        self.assertEqual(self.do_accept(euid=1000), 2)
        self.assertEqual(self.do_accept(), 1)                     # no key
        self.assertIn("--lan-accept", self.lines[-1])
        self.write_key()
        self.assertEqual(self.do_accept(), 1)                     # no list
        self.assertIn("sectop-lanwatch", self.lines[-1])
        self.write_devices(up=lan.Uplink("enp44s0", "192.168.1.1", "192.168.1.0/24"))
        self.assertEqual(self.do_accept(), 1)
        self.assertIn("another network", self.lines[-1])
        self.write_devices(ts=self.now - 500)
        self.assertEqual(self.do_accept(), 1)
        self.assertIn("s old", self.lines[-1])
        self.view = seen(up=False)
        self.assertEqual(self.do_accept(), 1)
        self.assertFalse(os.path.exists(self.known))


class CheckTest(unittest.TestCase):
    def test_check_devices(self):
        with self.assertRaises(ValueError):
            landev.check_devices({"v": 1, "ts": "x", "devices": []})
        with self.assertRaises(ValueError):
            landev.check_devices({"v": 1, "ts": T0, "up": {"dev": "bad dev"}, "devices": []})
        d = landev.check_devices({"v": 1, "ts": T0, "up": None, "devices": [{"mac": "x"}, 5]})
        self.assertEqual((d.devices, d.dropped), ([], 2))

    def test_known_parse_render(self):
        a, b = "a" * 64, "b" * 64
        text = landev.render_known({(a, b): "2026-11-30"})
        self.assertEqual(landev.parse_known(text + "junk line\n" + f"{a} {b[:-1]}\n"),
                         {(a, b): "2026-11-30"})

    def test_best_name(self):
        d = landev.check_device({"mac": TV_MAC, "first": 1, "last": 2, "n": 1,
                                 "names": [["tv-1", "mdns host"], ["Living Room", "mdns name"]],
                                 "info": {"model": "Chromecast"}})
        self.assertEqual(landev.best_name(d), "Living Room")
        d["names"] = []
        self.assertEqual(landev.best_name(d), "Chromecast")


if __name__ == "__main__":
    unittest.main()
