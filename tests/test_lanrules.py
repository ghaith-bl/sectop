"""Step L3: the LAN attack rules (core/lanrules.py) on their own, then in the lan module
(rules box, device signs, checks) from real listener frames."""

import json
import unittest

from core import lan, lanrules as R, lanwatch, module, statefile
from tests.lanframes import BCAST, arp, dhcp, dname, dns, opt, rr, udp4_frame
from tests.test_lan import GW, MAC_A, T0, Rig, items
from tests.test_landev import UP, panel, rows, write_devices

ROUTER, TV_M, BAD, PHONE_M = MAC_A, "02:00:00:00:00:05", "00:00:02:00:00:0b", "00:00:01:00:00:07"
NAMES = {ROUTER: "router", TV_M: "tv", BAD: "bad", PHONE_M: "phone"}
NOW = T0


def who(mac):
    return f"device {NAMES.get(mac, 'x')}"


def empty():
    return R.check_rules({})


def dev(mac, ips=(), names=(), first=NOW - 3000, last=NOW - 10, ip6=()):
    return {"mac": mac, "ips": list(ips), "ip6": list(ip6), "names": list(names),
            "first": first, "last": last}


def run(r, devices=(), router=ROUTER, **kw):
    return R.evaluate(r, list(devices), UP, router, NOW, who, **kw)


def rules(found):
    return [(f["rule"], f["sev"]) for f in found]


class CheckRulesTest(unittest.TestCase):
    def test_missing_and_bad_parts(self):
        self.assertEqual(R.check_rules(None)["flips"], [])
        self.assertEqual(R.check_rules({"dhcp_discover": {"max": "x"}})["dhcp_discover"],
                         {"now": 0, "now_macs": 0, "max": 0, "max_macs": 0})
        r = R.check_rules({
            "flips": [{"ip": GW, "macs": [[ROUTER, 1, 2, 3], ["not a mac", 1, 2, 3],
                                          [BAD, -1, 2, 3]]}, {"ip": "x", "macs": []}, 7],
            "garp": [{"mac": BAD, "n1h": True, "max60": 1, "last": 1}],
            "answers": [{"mac": BAD, "proto": "dns", "ip": "", "n": 1, "last": 1,
                         "names": []},
                        {"mac": BAD, "proto": "mdns", "ip": "192.168.8.66", "n": 1, "last": 1,
                         "names": [["ok\x1b[31m\u202e", "192.168.8.66"], ["\x00", ""],
                                   ["x", "not an ip"], "junk"]}],
            "ra": [{"mac": BAD, "lifetime": 70000, "first": 1, "last": 1, "n": 1}],
            "dhcp_servers": [{"mac": BAD, "ip": "192.168.8.66", "server_id": "",
                              "types": ["offer", "evil"], "first": 1, "last": 2, "n": 1}]})
        self.assertEqual(r["flips"], [{"ip": GW, "macs": [(ROUTER, 1.0, 2.0, 3)]}])
        self.assertEqual(r["garp"], [])                                 # bool is not a count
        self.assertEqual(len(r["answers"]), 1)                          # dns: not a protocol
        self.assertEqual(r["answers"][0]["names"], [("ok[31m", "192.168.8.66")])
        self.assertEqual(r["ra"], [])
        self.assertEqual(r["dhcp_servers"][0]["types"], ["offer"])

    def test_caps(self):
        many = [{"mac": BAD, "n1h": 1, "max60": 1, "last": 1}] * 1000
        self.assertEqual(len(R.check_rules({"garp": many})["garp"]), R.MAX_LIST)

    def test_fuzz(self):
        """Random counters (the listener parses frames anyone can forge): never an error."""
        import random
        rnd = random.Random(7)
        atoms = [None, -1, 7, 1.8e9, 1e12, True, "", "x", BAD, GW, "fe80::1", "wpad", "mdns",
                 "\x00\u202e", [], {}]
        fields = ["mac", "ip", "macs", "ips", "last", "first", "n", "names", "proto",
                  "lifetime", "rdnss", "prefixes", "sha", "n1h", "max60", "server_id", "types",
                  "ip6", "max_macs"]

        def junk(depth=0):
            c = rnd.randrange(4 if depth > 2 else 7)
            if c < 3:
                return rnd.choice(atoms)
            if c == 3:
                return [[BAD, NOW - 9, NOW - 1, 2], [ROUTER, NOW - 99, NOW - 2, 2]]
            if c == 4:
                return [junk(depth + 1) for _ in range(rnd.randrange(4))]
            if c == 5:
                return {rnd.choice(fields): junk(depth + 1) for _ in range(rnd.randrange(9))}
            return [["wpad", "192.168.8.5"], ["tv-1", ""]]
        parts = ["flips", "claims", "garp", "mismatch", "dhcp_servers", "dhcp_discover",
                 "answers", "ra"]
        for _ in range(2000):
            r = R.check_rules({k: junk() for k in parts if rnd.random() < 0.8})
            for f in run(r, [dev(BAD, ["192.168.8.66"], [("tv-1", "mdns host")])],
                         router=rnd.choice([None, ROUTER]), since=1.0, evicted=1):
                self.assertIn(f["rule"], R.RULES)
                self.assertIn(f["sev"], ("crit", "warn"))


class ArpTest(unittest.TestCase):
    def flip(self, ip, *macs):
        r = empty()
        r["flips"] = [{"ip": ip, "macs": list(macs)}]
        return r

    def test_router_address_claimed_at_the_same_time(self):
        r = self.flip(GW, (ROUTER, NOW - 3000, NOW - 5, 50), (BAD, NOW - 600, NOW - 2, 300))
        f = run(r)
        self.assertEqual(rules(f), [("arp_router", "crit")])
        self.assertEqual(f[0]["macs"], [BAD])                           # not the router
        self.assertEqual(f[0]["what"], f"device bad claims the router's address {GW}")
        f = run(r, router=None)                                         # cannot tell which
        self.assertEqual(sorted(x["macs"][0] for x in f), sorted([ROUTER, BAD]))
        self.assertIn(("router MAC", "not trusted yet (lan box: router MAC)"), f[0]["lines"])

    def test_address_reused_later_is_fine(self):
        """A DHCP address given to another device after the first left: not a flip."""
        r = self.flip("192.168.8.40", (TV_M, NOW - 3000, NOW - 2000, 9),
                      (PHONE_M, NOW - 1000, NOW - 5, 9))
        self.assertEqual(run(r), [])
        r = self.flip(GW, (ROUTER, NOW - 9000, NOW - 8000, 5), (BAD, NOW - 8500, NOW - 7000, 5))
        self.assertEqual(run(r), [])                                    # older than an hour

    def test_other_address(self):
        r = self.flip("192.168.8.40", (TV_M, NOW - 900, NOW - 5, 9),
                      (BAD, NOW - 600, NOW - 9, 9))
        self.assertEqual(rules(run(r)), [("arp_flip", "warn")])
        self.assertEqual(run(r)[0]["macs"], sorted([TV_M, BAD]))
        r = self.flip("192.168.8.40", (TV_M, NOW - 900, NOW - 5, 9),
                      (ROUTER, NOW - 600, NOW - 9, 9))
        self.assertEqual(rules(run(r)), [("arp_flip", "crit")])

    def test_claims(self):
        r = empty()
        r["claims"] = [{"mac": BAD, "ips": ["192.168.8.50", "192.168.8.51", "192.168.9.5"],
                        "last": NOW - 5}]
        self.assertEqual(run(r), [])                                    # 2 in this subnet
        r["claims"][0]["ips"].append("192.168.8.52")
        self.assertEqual(rules(run(r)), [("arp_claims", "warn")])
        r["claims"] = [{"mac": ROUTER, "ips": [GW, "192.168.8.40"], "last": NOW - 5}]
        self.assertEqual(rules(run(r)), [("arp_claims", "crit")])

    def test_garp_and_forged(self):
        r = empty()
        r["garp"] = [{"mac": BAD, "n1h": 30, "max60": R.GARP_BURST, "last": NOW - 5},
                     {"mac": TV_M, "n1h": 9, "max60": R.GARP_BURST - 1, "last": NOW - 5},
                     {"mac": PHONE_M, "n1h": 30, "max60": 30, "last": NOW - 4000}]
        r["mismatch"] = [{"mac": BAD, "sha": TV_M, "n": 4, "last": NOW - 5}]
        f = run(r)
        self.assertEqual(sorted(rules(f)), [("arp_forged", "warn"), ("garp_burst", "warn")])
        forged = next(x for x in f if x["rule"] == "arp_forged")
        self.assertEqual((forged["macs"], forged["n"]), ([BAD, TV_M], 4))
        self.assertEqual(forged["what"], "device bad sends ARP in the name of device tv")


class DhcpTest(unittest.TestCase):
    def server(self, mac, ip, sid="", last=NOW - 5):
        r = empty()
        r["dhcp_servers"] = [{"mac": mac, "ip": ip, "server_id": sid, "types": ["offer"],
                              "first": last - 5, "last": last, "n": 3}]
        return r

    def test_router_fine_others_not(self):
        self.assertEqual(run(self.server(ROUTER, GW, GW)), [])
        self.assertEqual(run(self.server(ROUTER, "192.168.9.1", "192.168.9.1")), [])  # guest
        self.assertEqual(rules(run(self.server(BAD, "192.168.8.66"))), [("dhcp_server", "crit")])
        self.assertEqual(rules(run(self.server(BAD, GW, GW))), [("dhcp_server", "crit")])
        f = run(self.server(BAD, "10.0.0.1"))
        self.assertEqual(rules(f), [("dhcp_server", "warn")])           # another network
        self.assertEqual(f[0]["n"], 3)

    def test_ok_list_suricata_seen_unknown_router_old(self):
        r = self.server(BAD, "192.168.8.66")
        self.assertEqual(run(r, dhcp_ok={"192.168.8.66"}), [])
        self.assertEqual(run(r, skip_servers={"192.168.8.66"}), [])
        self.assertEqual(run(self.server(BAD, GW, GW), router=None), [])
        self.assertEqual(rules(run(r, router=None)), [("dhcp_server", "crit")])
        self.assertEqual(run(self.server(BAD, "192.168.8.66", last=NOW - 4000)), [])

    def test_starvation(self):
        r = empty()
        for n, want in ((R.STARVE_WARN - 1, []), (R.STARVE_WARN, [("dhcp_starve", "warn")]),
                        (R.STARVE_CRIT, [("dhcp_starve", "crit")])):
            r["dhcp_discover"] = {"now": 0, "now_macs": 0, "max": n, "max_macs": n}
            self.assertEqual(rules(run(r)), want, n)


class NamesTest(unittest.TestCase):
    def answers(self, mac, ip, *names, proto="mdns"):
        r = empty()
        r["answers"] = [{"mac": mac, "proto": proto, "ip": ip, "n": 5, "last": NOW - 5,
                         "names": list(names)}]
        return r

    DEVS = [dev(TV_M, ["192.168.8.40"], [("tv-1", "mdns host")]),
            dev(BAD, ["192.168.8.66"], [("bad", "dhcp host name")])]

    def test_own_name_fine(self):
        r = self.answers(TV_M, "192.168.8.40", ("tv-1", "192.168.8.40"))
        self.assertEqual(run(r, self.DEVS), [])

    def test_another_devices_name_to_itself(self):
        r = self.answers(BAD, "192.168.8.66", ("TV-1.local", "192.168.8.66"))
        f = run(r, self.DEVS)
        self.assertEqual(rules(f), [("name_poison", "crit")])
        self.assertIn("answers for TV-1.local, a name of another device (mdns)", f[0]["what"])

    def test_sleep_proxy_points_elsewhere(self):
        """A Bonjour sleep proxy answers for a sleeping device with that device's address."""
        r = self.answers(BAD, "192.168.8.66", ("tv-1", "192.168.8.40"))
        self.assertEqual(run(r, self.DEVS), [])

    def test_wpad_and_many(self):
        r = self.answers(BAD, "192.168.8.66", ("WPAD", ""), proto="nbns")
        self.assertEqual(rules(run(r, self.DEVS)), [("name_poison", "crit")])
        r = self.answers(BAD, "192.168.8.66", *[(f"n{k}", "192.168.8.66") for k in range(3)],
                         proto="llmnr")
        self.assertEqual(rules(run(r, self.DEVS)), [("name_poison", "warn")])
        r = self.answers(BAD, "192.168.8.66", *[(f"n{k}", "192.168.8.66") for k in range(3)])
        self.assertEqual(run(r, self.DEVS), [])                         # mdns: 10


class Ipv6AndInventoryTest(unittest.TestCase):
    def ra(self, mac, lifetime, rdnss=()):
        r = empty()
        r["ra"] = [{"mac": mac, "ip6": "fe80::5", "lifetime": lifetime, "rdnss": list(rdnss),
                    "prefixes": [], "first": NOW - 9, "last": NOW - 5, "n": 2}]
        return r

    def test_router_adverts(self):
        self.assertEqual(run(self.ra(ROUTER, 1800)), [])
        self.assertEqual(rules(run(self.ra(BAD, 1800))), [("ra_rogue", "crit")])
        self.assertEqual(rules(run(self.ra(BAD, 0, ["fd00::53"]))), [("ra_rogue", "warn")])
        self.assertEqual(run(self.ra(BAD, 0)), [])                      # a Thread hub
        near = ROUTER[:15] + "07"                       # the router's guest side?
        self.assertEqual(rules(run(self.ra(near, 1800))), [("ra_rogue", "warn")])
        self.assertTrue(R.sibling(near, ROUTER))
        self.assertFalse(R.sibling(ROUTER, ROUTER) or R.sibling(BAD, None))
        self.assertEqual(run(self.ra(BAD, 1800), router=None), [])      # cannot tell

    def test_name_change_of_mine_row_only(self):
        d = dev(PHONE_M, ["192.168.8.61"], [("phone-new", "dhcp host name"),
                                           ("phone-old", "dhcp host name"),
                                           ("phone", "mdns host")])
        self.assertEqual(run(empty(), [d]), [])                         # not mine
        f = run(empty(), [d], mine={PHONE_M})
        self.assertEqual(rules(f), [("name_change", "warn")])
        self.assertFalse(f[0]["alert"])
        self.assertIn("phone-new (was phone-old)", f[0]["what"])

    def test_mac_flood(self):
        devs = [dev(f"02:00:00:00:02:{k:02x}", first=NOW - 60) for k in range(R.FLOOD_NEW)]
        self.assertEqual(run(empty(), devs, since=NOW - 120), [])        # a young list
        self.assertEqual(rules(run(empty(), devs, since=NOW - 3600)), [("mac_flood", "warn")])
        self.assertEqual(run(empty(), devs[:-1], since=NOW - 3600), [])
        self.assertEqual(rules(run(empty(), [], since=NOW - 60, evicted=3)),
                         [("mac_flood", "warn")])

    def test_worst_first_and_no_mac_in_text(self):
        r = empty()
        r["garp"] = [{"mac": BAD, "n1h": 30, "max60": 30, "last": NOW - 5}]
        r["flips"] = [{"ip": GW, "macs": [(ROUTER, NOW - 900, NOW - 5, 9),
                                          (BAD, NOW - 600, NOW - 9, 9)]}]
        f = run(r)
        self.assertEqual([x["sev"] for x in f], ["crit", "warn"])
        text = json.dumps([(x["what"], x["lines"]) for x in f])
        for mac in (ROUTER, BAD):
            self.assertNotIn(mac, text)

    def test_every_rule_documented(self):
        for rid, r in R.RULES.items():
            self.assertEqual(set(r), {"title", "attack", "colour", "why", "check", "source"},
                             rid)
            self.assertTrue(r["title"].isascii() and r["why"].isascii())


# --- in the lan module, from real listener frames -------------------------------------------

def spoof_inventory(now):
    """The router and a TV, then a device that claims the router's address (arpspoof)."""
    inv = lanwatch.Inventory(now - 1000, "02:00:00:00:00:09", UP.subnet)
    tv = dns(0x8400, answers=[rr(dname("tv-1.local"), 1, bytes((192, 168, 8, 40)))])
    frames = [(arp(ROUTER, 1, ROUTER, GW, "00:00:00:00:00:00", "192.168.8.40"), now - 900),
              (udp4_frame(TV_M, "192.168.8.40", "224.0.0.251", 5353, 5353, tv), now - 800),
              (udp4_frame(PHONE_M, "0.0.0.0", "255.255.255.255", 68, 67,
                          dhcp(1, 3, PHONE_M, options=opt(12, b"my-phone"))), now - 700)]
    frames += [(arp(BAD, 2, BAD, GW, BCAST, GW), now - 60 + k) for k in range(12)]
    frames += [(arp(ROUTER, 1, ROUTER, GW, "00:00:00:00:00:00", "192.168.8.40"), now - 20)]
    for f, t in frames:
        inv.add(lanwatch.lanparse.parse(f), t)
    return inv


class ModuleTest(unittest.TestCase):
    def test_arp_spoof_red_alert_rules_box_device_sign(self):
        r = Rig(self)
        write_devices(r, spoof_inventory(r.now))
        snap = r.collect()
        crit = [c for c in snap["checks"] if c["sev"] == "crit"]
        self.assertEqual(len(crit), 1)
        c = crit[0]
        key = r.st.run_key
        bad8 = lan.mac_id(key, BAD)[:8]
        self.assertEqual(c["key"], f"arp_router:{bad8}")
        self.assertEqual(c["box"], f"rules|arp_router:{bad8}")
        self.assertIn("claims the router's address", c["title"])
        self.assertTrue(c["why"] and c["check"])
        self.assertIn("garp_burst:" + bad8, [x["key"] for x in snap["checks"]])
        self.assertEqual(snap["status"], "crit")
        v, sev = items(snap)["attack rules"]
        self.assertEqual((v, sev), ("1 red, 1 yellow (rules box)", "crit"))
        d = {x["k"]: x for x in next(x for x in panel(snap, "lan")["items"]
                                     if x["k"] == "attack rules")["detail"]}
        self.assertEqual((d["arp_router"]["v"].split(" | ")[0], d["arp_router"]["sev"]),
                         ("HIT 1x (rules box)", "crit"))
        self.assertEqual(d["garp_burst"]["sev"], "warn")
        self.assertEqual(d["arp_flip"]["v"].split(" | ")[0], "quiet")
        box = panel(snap, "rules")
        self.assertEqual([x["cells"][1] for x in box["rows"]], ["arp_router", "garp_burst"])
        d = {it["k"]: it["v"] for it in box["rows"][0]["detail"]}
        self.assertEqual(d["rule"], "a second MAC claims the router's address (T1557.002)")
        self.assertIn("ARP spoofing", d["why"])
        bad = next(x for x in panel(snap)["rows"] if x["id"].startswith(bad8))
        self.assertEqual((bad["cells"][5], bad["cells"][6], bad["sev"]),
                         ("seen, claims router", "arp", "crit"))
        self.assertEqual(c["title"], f"LAN: device {bad8} claims the router's address {GW}")
        self.assertEqual(bad["detail"][1]["k"], "sign arp")
        # no MAC outside the devices box detail (2026-11-29), in rows, checks and rules
        outside = dict(snap, panels=[p for p in snap["panels"] if p["id"] != "devices"])
        for mac in (ROUTER, BAD, TV_M, PHONE_M):
            self.assertNotIn(mac, json.dumps(outside))
        # the same spoof next collect: still one alert, nothing new counted
        again = r.collect()
        self.assertEqual(next(x for x in again["checks"] if x["sev"] == "crit")["n"], 0)

    def test_quiet_network_help_and_counts(self):
        r = Rig(self)
        write_devices(r)
        snap = r.collect()
        self.assertEqual(items(snap)["attack rules"],
                         (f"{len(R.RULES) - 1} watched, none hit (enter: the list)", "ok"))
        # enter on the row: every rule, its state, why + check (Ghaith 2026-12-01)
        it = next(x for x in panel(snap, "lan")["items"] if x["k"] == "attack rules")
        d = it["detail"]
        self.assertLessEqual(len(d), module.MAX_DETAIL)
        keys = [x["k"] for x in d if x["k"] not in ("", "rules", "more")]
        self.assertEqual(keys, list(R.RULES))
        state = {x["k"]: x["v"].split(" | ")[0] for x in d if x["k"] in R.RULES}
        self.assertEqual(state["evil_twin"], "not watched yet")
        self.assertEqual({v for k, v in state.items() if k != "evil_twin"}, {"quiet"})
        self.assertFalse(any("sev" in x for x in d))
        self.assertTrue(all(x["v"].startswith("why: ") for x in d if x["k"] == ""))
        self.assertIsNone(panel(snap, "rules"))
        self.assertEqual(snap["checks"], [])
        h = panel(snap, "lan_rules")
        self.assertEqual(h["width"], "help")
        self.assertEqual([it["k"] for it in h["items"]], list(R.RULES))
        self.assertEqual({it["k"]: it["sev"] for it in h["items"]}["arp_router"], "crit")
        self.assertTrue(all(x["cells"][6] == "-" for x in panel(snap)["rows"]))

    def test_bad_rules_part_keeps_the_devices(self):
        r = Rig(self)
        doc = lanwatch.make_doc(r.now, T0, UP, spoof_inventory(r.now), "", {})
        doc["rules"] = {"flips": "x", "garp": [{"mac": "\x1b[31m"}], "ra": None}
        statefile.write(r.st.devices, doc, 0o640)
        snap = r.collect()
        self.assertEqual(len(panel(snap)["rows"]), 4)
        self.assertEqual(items(snap)["attack rules"][1], "ok")

    def test_no_listener_rules_not_watched(self):
        r = Rig(self)
        snap = r.collect()
        self.assertEqual(items(snap)["attack rules"],
                         ("not watched: no usable device list (row devices)", "info"))
        d = next(x for x in panel(snap, "lan")["items"] if x["k"] == "attack rules")["detail"]
        self.assertIn("NOT watched now", d[0]["v"])
        self.assertEqual({x["v"].split(" | ")[0] for x in d if x["k"] in R.RULES},
                         {"not watched", "not watched yet"})

    def test_ids_alerts_from_a_device(self):
        """Suricata alerts whose source is a LAN device: a sign on it, no second alert."""
        r = Rig(self)
        write_devices(r)
        group = {"sid": 2010935, "src": "192.168.8.40", "sig": "ET SCAN Suspicious inbound to "
                 "mySQL port 3306", "kind": "", "severity": 2, "sigsev": [],
                 "category": "Potentially Bad Traffic", "target": "", "confidence": "",
                 "proto": "TCP", "app": "", "first": T0 - 50, "last": T0 - 40, "n24": 4,
                 "nh": 4, "dsts": ["192.168.8.23"]}
        statefile.write(r.summary, {"v": 1, "ts": r.now, "dhcp": [], "groups": [group, 5]},
                        0o640)
        snap = r.collect()
        tv = rows(snap)["192.168.8.40"]
        self.assertEqual((tv["cells"][6], tv["sev"]), ("ids", "warn"))
        signs = [it for it in tv["detail"] if it["k"] == "sign ids"]
        self.assertIn("4 Suricata alert(s) in 24 h", signs[0]["v"])
        box = panel(snap, "rules")
        self.assertEqual([x["cells"][1] for x in box["rows"]], ["ids_signs"])
        self.assertEqual(snap["checks"], [])                            # the ids box alerts

    def test_risky_ports_row_no_alert(self):
        r = Rig(self)
        statefile.write(r.ports, {"v": 1, "networks": {"x": {
            "router_tag": "02572c2e8f186b74", "gw": GW, "subnet": UP.subnet, "when": T0 - 100,
            "devices": [{"ip": "192.168.8.40", "role": "", "maker": "", "os": "",
                         "when": T0 - 100, "kind": "quick", "maybe": 0,
                         "open": [["tcp", 23, "telnet", ""]],
                         "risks": [["high", "tcp/23", "telnet open", "turn it off"]],
                         "new": None, "closed": None}]}}}, 0o640)
        write_devices(r)
        snap = r.collect()
        box = panel(snap, "rules")
        self.assertEqual([(x["cells"][1], x["sev"]) for x in box["rows"]],
                         [("risky_ports", "warn")])
        self.assertEqual(snap["checks"], [])


if __name__ == "__main__":
    unittest.main()
