"""core/vmnet.py (names the hardening writes) and modules/firewall/hidden.py (packets the log
has no line for). Made-up names."""

import json
import os
import tempfile
import unittest

from core import statefile, vmnet
from modules.firewall import hidden, journal

MAC = "52:54:00:00:00:0a"
VIEW = {"v": 1, "names": {"vnet0": "alpha", MAC: "alpha", "52:54:00:00:00:0b": "browsevm"},
        "networks": {"lab": {"bridge": "virbr7", "routed": True, "pair": False}}}


class TestNames(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, "view.json")
        self.names = vmnet.Names(self.path, os.getuid())

    def write(self, doc, mode=0o640):
        statefile.write(self.path, doc, mode)

    def test_labels(self):
        """A VM is never mistaken for a program, and its name is one printable word."""
        self.assertEqual([vmnet.label(n) for n in ("alpha", "browsevm", "a b,c/d?", "x" * 99)],
                         ["vm:alpha", "browsevm", "vm:a_b_c_d_", "vm:" + "x" * 40])
        self.assertEqual([vmnet.is_vm(t) for t in ("vm", "vm:alpha", "browsevm", "vmware", "brave")],
                         [True, True, True, False, False])
        self.assertEqual([vmnet.domain(t) for t in ("vm", "vm:alpha", "browsevm")],
                         ["", "alpha", "browsevm"])

    def test_lines(self):
        """A forwarded line: the sender's MAC address. A line of the bridge table: the port,
        its MAC address may be a forged one."""
        self.write(VIEW)
        self.names.refresh()
        fwd = {"IN": "virbr7", "MAC": f"52:54:00:00:00:07:{MAC}:08:00"}
        self.assertEqual(self.names.of(fwd), "vm:alpha")
        self.assertEqual(self.names.of({**fwd, "MAC": f"{MAC}:52:54:00:00:00:99:08:00"}), "")
        forged = {"IN": "vnet0", "MAC": "52:54:00:00:00:07:52:54:00:00:00:0b:08:00"}
        self.assertEqual(self.names.of(forged, port=True), "vm:alpha")
        for bad in ({}, {"MAC": ""}, {"MAC": "x"}):
            self.assertEqual(self.names.of(bad), "")

    def test_refresh(self):
        """Read again only when it is another file; gone or not safe: no names, and why."""
        self.names.refresh()
        self.assertEqual((self.names.there, self.names.note), (False, ""))
        self.write(VIEW)
        self.names.refresh()
        self.assertEqual((self.names.there, len(self.names.names)), (True, 3))
        self.write({**VIEW, "names": {"vnet0": "beta"}})
        self.names.refresh()
        self.assertEqual(self.names.names, {"vnet0": "beta"})
        self.write(VIEW, 0o666)
        self.names.refresh()
        self.assertEqual((self.names.there, self.names.names), (True, {}))
        self.assertIn("writable", self.names.note)
        os.unlink(self.path)
        self.names.refresh()
        self.assertFalse(self.names.there)

    def test_bad_content(self):
        net = VIEW["networks"]["lab"]
        for bad in ([], {}, {**VIEW, "v": 2}, {**VIEW, "names": []}, {**VIEW, "names": {"a": 1}},
                    {**VIEW, "names": {str(i): "x" for i in range(vmnet.MAX_NAMES + 1)}},
                    {**VIEW, "networks": {"lab": {**net, "bridge": "a b"}}},
                    {**VIEW, "networks": {"lab": {**net, "routed": 1}}},
                    {**VIEW, "networks": {"lab": "x"}}):
            self.write(bad)
            with self.assertRaises(ValueError, msg=json.dumps(bad)[:80]):
                vmnet.load(self.path, os.getuid())


def entry(msg, n=1):
    return {"__CURSOR": f"c{n}", "__REALTIME_TIMESTAMP": str(n * 1000000), "MESSAGE": msg}


class TestLines(unittest.TestCase):
    """Lines as the kernel writes them (Fedora 44 test VM, 2027-01-01)."""

    def test_bridge_table(self):
        arp = ("VMNET-TRY: IN=vnet0 OUT= ARP HTYPE=1 PTYPE=0x0800 OPCODE=1 "
               f"MACSRC={MAC} IPSRC=192.0.2.27 MACDST=00:00:00:00:00:00 IPDST=192.0.2.77")
        ip = (f"VMNET-SPOOF: IN=vnet0 OUT= MAC=52:54:00:00:00:07:{MAC}:08:00 SRC=192.0.2.1 "
              "DST=198.51.100.2 LEN=44 TOS=0x00 PREC=0x00 TTL=64 ID=1 PROTO=ICMP TYPE=8 CODE=0")
        pair = ip.replace("SPOOF", "PAIR")
        got, bad = journal.entries([entry(m, n) for n, m in enumerate(
            (arp, ip, pair, "VMNET-NEW: IN=x", "VMNET started"), 1)])
        self.assertEqual(([(e.code, e.kind, e.dir) for e in got], bad), ([
            ("VMNET-TRY", "vm_try", "fwd"), ("VMNET-SPOOF", "vm_spoof", "fwd"),
            ("VMNET-PAIR", "pair_deny", "fwd")], 0))
        self.assertEqual((journal.src(got[0]), journal.dst(got[0]), got[0].fields["PROTO"]),
                         ("192.0.2.27", "192.0.2.77", "ARP"))
        self.assertEqual([journal.vm_name(e) for e in got], ["vm"] * 3)      # no names file


class TestHidden(unittest.TestCase):
    def setUp(self):
        self.h = hidden.Hidden()
        self.h.sample("vm_try", 100.0, 7)              # from before sectop started

    def lines(self, n, ts):
        for _ in range(n):
            self.h.line("vm_try", ts)

    def test_every_packet_logged(self):
        self.lines(3, 101.0)
        self.h.sample("vm_try", 102.0, 10)
        self.assertEqual(self.h.due(103.0), {})        # lines may still be on their way
        self.assertEqual(self.h.due(107.0), {})

    def test_more_packets_than_lines(self):
        self.lines(10, 101.0)
        self.h.sample("vm_try", 102.0, 67)
        self.assertEqual(self.h.due(107.0), {"vm_try": 50})
        self.assertEqual(self.h.due(109.0), {})        # told once
        self.h.sample("vm_try", 110.0, 70)
        self.assertEqual(self.h.due(115.0), {"vm_try": 3})

    def test_late_sample(self):
        """Lines that are newer than the sample hide nothing for good."""
        self.lines(4, 103.0)
        self.h.sample("vm_try", 102.0, 9)
        self.assertEqual(self.h.due(107.0), {})
        self.h.sample("vm_try", 108.0, 21)
        self.assertEqual(self.h.due(113.0), {"vm_try": 10})

    def test_settles(self):
        """A line from just before the first sample is not one packet free for ever."""
        self.lines(2, 99.5)
        self.h.line("vm_try", 50.0)                    # long before: not counted
        for t in range(105, 145, 5):
            self.h.sample("vm_try", float(t), 7)
            self.assertEqual(self.h.due(t + 5.0), {})
        self.h.sample("vm_try", 150.0, 9)
        self.assertEqual(self.h.due(155.0), {"vm_try": 2})

    def test_table_loaded_again(self):
        self.h.sample("vm_try", 102.0, 2)
        self.h.sample("vm_try", 104.0, 3)
        self.lines(1, 103.0)
        self.assertEqual(self.h.due(110.0), {})
        self.h.reset()
        self.assertEqual(self.h.due(111.0), {})


if __name__ == "__main__":
    unittest.main()
