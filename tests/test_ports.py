import collections
import io
import os
import tempfile
import types
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import modules.ports as ports
from core import alerts, registry, statefile, userd
from core import ports as known
from core.module import Context, check_module, validate
from core.run import Result
from core.screens import SCREENS, find

T0 = 1792410745.0
APP = "/user.slice/user-1000.slice/user@1000.service/app.slice"
BRAVE = f"{APP}/app-gnome-brave\\x2dbrowser-4242.scope"
TERM = f"{APP}/vte-spawn-{'0a' * 16}.scope"
SHELL = "/user.slice/user-1000.slice/user@1000.service/session.slice/org.gnome.Shell@wayland.service"
RESOLVED = ("udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* uid:990 ino:10 sk:1 "
            "cgroup:/system.slice/systemd-resolved.service <->")
TUNNEL = ("udp UNCONN 0 0 0.0.0.0:51820 0.0.0.0:* ino:11 sk:2 "
          "cgroup:/system.slice/mullvad-daemon.service <->")
USERS = {0: "root", 990: "systemd-resolve", 994: "chrony", 1000: "alice"}


def sock(local, peer="0.0.0.0:*", state="LISTEN", proto="tcp", uid=1000, cg=TERM, ino=77):
    u = f"uid:{uid} " if uid else ""            # ss leaves uid 0 out
    return f"{proto} {state} 0 128 {local} {peer} {u}ino:{ino} sk:9 cgroup:{cg} <->"


def line(msg, ts=T0):
    return {"__CURSOR": f"c{ts}{msg}", "__REALTIME_TIMESTAMP": str(int(ts * 1e6)),
            "MESSAGE": msg}


def flow(dst="203.0.113.10", dpt=443, uid="1000", src="10.2.0.2", spt=40000, proto="TCP",
         kind="HFW-OUT-NEW", out="wg0-mullvad", ts=T0, extra=""):
    u = f" UID={uid}" if uid else ""
    return line(f"{kind}: {extra}OUT={out} SRC={src} DST={dst} PROTO={proto} SPT={spt} "
                f"DPT={dpt}{u}", ts)


class Rig:
    def __init__(self, tc):
        d = tempfile.TemporaryDirectory()
        tc.addCleanup(d.cleanup)
        self.dir = d.name
        self.now = T0
        self.res = Result(0, "", "")
        self.owners = {}
        self.pw = dict(USERS)
        self.known = os.path.join(self.dir, "ports-known.txt")
        rng = os.path.join(self.dir, "range")
        with open(rng, "w") as f:
            f.write("32768\t60999\n")
        self.st = ports.State(run=self.run, wall=lambda: self.now,
                              users=lambda: (dict(self.owners), []), path=self.known,
                              owner=os.getuid(), range_file=rng,
                              cgroup_root=os.path.join(self.dir, "cg"),
                              proc_root=os.path.join(self.dir, "proc"),
                              getpw=lambda u: types.SimpleNamespace(pw_name=self.pw[u]),
                              stamp=lambda ts: f"T{ts:.0f}")

    def run(self, argv, timeout):
        assert os.path.isabs(argv[0]) and argv[1:] == ["-tunaeH", "--cgroup"], argv
        assert timeout < ports.INTERVAL
        return self.res

    def ss(self, *lines):
        self.res = Result(0, "\n".join(lines) + "\n", "")

    def accept(self, *lines):
        with open(self.known, "w") as f:
            f.write(known.render(lines, "now"))
        os.chmod(self.known, 0o640)

    def collect(self, *journal, up=True, sec=2.0):
        self.now += sec
        return validate(ports.collect(self.st, Context(tuple(journal), up, "")))


def rows(snap, panel):
    p = next(p for p in snap["panels"] if p["id"] == panel)
    return {r["id"]: r for r in p["rows"]}


def cells(snap, panel):
    """id -> cells without the time."""
    return {k: r["cells"][:-1] for k, r in rows(snap, panel).items()}


class Inbound(unittest.TestCase):
    def test_module_and_screen(self):
        check_module(ports)
        self.assertIn("modules.ports", registry.MODULES)
        self.assertEqual(find("4"), find("ports"))
        self.assertEqual(SCREENS[find("ports")].modules, ("ports",))
        with self.assertRaises(ValueError):
            ports.init({"x": 1})
        with self.assertRaises(ValueError):
            ports.init({"tunnel": "a b"})

    def test_no_list_judges_nothing(self):
        r = Rig(self)
        r.ss(RESOLVED, sock("0.0.0.0:8080"))
        s = r.collect()
        self.assertEqual((s["status"], [(c["key"], c["sev"]) for c in s["checks"]]),
                         ("info", [("no_list", "info")]))
        self.assertIn("new -", s["summary"])
        self.assertIn("no accepted list yet", s["summary"])
        self.assertEqual(cells(s, "in"), {
            "in udp 53 loopback systemd-resolved systemd-resolve":
                ["udp", "53", "loopback", "systemd-resolved", "systemd-resolve", "system",
                 "not set"],
            "in tcp 8080 any vte-spawn alice":
                ["tcp", "8080", "ANY", "vte-spawn", "alice", "mine", "not set"]})

    def test_expected_new_red_yellow(self):
        r = Rig(self)
        r.accept("in udp 53 loopback systemd-resolved systemd-resolve")
        r.ss(RESOLVED, sock("0.0.0.0:8080"), sock("[::]:8080", "[::]:*"),
             sock("127.0.0.1:9000"), sock("192.168.8.102:8443"), sock("*:7070", "*:*"),
             sock("[::ffff:127.0.0.1]:7171", "*:*"))
        s = r.collect()
        got = {k: v["sev"] for k, v in rows(s, "in").items()}
        self.assertEqual(got, {
            "in tcp 8080 any vte-spawn alice": "crit",
            "in tcp 7070 any vte-spawn alice": "crit",
            "in tcp 8443 addr vte-spawn alice": "crit",
            "in tcp 9000 loopback vte-spawn alice": "warn",
            "in tcp 7171 loopback vte-spawn alice": "warn",
            "in udp 53 loopback systemd-resolved systemd-resolve": "ok"})
        self.assertEqual(s["status"], "crit")
        self.assertEqual(s["checks"][0]["sev"], "crit")
        self.assertEqual(len(s["checks"]), 5)
        c = next(c for c in s["checks"] if "8080" in c["key"])
        self.assertEqual(c["title"], "new port tcp/8080 open to ANY: vte-spawn (alice)")
        self.assertEqual(c["box"], "in|in tcp 8080 any vte-spawn alice")
        det = {d["k"]: d["v"] for d in rows(s, "in")[
            "in tcp 8080 any vte-spawn alice"]["detail"]}
        self.assertEqual(det["sockets"], "0.0.0.0:8080, [::]:8080")
        # red first, and accepted during the run: calm at the next collect
        self.assertEqual(list(got.values())[:3], ["crit"] * 3)
        r.accept(*got)
        s = r.collect()
        self.assertEqual((s["status"], s["checks"]), ("ok", []))

    def test_same_unit_name_of_another_user_is_new(self):
        """A user's own unit called like a system service does not pass for it."""
        r = Rig(self)
        r.accept("in udp 53 loopback systemd-resolved systemd-resolve")
        r.ss(sock("127.0.0.53:53", state="UNCONN", proto="udp",
                  cg=f"{APP}/systemd-resolved.service"))
        s = r.collect()
        self.assertEqual({k: v["sev"] for k, v in rows(s, "in").items()},
                         {"in udp 53 loopback systemd-resolved alice": "warn"})

    def test_closed_listener_stays_then_goes(self):
        r = Rig(self)
        r.accept("in udp 53 loopback systemd-resolved systemd-resolve")
        r.ss(RESOLVED, sock("0.0.0.0:8080"))
        r.collect()
        r.ss()
        s = r.collect()
        self.assertEqual({k: v["cells"][6] for k, v in rows(s, "in").items()},
                         {"in tcp 8080 any vte-spawn alice": "NEW closed"})   # expected: gone
        self.assertIn("listening 0", s["panels"][0]["title"])
        s = r.collect(sec=ports.GONE_KEEP + 5)
        self.assertEqual(rows(s, "in"), {})

    def test_kernel_picked_port(self):
        """Tunnel / random UDP port: one line whatever the number, only once it lasts, and
        never red; a TCP listener open to the network keeps its number and is red."""
        r = Rig(self)
        r.accept("in udp random any mullvad-daemon root")
        r.ss(TUNNEL, sock("0.0.0.0:40001", state="UNCONN", proto="udp"),
             sock("127.0.0.1:45000"), sock("0.0.0.0:45001"))
        s = r.collect()
        self.assertEqual({k: v["sev"] for k, v in rows(s, "in").items()},
                         {"in tcp 45001 any vte-spawn alice": "crit",
                          "in udp random any mullvad-daemon root": "ok"})
        self.assertIn("2 just opened", s["panels"][0]["title"])
        s = r.collect(sec=ports.SETTLE)
        self.assertEqual({k: v["sev"] for k, v in rows(s, "in").items()},
                         {"in tcp 45001 any vte-spawn alice": "crit",
                          "in udp random any vte-spawn alice": "warn",
                          "in tcp random loopback vte-spawn alice": "warn",
                          "in udp random any mullvad-daemon root": "ok"})
        self.assertEqual(cells(s, "in")["in udp random any mullvad-daemon root"][1], "51820")

    def test_interface_bound_and_vm(self):
        r = Rig(self)
        r.ss(sock("0.0.0.0%virbr0:67", state="UNCONN", proto="udp", uid=0,
                  cg="/system.slice/libvirtd.service"),
             sock("127.0.0.1:5900", uid=107,
                  cg="/machine.slice/machine-qemu-3-lab.scope/libvirt/emulator"))
        s = r.collect()
        self.assertEqual(cells(s, "in"), {
            "in udp 67 any%virbr0 libvirtd root":
                ["udp", "67", "ANY on virbr0", "libvirtd", "root", "system", "not set"],
            "in tcp 5900 loopback lab uid:107":
                ["tcp", "5900", "loopback", "lab", "uid:107", "vm", "not set"]})

    def test_accepted_connection_is_not_outgoing(self):
        r = Rig(self)
        r.ss(sock("0.0.0.0:8080"),
             sock("192.168.8.102:8080", "192.168.8.50:51000", "ESTAB"))
        s = r.collect()
        self.assertEqual(rows(s, "out"), {})
        det = {d["k"]: d["v"] for d in rows(s, "in")["in tcp 8080 any vte-spawn alice"]["detail"]}
        self.assertEqual(det["connected"], "1 now: 192.168.8.50")

    def test_gnome_shell_shared_cgroup(self):
        r = Rig(self)
        r.owners = {77: userd.Owner(12, "brave", "alice", SHELL)}
        r.ss(sock("127.0.0.1:9222", cg=SHELL))
        self.assertIn("in tcp 9222 loopback org.gnome.Shell/brave alice", rows(r.collect(), "in"))

    def test_odd_text(self):
        self.assertEqual(ports.parse("junk\ntcp LISTEN x 0 a b\nraw UNCONN 0 0 a b\n"), [])
        self.assertIsNone(ports.scope("nonsense:1"))
        r = Rig(self)
        r.pw[1000] = "a b\x1b[31m"
        r.ss(sock("127.0.0.1:9000", cg="/system.slice/we\\x20ird.service"), sock("bad:1"))
        self.assertEqual(list(rows(r.collect(), "in")), ["in tcp 9000 loopback we_ird a_b_[31m"])


class Outbound(unittest.TestCase):
    def test_sockets_and_log_lines(self):
        r = Rig(self)
        r.accept("out tcp 443 - brave-browser alice")
        r.ss(sock("10.2.0.2:40000", "203.0.113.10:443", "ESTAB", cg=BRAVE),
             sock("10.2.0.2:40001", "203.0.113.11:4444", "ESTAB"),
             sock("127.0.0.1:50000", "127.0.0.1:9000", "ESTAB"),
             "tcp TIME-WAIT 0 0 10.2.0.2:1 203.0.113.9:25 timer:(timewait,1sec,0) ino:0 sk:1")
        s = r.collect(flow())
        self.assertEqual(cells(s, "out"), {
            "out tcp 4444 - vte-spawn alice":
                ["vte-spawn", "alice", "mine", "tcp/4444", "-", "1", "0", "NEW"],
            "out tcp 443 - brave-browser alice":
                ["brave-browser", "alice", "mine", "tcp/443", "tunnel", "1", "1", "expected"]})
        c, = s["checks"]
        self.assertEqual((c["sev"], c["title"]),
                         ("warn", "vte-spawn (alice) on a new outgoing port tcp/4444"))
        # the log line told which interface the address is on
        self.assertEqual(cells(r.collect(), "out")["out tcp 4444 - vte-spawn alice"][4], "tunnel")

    def test_flow_closed_before_ss(self):
        """Named by the socket of the collect before, by the uid's only program, or `?`."""
        r = Rig(self)
        r.accept()
        r.ss(sock("10.2.0.2:40000", "203.0.113.10:443", "ESTAB", cg=BRAVE))
        r.collect()
        r.ss()
        scan = {"994": collections.Counter({"chronyd": 1}),
                "1000": collections.Counter({"vte-spawn": 2, "brave-browser": 9})}
        with mock.patch.object(ports.procmod, "by_uid", return_value=scan):
            s = r.collect(flow(), flow(uid="994", dpt=123, proto="UDP"), flow(dpt=22, spt=41000))
        self.assertEqual({k: v["cells"][6] for k, v in rows(s, "out").items()},
                         {"out tcp 443 - brave-browser alice": "1",
                          "out udp 123 - chronyd chrony": "1",
                          "out tcp 22 - ? alice": "1"})
        det = {d["k"]: d["v"] for d in rows(s, "out")["out udp 123 - chronyd chrony"]["detail"]}
        self.assertIn("guess", det["name"])
        self.assertNotIn("progs", rows(s, "out")["out udp 123 - chronyd chrony"])
        self.assertEqual(len(s["checks"]), 3)

    def test_peek_names_a_flow_that_is_over_at_the_collect(self):
        r = Rig(self)
        r.ss(sock("10.2.0.2:40000", "203.0.113.10:443", "ESTAB"),
             sock("0.0.0.0:41000", state="UNCONN", proto="udp", cg=BRAVE))
        tcp, udp = flow(), flow(proto="UDP", spt=41000, dpt=123)
        self.assertTrue(ports.peek(r.st, (tcp,)))
        r.ss()
        r.st.run = mock.Mock(side_effect=AssertionError("ss not needed"))
        self.assertFalse(ports.peek(r.st, (
            tcp, udp, flow(uid=""), flow(kind="HFW-OUT-LEAK", spt=5), line("usb 1-1: new"),
            flow(kind="HFW-FWD-VM-NEW", uid="", extra="IN=virbr-browse "))))
        r.st.run = r.run
        self.assertEqual({k: v["cells"][6] for k, v in rows(r.collect(tcp, udp), "out").items()},
                         {"out tcp 443 - vte-spawn alice": "1",
                          "out udp 123 - brave-browser alice": "1"})

    def test_peek_ss_fails_and_old_sockets_are_forgotten(self):
        r = Rig(self)
        r.res = Result(1, "", "no")
        self.assertTrue(ports.peek(r.st, (flow(),)))
        r.ss(sock("10.2.0.2:40000", "203.0.113.10:443", "ESTAB"))
        ports.peek(r.st, (flow(),))
        r.ss()
        r.now += ports.SOCK_KEEP
        self.assertEqual(list(rows(r.collect(flow()), "out")), ["out tcp 443 - ? alice"])

    def test_peek_keeps_the_name_of_a_dynamic_user(self):
        r = Rig(self)
        r.ss()
        r.pw[61300] = "stest-dyn"
        ports.peek(r.st, (flow(uid="61300"),))
        del r.pw[61300]                                    # its unit ended before the collect
        self.assertEqual(list(rows(r.collect(flow(uid="61300")), "out")),
                         ["out tcp 443 - stest-dyn stest-dyn"])

    def test_unknown_flow_lists_who_it_could_be(self):
        r = Rig(self)
        r.ss()
        scan = {"1000": collections.Counter({"vte-spawn": 2, "brave-browser": 9, None: 1})}
        with mock.patch.object(ports.procmod, "by_uid", return_value=scan):
            row = rows(r.collect(flow()), "out")["out tcp 443 - ? alice"]
        self.assertEqual({d["k"]: d["v"] for d in row["detail"]}["could be"],
                         "runs as alice now: brave-browser x9, vte-spawn x2")

    def test_guess_does_not_unname_a_known_row(self):
        r = Rig(self)
        r.ss(sock("10.2.0.2:40000", "203.0.113.10:443", "ESTAB", cg=BRAVE))
        r.collect()
        r.ss()
        scan = {"1000": collections.Counter({"brave-browser": 9})}
        with mock.patch.object(ports.procmod, "by_uid", return_value=scan):
            row, = rows(r.collect(flow(spt=5)), "out").values()
        self.assertEqual(row["progs"], ["brave-browser"])

    def test_udp_high_ports_one_line_and_unconnected_name(self):
        r = Rig(self)
        r.ss(sock("0.0.0.0:41000", state="UNCONN", proto="udp", cg=BRAVE))
        s = r.collect(flow(proto="UDP", spt=41000, dpt=3478), flow(proto="UDP", spt=41000, dpt=19302))
        self.assertEqual(cells(s, "out"), {
            "out udp 1024+ - brave-browser alice":
                ["brave-browser", "alice", "mine", "udp/1024+", "tunnel", "0", "2", "not set"]})
        det = {d["k"]: d["v"] for d in rows(s, "out")["out udp 1024+ - brave-browser alice"]["detail"]}
        self.assertEqual(det["ports"], "udp/19302, udp/3478")

    def test_vm_kernel_and_blocked_lines(self):
        r = Rig(self)
        r.ss()
        s = r.collect(flow(kind="HFW-FWD-VM-NEW", uid="", extra="IN=virbr-browse "),
                      flow(uid="", dpt=50000),                        # the kernel's own reset
                      flow(kind="HFW-OUT-LEAK", dpt=25, out="wlo1"),  # blocked
                      line("HFW-OUT-NEW: OUT=wlo1 SRC=1.2.3.4 DST=5.6.7.8 PROTO=ICMP UID=0"),
                      line("usb 1-1: new device"))
        self.assertEqual(cells(s, "out"), {
            "out tcp 443 - browsevm -":
                ["browsevm", "-", "vm", "tcp/443", "tunnel", "0", "1", "not set"]})

    def test_vm_user_and_card(self):
        """browsevm: the user its process runs as here, c = its card; a lab VM: neither."""
        r = Rig(self)
        r.pw[107] = "qemu"
        r.ss()
        scan = {"0": collections.Counter({"browsevm": 1}),
                "107": collections.Counter({"browsevm": 1, "lab": 1})}
        lines = (flow(kind="HFW-FWD-VM-NEW", uid="", extra="IN=virbr-browse "),
                 flow(kind="HFW-FWD-VM-NEW", uid="", extra="IN=virbr0 "))
        with mock.patch.object(ports.procmod, "by_uid", return_value=scan):
            got = rows(r.collect(*lines), "out")
        b, v = got["out tcp 443 - browsevm -"], got["out tcp 443 - vm -"]
        self.assertEqual((b["cells"][1], b["progs"]), ("qemu", ["browsevm"]))
        self.assertEqual((v["cells"][1], v.get("progs")), ("-", None))
        self.assertIn("not visible", {d["k"]: d["v"] for d in b["detail"]}["inside"])

    def test_colours_of_calm_rows(self):
        r = Rig(self)
        r.ss(RESOLVED, sock("0.0.0.0:8080"))
        r.accept("in udp 53 loopback systemd-resolved systemd-resolve",
                 "in tcp 8080 any vte-spawn alice")
        s = r.collect(flow(dst="192.168.8.1", dpt=80, out="wlo1"))
        got = {k: v["roles"] for k, v in rows(s, "in").items()}
        self.assertEqual(got["in udp 53 loopback systemd-resolved systemd-resolve"][2:7],
                         ["note", "name", "note", "note", "value"])
        self.assertEqual(got["in tcp 8080 any vte-spawn alice"][2:7],
                         ["peak", "name", "peak", "peak", "value"])
        self.assertEqual([x["roles"][4] for x in rows(s, "out").values()], ["peak"])

    def test_alert_opens_counts_and_closes(self):
        r = Rig(self)
        r.accept()
        r.ss()
        state = alerts.empty()
        s = r.collect(flow(dpt=4444, ts=T0 + 1))
        state = alerts.step(state, "ports", s["checks"], r.now)
        s = r.collect()                     # nothing more: the same occurrence, not again
        state = alerts.step(state, "ports", s["checks"], r.now)
        a, = alerts.active(state, r.now)
        self.assertEqual((a["sev"], a["count"]), ("warn", 1))
        s = r.collect(sec=ports.HOLD + 10)
        state = alerts.step(state, "ports", s["checks"], r.now)
        self.assertEqual(alerts.active(state, r.now), [])

    def test_many_ports_stay_bounded(self):
        """A program that walks all remote ports: rows and checks capped, and said."""
        r = Rig(self)
        r.accept("out tcp 443 - brave-browser alice")
        r.ss()
        s = r.collect(*(flow(dpt=p, spt=1) for p in range(1, 700)))
        self.assertEqual(len(r.st.outs), ports.MAX_OUT)
        self.assertEqual((len(s["panels"][1]["rows"]), len(s["checks"])), (200, 50))
        self.assertIn("499 more lines not shown", s["panels"][1]["title"])


class Problems(unittest.TestCase):
    def test_ss_fails(self):
        r = Rig(self)
        r.accept()
        r.ss(sock("0.0.0.0:8080"))
        r.collect()
        r.res = Result(127, "", "not found")
        s = r.collect()
        self.assertIn("ss", [c["key"] for c in s["checks"]])
        self.assertIn("open ports not read", s["summary"])

    def test_log_reader_down(self):
        r = Rig(self)
        r.ss()
        self.assertIn("log reader down", r.collect(up=False)["summary"])

    def test_list_unsafe_or_bad_lines(self):
        r = Rig(self)
        r.ss(sock("0.0.0.0:8080"))
        r.accept("in tcp 8080 any vte-spawn alice")
        os.chmod(r.known, 0o666)
        s = r.collect()
        self.assertEqual([c["key"] for c in s["checks"]], ["list"])
        self.assertEqual(cells(s, "in")["in tcp 8080 any vte-spawn alice"][6], "not set")
        os.chmod(r.known, 0o640)
        with open(r.known, "a") as f:
            f.write("in tcp * any x y\n")
        s = r.collect()
        self.assertEqual([c["key"] for c in s["checks"]], ["list_lines"])
        self.assertEqual(cells(s, "in")["in tcp 8080 any vte-spawn alice"][6], "expected")


class Accept(unittest.TestCase):
    def setUp(self):
        self.r = r = Rig(self)
        r.ss(RESOLVED, sock("0.0.0.0:8080"))
        self.snap = r.collect(flow())
        self.state = os.path.join(r.dir, "state.json")
        self.tty = os.path.join(r.dir, "tty")

    def write(self, ts=None, stale=False):
        view = [{"name": "ports", "status": "ok", "summary": "", "flags": [],
                 "panels": self.snap["panels"], "stale": stale, "waiting": False,
                 "engine": True}]
        statefile.write(self.state, statefile.state(ts or self.r.now, 5.0, view, [], []))

    def accept(self, answer, uid=0):
        with open(self.tty, "w") as f:
            f.write(answer + "\n")
        me = types.SimpleNamespace(pw_uid=os.getuid(), gr_gid=os.getgid())
        out, err = io.StringIO(), io.StringIO()
        real = known.read_file
        with redirect_stdout(out), redirect_stderr(err), \
                mock.patch.object(known.os, "geteuid", return_value=uid), \
                mock.patch.object(known.os, "fchown"), \
                mock.patch.object(known, "read_file",
                                  lambda p, o, m: real(p, os.getuid(), m)):
            rc = known.accept(self.state, self.r.known, self.tty, lambda: self.r.now,
                              lambda n: me, lambda n: me)
        return rc, out.getvalue() + err.getvalue()

    def lines(self):
        return known.load(self.r.known, os.getuid())[0]

    def test_some_then_all(self):
        self.write()
        rc, out = self.accept("2")
        self.assertEqual(rc, 0)
        self.assertIn("not accepted yet: 3 (0 accepted before)", out)
        self.assertEqual(len(self.lines()), 1)
        self.assertEqual(os.stat(self.r.known).st_mode & 0o777, 0o640)
        self.accept("a")
        self.assertEqual(self.lines(), {
            "in udp 53 loopback systemd-resolved systemd-resolve",
            "in tcp 8080 any vte-spawn alice", "out tcp 443 - ? alice"})
        self.assertIn("nothing new", self.accept("a")[1])
        self.assertEqual(self.r.collect()["checks"], [])

    def test_no_answer_or_wrong_one_changes_nothing(self):
        self.write()
        for answer in ("", "n", "0", "4", "1 x", "y", "a 1"):
            self.assertIn("not changed", self.accept(answer)[1], answer)
        self.assertFalse(os.path.exists(self.r.known))

    def test_refuses(self):
        self.assertEqual(self.accept("a")[0], 1)                       # no state file
        self.write(ts=self.r.now - 120)
        self.assertIn("is old", self.accept("a")[1])
        self.write(stale=True)
        self.assertIn("no fresh data", self.accept("a")[1])
        self.write()
        self.assertEqual(self.accept("a", uid=1000)[0], 2)
        self.assertFalse(os.path.exists(self.r.known))
        with redirect_stderr(io.StringIO()):
            self.assertEqual(known.main([]), 2)


if __name__ == "__main__":
    unittest.main()
