"""System watch (core/sysd.py), kernel settings list (core/sysctls.py), accepted lists."""

import os
import tempfile
import types
import unittest
from unittest import mock

from core import accepted, statefile, sysctls, sysd

ME = os.getuid()


def put(root, path, text="x", mode=0o644):
    p = root + path
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(p, mode)


class TestScan(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.r = t.name

    def scan(self, *spots):
        return sysd.scan(spots, root=self.r)

    def test_only_what_differs_from_the_image(self):
        for d in ("/usr/etc", "/etc"):
            put(self.r, d + "/profile.d/same.sh", "a")
            put(self.r, d + "/profile.d/edited.sh", "a" if d == "/etc" else "b")
            put(self.r, d + "/profile.d/mode.sh", "a", 0o755 if d == "/etc" else 0o644)
        put(self.r, "/usr/etc/profile.d/removed.sh")
        put(self.r, "/etc/profile.d/mine.sh")
        got = self.scan(("/etc/profile.d", 1))
        self.assertEqual(sorted(got), ["/etc/profile.d/" + n for n in
                                       ("edited.sh", "mine.sh", "mode.sh", "removed.sh")])
        self.assertEqual(got["/etc/profile.d/removed.sh"], sysd.ABSENT)
        self.assertNotIn("content", got.values())

    def test_outside_etc_everything(self):
        put(self.r, "/var/usrlocal/bin/tool", "#!", 0o755)
        os.symlink("/tmp/x", self.r + "/var/usrlocal/bin/link")
        put(self.r, "/var/usrlocal/lib/sectop/core/a.py")
        got = self.scan(("/var/usrlocal", 8))
        self.assertEqual(sorted(got), ["/var/usrlocal", "/var/usrlocal/bin",
                                       "/var/usrlocal/bin/link", "/var/usrlocal/bin/tool",
                                       "/var/usrlocal/lib"])
        self.assertEqual(got["/var/usrlocal/bin/link"], "l -> /tmp/x")
        self.assertRegex(got["/var/usrlocal/bin/tool"], r"^f 755 \d+:\d+ [0-9a-f]{64}$")

    def test_no_folders_under_run(self):
        put(self.r, "/run/systemd/transient/x.service")
        put(self.r, "/run/systemd/transient/x.service.d/a.conf")
        got = self.scan(("/run/systemd/transient", 2))
        self.assertEqual(sorted(got), ["/run/systemd/transient/x.service",
                                       "/run/systemd/transient/x.service.d/a.conf"])

    def test_depth_missing_and_fifo(self):
        put(self.r, "/etc/cron.d/sub/deep")
        os.mkfifo(self.r + "/etc/cron.d/pipe")           # must not block
        got = self.scan(("/etc/cron.d", 1), ("/etc/nothing", 3))
        self.assertEqual(sorted(got), ["/etc/cron.d", "/etc/cron.d/pipe", "/etc/cron.d/sub"])
        self.assertTrue(got["/etc/cron.d/pipe"].startswith("o "))

    def test_skipped(self):
        for p in ("/etc/systemd/system.control/user-1000.slice.d/50-CPUWeight.conf",
                  "/run/systemd/system.control/a.scope.d/50-MemoryLow.conf",
                  "/run/systemd/transient/session-1.scope",
                  "/run/systemd/transient/dbus-:1.3-org.example.App@0.service", "/etc/udev/hwdb.bin",
                  "/etc/audit/audit.rules", "/etc/audit/audit.rules.prev",
                  "/etc/sectop/ports-known.txt", "/etc/sectop/.system-known.txt.tmp",
                  "/etc/sectop/lan.key", "/var/usrlocal/lib/sectop",
                  "/var/usrlocal/lib/sectop.old", "/var/usrlocal/lib/x/__pycache__"):
            self.assertTrue(sysd.SKIP.fullmatch(p), p)
        for p in ("/run/systemd/transient/x.service", "/etc/sectop/posture.toml",
                  "/etc/audit/rules.d/80-exec.rules",
                  "/etc/systemd/system/a.service.d/50-CPUWeight.conf",
                  "/run/systemd/system.control/a.service.d/50-ExecStart.conf",
                  "/var/usrlocal/lib/sectopx", "/etc/systemd/system.control/a.service"):
            self.assertFalse(sysd.SKIP.fullmatch(p), p)

    def test_never_wifi_profiles(self):
        spots = [p for g in sysd.GROUPS.values() for p, _ in g]
        self.assertEqual(len(spots), len(set(spots)))
        self.assertFalse([p for p in spots if "system-connections" in p
                          or p in ("/etc/NetworkManager", "/etc")])

    def test_diff(self):
        f = "f 644 0:0 aa"
        known = {"/run/systemd/transient/x.service": (f,), "/a": (f,), "/b": (f,), "/c": (f, "f 644 0:0 cc"), "/l": ("l -> /x",)}
        now = {"/b": "f 4755 0:0 bb", "/c": "f 644 0:0 cc", "/l": "l -> /y", "/n": sysd.ABSENT}
        self.assertEqual(sysd.diff(known, now),
                         [("gone", "/a", ""), ("changed", "/b", "mode 644 -> 4755, content"),
                          ("changed", "/l", "link target"),
                          ("new", "/n", "removed, the image has it")])

    def test_odd_names_stay_one_ascii_line(self):
        put(self.r, "/etc/cron.d/a\tb\n\x1b[31m\u202e")
        got = self.scan(("/etc/cron.d", 1))
        rep = sysd.doc(1.0, {"root": got, "other": {}})
        groups, _ = sysd.check(rep)
        self.assertEqual(groups["root"], got)
        text = accepted.render(["h"], {f"root:{p}": (s,) for p, s in got.items()})
        self.assertEqual(sysd.in_group(accepted.parse(text), "root"),
                         {p: (s,) for p, s in got.items()})


class TestReport(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = t.name
        os.chmod(self.d, 0o750)
        self.pw = lambda name: types.SimpleNamespace(pw_uid=ME)

    def load(self, now=1000.0):
        return sysd.load_report(self.d, wall=lambda: now, getpw=self.pw)

    def test_write_and_read(self):
        n = iter((False, True))
        sysd.loop(os.path.join(self.d, sysd.FILE), wall=lambda: 1000.0, sleep=lambda s: None,
                  stop=lambda: next(n), scan=lambda spots: {"/etc/x": f"d 755 {len(spots)}:0"})
        self.assertEqual(self.load()["other"], {"/etc/x": f"d 755 {len(sysd.OTHER)}:0"})
        with self.assertRaisesRegex(ValueError, "stuck"):
            self.load(1000.0 + sysd.MAX_AGE + 1)

    def test_missing_and_bad(self):
        with self.assertRaisesRegex(ValueError, "no report"):
            self.load()
        for bad in ({}, {"v": 1, "ts": 1.0, "groups": {}},
                    {"v": 1, "ts": 1.0, "groups": {"root": [["x", "y"]], "other": []}},
                    {"v": 1, "ts": 1.0, "groups": {"root": [["/x", "a\tb"]], "other": []}}):
            with self.assertRaises(ValueError, msg=str(bad)):
                sysd.check(bad)

    def test_accept(self):
        if ME != 0:
            self.skipTest("root only")
        known = os.path.join(self.d, "known.txt")
        gr = lambda n: types.SimpleNamespace(gr_gid=0)
        tty = os.path.join(self.d, "tty")

        def run(answer, entries):
            put(self.d, "/tty", answer + "\n")
            statefile.write(os.path.join(self.d, sysd.FILE),
                            sysd.doc(1000.0, {"root": entries, "other": {}}), 0o640)
            with mock.patch("builtins.print") as p:
                rc = sysd.accept(self.d, known, tty, lambda: 1000.0, self.pw, gr)
            return rc, " ".join(str(c.args[0]) for c in p.call_args_list if c.args)
        e = {"/etc/x": "f 644 0:0 aa"}
        self.assertEqual(run("n", e)[0], 0)
        self.assertFalse(os.path.exists(known))
        self.assertIn("written (1 entries", run("y", e)[1])
        self.assertEqual(os.stat(known).st_mode & 0o777, 0o640)
        self.assertEqual(accepted.load(known), {"root:/etc/x": ("f 644 0:0 aa",)})
        self.assertIn("nothing new", run("y", e)[1])
        self.assertIn("changed /etc/x  (content)", run("n", {"/etc/x": "f 644 0:0 bb"})[1])

    def test_accept_waits_for_a_new_look(self):
        """A report made before the command started has the state from before a change (an
        installer ran seconds ago): never into the list."""
        def report(ts, value):
            statefile.write(os.path.join(self.d, sysd.FILE),
                            sysd.doc(ts, {"root": {"/x": value}, "other": {}}), 0o640)
        now = [1000.0]

        def sleep(s):
            now[0] += s
            if now[0] >= 1004.0:
                report(1003.5, "f 644 0:0 new")
        load = lambda t: sysd.load_report(self.d, lambda: now[0], self.pw, t)
        report(999.9, "f 644 0:0 old")
        with mock.patch("builtins.print") as p:
            got = accepted.fresh(load, sysd.INTERVAL, lambda: now[0], sleep)
        self.assertEqual(got["root"], {"/x": "f 644 0:0 new"})
        self.assertEqual(p.call_count, 1)
        with mock.patch("builtins.print"), self.assertRaisesRegex(ValueError, "no new report"):
            now[0] = 2000.0
            accepted.fresh(lambda t: (_ for _ in ()).throw(accepted.Old("x")), 10.0,
                           lambda: now[0], sleep)


class TestSysctls(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.r = t.name

    def test_read(self):
        put(self.r, "/kernel/core_pattern", "|/bin/false\n")
        put(self.r, "/kernel/secret", "x", 0o600)                # root only: not read
        put(self.r, "/kernel/random/uuid", "changes")
        put(self.r, "/net/core/netdev_rss_key", "new at every boot")
        put(self.r, "/net/ipv4/conf/wlan0/rp_filter", "1")
        put(self.r, "/net/ipv4/conf/all/rp_filter", "1\t2 3\n")
        put(self.r, "/kernel/long", "a" * 500)
        got = sysctls.read(self.r)
        self.assertEqual(sorted(got), ["kernel.core_pattern", "kernel.long",
                                       "net.ipv4.conf.all.rp_filter"])
        self.assertEqual(got["net.ipv4.conf.all.rp_filter"], "1 2 3")
        self.assertTrue(got["kernel.long"].startswith("sha256 "))

    def test_diff(self):
        known = {"fs.file-max": ("1000",), "vm.swappiness": ("60",), "gone": ("1",),
                 "net.ipv4.ip_forward": ("0", "1")}
        now = {"fs.file-max": "1050", "vm.swappiness": "61", "net.ipv4.ip_forward": "1", "new": "1"}
        self.assertEqual(sysctls.diff(known, now), [("vm.swappiness", "60", "61")])
        now["fs.file-max"] = "2000"
        self.assertEqual(len(sysctls.diff(known, now)), 2)

    def test_accept_adds_a_value(self):
        if ME != 0:
            self.skipTest("root only")
        put(self.r, "/sys/vm/swappiness", "60")
        known, tty = self.r + "/known.txt", self.r + "/tty"
        put(self.r, "/tty", "y\n")

        def run():
            with mock.patch("builtins.print"):
                return sysctls.accept(self.r + "/sys", known, tty, lambda: 1.0, lambda s: None,
                                      lambda n: types.SimpleNamespace(gr_gid=0))
        self.assertEqual(run(), 0)
        put(self.r, "/sys/vm/swappiness", "10")
        self.assertEqual(run(), 0)
        self.assertEqual(accepted.load(known), {"vm.swappiness": ("60", "10")})

    def test_bad_list(self):
        for bad in ("entry\ta\n", "x\ta\tb\n", "entry\t\tb\n"):
            with self.assertRaises(ValueError):
                accepted.parse(bad)


if __name__ == "__main__":
    unittest.main()
