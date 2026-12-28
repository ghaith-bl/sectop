import contextlib
import io
import json
import os
import re
import tempfile
import types
import unittest

from core import flowd, journal

T0 = 1792410745.0


def row(seq=1, ts=T0, kind=1, proto=6, addr="203.0.113.10", port=443, lport=0, host=1,
        uid=1000, pid=42, cookie="1f", cgroup="/system.slice/a.service", file=(77, 0, 40),
        comm="curl"):
    return [seq, ts, kind, proto, addr, port, lport, host, uid, pid, cookie, cgroup, *file,
            comm]


def doc(*flows, ts=T0, **more):
    return {"v": 1, "ts": ts, "load": 3, "next": max([f[0] for f in flows], default=0) + 1,
            "lost": 0, "open": 0, "early": 0, "guard": False, "alive": ts, "dead": [], "tamper": [],
            "flows": list(flows), **more}


def path_records(name, file=(77, 0, 40), aid="1", cwd="/home/alice", nametype="NORMAL"):
    base = {"_TRANSPORT": "audit", "_AUDIT_ID": aid, "__REALTIME_TIMESTAMP": "1"}
    ino, ma, mi = file
    return [{**base, "_AUDIT_TYPE": "1307", "MESSAGE": f'CWD cwd="{cwd}"'},
            {**base, "_AUDIT_TYPE": "1302",
             "MESSAGE": f'PATH item=0 name="{name}" inode={ino} dev={ma:02x}:{mi:02x} '
                        f'mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype={nametype}'}]


class Rig(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir, self.now = d.name, T0
        self.program = os.path.join(self.dir, "sectop-flows")
        open(self.program, "w").close()
        self.logged = []
        self.r = flowd.Reader(self.dir, self.program, wall=lambda: self.now, log=self.logged.append,
                              getpw=lambda _n: types.SimpleNamespace(pw_uid=os.getuid()))

    def put(self, d, mode=0o640):
        path = os.path.join(self.dir, "flows.json")
        with open(path, "w") as f:
            f.write(d if isinstance(d, str) else json.dumps(d))
        os.chmod(path, mode)

    def seqs(self):
        return [f.seq for f in self.r.read()]

    def keys(self):
        return [p[0] for p in self.r.problems]


class Reports(Rig):
    def test_each_event_once(self):
        self.put(doc(row(1), row(2)))
        self.assertEqual(self.seqs(), [1, 2])
        self.assertTrue(self.r.active and self.r.up)
        self.assertEqual(self.seqs(), [])
        self.put(doc(row(2), row(5, addr="2001:db8::1", proto=17)))
        (f,) = self.r.read()
        self.assertEqual((f.seq, f.proto, f.addr, f.file, f.cookie, f.host),
                         (5, "udp", "2001:db8::1", (77, 0, 40), "1f", True))
        self.assertEqual(self.r.problems, [])
        # the kernel part was loaded again: numbers start again
        self.put(doc(row(0)))
        self.assertEqual(self.seqs(), [0])

    def test_not_installed_is_quiet(self):
        os.unlink(self.program)
        self.assertEqual((self.r.read(), self.r.active, self.r.problems), ((), False, []))

    def test_missing_old_unsafe_or_wrong_is_said_after_some_reads(self):
        bad = [None, (doc(ts=T0 - 60), 0o640), (doc(), 0o666), ("{", 0o640),
               (doc(v=2), 0o640), (doc(row(kind=9)), 0o640), (doc(row(comm="a\n")), 0o640),
               (doc(row(cookie="x")), 0o640), (doc(row(addr="nohost")), 0o640),
               (doc([1]), 0o640), (doc(guard=1), 0o640),
               (doc(dead=["a b"]), 0o640), (doc(tamper=[[1]]), 0o640), (doc(lost=-1), 0o640)]
        for b in bad:
            with self.subTest(b=b):
                self.setUp()
                if b:
                    self.put(*b)
                for n in range(1, 5):
                    self.assertEqual(self.r.read(), ())
                    self.assertEqual(self.keys(), ["flows_down"] if n >= 3 else [])
                self.put(doc())
                self.r.read()
                self.assertEqual((self.keys(), self.r.up), ([], True))

    def test_other_protocols_are_left_out(self):
        self.put(doc(row(1, proto=1), row(2)))
        self.assertEqual(self.seqs(), [2])

    def test_dead_hook_and_no_self_test(self):
        for d in (doc(dead=["bind4"]), doc(alive=T0 - 40)):
            self.put(d)
            for want in ([], [], ["flows_dead"]):
                self.r.read()
                self.assertEqual(self.keys(), want)
            self.r.read()
            self.put(doc())
            self.r.read()
            self.assertEqual(self.keys(), [])
            self.assertEqual([m.split(":")[0] for m in self.logged],
                             ["the kernel's network watch misses events", "works again"])
            self.logged.clear()

    def test_first_self_test_has_time(self):
        for after, want in ((0, []), (10, []), (29, []), (31, []), (33, []), (35, ["flows_dead"])):
            self.now = T0 + after
            self.put(doc(ts=self.now, alive=0))
            self.r.read()
            self.assertEqual(self.keys(), want)

    def test_lost_events_are_said_once_each_time(self):
        self.put(doc(row(1)))
        self.r.read()
        self.put(doc(row(9), lost=7))
        self.r.read()
        self.assertEqual(self.keys(), ["flows_lost"])
        self.assertIn("7 events", self.r.problems[0][2])
        self.assertEqual(self.logged, ["events lost: 7, since the boot 7"])
        self.r.read()
        self.assertEqual(self.keys(), [])

    def test_another_kernel_part_starts_again(self):
        self.put(doc(row(4), lost=3))
        self.r.read()
        self.put(doc(row(0), row(8), load=4, lost=1))        # more events than the one before
        self.assertEqual([f.seq for f in self.r.read()], [0, 8])
        self.assertIn("1 events", self.r.problems[0][2])

    def test_lost_before_sectop_started_is_said(self):
        self.put(doc(row(9), lost=3))
        self.r.read()
        self.assertEqual(self.keys(), ["flows_lost"])

    def test_pushed_out_of_the_report(self):
        self.put(doc(row(1)))
        self.r.read()
        self.put(doc(row(2), early=5))          # sectop had them already
        self.r.read()
        self.assertEqual(self.keys(), [])
        self.put(doc(row(50), early=52))
        self.r.read()
        self.assertEqual(self.keys(), ["flows_early"])

    def test_guard_notes(self):
        self.put(doc(tamper=[[T0, 1001, 0, 9, 0, "rm"], [T0 + 1, 34, 1, 10, 0, "bpftool"]]))
        self.r.read()
        ((key, title, detail),) = self.r.problems
        self.assertEqual(key, "flows_guard")
        self.assertIn("tried", title)
        self.assertIn("2 time(s), last: take a hook out, by bpftool (pid 10, uid 0), refused",
                      detail)
        self.r.read()
        self.assertEqual(self.r.problems, [])
        # every note in the journal, once
        self.assertEqual([m.rsplit(",", 1)[0] for m in self.logged], [
            "guard noted: delete a pin, by rm, pid 9, uid 0",
            "guard refused: take a hook out, by bpftool, pid 10, uid 0"])


class SameWords(unittest.TestCase):
    def test_hook_names_pass_the_reader(self):
        src = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "flows",
                           "src", "selftest.rs")
        with open(src, encoding="ascii") as f:
            names = re.findall(r'"([^"]+)"', f.read().split("pub fn names")[1].split("into_iter")[0])
        self.assertEqual(len(names), 8)
        self.assertEqual(flowd.check(doc(dead=names)).dead, tuple(names))


class Complete(Rig):
    def run_main(self, *args):
        out = io.StringIO()

        def sleep(sec):
            self.now += sec
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = flowd.main(list(args), self.dir, wall=lambda: self.now, sleep=sleep,
                            getpw=lambda _n: types.SimpleNamespace(pw_uid=os.getuid()), wait=5)
        return rc, out.getvalue()

    def test_check(self):
        self.assertEqual(self.run_main("x")[0], 2)
        self.assertIn("no report yet", self.run_main("--check")[1])
        self.put(doc(alive=T0 - 1))
        self.assertEqual(self.run_main("--check")[0], 1)
        self.put(doc(dead=["listen"], alive=self.now))
        rc, text = self.run_main("--check")
        self.assertEqual((rc, "listen" in text), (1, True))
        self.put(doc(row(4), alive=self.now, guard=True))
        self.assertEqual(self.run_main("--check"),
                         (0, "network watch: every hook answers, 5 events so far, 0 lost, "
                             "guard on\n"))


class Names(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.now = 0.0
        self.bin = os.path.join(d.name, "bin")
        os.mkdir(self.bin)
        self.curl = os.path.join(self.bin, "curl")
        open(self.curl, "w").close()
        self.f = flowd.Files((self.bin,), clock=lambda: self.now)

    def key(self, path):
        st = os.stat(path)
        return st.st_ino, os.major(st.st_dev), os.minor(st.st_dev)

    def test_image_file_and_one_that_came_later(self):
        self.assertEqual(self.f.look(self.key(self.curl)),
                         ("curl", f"{self.curl} (OS image)"))
        new = os.path.join(self.bin, "new")
        open(new, "w").close()
        self.assertIsNone(self.f.look(self.key(new))[0])
        self.now = 700.0
        self.assertEqual(self.f.look(self.key(new))[0], "new")

    def test_audit_names(self):
        self.assertIsNone(self.f.look((0, 0, 0))[0])
        self.assertIsNone(self.f.look((77, 0, 40))[0])
        self.f.feed(path_records("/home/alice/bin/curl"))
        name, known_as = self.f.look((77, 0, 40))
        self.assertEqual(name, "~/bin/curl")
        self.assertIn("not a file of the OS image", known_as)
        self.f.feed(path_records("./x", (78, 0, 40), "2", "/home/alice/bin/../y"))
        self.assertEqual(self.f.look((78, 0, 40))[0], "~/y/x")
        self.f.feed(path_records("/tmp/gone", (79, 0, 40), "3", nametype="DELETE"))
        self.assertIsNone(self.f.look((79, 0, 40))[0])

    def test_a_system_name_for_another_file_is_not_short(self):
        # a sandbox can mount its own file there
        self.f.feed(path_records("/usr/bin/env", (77, 0, 40)))
        self.assertEqual(self.f.look((77, 0, 40))[0], "/usr/bin/env")

    def test_two_paths_none_picked(self):
        self.f.feed(path_records("/var/a") + path_records("/var/home/x/b", aid="2"))
        name, known_as = self.f.look((77, 0, 40))
        self.assertEqual(name, "?")
        self.assertIn("one of: /var/a, /var/home/x/b", known_as)

    def test_long_and_odd_names(self):
        a, b = (flowd.short("/opt/" + "d" * 80 + c + "/program") for c in "ab")
        self.assertNotEqual(a, b)
        self.assertLessEqual(len(a), flowd.MAX_NAME)
        self.assertTrue(a.endswith("/program"))
        self.assertEqual(flowd.short("/opt/a b"), "/opt/a_b")

    def test_bounded(self):
        for i in range(3):
            self.f.feed(path_records(f"/a{i}", (i + 1, 0, 40), str(i)))
        self.assertEqual(len(self.f.paths), 3)
        self.assertEqual(journal.spec({"groups": [flowd.JOURNAL_GROUP],
                                       "fields": flowd.JOURNAL_FIELDS}).groups[0][0],
                         ("_TRANSPORT", "audit"))
