"""The system watch in Rust (watch/) against core/sysd.py: the same places, the same report."""

import json
import os
import random
import re
import shutil
import stat
import subprocess
import tempfile
import tomllib
import types
import unittest
from unittest import mock

from core import statefile, sysd

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WATCH = os.path.join(HERE, "watch")
EXAMPLES = os.path.join(WATCH, "target/x86_64-unknown-linux-gnu/release/examples")
NAMES = ["a", "b.conf", "x y", 'q"uo\\te', "n\u00e9", "50-CPUWeight.conf", "u.d", "s.scope",
         "s.scope.d", "dbus-:1.2-org.x@3.service", "__pycache__", "t\tb", "l\nn"]
PARTS = ["/etc", "/run", "/var/usrlocal/lib", "/systemd", "/system.control", "/transient",
         "/sectop", "/user@1.d", "/user-.d", "/users.d", "/a.d", "/.d", "/50-CPUWeight.conf",
         "/50-IOWeight.conf", "/50-x.conf", "/x.scope", "/.scope", "/x.scope.d",
         "/dbus-:1.2-a.b@1.service", "/dbus-:-a@1.service", "/dbus-:1-a@.service",
         "/dbus-:1-a@2@3.service", "/dbus-:1.-a-b@77.service", "/__pycache__", "/sectop.old",
         "/sectop.a\nb", "/sectop/x", "/sectopx", "/home-known.txt", ".tmp",
         "/.sys-known.txt.tmp", "/-known.txt", "/A-known.txt", "/lan.key", "/lan-devices.txt",
         "/udev/hwdb.bin", "/audit/audit.rules", ".prev", "/x\n", "\n", ""]


def text(*path):
    with open(os.path.join(HERE, *path), encoding="utf-8") as f:
        return f.read()


class TestSource(unittest.TestCase):
    def test_same_places(self):
        src = text("watch", "src", "places.rs")
        for name, spots in (("ROOT", sysd.ROOT), ("OTHER", sysd.OTHER)):
            body = re.search(rf"pub const {name}: &\[Place\] = &\[(.*?)\n\];", src, re.S).group(1)
            got = [(p, int(d)) for p, d in re.findall(r'\("([^"]+)", (\d+)\)', body)]
            self.assertEqual(got, list(spots), name)

    def test_crates_are_pinned_and_here(self):
        lock = tomllib.loads(text("watch", "Cargo.lock"))["package"]
        for p in lock:
            if p.get("source"):
                with open(os.path.join(WATCH, "vendor", p["name"],
                                       ".cargo-checksum.json"), encoding="ascii") as f:
                    self.assertEqual(json.load(f)["package"], p["checksum"], p["name"])
        names = {p["name"] for p in lock if p.get("source")}
        self.assertEqual(names, set(os.listdir(os.path.join(WATCH, "vendor"))))

    def test_drop_in(self):
        conf = text("deploy", "sectop-system-rust.conf")
        self.assertIn("\nExecStart=\nExecStart=/usr/local/sbin/sectop-system\n", conf)
        self.assertNotIn("Capabilit", conf)              # the unit's own, not more
        self.assertNotIn("User=", conf)
        # with 1, systemd 259 on Fedora 44 cannot set the sandbox up: the unit does not start
        self.assertNotIn("\nTasksMax=", conf)
        self.assertNotRegex(conf, r"(?m)^SystemCallFilter=.*\b(clone|clone3|fork|vfork)\b")


@unittest.skipUnless(os.path.exists(os.path.join(EXAMPLES, "look")),
                     "not built (cd watch && cargo build --release --examples)")
class TestSameResult(unittest.TestCase):
    def look(self, root):
        r = subprocess.run([os.path.join(EXAMPLES, "look"), root], capture_output=True, check=True)
        return {g: dict(e) for g, e in json.loads(r.stdout)["groups"].items()}

    def test_made_up_trees(self):
        rnd = random.Random(5)

        def fill(d, depth):
            os.makedirs(d, exist_ok=True)
            for n in rnd.sample(NAMES, rnd.randint(0, 7)):
                f, k = os.path.join(d, n), rnd.random()
                if os.path.lexists(f):
                    continue
                if k < .25 and depth:
                    fill(f, depth - 1)
                elif k < .4:
                    os.symlink(rnd.choice(["/etc/x", "no\u00e9", "z" * 900]), f)
                elif k < .45:
                    os.mkfifo(f)
                else:
                    with open(f, "wb") as o:
                        o.write(rnd.randbytes(rnd.choice([0, 1, 55, 56, 64, 5000, 70000])))
                    os.chmod(f, rnd.choice([0o644, 0o4755, 0o600]))
        seen = 0
        for _ in range(8):
            with tempfile.TemporaryDirectory() as root:
                for path, depth in sysd.ROOT + sysd.OTHER:
                    if rnd.random() < .5:
                        continue
                    if depth:
                        fill(root + path, min(depth + 1, 4))
                    elif not os.path.lexists(root + path):
                        os.makedirs(os.path.dirname(root + path), exist_ok=True)
                        with open(root + path, "w", encoding="ascii") as f:
                            f.write(path)
                fifo = lambda f: stat.S_ISFIFO(os.lstat(f).st_mode)     # copytree cannot
                shutil.copytree(root + "/etc", root + "/usr/etc", symlinks=True,
                                ignore=lambda d, names: [
                                    n for n in names
                                    if rnd.random() < .2 or fifo(os.path.join(d, n))])
                for d, _, files in list(os.walk(root + "/etc")):
                    for f in files:
                        if rnd.random() < .15:
                            os.unlink(os.path.join(d, f))
                want = {g: sysd.scan(s, root) for g, s in sysd.GROUPS.items()}
                self.assertEqual(self.look(root), want)
                seen += sum(map(len, want.values()))
        self.assertGreater(seen, 400)

    def test_left_out(self):
        rnd = random.Random(7)
        paths = ["".join(rnd.choices(PARTS, k=rnd.randint(1, 5))) for _ in range(100000)]
        r = subprocess.run([os.path.join(EXAMPLES, "skip")], input="\0".join(paths).encode(),
                           capture_output=True, check=True)
        got = [x == b"1" for x in r.stdout.split()]
        self.assertEqual(len(got), len(paths))
        self.assertEqual([p for p, g in zip(paths, got) if g != bool(sysd.SKIP.fullmatch(p))], [])
        self.assertGreater(sum(got), 1000)


@unittest.skipUnless(os.geteuid() == 0, "root only")
class TestCompare(unittest.TestCase):
    def test_compare(self):
        def run(second):
            with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
                for d, e in ((a, {"/x": "f 644 0:0 aa"}), (b, second)):
                    statefile.write(os.path.join(d, sysd.FILE),
                                    sysd.doc(1000.0, {"root": e, "other": {}}), 0o640)
                pw = lambda n: types.SimpleNamespace(pw_uid=0)
                with mock.patch("builtins.print") as p:
                    rc = sysd.compare(b, a, lambda: 1000.0, pw, lambda s: None)
                return rc, " ".join(str(c.args[0]) for c in p.call_args_list)
        self.assertEqual(run({"/x": "f 644 0:0 aa"}), (0, "system watch: both programs report the "
                                                          "same 1 entries"))
        rc, out = run({"/x": "f 644 0:0 bb", "/y": "absent"})
        self.assertEqual(rc, 1)
        self.assertIn("root /x: f 644 0:0 aa | f 644 0:0 bb", out)
        self.assertIn("root /y: - | absent", out)


if __name__ == "__main__":
    unittest.main()
