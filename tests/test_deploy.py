"""deploy/, bin/ and install.sh agree with the code (users, paths, rights)."""

import marshal
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from core import app, collector, flowd, homed, idsd, lanwatch, lookup, netd, sysctls, sysd, userd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEPLOY = os.path.join(ROOT, "deploy")
PREFIX = "/usr/local/lib/sectop/"
SERVICES = ("sectop.service", "sectop-net.service", "sectop-whois@.service",
            "sectop-user@.service", "sectop-home@.service", "sectop-ids.service",
            "sectop-lanwatch.service", "sectop-system.service")


def unit(name: str) -> dict:
    """systemd unit file -> {section: {key: [values]}} (repeated keys kept)."""
    out, sec = {}, None
    with open(os.path.join(DEPLOY, name), encoding="ascii") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("["):
                sec = out.setdefault(line.strip("[]"), {})
                continue
            key, _, value = line.partition("=")
            sec.setdefault(key, []).append(value)
    return out


def svc(name: str) -> dict:
    return {k: v[-1] for k, v in unit(name)["Service"].items()}


class TestUnits(unittest.TestCase):
    def test_users_match_code(self):
        with open(os.path.join(DEPLOY, "sectop.sysusers"), encoding="ascii") as f:
            lines = [ln.split() for ln in f if ln.strip() and not ln.startswith("#")]
        self.assertIn(["g", "sectop", "-"], lines)
        self.assertIn(["g", "sectop-feed", "-"], lines)
        self.assertNotIn("m", {ln[0] for ln in lines})        # members: install.sh only
        users = {ln[1]: ln[2] for ln in lines if ln[0] == "u"}
        self.assertEqual(users, {"sectop": "-:sectop", "sectop-net": "-:sectop",
                                 "sectop-home": "-:sectop-feed", "sectop-ids": "-:sectop-feed",
                                 "sectop-lanwatch": "-:sectop-feed",
                                 "sectop-system": "-:sectop-feed",
                                 "sectop-flows": "-:sectop-feed", "sectop-starts": "-"})
        self.assertEqual((sysd.OWNER, sysd.GROUP), ("sectop-system", userd.GROUP))
        self.assertEqual((homed.OWNER, idsd.OWNER, lanwatch.OWNER),
                         ("sectop-home", "sectop-ids", "sectop-lanwatch"))
        self.assertEqual((app.COLLECTOR_USER, netd.NET_USER), ("sectop", "sectop-net"))
        c, n = svc("sectop.service"), svc("sectop-net.service")
        self.assertEqual((c["User"], c["Group"], n["User"], n["Group"]),
                         ("sectop", "sectop", "sectop-net", "sectop"))
        self.assertEqual(c["SupplementaryGroups"], f"systemd-journal {userd.GROUP}")
        self.assertNotIn("SupplementaryGroups", n)
        self.assertEqual(svc("sectop-whois@.service")["DynamicUser"], "yes")

    def test_paths_match_code(self):
        c, n = svc("sectop.service"), svc("sectop-net.service")
        self.assertEqual(os.path.dirname(collector.STATE_PATH), "/run/" + c["RuntimeDirectory"])
        self.assertEqual(app.STATE_PATH, collector.STATE_PATH)
        self.assertEqual(netd.NET_DIR, "/run/" + n["RuntimeDirectory"])
        for s in (c, n):
            self.assertEqual((s["RuntimeDirectoryMode"], s["UMask"]), ("0750", "0027"))
        sock = {k: v[-1] for k, v in unit("sectop-whois.socket")["Socket"].items()}
        self.assertEqual(sock["ListenStream"], lookup.SOCKET)
        self.assertEqual((sock["SocketUser"], sock["SocketGroup"], sock["SocketMode"],
                          sock["Accept"]), ("root", "sectop", "0660", "yes"))

    def test_exec_targets_exist(self):
        for name in SERVICES:
            argv = svc(name)["ExecStart"].split()
            self.assertEqual(argv[:3], ["/usr/bin/python3", "-I", "-B"], name)
            self.assertTrue(argv[3].startswith(PREFIX), name)
            self.assertTrue(os.path.isfile(os.path.join(ROOT, argv[3][len(PREFIX):])), name)

    def test_capabilities(self):
        n = svc("sectop-net.service")
        self.assertEqual((n["AmbientCapabilities"], n["CapabilityBoundingSet"]),
                         ("CAP_NET_ADMIN", "CAP_NET_ADMIN"))
        lw = svc("sectop-lanwatch.service")
        self.assertEqual((lw["AmbientCapabilities"], lw["CapabilityBoundingSet"]),
                         ("CAP_NET_RAW", "CAP_NET_RAW"))
        sw = svc("sectop-system.service")
        self.assertEqual((sw["AmbientCapabilities"], sw["CapabilityBoundingSet"]),
                         ("CAP_DAC_READ_SEARCH", "CAP_DAC_READ_SEARCH"))
        self.assertIn("~open_by_handle_at",          # past the hidden paths otherwise
                      unit("sectop-system.service")["Service"]["SystemCallFilter"])
        for name in ("sectop.service", "sectop-whois@.service", "sectop-user@.service",
                     "sectop-home@.service", "sectop-ids.service"):
            s = svc(name)
            self.assertEqual((s["AmbientCapabilities"], s["CapabilityBoundingSet"]), ("", ""),
                             name)

    def test_sandbox_common(self):
        want = {"NoNewPrivileges": "yes", "ProtectSystem": "strict", "ProtectHome": "yes",
                "PrivateTmp": "yes", "PrivateDevices": "yes", "ProtectKernelModules": "yes",
                "ProtectKernelTunables": "yes", "ProtectKernelLogs": "yes",
                "ProtectControlGroups": "yes", "RestrictSUIDSGID": "yes",
                "MemoryDenyWriteExecute": "yes", "SystemCallArchitectures": "native",
                "SystemCallErrorNumber": "EPERM", "LockPersonality": "yes"}
        for name in SERVICES:
            s = svc(name)
            for k, v in want.items():
                if name in ("sectop-home@.service", "sectop-system.service") and k == "ProtectHome":
                    # reads the home (system: root's): strict makes it read-only; no bind mounts (lessons)
                    self.assertNotIn(k, s)
                    continue
                self.assertEqual(s.get(k), v, f"{name} {k}")
            self.assertEqual(unit(name)["Service"]["SystemCallFilter"][0], "@system-service")

    def test_proc_view(self):
        """Only the collector sees other users' processes (program card, 2026-10-26); the
        user helper sees its own user's (fd of the shared cgroup, 2026-11-03)."""
        self.assertEqual(svc("sectop.service")["ProtectProc"], "default")
        self.assertEqual(svc("sectop-user@.service")["ProtectProc"], "default")
        for name in ("sectop-net.service", "sectop-whois@.service", "sectop-home@.service",
                     "sectop-ids.service", "sectop-lanwatch.service", "sectop-system.service"):
            self.assertEqual(svc(name)["ProtectProc"], "invisible", name)
        self.assertNotIn("CAP_SYS_PTRACE", svc("sectop.service").get("CapabilityBoundingSet",
                                                                      ""))

    def test_network(self):
        for name in ("sectop.service", "sectop-net.service"):
            s = svc(name)
            self.assertEqual((s["IPAddressDeny"], s["RestrictAddressFamilies"]),
                             ("any", "AF_UNIX AF_NETLINK"), name)
            self.assertNotIn("DynamicUser", s)
            self.assertNotIn("PrivateNetwork", s)           # ss / nft need the host netns
        h = svc("sectop-user@.service")
        self.assertEqual((h["IPAddressDeny"], h["RestrictAddressFamilies"], h["PrivateNetwork"]),
                         ("any", "AF_UNIX", "yes"))           # reads /proc only
        w = svc("sectop-whois@.service")
        deny = set(w["IPAddressDeny"].split())          # public internet only (2026-12-05)
        self.assertTrue({"localhost", "link-local", "multicast", "10.0.0.0/8", "172.16.0.0/12",
                         "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"} <= deny)
        self.assertNotIn("any", deny)
        self.assertEqual(w["RestrictAddressFamilies"], "AF_UNIX AF_INET AF_INET6")
        self.assertEqual((w["StandardInput"], w["StandardOutput"]), ("socket", "socket"))


    def test_user_helper(self):
        """sectop-user@<user>.service: runs as that user, its own runtime dir, and never
        RemoveIPC= (it would remove the login user's IPC objects on stop)."""
        h = svc("sectop-user@.service")
        self.assertEqual((h["User"], h["RuntimeDirectory"], h["RuntimeDirectoryMode"],
                          h["UMask"]), ("%i", "sectop-user/%i", "0750", "0027"))
        self.assertEqual(userd.USER_DIR, "/run/sectop-user")
        self.assertNotIn("RemoveIPC", h)
        self.assertEqual((h["Group"], userd.GROUP), ("sectop-feed", "sectop-feed"))
        self.assertNotIn("SupplementaryGroups", h)           # never group sectop
        self.assertEqual(svc("sectop.service")["RemoveIPC"], "yes")

    def test_restart_backoff(self):
        """2026-11-06: a helper that can never start was restarted every 5 s (169 times
        in 30 min). Long-running units back off to 5 min instead of giving up."""
        for name in ("sectop.service", "sectop-net.service", "sectop-user@.service",
                     "sectop-home@.service", "sectop-ids.service", "sectop-lanwatch.service",
                     "sectop-system.service"):
            s = svc(name)
            self.assertEqual((s["Restart"], s["RestartSec"], s["RestartSteps"],
                              s["RestartMaxDelaySec"]),
                             ("on-failure", "5s", "5", "5min"), name)

    def test_home_watch(self):
        """sectop-home@<user>.service: system user sectop-home, never the
        desktop user (%i is only the argument), group sectop-feed, no network."""
        h = svc("sectop-home@.service")
        self.assertEqual((h["User"], h["Group"], h["RuntimeDirectory"],
                          h["RuntimeDirectoryMode"], h["UMask"]),
                         (homed.OWNER, homed.GROUP, "sectop-home/%i", "0750", "0027"))
        self.assertEqual(homed.RUN_DIR, "/run/sectop-home")
        self.assertTrue(h["ExecStart"].endswith("/bin/sectop-home %i"))
        self.assertNotIn("SupplementaryGroups", h)
        self.assertEqual((h["PrivateNetwork"], h["IPAddressDeny"], h["RestrictAddressFamilies"]),
                         ("yes", "any", "AF_UNIX"))
        self.assertEqual(h["InaccessiblePaths"], "-" + os.path.dirname(collector.STATE_PATH))
        for k in ("ReadWritePaths", "ReadOnlyPaths", "BindPaths", "BindReadOnlyPaths"):
            self.assertNotIn(k, h)                            # no mounton (lessons)

    def test_system_watch(self):
        """sectop-system.service: reads any file, sees no home and not the collector's
        state, no network, writes its report only (2026-12-27)."""
        h = svc("sectop-system.service")
        self.assertEqual((h["User"], h["Group"], h["RuntimeDirectory"],
                          h["RuntimeDirectoryMode"], h["UMask"]),
                         (sysd.OWNER, sysd.GROUP, "sectop-system", "0750", "0027"))
        self.assertEqual(sysd.RUN_DIR, "/run/sectop-system")
        self.assertTrue(h["ExecStart"].endswith("/bin/sectop-system"))
        self.assertEqual((h["PrivateNetwork"], h["IPAddressDeny"], h["RestrictAddressFamilies"]),
                         ("yes", "any", "AF_UNIX"))
        self.assertEqual(h["InaccessiblePaths"].split(),
                         ["-/run/sectop", "-/home", "-/var/home", "-/run/user"])
        for k in ("ReadWritePaths", "StateDirectory", "BindPaths", "SupplementaryGroups"):
            self.assertNotIn(k, h)
        self.assertEqual(unit("sectop-system.service")["Unit"]["Before"], ["sectop.service"])
        with open(os.path.join(ROOT, "install.sh"), encoding="ascii") as f:
            text = f.read()
        for name, path in (("system", sysd.KNOWN), ("sysctl", sysctls.KNOWN)):
            self.assertIn(f"list_accept {name}; return", text)
            self.assertEqual(path, f"/etc/sectop/{name}-known.txt")

    def test_flows_reader(self):
        """sectop-flows.service: no capability, its own empty network (the self test needs
        sockets), the report kept over a restart (flows/src/report.rs, go_on)."""
        h = svc("sectop-flows.service")
        self.assertEqual((h["User"], h["Group"], h["RuntimeDirectory"], h["RuntimeDirectoryMode"],
                          h["UMask"], h["RuntimeDirectoryPreserve"], h["ExecStart"]),
                         (flowd.OWNER, userd.GROUP, "sectop-flows", "0750", "0027", "yes",
                          flowd.PROGRAM))
        self.assertEqual(flowd.RUN_DIR, "/run/sectop-flows")
        self.assertEqual((h["CapabilityBoundingSet"], h["AmbientCapabilities"],
                          h["PrivateNetwork"], h["IPAddressDeny"], h["RestrictAddressFamilies"]),
                         ("", "", "yes", "any", "AF_INET AF_INET6"))
        self.assertEqual((h["ExecPaths"], h["NoExecPaths"]), (flowd.PROGRAM, "/"))
        self.assertEqual(h["Restart"], "always")
        allowed = {w for v in unit("sectop-flows.service")["Service"]["SystemCallFilter"]
                   for w in v.split()}
        self.assertFalse(allowed & {"clone", "clone3", "fork", "ptrace", "mount", "sendmsg"})
        self.assertFalse([w for w in allowed if w.startswith("@")])

    def test_flows_loader(self):
        """sectop-flows-load.service: the only unit with these capabilities, once per boot,
        before the network and before the reader."""
        h, u = svc("sectop-flows-load.service"), unit("sectop-flows-load.service")
        caps = "CAP_BPF CAP_NET_ADMIN CAP_PERFMON"
        self.assertEqual((h["Type"], h["RemainAfterExit"], h["User"], h["AmbientCapabilities"],
                          h["CapabilityBoundingSet"], h["ExecStart"], h["Environment"]),
                         ("oneshot", "yes", flowd.OWNER, caps, caps, flowd.PROGRAM + "-load",
                          "GUARD=log"))
        self.assertEqual(u["Unit"]["Before"], ["network-pre.target sectop-flows.service"])
        self.assertNotIn("ExecStop", h)
        with open(os.path.join(ROOT, "flows", "src", "lib.rs"), encoding="ascii") as f:
            pins = f.read().split('PINS: &str = "')[1].split('"')[0]
        with open(os.path.join(DEPLOY, "sectop-flows.tmpfiles"), encoding="ascii") as f:
            self.assertIn(f"d {pins} 0700 {flowd.OWNER} {userd.GROUP} -\n", f)
        for unit_ in (h, svc("sectop-flows.service")):       # nothing else of /sys/fs/bpf
            self.assertEqual(unit_["TemporaryFileSystem"], os.path.dirname(pins)
                             + ":ro,mode=0755")
            self.assertEqual(unit_["BindPaths"].lstrip("-"), pins)
        for name in SERVICES:
            self.assertNotIn("CAP_BPF", svc(name).get("CapabilityBoundingSet", ""), name)

    def test_starts_units(self):
        """sectop-starts-load.service, sectop-starts.service: a user and group of their own
        (which programs ran is for root only), two capabilities once per boot, none in the
        reader; the kernel part refuses nothing."""
        load, h = svc("sectop-starts-load.service"), svc("sectop-starts.service")
        caps = "CAP_BPF CAP_PERFMON"
        prog = "/usr/local/sbin/sectop-starts"
        self.assertEqual((load["Type"], load["RemainAfterExit"], load["AmbientCapabilities"],
                          load["CapabilityBoundingSet"], load["ExecStart"], load["ExecPaths"]),
                         ("oneshot", "yes", caps, caps, prog + "-load", prog + "-load"))
        self.assertEqual((h["CapabilityBoundingSet"], h["AmbientCapabilities"], h["ExecStart"],
                          h["ExecPaths"], h["PrivateNetwork"], h["RestrictAddressFamilies"],
                          h["StateDirectory"], h["StateDirectoryMode"], h["UMask"], h["Restart"]),
                         ("", "", prog, prog, "yes", "none", "sectop-starts", "0700", "0077",
                          "always"))
        with open(os.path.join(ROOT, "flows", "src", "starts", "mod.rs"), encoding="ascii") as f:
            pins = f.read().split('PINS: &str = "')[1].split('"')[0]
        with open(os.path.join(DEPLOY, "sectop-starts.tmpfiles"), encoding="ascii") as f:
            self.assertIn(f"d {pins} 0700 sectop-starts sectop-starts -\n", f)
        for u in (load, h):
            self.assertEqual((u["User"], u["Group"]), ("sectop-starts", "sectop-starts"))
            self.assertEqual((u["TemporaryFileSystem"], u["BindPaths"].lstrip("-")),
                             (os.path.dirname(pins) + ":ro,mode=0755", pins))
            self.assertNotIn("SupplementaryGroups", u)
        with open(os.path.join(ROOT, "flows", "kernel", "src", "starts.rs"), encoding="ascii") as f:
            text = f.read()
        # every hook is made by one macro, with one way out: 0, nothing refused
        self.assertEqual((text.count('program!("lsm/'), text.count("lsm/")), (3, 3))
        self.assertEqual(text.count('extern "C" fn'), 1)
        body = text.split('extern "C" fn')[1].split("\n        }\n")[0]
        self.assertTrue(body.endswith("\n            0"), body)
        self.assertNotIn("return", body)

    def test_ids_summary_unit(self):
        """sectop-ids.service: system user sectop-ids, group sectop-feed, reads
        eve.json through group suricata (read only), no network; the collector is not in
        group suricata."""
        h = svc("sectop-ids.service")
        self.assertEqual((h["User"], h["Group"], h["SupplementaryGroups"], h["RuntimeDirectory"],
                          h["RuntimeDirectoryMode"], h["UMask"]),
                         (idsd.OWNER, idsd.GROUP, "suricata", "sectop-ids", "0750", "0027"))
        self.assertEqual(idsd.RUN_DIR, "/run/sectop-ids")
        self.assertTrue(h["ExecStart"].endswith("/bin/sectop-ids"))
        self.assertEqual((h["PrivateNetwork"], h["IPAddressDeny"], h["RestrictAddressFamilies"]),
                         ("yes", "any", "AF_UNIX"))
        self.assertEqual(h["InaccessiblePaths"], "-" + os.path.dirname(collector.STATE_PATH))
        for k in ("ReadWritePaths", "ReadOnlyPaths", "BindPaths", "BindReadOnlyPaths"):
            self.assertNotIn(k, h)
        self.assertNotIn("suricata", svc("sectop.service")["SupplementaryGroups"])
        before = unit("sectop-ids.service")["Unit"]["Before"][-1].split()
        self.assertEqual(before, ["sectop.service"])

    def test_lan_listener_unit(self):
        """sectop-lanwatch.service: system user sectop-lanwatch, group sectop-feed,
        CAP_NET_RAW only; a packet socket and netlink (the Wi-Fi name), never an IP socket
        (receive only); host network namespace (the uplink); tmpfs output only."""
        h = svc("sectop-lanwatch.service")
        self.assertEqual((h["User"], h["Group"], h["RuntimeDirectory"],
                          h["RuntimeDirectoryMode"], h["UMask"]),
                         (lanwatch.OWNER, lanwatch.GROUP, "sectop-lanwatch", "0750", "0027"))
        self.assertEqual(lanwatch.RUN_DIR, "/run/sectop-lanwatch")
        self.assertTrue(h["ExecStart"].endswith("/bin/sectop-lanwatch"))
        self.assertNotIn("SupplementaryGroups", h)                # never group sectop
        self.assertNotIn("DynamicUser", h)
        self.assertNotIn("PrivateNetwork", h)                     # the uplink is in the host netns
        self.assertEqual((h["IPAddressDeny"], h["RestrictAddressFamilies"]),
                         ("any", "AF_PACKET AF_NETLINK"))
        self.assertEqual(h["InaccessiblePaths"], "-" + os.path.dirname(collector.STATE_PATH))
        for k in ("ReadWritePaths", "StateDirectory", "CacheDirectory", "LogsDirectory",
                  "BindPaths", "BindReadOnlyPaths"):
            self.assertNotIn(k, h)                                # writes nothing to disk
        self.assertEqual((h["CPUQuota"], h["MemoryMax"]), ("20%", "64M"))
        before = unit("sectop-lanwatch.service")["Unit"]["Before"][-1].split()
        self.assertEqual(before, ["sectop.service"])
        c = svc("sectop.service")
        self.assertIn(lanwatch.GROUP, c["SupplementaryGroups"].split())   # the reader

    def test_user_helper_hides_reader_paths(self):
        """2026-11-05 account split: the helper runs as the desktop user, who must not
        read the collector's state. Never a socket file in InaccessiblePaths=: SELinux
        refuses the bind mount over it (init_t mounton sock_file, 2026-11-06) and the
        unit fails with 226/NAMESPACE; the whois socket is guarded by its mode."""
        h = svc("sectop-user@.service")
        hidden = h["InaccessiblePaths"].split()
        self.assertEqual(hidden, ["-" + os.path.dirname(collector.STATE_PATH)])
        self.assertNotIn(lookup.SOCKET, " ".join(hidden))
        after = unit("sectop-user@.service")["Unit"]["After"][-1].split()
        self.assertEqual(after, ["sectop.service"])
        sock = {k: v[-1] for k, v in unit("sectop-whois.socket")["Socket"].items()}
        self.assertEqual((sock["SocketUser"], sock["SocketGroup"], sock["SocketMode"]),
                         ("root", "sectop", "0660"))


class TestLaunchers(unittest.TestCase):
    def run_bin(self, name, *args):
        return subprocess.run([sys.executable, "-I", "-B", os.path.join(ROOT, "bin", name),
                               *args], capture_output=True, text=True, timeout=30,
                              cwd="/")

    def test_entry_points(self):
        r = self.run_bin("sectop", "--help")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("usage: sectop [SCREEN]", r.stdout)
        for name in ("sectop-collector", "sectop-net", "sectop-user", "sectop-ids",
                     "sectop-lanwatch", "sectop-system", "sectop-sysctl", "sectop-flowcheck"):
            r = self.run_bin(name, "x")                         # args refused before anything
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn(f"usage: {name}", r.stderr)
        r = self.run_bin("sectop-lan", "x")                     # --accept only
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("usage: sectop-lan --accept | --devices-accept", r.stderr)
        r = self.run_bin("sectop-home", "x", "y")               # one user name only
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("usage: sectop-home USER", r.stderr)

    def test_executable_and_shebang(self):
        for name in ("sectop", "sectop-collector", "sectop-net", "sectop-user", "sectop-home",
                     "sectop-ids", "sectop-lan", "sectop-lanwatch", "sectop-system",
                     "sectop-sysctl", "sectop-flowcheck"):
            p = os.path.join(ROOT, "bin", name)
            self.assertTrue(os.access(p, os.X_OK), name)
            with open(p, encoding="ascii") as f:
                self.assertEqual(f.readline(), "#!/usr/bin/python3 -IB\n")


class TestInstallScript(unittest.TestCase):
    def test_lan_listener_started_and_removed(self):
        """install.sh: sectop-lanwatch.service enabled + (re)started with the others, before
        the collector; --remove stops + disables it."""
        with open(os.path.join(ROOT, "install.sh"), encoding="ascii") as f:
            text = f.read()
        units = text[text.index("install_units() {"):text.index("\n}\n", text.index("install_units() {"))]
        for verb in ("enable", "restart"):
            line = units[units.index(f"  systemctl {verb} "):]
            line = line[:line.index('"$watch"')]
            self.assertLess(line.index("sectop-lanwatch.service"), line.index("sectop.service"), verb)
        started = units[units.index("  STARTED+=(sectop-lanwatch.service"):]
        self.assertLess(started.index("sectop-net.service"), started.index('"$watch")'))
        rm = text[text.index("remove() {"):text.index("\n}\n", text.index("remove() {"))]
        self.assertIn("sectop-ids.service sectop-lanwatch.service sectop-system.service >/dev/null", rm)

    def test_bash_syntax(self):
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("no bash")
        p = os.path.join(ROOT, "install.sh")
        r = subprocess.run([bash, "-n", p], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.access(p, os.X_OK))

    def test_desktop_user_kept(self):
        """No --desktop-user while one other user's helper is enabled: that user is kept
        (host 2026-11-30: an update from the admin moved the helper to the admin)."""
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("no bash")
        with open(os.path.join(ROOT, "install.sh"), encoding="ascii") as f:
            text = f.read()
        start = text.index("kept_desktop() {")
        fn = text[start:text.index("\n}\n", start) + 3]
        re_line = next(ln for ln in text.splitlines() if ln.startswith("USER_RE="))
        main = text[text.index("main() {"):]
        self.assertLess(main.index('desktop=$(kept_desktop "$user")'),
                        main.index("desktop=${desktop:-$user}"))
        with tempfile.TemporaryDirectory() as d:
            wants = os.path.join(d, "multi-user.target.wants")
            os.mkdir(wants)

            def kept(sudo_user, *names):
                for n in os.listdir(wants):
                    os.unlink(os.path.join(wants, n))
                for n in names:
                    os.symlink("/nonexistent", os.path.join(wants, f"sectop-user@{n}.service"))
                script = f"UNIT_DIR={d}\n{re_line}\n{fn}\nkept_desktop {sudo_user}\n"
                r = subprocess.run([bash, "-c", script], capture_output=True, text=True,
                                   timeout=30)
                self.assertEqual(r.returncode, 0, r.stderr)
                return r.stdout.strip()
            self.assertEqual(kept("admin", "daily"), "daily")       # two accounts: kept
            self.assertEqual(kept("daily", "daily"), "")            # one account
            self.assertEqual(kept("admin"), "")                     # first install
            self.assertEqual(kept("admin", "daily", "other"), "")   # not clear: the sudo user
            self.assertEqual(kept("admin", "Bad*Name"), "")

    def test_lan_accept(self):
        """--lan-accept: root-owned code asks, both files relabeled, the usage
        line names it."""
        with open(os.path.join(ROOT, "install.sh"), encoding="ascii") as f:
            text = f.read()
        body = text[text.index("lan_accept() {"):text.index("\n}\n", text.index("lan_accept() {"))]
        self.assertIn('/usr/bin/python3 -I -B "$DEST/bin/sectop-lan" --accept', body)
        self.assertIn('"$CONF/lan.key" "$CONF/lan-known.txt"', body)
        self.assertIn('[[ ${1:-} == --lan-accept ]] && { [[ $# -eq 1 ]]', text)
        self.assertIn("| --lan-accept | --lan-devices-accept | --ports-accept | ", text)

    def test_lan_devices_accept(self):
        """--lan-devices-accept: root-owned code asks, the list relabeled."""
        with open(os.path.join(ROOT, "install.sh"), encoding="ascii") as f:
            text = f.read()
        start = text.index("lan_devices_accept() {")
        body = text[start:text.index("\n}\n", start)]
        self.assertIn('/usr/bin/python3 -I -B "$DEST/bin/sectop-lan" --devices-accept', body)
        self.assertIn('relabel "$CONF/lan-devices.txt"', body)
        self.assertIn('[[ ${1:-} == --lan-devices-accept ]] && { [[ $# -eq 1 ]]', text)

    def test_ports_accept(self):
        """--ports-accept: root-owned code asks, the list relabeled."""
        with open(os.path.join(ROOT, "install.sh"), encoding="ascii") as f:
            text = f.read()
        start = text.index("ports_accept() {")
        body = text[start:text.index("\n}\n", start)]
        self.assertIn('/usr/bin/python3 -I -B "$DEST/bin/sectop-ports" --accept', body)
        self.assertIn('relabel "$CONF/ports-known.txt"', body)
        self.assertIn('[[ ${1:-} == --ports-accept ]] && { [[ $# -eq 1 ]]', text)

    def test_no_links_in_installed_tree(self):
        """Root installs HEAD's tree: a link in it (chmod / install follow links) stops the
        install. The test fixtures hold links: removed before the check."""
        with open(os.path.join(ROOT, "install.sh"), encoding="ascii") as f:
            text = f.read()
        rm, check = 'rm -rf "$out/tests"', 'no_links "$out"'
        self.assertLess(text.index(rm), text.index(check))
        self.assertLess(text.index(check), text.index('render_defaults "$out" "$user"'))
        self.assertLess(text.index('commit_tree "$repo" "$user" "$rev" "$TMP/new"'),
                        text.index('chmod 0755 "$TMP/new/bin/"*'))
        cut = "/^die()/p; /^no_links()/,/^}/p"
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "bin"))
            open(os.path.join(d, "bin", "sectop"), "w").close()

            def run():
                return subprocess.run(
                    ["bash", "-c", f'source <(sed -n "{cut}" "$1"); no_links "$2"; echo passed',
                     "t", os.path.join(ROOT, "install.sh"), d],
                    capture_output=True, text=True, timeout=30)
            r = run()
            self.assertEqual((r.returncode, r.stdout), (0, "passed\n"), r.stderr)
            os.symlink("/etc/shadow", os.path.join(d, "bin", "sectop-x"))
            r = run()
            self.assertEqual(r.returncode, 1)
            self.assertIn("symbolic link in HEAD: bin/sectop-x", r.stderr)
            self.assertNotIn("passed", r.stdout)

    def test_creates_dirs_it_writes_to(self):
        """Silverblue has no /etc/sysusers.d (2026-10-20 install: 'No such file')."""
        with open(os.path.join(ROOT, "install.sh"), encoding="ascii") as f:
            text = f.read()
        for var, write in (("SYSUSERS", '> "$SYSUSERS.tmp"'), ("BIN", 'ln -sfn')):
            mkdir = f'install -d -m 0755 "$(dirname "${var}")"'
            self.assertIn(mkdir, text, var)
            self.assertLess(text.index(mkdir), text.index(write), var)

    def test_defaults_only_when_missing(self):
        """deploy/{watch,posture}.toml -> /etc/sectop once; my edits are never replaced."""
        with open(os.path.join(ROOT, "install.sh"), encoding="ascii") as f:
            text = f.read()
        self.assertIn("local file=$CONF/$name.toml defaults=$DEST/deploy/$name.toml", text)
        guard = 'if [[ ! -e $file && ! -L $file ]]; then'
        put = 'install -m 0644 -o root -g root "$defaults" "$file"'
        self.assertIn(guard, text)
        self.assertLess(text.index(guard), text.index(put))
        writes = [ln.strip() for ln in text.splitlines()
                  if '"$file"' in ln and not ln.strip().startswith(("relabel", "elif"))]
        self.assertEqual(writes, [put])                             # the only write
        for name in ("watch", "posture"):
            self.assertIn(f"  put_default {name}\n", text)
            self.assertTrue(os.path.isfile(os.path.join(DEPLOY, f"{name}.toml")))
        self.assertLess(text.index("  install_code "), text.index("  check_conf"))   # DEST first

    def test_posture_admin_from_install_user(self):
        """deploy/posture.toml names no user: "@admin" in want lists, install.sh puts the
        sudo (admin) user there (2026-11-05). Comments keep the placeholder."""
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("no bash")
        from modules.posture import policy
        with open(os.path.join(DEPLOY, "posture.toml"), "rb") as f:
            raw = f.read()
        want = {c.id: c.want for c in policy.parse(raw, "posture.toml") if c.kind == "group"}
        for cid in ("wheel", "sectop-group", "mullvad-group"):
            self.assertEqual(want[cid], ("@admin",), cid)
        self.assertEqual(want["sectop-feed"], ())
        with open(os.path.join(ROOT, "install.sh"), encoding="ascii") as f:
            text = f.read()
        self.assertLess(text.index('  rm -rf "$out/tests"'),
                        text.index('  render_defaults "$out" "$user"'))
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, "deploy"))
            path = os.path.join(d, "deploy", "posture.toml")
            with open(path, "wb") as f:
                f.write(raw)
            script = ('die() { echo "$*"; exit 1; }\n'
                      + text[text.index("render_defaults() {"):].split("\n}\n", 1)[0]
                      + '\n}\nrender_defaults "$1" "$2"\n')
            r = subprocess.run([bash, "-c", script, "x", d, "admin"], capture_output=True,
                               text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            with open(path, "rb") as f:
                done = f.read()
        want = {c.id: c.want for c in policy.parse(done, "posture.toml") if c.kind == "group"}
        for cid in ("wheel", "sectop-group", "mullvad-group"):
            self.assertEqual(want[cid], ("admin",), cid)
        self.assertIn(b'# "@admin": install.sh', done)                # comment untouched
        self.assertEqual(done.replace(b'"admin"', b'"@admin"'), raw)  # nothing else

    def test_desktop_user_option(self):
        """--desktop-user NAME: helper instance for NAME, admin (sudo user) in sectop."""
        with open(os.path.join(ROOT, "install.sh"), encoding="ascii") as f:
            text = f.read()
        self.assertIn('  install_users "$user"\n', text)          # admin: m <admin> sectop
        self.assertIn('  install_units "$desktop"\n', text)       # desktop: helper only
        self.assertIn('  check_desktop "$desktop" "$user"\n', text)
        self.assertLess(text.index('  check_desktop "$desktop"'), text.index("  preflight\n"))
        self.assertIn("printf 'm %s sectop\\n' \"$1\"", text)

    def test_installs_every_unit(self):
        with open(os.path.join(ROOT, "install.sh"), encoding="ascii") as f:
            text = f.read()
        units = sorted(n for n in os.listdir(DEPLOY) if n.endswith((".service", ".socket")))
        line = next(ln for ln in text.splitlines() if ln.startswith("UNITS=("))
        flows = next(ln for ln in text.splitlines() if ln.startswith("FLOWS_UNITS=("))
        starts = next(ln for ln in text.splitlines() if ln.startswith("STARTS_UNITS=("))
        named = [ln.split("(")[1].split(")")[0].split() for ln in (line, flows, starts)]
        self.assertEqual(sorted(sum(named, [])), units)

    def test_ids_helper_only_with_group_suricata(self):
        """install.sh: sectop-ids.service enabled + started only when group
        suricata exists, else stopped + disabled; the drop-in an older install wrote (the
        collector in group suricata, 2026-11-25) is removed; --remove removes it too."""
        with open(os.path.join(ROOT, "install.sh"), encoding="ascii") as f:
            text = f.read()
        start = text.index("IDS_UNIT=")
        end = text.index("\n}\n", text.index("ids_helper() {")) + 3
        func = text[start:end]
        self.assertIn('rm -f "$UNIT_DIR/sectop.service.d/ids.conf"', text)
        self.assertNotIn("SupplementaryGroups=suricata", text)
        self.assertLess(text.index("  ids_old_dropin\n"), text.index("  systemctl daemon-reload\n  #"))
        self.assertLess(text.index("  ids_helper\n"),
                        text.index("  systemctl enable sectop-lanwatch.service sectop-system"))
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "bin")
            os.mkdir(fake)
            calls = os.path.join(d, "calls")
            for name, body in (("getent", '[ -e "$HAVE" ]'),
                               ("systemctl", 'echo "$*" >> "$CALLS"')):
                with open(os.path.join(fake, name), "w", encoding="ascii") as f:
                    f.write(f"#!/bin/sh\n{body}\n")
                os.chmod(os.path.join(fake, name), 0o755)
            env = dict(os.environ, PATH=fake + ":/usr/bin:/bin", HAVE=os.path.join(d, "have"),
                       CALLS=calls)
            script = ("set -euo pipefail\nlog() { :; }\nwarn() { :; }\nUNIT_DIR=$1\n" + func +
                      "\nids_old_dropin\nids_helper\n")
            units = os.path.join(d, "units")
            dropin = os.path.join(units, "sectop.service.d", "ids.conf")
            os.makedirs(os.path.dirname(dropin))
            open(dropin, "w").close()
            run = lambda: subprocess.run(["bash", "-c", script, "x", units], env=env,  # noqa: E731
                                         check=True, capture_output=True)
            run()
            self.assertFalse(os.path.exists(os.path.dirname(dropin)))      # old drop-in gone
            with open(calls, encoding="ascii") as f:
                self.assertEqual(f.read().splitlines(), ["disable --now sectop-ids.service"])
            os.unlink(calls)
            open(env["HAVE"], "w").close()
            run()
            with open(calls, encoding="ascii") as f:
                self.assertEqual(f.read().splitlines(),
                                 ["enable sectop-ids.service", "restart sectop-ids.service"])


FAKE_SYSTEMCTL = r"""#!/bin/sh
# fake systemctl: calls logged; unit state from $ST/<unit>.state (default active),
# NRestarts from $ST/<unit>.n, +1 at every read while $ST/<unit>.crash exists;
# restart of any unit while $ST/old-ok exists: the crash files go (old code runs)
echo "systemctl $*" >> "$ST/calls"
case "$1" in
  show)
    p=$3; u=$5
    if [ "$p" = ActiveState ]; then cat "$ST/$u.state" 2>/dev/null || echo active; exit 0; fi
    case "$u" in *.socket) exit 0;; esac
    n=$(cat "$ST/$u.n" 2>/dev/null || echo 0)
    if [ -e "$ST/$u.crash" ]; then n=$((n + 1)); echo "$n" > "$ST/$u.n"; fi
    echo "$n";;
  restart)
    if [ -e "$ST/old-ok" ]; then rm -f "$ST"/*.crash; fi;;
esac
exit 0
"""


class TestInstallRollback(unittest.TestCase):
    """install.sh keeps the version before in $DEST.old until every unit it started is
    active SETTLE s later with no restart meanwhile; else the version before comes back
    (code + unit files from its deploy/), the same units start again (2026-12-04 review)."""

    FUNCS = ("log", "warn", "die", "relabel", "on_exit", "units_ok", "check_units",
             "rollback")

    def setUp(self):
        self.bash = shutil.which("bash")
        if self.bash is None:
            self.skipTest("no bash")
        with open(os.path.join(ROOT, "install.sh"), encoding="ascii") as f:
            self.text = f.read()
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        d = self.d
        for sub in ("bin", "st", "units", "lib"):
            os.mkdir(os.path.join(d, sub))
        path = os.path.join(d, "bin", "systemctl")
        with open(path, "w") as f:
            f.write(FAKE_SYSTEMCTL)
        os.chmod(path, 0o755)
        self.dest = os.path.join(d, "lib", "sectop")

    def tree(self, path, version, units):
        os.makedirs(os.path.join(path, "deploy"))
        with open(os.path.join(path, "VERSION"), "w") as f:
            f.write(version)
        for u in units:
            with open(os.path.join(path, "deploy", u), "w") as f:
                f.write(f"{version} {u}\n")

    def run_sh(self, body, started, swapped=1):
        funcs = []
        for name in self.FUNCS:
            start = self.text.index(f"\n{name}() ") + 1
            funcs.append(self.text[start:self.text.index("\n}\n", start) + 3])
        units = next(ln for ln in self.text.splitlines() if ln.startswith("UNITS=("))
        script = ("set -euo pipefail\n" + "\n".join(funcs) + f"\n{units}\n"
                  f"DEST={self.dest}\nUNIT_DIR={self.d}/units\nSETTLE=0\nTMP=\n"
                  f"SWAPPED={swapped}\nSTARTED=({' '.join(started)})\n"
                  "install() { cp \"${@: -2:1}\" \"${@: -1}\"; }\n"   # no chown in the test
                  "trap on_exit EXIT\n" + body + "\n")
        env = dict(os.environ, PATH=f"{self.d}/bin:/usr/bin:/bin", ST=f"{self.d}/st")
        return subprocess.run([self.bash, "-c", script], capture_output=True, text=True,
                              timeout=60, env=env)

    def calls(self):
        try:
            with open(os.path.join(self.d, "st", "calls")) as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def version(self):
        with open(os.path.join(self.dest, "VERSION")) as f:
            return f.read()

    def unit_text(self, u):
        with open(os.path.join(self.d, "units", u)) as f:
            return f.read()

    def touch(self, name, text=""):
        with open(os.path.join(self.d, "st", name), "w") as f:
            f.write(text)

    STARTED = ["sectop-lanwatch.service", "sectop-net.service", "sectop.service",
               "sectop-whois.socket", "sectop-user@daily.service", "sectop-home@daily.service"]
    OLD_UNITS = ["sectop.service", "sectop-net.service", "sectop-whois.socket",
                 "sectop-whois@.service", "sectop-user@.service", "sectop-home@.service",
                 "sectop-lanwatch.service"]

    def install_both(self):
        self.tree(self.dest + ".old", "old", self.OLD_UNITS)
        self.tree(self.dest, "new", self.OLD_UNITS + ["sectop-ids.service"])
        for u in self.OLD_UNITS + ["sectop-ids.service"]:
            shutil.copy(os.path.join(self.dest, "deploy", u), os.path.join(self.d, "units", u))

    def test_all_active_keeps_new_removes_old(self):
        self.install_both()
        r = self.run_sh("check_units; echo swapped=$SWAPPED", self.STARTED)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("swapped=0", r.stdout)
        self.assertEqual(self.version(), "new")
        self.assertFalse(os.path.exists(self.dest + ".old"))
        self.assertIn("all units run the new version", r.stdout)
        self.assertNotIn("restart", self.calls())

    def test_unit_restarting_rolls_back(self):
        self.install_both()
        self.touch("sectop.service.crash")
        self.touch("old-ok")
        r = self.run_sh("check_units; echo not-reached", self.STARTED)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertNotIn("not-reached", r.stdout)
        self.assertIn("sectop.service active, restarts 1 -> 2", r.stderr)
        self.assertEqual(self.version(), "old")
        self.assertFalse(os.path.exists(self.dest + ".old"))
        self.assertFalse(os.path.exists(self.dest + ".failed"))
        self.assertEqual(self.unit_text("sectop.service"), "old sectop.service\n")
        self.assertFalse(os.path.exists(os.path.join(self.d, "units", "sectop-ids.service")))
        calls = self.calls()
        self.assertIn("systemctl stop " + " ".join(self.STARTED), calls)
        self.assertIn("systemctl disable --now sectop-ids.service", calls)
        self.assertIn("systemctl restart " + " ".join(self.STARTED), calls)
        self.assertLess(calls.index("daemon-reload"), calls.index("restart"))
        self.assertIn("rollback done: the version before runs again (6 units active)", r.stderr)
        self.assertIn("install failed", r.stderr)

    def test_inactive_unit_rolls_back_and_old_fails_too(self):
        self.install_both()
        self.touch("sectop-net.service.state", "failed\n")
        r = self.run_sh("check_units", self.STARTED)
        self.assertEqual(r.returncode, 1)
        self.assertIn("sectop-net.service failed", r.stderr)
        self.assertEqual(self.version(), "old")
        self.assertIn("the version before does not run either", r.stderr)

    def test_first_install_units_stopped_code_kept(self):
        self.tree(self.dest, "new", self.OLD_UNITS)
        self.touch("sectop.service.crash")
        r = self.run_sh("check_units", self.STARTED)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.version(), "new")
        self.assertIn("first install, no version before", r.stderr)
        self.assertIn("systemctl stop " + " ".join(self.STARTED), self.calls())
        self.assertNotIn("restart", self.calls())

    def test_error_after_swap_rolls_back(self):
        """A die (or a failed command under set -e) after the new code went in: on_exit
        brings the version before back; before the swap nothing is rolled back."""
        self.install_both()
        r = self.run_sh('die "sysusers failed"', [])
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.version(), "old")
        self.assertIn("no unit was started by this run", r.stderr)
        shutil.rmtree(self.dest)
        self.install_both()
        r = self.run_sh('die "before the swap"', [], swapped=0)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.version(), "new")
        self.assertTrue(os.path.isdir(self.dest + ".old"))

    def test_order_in_install(self):
        t = self.text
        code = t[t.index("install_code() {"):t.index("\n}\n", t.index("install_code() {"))]
        self.assertNotIn('rm -rf "$DEST.old" "$TMP"', code)          # old: removed at once
        self.assertLess(code.index('mv "$DEST" "$DEST.old"'), code.index("SWAPPED=1"))
        self.assertLess(code.index("SWAPPED=1"), code.index('mv "$TMP/new" "$DEST"'))
        main = t[t.index("main() {"):]
        self.assertLess(main.index('  install_units "$desktop"\n'),
                        main.index("  check_units\n"))
        self.assertIn("trap on_exit EXIT\n", t)
        self.assertEqual(t.count("trap "), 1)
        self.assertRegex(t, r"\nSETTLE=([6-9]|[1-9][0-9]) ")                 # > RestartSec=5s



class TestInstallVerify(unittest.TestCase):
    """install.sh --verify: the installed tree = its commit, byte for byte; each .pyc = its
    source compiled; nothing extra, nothing missing; modes as install sets them, no link."""

    def setUp(self):
        with open(os.path.join(ROOT, "install.sh"), encoding="ascii") as f:
            text = f.read()
        start = text.index("<<'PY' || rc=1\n") + len("<<'PY' || rc=1\n")
        self.code = text[start:text.index("\nPY\n", start) + 1]
        self.text = text
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.want = os.path.join(self.d, "tree")
        self.dest = os.path.join(self.d, "dest")
        for rel, body in (("core/a.py", "X = 1\n"), ("core/b.py", "def f():\n    return 2\n"),
                          ("modules/m/__init__.py", "Y = [1, 2]\n"), ("bin/sectop", "#!x\n"),
                          ("deploy/sectop.service", "[Unit]\n"), ("README.md", "r\n")):
            p = os.path.join(self.want, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(body)
        # as install.sh puts it: copy, commit file, compileall, modes
        shutil.copytree(self.want, self.dest)
        with open(os.path.join(self.dest, "INSTALLED-COMMIT"), "w") as f:
            f.write("0" * 40 + "\n")
        subprocess.run([sys.executable, "-I", "-m", "compileall", "-q",
                        os.path.join(self.dest, "core"), os.path.join(self.dest, "modules")],
                       check=True, capture_output=True)
        for root, dirs, files in os.walk(self.dest):
            for n in dirs:
                os.chmod(os.path.join(root, n), 0o755)
            for n in files:
                os.chmod(os.path.join(root, n), 0o644)
        os.chmod(os.path.join(self.dest, "bin", "sectop"), 0o755)
        os.chmod(self.dest, 0o755)

    def check(self):
        r = subprocess.run([sys.executable, "-I", "-B", "-", self.want, self.dest, "no-owner"],
                           input=self.code, capture_output=True, text=True, timeout=60)
        return r.returncode, r.stdout + r.stderr

    def pyc(self, mod):
        d = os.path.join(self.dest, "core", "__pycache__")
        return os.path.join(d, next(n for n in os.listdir(d) if n.startswith(mod + ".")))

    def test_clean(self):
        rc, out = self.check()
        self.assertEqual(rc, 0, out)
        self.assertIn("files: 6 same as the commit", out)

    def test_changed_source(self):
        with open(os.path.join(self.dest, "core", "a.py"), "a") as f:
            f.write("import os\n")
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn("DIFF core/a.py: CHANGED", out)

    def test_changed_pyc_source_kept(self):
        """The trick that hides from a source check: a .pyc compiled from other code,
        the .py left as it was (Python loads the .pyc when its header matches)."""
        target = self.pyc("a")
        with open(target, "rb") as f:
            header = f.read(16)
        evil = compile("import os\nX = 1\n", "a.py", "exec", dont_inherit=True)
        with open(target, "wb") as f:
            f.write(header + marshal.dumps(evil))
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn("CHANGED (not what its source compiles to)", out)

    def test_extra_missing_link_mode(self):
        with open(os.path.join(self.dest, "core", "evil.py"), "w") as f:
            f.write("x\n")
        os.chmod(os.path.join(self.dest, "core", "evil.py"), 0o644)
        os.unlink(os.path.join(self.dest, "README.md"))
        os.symlink("/etc/passwd", os.path.join(self.dest, "bin", "x"))
        os.chmod(os.path.join(self.dest, "core", "b.py"), 0o666)
        os.makedirs(os.path.join(self.dest, "core", "plug"), mode=0o755)
        rc, out = self.check()
        self.assertEqual(rc, 1)
        for line in ("core/evil.py: not in the commit", "README.md: missing", "bin/x: a link",
                     "core/b.py: mode 666, want 644", "core/plug/: not in the commit"):
            self.assertIn(line, out)

    def test_pyc_without_source_and_other_python(self):
        d = os.path.join(self.dest, "core", "__pycache__")
        shutil.copy(self.pyc("a"), os.path.join(d, "ghost." + sys.implementation.cache_tag + ".pyc"))
        shutil.copy(self.pyc("b"), os.path.join(d, "b.cpython-29.pyc"))
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn("no source core/ghost.py in the commit", out)
        self.assertIn("note: core/__pycache__/b.cpython-29.pyc: for another Python", out)

    def test_wiring(self):
        t = self.text
        self.assertIn('[[ ${1:-} == --verify ]] && { [[ $# -eq 1 ]]', t)
        self.assertIn('printf \'%s\\n\' "$rev" > "$TMP/new/$COMMIT_FILE"', t)
        v = t[t.index("verify() {"):t.index("\n}\n", t.index("verify() {"))]
        self.assertIn('commit_tree "$repo" "$user" "$inst" "$TMP/tree"', v)
        self.assertIn('/usr/bin/python3 -I -B - "$TMP/tree" "$DEST" owner', v)
        self.assertNotRegex(v, r'(?m)^\s*"?\$DEST/|python3[^\n]*"\$DEST/')   # runs nothing from it


if __name__ == "__main__":
    unittest.main()
