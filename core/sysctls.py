"""Every kernel setting under /proc/sys against an accepted list (2026-12-27; posture kind
sysctl-watch, every 15 s). Reads only what any user may read, so the collector and the
admin's accept see the same files; root-only settings are in the hardening's own checks.

Left out: counters and values that change by themselves (SKIP), settings of one network
interface (they come and go with it: SELinux auditallow records who writes them, kernel
box). Values the kernel derives from the memory size at boot may move a little (NEAR).
A setting that appears later (a module was loaded) is counted, not judged; one that is
gone is ignored. A change that is put back within 15 s does not show here: it shows in
the kernel box.

Accepted list /etc/sectop/sysctl-known.txt (core/accepted.py), written by the admin: sudo
./install.sh --sysctl-accept. A new value is added to the ones accepted before (some change
with what runs: ip_forward with VMs).

run: /usr/bin/python3 -I -B /usr/local/lib/sectop/bin/sectop-sysctl --accept
"""

import grp
import hashlib
import os
import re
import stat
import sys
import time

from core import accepted
from core.config import ConfigError
from core.homed import esc
from core.sanitize import display

ROOT = "/proc/sys"
KNOWN = "/etc/sectop/sysctl-known.txt"
# a program run as root by the kernel (core_pattern, modprobe, ...) or a protection: red,
# here and in the kernel box (modules/security/kernel.py)
SENSITIVE = re.compile(
    r"kernel\.(core_pattern|core_uses_pid|modprobe|hotplug|poweroff_cmd|usermodehelper\..+|"
    r"kptr_restrict|dmesg_restrict|randomize_va_space|unprivileged_bpf_disabled|"
    r"yama\.ptrace_scope|kexec_load_disabled|kexec_load_limit_.+|modules_disabled|sysrq|"
    r"perf_event_paranoid|io_uring_disabled|oops_limit|warn_limit|ftrace_enabled)"
    r"|net\.core\.bpf_jit_(enable|harden)|user\.max_user_namespaces"
    r"|vm\.(mmap_min_addr|mmap_rnd_bits|mmap_rnd_compat_bits|unprivileged_userfaultfd|"
    r"memfd_noexec)|fs\.(suid_dumpable|protected_\w+|binfmt_misc\..+)"
    r"|dev\.tty\.(ldisc_autoload|legacy_tiocsti)")
MAX_READ = 65536
MAX_VALUE = 200
MAX_KEYS = 8000
SKIP = re.compile(
    r"fs\.(dentry-state|file-nr|inode-nr|inode-state|aio-nr|quota\..+)"
    r"|fs\.binfmt_misc(\..+)?"
    r"|kernel\.(ns_last_pid|random\.(uuid|boot_id|entropy_avail)|osrelease|version|tainted"
    r"|hostname|domainname|pty\.nr|perf_event_max_sample_rate|sched_domain\..+)"
    r"|net\.netfilter\.nf_conntrack_count"
    r"|net\.core\.netdev_rss_key"                    # random, new at every boot
    r"|net\.ipv[46]\.(conf|neigh)\.(?!(all|default)\.).+"
    r"|net\.mpls\.conf\..+")
NEAR = re.compile(
    r"fs\.(file-max|epoll\.max_user_watches|inotify\.max_user_watches|fanotify\..+)"
    r"|kernel\.(threads-max|sched_.+|keys\..+)|user\.max_.+"
    r"|vm\.(min_free_kbytes|user_reserve_kbytes|admin_reserve_kbytes|lowmem_reserve_ratio)"
    r"|net\.ipv[46]\.(tcp|udp)_\w*mem|net\.ipv4\.tcp_max_\w+|net\.ipv4\.inet_peer_.+"
    r"|net\.netfilter\.nf_conntrack_(max|buckets|expect_max)|net\.nf_conntrack_max")


def _value(data: bytes) -> str:
    v = esc(" ".join(data.decode("ascii", "backslashreplace").split()))
    return v if len(v) <= MAX_VALUE else "sha256 " + hashlib.sha256(data).hexdigest()


def read(root: str = ROOT) -> dict:
    """{kernel.x.y: value} of the settings every user may read."""
    out = {}
    for d, dirs, files in os.walk(root):
        dirs.sort()
        for f in files:
            p = os.path.join(d, f)
            key = esc(os.path.relpath(p, root).replace("/", "."))
            if SKIP.fullmatch(key):
                continue
            try:
                if not os.lstat(p).st_mode & stat.S_IROTH:
                    continue
                with open(p, "rb") as h:
                    out[key] = _value(h.read(MAX_READ))
            except OSError:
                continue                      # no value now (an unset stable_secret: EIO)
            if len(out) >= MAX_KEYS:
                return out
    return out


def near(old: str, new: str) -> bool:
    """The same count of whole numbers, each within 10 percent."""
    a, b = old.split(), new.split()
    if len(a) != len(b) or not all(x.isdigit() for x in a + b):
        return False
    return all(abs(int(x) - int(y)) * 10 <= int(x) for x, y in zip(a, b))


def diff(known: dict, now: dict) -> list:
    """-> [(key, accepted values, value now)]"""
    out = []
    for key in sorted(set(known) & set(now)):
        old, new = known[key], now[key]
        if new in old or (NEAR.fullmatch(key) and any(near(o, new) for o in old)):
            continue
        out.append((key, " | ".join(old), new))
    return out


def accept(root: str = ROOT, known_path: str = KNOWN, tty: str = "/dev/tty", wall=time.time,
           sleep=time.sleep, getgr=grp.getgrnam, owner: int = 0) -> int:
    if os.geteuid() != 0:
        print("sectop-sysctl --accept: run as root (sudo ./install.sh --sysctl-accept)",
              file=sys.stderr)
        return 2
    try:
        known = accepted.load(known_path, owner)
    except (ValueError, ConfigError) as e:
        print(f"sectop-sysctl --accept: {display(str(e))}", file=sys.stderr)
        return 1
    now = read(root)
    if known is None:
        sleep(5.0)
        moving = sorted(k for k, v in read(root).items() if now.get(k, v) != v)
        if moving:
            print("changing by themselves right now, left out of the list:")
            accepted.show(moving)
        new = {k: (v,) for k, v in now.items() if k not in moving}
        print(f"kernel settings: first list, {len(new)} settings as they are now")
    else:
        changes, more = diff(known, now), sorted(set(now) - set(known))
        if not changes and not more:
            print(f"kernel settings: nothing new ({len(known)} as accepted)")
            return 0
        print(f"kernel settings: {len(changes)} changed, {len(more)} not on the list yet")
        accepted.show([f"changed {k}: {a} -> {b}" for k, a, b in changes])
        accepted.show([f"new     {k} = {now[k]}" for k in more])
        new = dict(known)
        for k, _, v in changes:
            new[k] = known[k] + (v,)
        new.update({k: (now[k],) for k in more})
    if not accepted.ask("accept these values?", tty):
        print("kernel settings list: not changed")
        return 0
    when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(wall()))
    accepted.write(known_path, accepted.render(
        [f"sectop: accepted kernel settings (posture sysctl-watch). {when}",
         "Written by: sudo ./install.sh --sysctl-accept (admin). A setting may have several"],
        new), getgr)
    print(f"kernel settings list: {known_path} written ({len(new)} settings)")
    return 0


def main(argv: list | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv == ["--accept"]:
        return accept()
    print("usage: sectop-sysctl --accept  (root: install.sh --sysctl-accept)", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
