"""firewall: hostfw + VPN tunnel (Mullvad WireGuard) status for sectop.

Sources (fixed argv). Every tick: nft table without set elements (counters +
enforce chain), wg handshakes + transfer, ss. Kernel journal lines (HFW-) come
from core's journal follower (JOURNAL, ctx.journal: every kernel entry since the
last collect). Every SLOW s or when the tunnel goes up / down: wg endpoints +
fwmark, nft wg_fwmark set, the VPN kill switch table (nft inet mullvad: filter
chain policies, without its rules). nft and wg need CAP_NET_ADMIN:
their results come from the net unit's files (core/netd.py Reader), the rest via
core.run.run as user sectop. Files:
/etc/hostfw/mode, /run/hostfw/rollback, /proc/uptime, /sys/class/net/<tunnel>
(userspace tunnel). At start: one boot journal scan (leak lines, first tunnel flow).
Audit box: every HFW line (allowed + blocked, in + out), program from ss.
Programs box: the same lines + open sockets, one row per program.
Program of a line (2026-11-03): its established socket; else, UDP, an unconnected socket
on its local port (one more ss, only then); else a guess `<name>?` from the peer (one
program had sockets to it). Sockets of GNOME Shell's shared cgroup: named by inode from
the user helper (core/userd.py) as org.gnome.Shell/<comm>, org.gnome.Shell/? while the
cgroup holds other processes and the helper has no answer.
Snapshot v2: problems are checks with keys (core/alerts.py keeps the alerts).
See docs/modules/firewall.md.
"""

import collections
import ipaddress
import os
import pwd
import re
import stat
import time

from core import alerts as alertsmod
from core import dynuser
from core import netd
from core import proc as procmod
from core import userd
from core import vmnet
from core.module import MAX_PROGS as ROW_PROGS, PROG_RE, SEV_RANK, box_ref, worst
from core.run import run as _run
from modules.firewall import conns, hidden, journal, nft, track, vpn
from modules.firewall.shared import name_shared as _name_shared

NAME = "firewall"
INTERVAL = netd.FW_INTERVAL
JOURNAL = {"groups": [["_TRANSPORT=kernel"]], "fields": ["MESSAGE"]}   # core/journal.py

TIMEOUT = netd.TIMEOUT   # per command, keeps a full tick below INTERVAL
BOOT_TIMEOUT = 5.0       # boot journal scan, once in init()
SLOW = netd.FW_SLOW      # endpoint, live fwmark, wg_fwmark set, kill switch table: rarely change
HS_STALE = 180           # WireGuard rejects keys after 180 s
HOLD = None              # alert (and counter row color) after new packets: by severity
                         # (core/alerts.py EVENT_HOLD), option `hold` = seconds for all
WINDOW = 600.0           # hostfw item `blocked 10m`: new not-allowed packets, last 10 min
BLOCKED_KEY = "blocked 10m"
MAX_PEERS = 200          # remote addresses kept, least recently seen out first
MAX_APPS = 100           # programs kept (programs box), least recently seen out first
MAX_APP_PEERS = 50       # remote addresses kept per program
MAX_SOCKS = 10           # open sockets listed in a peer's detail
MAX_EVENTS = 100
MAX_AUDIT = 200          # audit flows (grouped repeats) kept, newest first
MAX_PORTS = 10           # varying ports kept per flow, shown in its detail
MAX_PROGS = 3
MAX_LEAKS = 100          # leak lines kept (boot scan + live), newest first
RECENT = 10              # log lines kept per counter, shown in its detail
LEAK_ROWS = 8            # shown in the out_leak box
FILE_MAX = 4096

TABLE = netd.TABLE
MODE_FILE = "/etc/hostfw/mode"
ROLLBACK_FILE = "/run/hostfw/rollback"
UPTIME_FILE = "/proc/uptime"
SYSNET = "/sys/class/net"
IFF_UP = 0x1
DEFAULT_TUNNEL = netd.DEFAULT_TUNNEL
KS_TABLE = netd.KS_TABLE
VM_TABLE = netd.VM_TABLE
KS_HOOKS = ("input", "output", "forward")      # kill switch: drop policy on all three
OPTIONS = {"tunnel", "hold", "gateway"}
# Mullvad's address inside the tunnel (resolver + config service); option `gateway`
DEFAULT_GATEWAY = "10.64.0.1"
# in_vpn at a connect (2026-12-04): late replies from the tunnel's config service
# (tcp, source port SETUP_PORT on the gateway) up to SETUP_WINDOW s after the switch to up
SETUP_PORT = "1337"
SETUP_WINDOW = 60.0
SETUP_CTX = "tunnel setup"
IFACE_RE = netd.IFACE_RE

# hostfw counter / log kind -> severity. None = hidden (counter only, no event).
SEV = {
    "out_leak": "crit", "out_split": "crit", "fwd_vm_split": "crit",
    "out_dns": "warn", "in_lan": "warn", "in_vpn": "warn", "out_noscope": "warn",
    "fwd_vm_lan": "warn", "fwd_in": "warn",
    "out_disco": "info", "out_share": "info", "out_lan": "info",
    "in_noise": None, "in_disco": None,
    # table bridge harden_vmnet: what a VM sent to somebody else than the host
    "vm_try": "warn", "vm_spoof": "crit", "pair_deny": "crit",
    "vm_other": None, "vm_cross": None,         # IPv6 and broadcasts, every guest sends them
}
WHO = 30.0                       # a VM's line this old still says whose new packets they are
VM_DROPS = ("vm_try", "vm_spoof", "pair_deny", "vm_other", "vm_cross")
# deny counters of VMs: every packet beyond the log's limit is told (hidden.py)
HIDDEN = ("fwd_vm_lan", "fwd_vm_split", "vm_try", "vm_spoof", "pair_deny")
# allowed traffic: counted, never raises status
ALLOWED = {"out_dns_vpn", "out_wg", "out_vpn_api", "out_router_admin", "out_lan_allow",
           "out_lan_scan", "out_new", "fwd_vm_new", "fwd_vm_mss"}
AUDIT_ONLY = {"out_new", "fwd_vm_new"}          # every new flow: audit box, no event
LOG_ONLY = {"in_noise", "in_lan", "in_vpn"}     # hostfw logs, firewalld zone decides
# blocked in every mode: their chain has its own reject / drop, no jump enforce
ALWAYS_BLOCK = {"out_split", "fwd_vm_split", "in_disco", *VM_DROPS}
AUDIT_COLUMNS = ["last", "n", "dir", "verdict", "proto", "uid", "prog", "src", "dst", "iface"]
LEAK_COLUMNS = ["age", "uid", "proto", "dst", "iface", "context"]
PEER_COLUMNS = ["peer", "open", "new", "drop", "prog", "last"]
APP_COLUMNS = ["prog", "uid", "open", "out", "block", "in", "peers", "last"]
COUNTER_COLUMNS = ["counter", "pkts", "new", "bytes"]
# column types (docs/module-interface.md): num right, age = epoch seconds shown as 12s / 4m
AUDIT_TYPES = ["age", "num"] + ["text"] * 8
LEAK_TYPES = ["age"] + ["text"] * 5
PEER_TYPES = ["text", "num", "num", "num", "text", "age"]
APP_TYPES = ["text", "text", "num", "num", "num", "num", "num", "age"]
COUNTER_TYPES = ["text", "num", "num", "num"]
PICK_RE = re.compile(r"[ -~]{1,60}")      # row filter: what the filter prompt can type
# programs box rows for lines without a program: key -> (prog cell, row filter, note)
APP_OTHER = {
    "(inbound)": ("(inbound)", "zone",
                  "inbound lines: no program (hostfw logs, the firewalld zone decides)"),
    "vm": ("vm", "vm", "traffic of a VM whose name is not known (no harden-vmnet view.json)"),
    "(forward)": ("(forward)", "fwd_in", "forwarded traffic not from a VM"),
    "(kernel)": ("(kernel)", "kernel",
                 "outgoing lines without a socket owner: packets the kernel sends itself "
                 "(TCP resets, ICMP replies, IGMP / MLD reports)"),
}
KERNEL = "(kernel)"         # program of an outgoing line with no UID (no socket owner)
# systemd DynamicUser= range (systemd.exec): a service's own user, made at its start and
# gone at its end, named after the unit or its User= (sectop-whois). Its processes are
# often invisible to other users (ProtectProc=invisible): name from the user, not /proc.
DYNAMIC_UIDS = range(dynuser.DYNAMIC_MIN, dynuser.DYNAMIC_MAX + 1)
# sectop's own dynamic user and the uid systemd gives it while free (core/dynuser.py):
# named even when no line was read while it ran
OWN_DYNAMIC = {str(dynuser.hashed_uid(n)): n for n in ("sectop-whois",)}
MAX_UID_NAMES = 256         # uid -> user name seen (dynamic users vanish with their unit)
MAX_GUESSES = 200           # guess notes kept (programs box rows)
CGNAT = ipaddress.ip_network("100.64.0.0/10")
ULA = ipaddress.ip_network("fc00::/7")
CONTEXT_NOTE = {
    "pre-connect": "before the first flow via the tunnel this boot "
                   "(expected: programs that start before the VPN connects)",
    "tunnel up": "the tunnel was up: a program sent around it",
    "tunnel down": "the tunnel was down after it had been up (reconnect window)",
    "after connect": "after the first flow via the tunnel this boot, before sectop "
                     "watched the tunnel: tunnel state at that time unknown",
    "unknown": "first tunnel flow unknown (boot scan failed)",
}
# worst first: the context of a counter delta with several leak lines this tick
CONTEXT_RANK = {"tunnel up": 4, "tunnel down": 3, "after connect": 2, "unknown": 2,
                "pre-connect": 0}
CONTEXT_SEV = {"out_leak": "crit, warn when blocked, info pre-connect",   # counter detail
               "in_vpn": "warn, info for late replies from known peers or the tunnel's "
                         "config service at a connect"}
# what each hostfw counter matches (silverblue-privacy-hardening firewall/docs/rules.md)
MATCH = {
    "out_dns_vpn": "tcp/udp 53, 853 to the VPN resolver (set vpn_dns4) via the tunnel",
    "out_wg": "VPN mark (set wg_fwmark) on the uplink, not split tunneling (ct mark 0xf41): "
              "relay transport",
    "out_vpn_api": "uid 0 tcp 443 to the VPN API (set vpn_api4) on the uplink",
    "out_router_admin": "router web UI while opened (hostfw router-open)",
    "out_lan_allow": "explicit LAN exceptions (set lan_allow4)",
    "out_lan_scan": "the LAN port scan's own nmap service (set lan_scan_cg) to the devices under scan "
                    "(set lan_scan4), while a scan runs (lan-scan.py --ports)",
    "out_new": "first packets of every new host flow via the tunnel",
    "fwd_vm_new": "first packets of every new VM flow via the tunnel",
    "out_dns": "any other tcp/udp 53, 853 (not the VPN resolver)",
    "out_disco": "udp 137 138 1900 3702 5351 5353 5355 27036, tcp 5355 5357 5358 27036 27037",
    "out_share": "tcp 21 111 139 445 548 2049, udp 69 111 2049 (not via virbr0)",
    "out_lan": "to private / link-local / CGNAT / multicast / broadcast, not router / exception",
    "out_leak": "anything else leaving on the uplink (not tunnel transport, DHCP, router)",
    "out_noscope": "new flows from GNOME Shell's cgroup (set noscope_cg): an app without "
                   "its own scope; own switch (hostfw noscope)",
    "out_split": "VPN split tunneling (ct mark 0xf41, or the relay mark on a non-root "
                 "socket: mullvad-exclude) not to a VM bridge: a program tried to leave "
                 "the tunnel; rejected in every mode",
    "fwd_vm_split": "forwarded VM traffic with the split tunneling mark (ct mark 0xf41): "
                    "Mullvad would route it to the uplink; rejected in every mode",
    "fwd_vm_mss": "new VM tcp flows via the tunnel (SYN out, SYN-ACK back): segment size "
                  "clamped to fit the tunnel (not a verdict)",
    "fwd_vm_lan": "VM traffic to LAN / uplink (not via the tunnel)",
    "fwd_in": "new forwarded traffic not from a VM",
    "vm_try": "a VM's ARP request or frame for a neighbour, not for the host (table bridge "
              "harden_vmnet)",
    "vm_spoof": "a VM's packet with a MAC or IPv4 address that is not its own",
    "pair_deny": "on the bridge of two VMs that may talk: a frame of or to anybody else",
    "vm_other": "a VM's IPv6, link-local IPv4 and other protocols (only IPv4 and ARP pass)",
    "vm_cross": "a frame from one VM port to another (broadcasts)",
    "in_noise": "LAN broadcast / multicast to the host (not via the tunnel)",
    "in_disco": "udp 137 138 1900 3702 5351 5353 5355 27036, tcp 5355 5357 5358 27036 27037 "
                "to the host (the out_disco ports), any interface: dropped in every mode",
    "in_lan": "new inbound from the uplink",
    "in_vpn": "new inbound from the tunnel",
}
# Counted-only (volume) counters when the ruleset is not readable (older output, no
# rules). Normally the kind comes from the ruleset itself: nft.logs() (2026-11-07).
NOT_LOGGED = {"out_dns_vpn", "out_wg", "out_vpn_api", "fwd_vm_mss"}
PER = {"second": "s", "minute": "min", "hour": "h", "day": "d"}
VERDICT_NOTE = {
    "allow": "allowed by hostfw (logged new flow or exception)",
    "zone": "hostfw only logs, the firewalld zone decides (default zone: drop)",
    "block": "rejected by hostfw (enforce mode)",
    "pass": "deny rule in observe mode: logged, not blocked",
    "deny": "deny rule, mode unknown",
}


TONE = {"allow": "blue", "block": "yellow"}   # verdict -> color, else plain
BLOCKED_NOTE = "blocked by hostfw (enforce): an attempt, nothing left outside the tunnel"


def _tone(verdict: str) -> str:
    return TONE.get(verdict, "plain")


def kind_sev(name: str) -> str | None:
    """Severity of new packets for a counter / log kind. None = never raises status."""
    if name in ALLOWED:
        return None
    return SEV.get(name, "info")


def leak_sev(ctx: str | None, verdict: str) -> str:
    """out_leak: info pre-connect, warn when hostfw blocked it (enforce: an attempt,
    2026-11-04), else crit (observe / mode unknown: it may have left)."""
    if ctx == "pre-connect":
        return "info"
    return "warn" if verdict == "block" else "crit"


def _held_for(st, sev: str) -> float:
    """Seconds an alert / counter row color stays after new packets."""
    return alertsmod.event_hold(sev, st.hold)


def _hms(ts: float) -> str:
    return time.strftime("%H:%M:%S", time.localtime(ts))


def _when(ts: float) -> str:
    """Age cell: epoch seconds; the screen shows the age, the detail the full time."""
    return f"{ts:.3f}"


def _stamp(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) + f".{int(ts * 1000) % 1000:03d}"


class State:
    def __init__(self, tunnel=DEFAULT_TUNNEL, hold=HOLD, run=_run, net=None,
                 gateway=DEFAULT_GATEWAY,
                 mono=time.monotonic, wall=time.time, owner=0,
                 mode_file=MODE_FILE, rollback_file=ROLLBACK_FILE, hms=_hms, stamp=_stamp,
                 uptime_file=UPTIME_FILE, sysnet=SYSNET, users=None,
                 cgroup_root=procmod.CGROUP_ROOT, proc_root="/proc", getpw=pwd.getpwuid,
                 vms=None):
        self.tunnel, self.hold = tunnel, hold
        self.gateway = gateway         # the tunnel's own address (in_vpn tunnel setup)
        self.run, self.mono, self.wall, self.owner = run, mono, wall, owner
        self.mode_file, self.rollback_file = mode_file, rollback_file
        self.uptime_file = uptime_file
        self.sysnet = sysnet           # /sys/class/net: tunnel kind (tun = userspace)
        self.userspace = False         # tunnel up as a tun device, no wg data
        self.hms = hms                 # epoch -> "HH:MM:SS" for audit rows
        self.stamp = stamp             # epoch -> full local time for audit detail
        self.comments = {}             # counter name -> hostfw rule comment
        self.logs = {}                 # counter name -> log limit, None = counted only
        self.vms = vms if vms is not None else vmnet.Names()      # VM of a log line
        self.vm_rules = ({}, {}, {})   # table bridge harden_vmnet, last read: counters,
                                       # comments, logs
        self.hidden = hidden.Hidden()  # packets of HIDDEN counters the log has no line for
        self.bins = {n: netd.bin_path(n) for n in ("nft", "journalctl", "ss", "wg")}
        self.net = net if net is not None else netd.Reader(tunnel, wall=wall)
        self.prev = None               # counters of last tick
        self.prev_tx = None
        self.tx_ts, self.sending = None, False     # sample of prev_tx, tx grew with it
        self.held = {}                 # kind -> (mono time, sev): counter row color until then
        self.blocked = collections.deque()   # (mono, in, out, fwd) of ticks with new
                                             # not-allowed packets, last WINDOW s
        self.flows = {}                # audit flow key -> Flow, oldest first
        self.peers = {}                # remote address -> Peer, least recently seen first
        self.apps = {}                 # program key -> App, least recently seen first
        self.lines = 0                 # audit lines since start (all flows)
        self.leaks = collections.deque(maxlen=MAX_LEAKS)   # (Entry, context), newest first
        self.recent = {}               # counter name -> deque of (ts, summary), newest first
        self.leak_seen = set()         # cursors from the boot scan (live reader skips them)
        self.tunnel_first = None       # epoch of the first HFW-OUT-NEW line this boot
        self.track = track.Track()     # tunnel state per tick (context at line time)
        self.tick_ctx = []             # contexts of this tick's live leak lines
        self.boot = None               # boot time, epoch (from /proc/uptime)
        self.boot_note = ""            # boot scan problem, shown in the out_leak title
        self.slow_at = None            # mono time the slow sources are due again
        self.slow_up = None            # (up, userspace) at the last slow refresh
        self.slow = (None, [], [])     # last slow result: endpoint item, items, checks
        self.api_seen = None           # (addresses, epoch): Mullvad's API rule, last seen
        self.noscope = "unknown"       # out_noscope's own mode (chain enforce_noscope)
        self.seen_ts = {}              # net argv -> time of the sample last read (or None)
        self.changed = None            # epoch of the sample that showed the last up / down
        self.slow_wait = False         # slow samples older than that change: run again
        self.users = users if users is not None else userd.Reader()   # user helpers
        self.cgroup_root, self.proc_root = cgroup_root, proc_root
        self.shared = {}               # this tick: shared cgroup -> stray Counter / None
        self.helper = None             # this tick: socket inode -> userd.Owner (lazy)
        self.uid_scan = None           # this tick: uid -> Counter program (/proc, lazy)
        self.getpw = getpw             # uid -> passwd entry (user name next to a uid)
        self.uid_names = {}            # uid -> last user name seen (a dynamic user is gone
                                       # with its unit: the line's name stays)
        self.guesses = {}              # guess key ("chronyd?") -> why, last reason wins
        self.helper_notes = []         # this tick: user helper problems

    def users_seen(self) -> bool:
        """A user helper file was fresh this tick (helper on)."""
        return bool(getattr(self.users, "users", ()))

    def cmd(self, *argv, timeout=TIMEOUT):
        """nft / wg: last result from the net unit (CAP_NET_ADMIN). Others: run here."""
        full = [self.bins[argv[0]], *argv[1:]]
        if argv[0] in netd.NET_BINS:
            res = self.net(full, timeout=timeout)
            stamp = getattr(self.net, "stamp", None)
            self.seen_ts[argv] = stamp(full) if stamp else None
            return res
        return self.run(full, timeout=timeout)


# --- helpers --------------------------------------------------------------

def userspace(sysnet: str, iface: str) -> bool:
    """The tunnel is a tun device and up: WireGuard in userspace (Mullvad with DAITA,
    2026-10-28 / 10-30), where `wg show` has no device to read. A tun device has
    tun_flags in sysfs, kernel WireGuard has not. Unreadable: False (down as before)."""
    if not netd.IFACE_RE.fullmatch(iface):
        return False
    base = os.path.join(sysnet, iface)
    try:
        if not os.path.isfile(os.path.join(base, "tun_flags")):
            return False
        with open(os.path.join(base, "flags"), "rb") as f:
            return int(f.read(32).strip(), 16) & IFF_UP == IFF_UP
    except (OSError, ValueError):
        return False


def _first(text: str) -> str:
    for line in text.splitlines():
        if line.strip():
            return line.strip()
    return ""


def _fail(res) -> str:
    if res.timed_out:
        return "timeout"
    if res.rc == 127:
        return "not found"
    if res.rc == 126:
        return "binary not trusted"
    return _first(res.err) or f"rc {res.rc}"


def _read(path: str, owner: int) -> str | None:
    """Small root-owned regular file -> text. None if missing."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{path}: not a regular file")
        if st.st_uid != owner or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ValueError(f"{path}: not owned by uid {owner} or writable by others")
        data = os.read(fd, FILE_MAX + 1)
    finally:
        os.close(fd)
    if len(data) > FILE_MAX:
        raise ValueError(f"{path}: larger than {FILE_MAX} bytes")
    return data.decode("utf-8", errors="replace")


def _human(n: int) -> str:
    for unit in ("", "K", "M", "G", "T"):
        if n < 1000 or unit == "T":
            return f"{n}{unit}" if unit == "" else f"{n:.1f}{unit}"
        n /= 1000
    return str(n)


def _age(sec: float) -> str:
    sec = int(sec)
    if sec < 120:
        return f"{sec}s"
    if sec < 7200:
        return f"{sec // 60}m"
    return f"{sec // 3600}h"


def _since(sec: float) -> str:
    """Offset from boot: 12s, 3m 05s, 2h 10m."""
    if sec < 0:
        return "?"
    sec = int(sec)
    if sec < 120:
        return f"{sec}s"
    if sec < 3600:
        return f"{sec // 60}m {sec % 60:02d}s"
    return f"{sec // 3600}h {sec % 3600 // 60:02d}m"


def _item(k: str, v: str, sev: str = "ok", tone: str = "", ip: str | None = None) -> dict:
    """kv item; tone green = healthy state (drawn only while sev is ok)."""
    out = {"k": k, "v": v, "sev": sev}
    if tone and sev == "ok":
        out["tone"] = tone
    if ip:
        out["ip"] = ip
    return out


def _ip(text: str) -> str | None:
    """Address for the row `ip` (whois), None if text is not one."""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _remote(e) -> str | None:
    """The other side of a log line: dst for out / fwd, src for in."""
    return _ip(e.fields.get("SRC" if e.dir == "in" else "DST", ""))


def _chk(checks: list, key: str, sev: str, title: str, detail: str = "", n: int = 0,
         hold: float | None = None, at: float | None = None) -> None:
    """Add a check (Snapshot v2): a problem that is true now (at: an event check, the
    time of its newest occurrence)."""
    c = {"key": key, "sev": sev, "title": title, "detail": detail, "n": n}
    if hold is not None:
        c["hold"] = hold
    if at is not None:
        c["at"] = at
    checks.append(c)


def _merge(checks: list) -> list:
    """One check per key (the same source can fail twice in a tick): the worse
    severity keeps its title and detail, n adds up. Input dicts not changed."""
    out = {}
    for c in checks:
        old = out.get(c["key"])
        if old is None:
            out[c["key"]] = dict(c)
            continue
        if SEV_RANK[c["sev"]] > SEV_RANK[old["sev"]]:
            old.update(sev=c["sev"], title=c["title"], detail=c["detail"])
        old["n"] += c["n"]
        if "at" in c:
            old["at"] = max(old.get("at", c["at"]), c["at"])
    return list(out.values())


# --- sources --------------------------------------------------------------

def _hostfw(st: State, checks: list) -> tuple:
    """-> (kv items, counters or None, live mode).

    One nft call: the whole table without set elements (-t) has the counters
    and the enforce chain. Set elements are not needed.
    """
    items = []
    res = st.cmd("nft", "-j", "-t", "list", "table", *TABLE)
    if res.rc != 0:
        msg = "missing" if nft.missing(res.err) else _fail(res)
        _chk(checks, "table", "crit", f"table {msg}")
        items.append(_item("table", msg, "crit"))
        return items, None, "-"
    counters = nft.counters(res.out)
    st.comments = nft.comments(res.out)
    st.logs = nft.logs(res.out)
    items.append(_item("table", "loaded", tone="green"))

    live = nft.mode(res.out)
    sev = {"enforce": "ok", "observe": "warn"}.get(live, "warn")
    if sev != "ok":
        _chk(checks, "mode", sev, f"mode {live}")
    items.append(_item("mode", live, sev, "green"))
    # out_noscope (GNOME Shell's cgroup): own switch, observe first (2026-11-03); an
    # older ruleset without it: "-", no claim
    st.noscope = nft.mode(res.out, "enforce_noscope")
    items.append(_item("noscope", {"unknown": "-"}.get(st.noscope, st.noscope),
                       tone="green" if st.noscope == "enforce" else ""))

    try:
        boot = _read(st.mode_file, st.owner)
        boot = boot.strip() if boot is not None else "-"
        items.append(_item("boot mode", boot, "ok" if boot in (live, "-") else "info",
                           "green" if boot == live else ""))
    except (OSError, ValueError) as e:
        items.append(_item("boot mode", str(e), "warn"))
        _chk(checks, "boot_mode", "warn", "boot mode unreadable", str(e))

    try:
        rb = _read(st.rollback_file, st.owner)
    except (OSError, ValueError) as e:
        items.append(_item("rollback", str(e), "warn"))
        _chk(checks, "rollback_file", "warn", "rollback file unreadable", str(e))
    else:
        if rb is None:
            items.append(_item("rollback", "-"))
        else:
            text, armed = _rollback_state(rb, st.wall())
            if armed:
                _chk(checks, "rollback", "info", "rollback armed", text)
            items.append(_item("rollback", text, "info"))
    return items, counters, live


def _vm_table(st: State, checks: list, items: list, counters: dict | None) -> dict | None:
    """Adds the counters of the table "bridge harden_vmnet" (what it dropped of a VM). Only
    where section vmnet is in use (its view.json is there): then a missing table is red."""
    st.vms.refresh()
    if not st.vms.there:
        return counters
    if st.vms.note:
        _chk(checks, "vm_names", "warn", "VM names unreadable", st.vms.note)
    res = st.cmd("nft", "-j", "-t", "list", "table", *VM_TABLE)
    if res.rc == 0:
        st.vm_rules = nft.counters(res.out), nft.comments(res.out), nft.logs(res.out)
        items.append(_item("vm table", "loaded", tone="green"))
    elif nft.missing(res.err):
        st.vm_rules = ({}, {}, {})
        _chk(checks, "vm_table", "crit", "VM table missing",
             "table bridge harden_vmnet: nothing but <port isolated> keeps VMs apart")
        items.append(_item("vm table", "missing", "crit"))
    else:                                       # the last counters stay: no false +n after it
        items.append(_item("vm table", _fail(res), "warn"))
    if counters is None:
        return None
    st.comments = {**st.comments, **st.vm_rules[1]}
    st.logs = {**st.logs, **st.vm_rules[2]}
    return {**counters, **st.vm_rules[0]}


def _hidden(st: State, counters: dict | None, entries: list, up: bool, now: float,
            checks: list, hold: float | None) -> None:
    """One red event check per VM counter with more packets than log lines."""
    if not up or counters is None:
        st.hidden.reset()
        return
    for e in entries:
        st.hidden.line(e.kind, e.ts)
    for name in HIDDEN:
        table = VM_TABLE if name in VM_DROPS else TABLE
        ts = st.seen_ts.get(("nft", "-j", "-t", "list", "table", *table))
        if ts is not None and name in counters and st.logs.get(name) is not None:
            st.hidden.sample(name, ts, counters[name][0])
    for name, n in st.hidden.due(now).items():
        who = _vms(st, entries, name, now)
        _chk(checks, f"hidden:{name}", "crit", f"{n} packets of {name} not in the log{who}",
             f"a VM sends faster than {_log_note(st, name).partition(':')[0]}: the log has only "
             f"a part of what it tries; {MATCH.get(name, name)}", n=n, hold=hold, at=now)


def _vms(st: State, entries: list, kind: str, now: float) -> str:
    """" (vm:lab, vm:test)": whose lines of this kind they are, newest first; "" = none. The
    bridge table is read less often than the log: the last WHO s count, not this tick only."""
    old = [fl.entry for fl in st.flows.values() if now - fl.last < WHO]
    out = list(dict.fromkeys(journal.vm_name(e) for e in reversed(old + list(entries))
                             if e.kind == kind))
    return f" ({', '.join(out[:3])}{' ...' if len(out) > 3 else ''})" if out else ""


def _rollback_state(text: str, now: float) -> tuple:
    """hostfw deadline file: line 1 epoch deadline, line 2 rollback command.

    -> (text, armed). The file stays after the timer fired (hostfw.sh
    removes it only on confirm / observe / apply / remove), so a deadline
    in the past = no longer armed. Other content -> ('armed', True).
    """
    lines = text.splitlines()
    first = lines[0].strip() if lines else ""
    if not (first.isascii() and first.isdigit() and int(first) > 1_000_000_000):
        return "armed", True
    left = int(first) - int(now)
    action = lines[1].strip() if len(lines) > 1 else ""
    if left > 0:
        out, armed = f"armed, {left // 60}m {left % 60:02d}s left", True
    else:
        out, armed = f"deadline passed {_age(-left)} ago", False
    return (f"{out} -> {action}" if action else out), armed


def _logged(st: State, name: str) -> bool:
    """Event counter (its rule logs) or volume counter (counted only): from the ruleset;
    a counter no rule shows (older output): the fixed list."""
    if name in st.logs:
        return st.logs[name] is not None
    return name not in NOT_LOGGED


def _limit_text(lim: str) -> str:
    """nft "10/minute burst 20" -> "10/min burst 20"."""
    rate, _, rest = lim.partition(" ")
    n, _, per = rate.partition("/")
    return f"{n}/{PER.get(per, per)}" + (f" {rest}" if rest else "")


def _log_note(st: State, name: str) -> str:
    if not _logged(st, name):
        return "counted only, not logged"
    lim = st.logs.get(name)
    if lim == "":
        return "every packet logged (no limit in the rule)"
    lim = _limit_text(lim) if lim else {"new": "5/s burst 50", "in_noise": "6/min burst 10"
                                        }.get("new" if name.endswith("_new") else name,
                                              "10/min burst 20")
    if name.endswith("_new"):
        return f"{lim} (one line per new flow, more than that: counter only)"
    if name == "in_noise":
        return f"{lim}, hidden from audit and events"
    return f"{lim}: lines are samples, the counter is exact"


def _bytes(n: int) -> str:
    """One line: 30.7K (30697); small values once."""
    return str(n) if n < 1000 else f"{_human(n)} ({n})"


def _counter_detail(st: State, name: str, nbytes: int, live: str) -> list:
    """Shown on enter: what the counter means, what hostfw does, last log lines."""
    verdict = _verdict(name, live, st.noscope)
    sev = kind_sev(name)
    if name in SEV and SEV[name] is None:
        new = "no alert (noise)"
    elif sev is None:
        new = "no alert (allowed traffic)"
    else:
        kept = f"{st.hold:g} s" if st.hold is not None else (
            "crit 10 min, warn 5 min, info 1 min")
        new = (f"alert new:{name} ({CONTEXT_SEV.get(name, sev)}), kept {kept} "
               "after the last tick with new packets")
    out = [("meaning", st.comments.get(name, "-")), ("match", MATCH.get(name, "-")),
           ("verdict", f"{verdict}  {VERDICT_NOTE[verdict]}"), ("new packets", new),
           ("kind", "event: the rule logs, lines below" if _logged(st, name)
            else "volume: counted only, no log lines"),
           ("log", _log_note(st, name)), ("bytes", _bytes(nbytes)),
           ("since", "hostfw table load (a reload resets it)")]
    lines = list(st.recent.get(name, ()))
    if _logged(st, name):
        out += [("", ""), ("last lines", f"{len(lines)} since sectop started" if lines
                           else "none since sectop started")]
        out += [(st.hms(ts), text) for ts, text in lines]
    return [{"k": k, "v": v} for k, v in out]


def _recent(st: State, entries: list) -> None:
    for e in entries:
        q = st.recent.setdefault(e.kind, collections.deque(maxlen=RECENT))
        q.appendleft((e.ts, journal.summary(e)))


def _deltas(st: State, counters: dict | None) -> tuple:
    """-> (totals, new packets per counter since the last tick)."""
    if counters is None:
        return {}, {}
    prev = st.prev or {}
    deltas = {}
    for name, (pkts, _b) in counters.items():
        old = prev.get(name, (pkts, 0))[0] if st.prev is not None else pkts
        deltas[name] = pkts - old if pkts >= old else pkts      # reset -> count again
    st.prev = counters
    return {n: c[0] for n, c in counters.items()}, deltas


def _counter_panel(st: State, counters: dict | None, deltas: dict, now: float,
                   live: str = "?") -> dict | None:
    """Counter rows keep the severity of their last new packets for `hold` s
    (st.held, set by _new_checks): display only, the alert engine holds alerts."""
    if counters is None:
        return None
    rows = []
    for name, (pkts, nbytes) in counters.items():
        if pkts == 0:
            continue                                          # zero counters hidden
        until, sev = st.held.get(name, (0, None))
        sev = sev if until > now else None
        row = {"cells": [name, str(pkts), f"+{deltas[name]}" if deltas[name] else "",
                         _human(nbytes)], "sev": sev or "ok",
               "tone": _tone(_verdict(name, live, st.noscope)),
               "detail": _counter_detail(st, name, nbytes, live)}
        if _logged(st, name):
            row["logs"] = name                   # enter = log card (modules/firewall/logcard.py)
        rows.append(row)
    zero = len(counters) - len(rows)
    title = "hostfw counters" + (f"  ({zero} zero hidden)" if zero else "")
    return {"id": "counters", "title": title, "type": "table",
            "columns": list(COUNTER_COLUMNS), "types": list(COUNTER_TYPES), "rows": rows}


def _line_ctx(st: State, ts: float) -> str:
    """Context of a live leak line, from the tunnel state at the line's own time."""
    state = st.track.at(ts)
    if state == "up":
        return "tunnel up"
    if st.tunnel_first is None or ts < st.tunnel_first:
        return "pre-connect"
    return "after connect" if state is None else "tunnel down"


def _leak_ctx(st: State) -> str:
    """Context of this tick's out_leak counter delta: the worst context of this tick's
    leak lines (their own time). No line this tick (rate limit, lag): the tick window."""
    if st.tick_ctx:
        return max(st.tick_ctx, key=CONTEXT_RANK.__getitem__)
    state = st.track.window()
    if state == "up":
        return "tunnel up"
    prev = st.track.prev
    if st.tunnel_first is None or (prev is not None and st.tunnel_first > prev[0]):
        return "pre-connect"              # first tunnel flow in this window or later
    return "tunnel down"


def _setup_age(st: State, e):
    """Seconds after the connect when e is a late reply from the tunnel's config
    service (tcp from gateway:SETUP_PORT, at most SETUP_WINDOW s after the switch to
    up, the tunnel still up), else None."""
    f = e.fields
    if (f.get("PROTO"), f.get("SPT")) != ("TCP", SETUP_PORT):
        return None
    try:
        if str(ipaddress.ip_address(f.get("SRC", ""))) != st.gateway:
            return None
    except ValueError:
        return None
    age = st.track.up_age(e.ts)
    return age if age is not None and age <= SETUP_WINDOW else None


def _in_vpn(st: State, entries: list, cs: list) -> tuple:
    """Severity of new in_vpn packets this tick -> (sev, note, context).

    info: every in_vpn line is a late reply from a peer this host talked to (an
    allowed flow logged, or a socket open now), or from the tunnel's config service
    at a connect (context `tunnel setup`, _setup_age; 2026-12-04: 6 tcp packets from
    10.64.0.1:1337 a few s after a connect, warn for 5 min). warn: any other source, or
    no line this tick (rate limit / lag: source unknown).
    """
    lines = [(e, _setup_age(st, e)) for e in entries if e.kind == "in_vpn"]
    ages = [age for _e, age in lines if age is not None]
    srcs = {str(a) for e, age in lines if age is None
            if (a := _addr(e.fields.get("SRC", ""))) is not None}
    if not srcs and not ages:
        return "warn", "no log line this tick: source unknown", ""
    known = {ip for ip, p in st.peers.items() if p.new}
    known |= {str(a) for c in cs if (a := _addr(conns.split(c.peer)[0])) is not None}
    unknown = sorted(srcs - known)
    if unknown:
        more = f" +{len(unknown) - 3}" if len(unknown) > 3 else ""
        return "warn", "from " + ", ".join(unknown[:3]) + more, ""
    notes = []
    if ages:
        notes.append(f"{SETUP_CTX}: {len(ages)} late repl{'y' if len(ages) == 1 else 'ies'} "
                     f"from the tunnel's config service {st.gateway}:{SETUP_PORT}, "
                     f"{int(max(ages))}s after connect")
    if srcs:
        notes.append(f"late replies from {len(srcs)} peer(s) this host talked to")
    return "info", "; ".join(notes), SETUP_CTX if ages and not srcs else ""


def _new_checks(st: State, deltas: dict, up: bool, vpn_in: tuple, now: float,
                checks: list, live: str = "?", wall: float | None = None,
                entries: tuple = ()) -> str:
    """One event check per deny kind with new packets this tick (n = packets, at = wall
    time of the tick, hold = by severity or option hold). Context and verdict decide
    out_leak, context in_vpn severity. -> worst sev (spark)."""
    sevs = []
    for name, d in deltas.items():
        sev = kind_sev(name)
        if d <= 0 or sev is None:
            continue
        title, detail = f"new {name}", f"+{d} pkt this tick; {MATCH.get(name, name)}"
        if name == "out_leak":
            ctx = _leak_ctx(st)
            sev = leak_sev(ctx, _verdict(name, live, st.noscope))
            blocked = sev == "warn"
            title += f" ({ctx}, blocked)" if blocked else f" ({ctx})"
            detail += f"; {CONTEXT_NOTE[ctx]}" + (f"; {BLOCKED_NOTE}" if blocked else "")
        elif name == "in_vpn":
            sev, note, ctx = vpn_in
            title += f" ({ctx})" if ctx else ""
            detail += f"; {note}"
        elif journal.is_vm_kind(name):
            title += _vms(st, entries, name, st.wall() if wall is None else wall)
        st.held[name] = (now + _held_for(st, sev), sev)
        _chk(checks, f"new:{name}", sev, title, detail, n=d, hold=st.hold,
             at=st.wall() if wall is None else wall)
        sevs.append(sev)
    for name, (until, _sev) in list(st.held.items()):
        if until <= now:
            del st.held[name]
    return worst(*sevs)


def _events(st: State, checks: list, items: list, ctx, live: str = "?") -> tuple:
    """-> (events, HFW entries). Kernel entries from core's journal follower (ctx).
    Entries taken before the follower went down are still used."""
    entries, bad = journal.entries(ctx.journal, st.vms)
    notes = [n for n in (ctx.journal_note, f"{bad} bad entr{'y' if bad == 1 else 'ies'}"
                         if bad else "") if n]
    if not ctx.journal_up:
        why = "; ".join(notes) or "journal follower not running"
        _chk(checks, "log_reader", "warn", "log reader down", why)
        items.append(_item("log reader", why, "warn"))
    else:
        state = "; ".join(notes) or "ok"
        items.append(_item("log reader", state, "ok" if state == "ok" else "info", "green"))

    out = []
    for e in entries:
        if (e.kind in SEV and SEV[e.kind] is None) or e.kind in AUDIT_ONLY:
            continue                                   # hidden kind / audit only
        sev = kind_sev(e.kind) or "info"               # allowed kinds: info
        if e.kind == "out_leak":
            sev = leak_sev(None, _verdict(e.kind, live, st.noscope))
        out.append({"ts": e.ts, "sev": sev, "code": e.code, "msg": journal.summary(e)})
    return out[-MAX_EVENTS:], entries


def _verdict(kind: str, live: str, noscope: str = "unknown") -> str:
    """noscope: the mode of out_noscope's own switch (chain enforce_noscope)."""
    if kind in ALLOWED:
        return "allow"
    if kind in LOG_ONLY:
        return "zone"
    if kind in ALWAYS_BLOCK:
        return "block"
    if kind == "out_noscope":
        live = noscope
    return {"enforce": "block", "observe": "pass"}.get(live, "deny")


class Flow:
    """Repeats of one flow in the audit box: same kind, dir, proto, uid, src, dst
    (without the varying port) and iface."""

    def __init__(self, e, src, dst, side):
        self.first = self.last = e.ts
        self.n = 0
        self.src, self.dst, self.side = src, dst, side
        self.progs = []                # program names seen, first seen first
        self.ports = collections.deque(maxlen=MAX_PORTS)   # varying ports, newest first
        self.entry, self.verdict = e, ""


class Names:
    """Program of a log line, one per tick (docs/modules/firewall.md, Program name):
    1. established socket with the same 5-tuple (ss)
    2. UDP: unconnected socket on the line's local port (`ss ... state closed`, run once
       per tick, only when a UDP line needs it: QUIC)
    3. guess `<name>?`: exactly one program had sockets to the line's peer (now, or
       earlier in the peers box). Shown as a guess, never on a card.
    4. guess `<name>?`: every process running as the line's uid now belongs to one
       program (2026-11-09; any proto, ICMP too)
    5. no uid in the line: (kernel).
    6. a systemd dynamic user (DYNAMIC_UIDS) with a name, now or seen before: that name
       (one unit owns it: sectop-whois, 2026-11-17). Else `?`.
    One answer per line and tick (memo): every box shows the same name."""

    def __init__(self, st: State, cs: list):
        self.st, self.idx = st, conns.index(cs)
        self.to = collections.defaultdict(set)        # peer host -> programs (sockets now)
        for c in cs:
            self.to[conns.split(c.peer)[0]].update(n for n in c.procs if _real(n))
        self.udp = None                               # (proto, port) -> sockets, lazy
        self.udp_err = ""
        self.memo = {}
        st.uid_scan = None                            # new tick: /proc read again if needed

    def _ports(self) -> dict:
        if self.udp is None:
            # -t too: with one protocol ss drops the Netid column (host 2026-11-03), and
            # conns.parse() needs it. TCP sockets in state closed: rare, other key.
            res = self.st.cmd("ss", "-tuaneH", "--cgroup", "state", "closed")
            if res.rc != 0:
                self.udp, self.udp_err = {}, _fail(res)
            else:
                self.udp = conns.ports(_name_shared(self.st, conns.parse(res.out)))
        return self.udp

    def __call__(self, e) -> str:
        key = id(e)                    # the tick's entries live as long as this object
        if key not in self.memo:
            self.memo[key] = (e, self._name(e))
        return self.memo[key][1]

    def _name(self, e) -> str:
        f = e.fields
        proto, uid = f.get("PROTO", "-").lower(), f.get("UID") or ""
        if proto in ("tcp", "udp"):
            name = self._socket(e, proto)
            if name:
                return name
        if not uid:
            return KERNEL
        d = _dynamic(self.st, uid)
        if d:
            return d
        g = _uid_guess(self.st, uid)
        if g is None:
            return "?"
        _guessed(self.st, f"{g}?", f"guess: the flow closed before the next ss poll; {g} "
                 f"is the only program running as uid {uid}{_named(self.st, uid)} now")
        return f"{g}?"

    def _socket(self, e, proto: str) -> str:
        """Steps 1-3: socket name, or a guess from the peer. '' = none."""
        src, dst = conns.split(journal.src(e)), conns.split(journal.dst(e))
        names = self.idx.get((proto, *src, *dst), ())
        if not names and proto == "udp" and src[1]:
            names = conns.by_port(self._ports(), "udp", *src)
        if names:
            return ",".join(names)
        guess = set(self.to.get(dst[0], ()))
        p = self.st.peers.get(dst[0])
        if p is not None:
            guess.update(n for n in p.progs if _real(n))
        guess = {n for n in guess if "/" not in n}    # never guess a shared-cgroup process
        if len(guess) != 1:
            return ""
        g = next(iter(guess))
        _guessed(self.st, f"{g}?", f"guess: the flow closed before the next ss poll; {g} "
                 "was the only program with sockets to its peer")
        return f"{g}?"


def _guessed(st: State, key: str, why: str) -> None:
    st.guesses.pop(key, None)
    st.guesses[key] = why                                 # newest at the end
    while len(st.guesses) > MAX_GUESSES:
        del st.guesses[next(iter(st.guesses))]


def _uid_progs(st: State) -> dict:
    """uid -> Counter program of its processes now: /proc read once per tick, lazy."""
    if st.uid_scan is None:
        st.uid_scan = procmod.by_uid(st.proc_root)
    return st.uid_scan


def _uid_guess(st: State, uid: str) -> str | None:
    """The one program all processes of this uid belong to, else None (none, two or
    more, or a process with no program: a session scope)."""
    progs = _uid_progs(st).get(uid)
    if not progs or len(progs) != 1:
        return None
    name = next(iter(progs))
    return name if name and _real(name) and "/" not in name else None


def _user(st: State, uid: str) -> str:
    """uid -> user name ('' unknown). Service users name their service (chrony ...).
    A name once seen stays (st.uid_names): a dynamic user is gone with its unit."""
    try:
        name = st.getpw(int(uid)).pw_name
    except (KeyError, ValueError, OverflowError):
        return st.uid_names.get(uid, "") or OWN_DYNAMIC.get(uid, "")
    if not procmod.NAME_RE.fullmatch(name):
        return ""
    st.uid_names.pop(uid, None)
    st.uid_names[uid] = name                                 # newest at the end
    while len(st.uid_names) > MAX_UID_NAMES:
        del st.uid_names[next(iter(st.uid_names))]
    return name


def _dynamic(st: State, uid: str) -> str:
    """Program of a dynamic user's line: its user name ('' not dynamic / no name)."""
    try:
        if int(uid) not in DYNAMIC_UIDS:
            return ""
    except ValueError:
        return ""
    name = _user(st, uid)
    return name if name and _real(name) and "/" not in name else ""


def _named(st: State, uid: str) -> str:
    user = _user(st, uid)
    return f" ({user})" if user else ""


def _uid_note(st: State, uid: str) -> str:
    """Detail line: who runs as this uid now."""
    progs = _uid_progs(st).get(uid)
    if not progs:
        if uid.isdigit() and int(uid) in DYNAMIC_UIDS:
            return (f"uid {uid}{_named(st, uid)}: a systemd dynamic user (a service's own user, "
                    "made at its start, gone at its end; its processes are hidden from "
                    "other users)")
        return f"uid {uid}{_named(st, uid)}: no process runs as it now"
    named = collections.Counter({(k or "(session)"): v for k, v in progs.items()})
    return (f"uid {uid}{_named(st, uid)}: {len(named)} program{'s' if len(named) != 1 else ''} "
            f"run as it now: {procmod.label(named)[:300]}")


def _real(name: str) -> bool:
    """A program name from a socket: not a guess (x?), not unknown (?, org.gnome.Shell/?),
    not a placeholder ((kernel), (inbound) ...)."""
    return (bool(name) and not name.endswith("?") and name != "-"
            and not vmnet.is_vm(name) and not name.startswith("("))


def _prog(e, names) -> tuple:
    """-> (program or '?' / VM name / '-', iface) of one log line. names: Names (a dict
    5-tuple -> programs works too: no port match, no guess)."""
    f = e.fields
    proto = f.get("PROTO", "-").lower()
    if e.dir == "out":
        if isinstance(names, dict):
            key = (proto, *conns.split(journal.src(e)), *conns.split(journal.dst(e)))
            prog = ",".join(names.get(key, ())) or "?"
        else:
            prog = names(e)
        return prog, f.get("OUT") or "-"
    if e.dir == "fwd":
        return (journal.vm_name(e) if journal.is_vm_kind(e.kind) else "-"), \
            f"{f.get('IN') or '-'}>{f.get('OUT') or '-'}"
    return "-", f.get("IN") or "-"


def _iface(e) -> str:
    f = e.fields
    if e.dir == "out":
        return f.get("OUT") or "-"
    if e.dir == "fwd":
        return f"{f.get('IN') or '-'}>{f.get('OUT') or '-'}"
    return f.get("IN") or "-"


def _flow_key(e) -> tuple:
    """Audit flow of a log line: kind, dir, proto, uid, src, dst (no varying port), iface."""
    src, dst, _side, _port = journal.flow(e)
    return (e.kind, e.dir, e.fields.get("PROTO", "-").lower(), e.fields.get("UID") or "-",
            src, dst, _iface(e))


def _ref(key: tuple) -> str:
    """Row ref (alerts view): a leak line and its audit flow merge into one row."""
    return ("fw:" + "|".join(key))[:200]


def _audit(st: State, entries: list, names, live: str) -> dict:
    """Group HFW lines (hidden kinds skipped) by flow, newest flow first."""
    for e in entries:
        if e.kind in SEV and SEV[e.kind] is None:
            continue
        src, dst, side, port = journal.flow(e)
        prog = _prog(e, names)[0]
        key = _flow_key(e)
        fl = st.flows.pop(key, None) or Flow(e, src, dst, side)
        st.flows[key] = fl                                     # newest at the end
        fl.n += 1
        fl.last, fl.entry, fl.verdict = e.ts, e, _verdict(e.kind, live, st.noscope)
        for name in prog.split(","):
            if name not in ("?", "-", "") and not vmnet.is_vm(name) \
                    and name not in fl.progs:
                fl.progs.append(name)
        if port and port not in fl.ports:
            fl.ports.appendleft(port)
        st.lines += 1
    while len(st.flows) > MAX_AUDIT:
        del st.flows[next(iter(st.flows))]                    # oldest flow out
    rows = [_flow_row(st, key, fl) for key, fl in reversed(st.flows.items())]
    return {"id": "audit", "title": f"audit {len(rows)} flows  ({st.lines} lines)",
            "type": "table", "columns": list(AUDIT_COLUMNS), "types": list(AUDIT_TYPES), "rows": rows}


def _progs(names) -> list:
    """Row `progs` (c = program card, core/ui.py): real program names only; a process
    in a shared cgroup (org.gnome.Shell/<comm>): the cgroup's program."""
    out = []
    for n in names:
        n = n.partition("/")[0]
        if n.endswith("?") or n.startswith("(") or not PROG_RE.fullmatch(n):
            continue
        if n not in out and len(out) < ROW_PROGS:
            out.append(n)
    return out


def _why_unknown(proto: str, uid: str, dst: str) -> str:
    """Why an outgoing line has no program (2026-11-07: a reason instead of a bare `?`).
    proto, uid as in the log line, dst = its DST field."""
    if proto not in ("tcp", "udp"):
        return f"{proto or '-'}: no tcp / udp socket to match (ss lists tcp / udp only)"
    if uid in ("", "-"):
        return "kernel (no socket owner in the log line)"
    try:
        a = ipaddress.ip_address(dst.strip("[]"))
    except ValueError:
        a = None
    if a is not None and (a.is_multicast or str(a) == "255.255.255.255"):
        return (f"discovery (multicast / broadcast), uid {uid}: one short send, the socket "
                "was gone before the ss poll")
    return f"short flow, uid {uid}: closed before the ss poll"


def _flow_row(st: State, key: tuple, fl: Flow) -> dict:
    kind, d, proto, uid, _src, _dst, iface = key
    vm = journal.vm_name(fl.entry) if journal.is_vm_kind(kind) else ""
    if fl.progs:
        prog = ",".join(fl.progs[:MAX_PROGS]) + ("+" if len(fl.progs) > MAX_PROGS else "")
    else:
        prog = {"fwd": vm or "-", "in": "-"}.get(d, "?")
    cell = prog
    if prog == "?" and uid != "-" and _user(st, uid):
        cell = f"? {_user(st, uid)}"                 # the user names a service (chrony ...)
    detail = [("count", f"{fl.n} line{'s' if fl.n != 1 else ''}, first {st.stamp(fl.first)}")]
    if fl.ports:
        detail.append((f"{fl.side} ports", " ".join(fl.ports) + ("  (newest first)"
                                                                 if len(fl.ports) > 1 else "")))
    if len(fl.progs) > 1:
        detail.append(("programs", ", ".join(fl.progs)))
    if prog == "?":
        detail.append(("why ?", _why_unknown(proto, uid, fl.entry.fields.get("DST", ""))))
        if uid != "-":
            detail.append(("uid", _uid_note(st, uid)))
    for name in fl.progs:
        if name.endswith("?") and name in st.guesses:
            detail.append(("guess", st.guesses[name]))
    if KERNEL in fl.progs:
        detail.append(("(kernel)", APP_OTHER[KERNEL][2]))
    detail.append(("last line", "fields below"))
    sev = kind_sev(kind) or "ok"
    if kind == "out_leak":
        sev = leak_sev(None, fl.verdict)
        if fl.verdict == "block":
            detail.insert(1, ("blocked", BLOCKED_NOTE))
    row = {"cells": [_when(fl.last), str(fl.n), d, fl.verdict, proto, uid, cell,
                     fl.src, fl.dst, iface],
           "sev": sev, "tone": _tone(fl.verdict),
           "id": "|".join(key), "ref": _ref(key),
           "detail": [{"k": k, "v": v} for k, v in detail]
                     + _audit_detail(st, fl.entry, fl.verdict)}
    ip = _remote(fl.entry)
    if ip:
        row["ip"] = ip
    if _progs(fl.progs):
        row["progs"] = _progs(fl.progs)
    elif vmnet.domain(vm):
        row["progs"] = [vmnet.domain(vm)]   # c = card: the VM's domain (its QEMU, unit, flows)
    return row


def _vpn(st: State, checks: list, wall: float) -> tuple:
    """Every tick: handshake + transfer. -> (kv items, summary text, tunnel up)."""
    t = st.tunnel
    res = st.cmd("wg", "show", t, "latest-handshakes")
    st.userspace = False
    if res.rc != 0:
        st.prev_tx, st.tx_ts, st.sending = None, None, False
        if userspace(st.sysnet, t):
            st.userspace = True
            return ([_item("tunnel", f"{t} up (userspace)", tone="green"),
                     _item("wg data", "none: tun device, wg show cannot read it")],
                    f"{t} up | userspace", True)
        _chk(checks, f"tunnel_down:{t}", "warn", f"{t} down", _fail(res))
        return [_item("tunnel", f"{t} down ({_fail(res)})", "warn")], f"{t} down", False
    hs = vpn.handshake(res.out)
    items = [_item("tunnel", f"{t} up", tone="green")]

    res = st.cmd("wg", "show", t, "transfer")
    rx, tx = vpn.transfer(res.out) if res.rc == 0 else (None, None)
    ts = st.seen_ts.get(("wg", "show", t, "transfer"))
    if ts is None or ts != st.tx_ts:           # read less often than collect: a new sample
        st.sending = tx is not None and st.prev_tx is not None and tx > st.prev_tx
        st.prev_tx, st.tx_ts = tx, ts
    sending = st.sending

    if hs == 0:
        sev = "warn" if sending else "info"
        items.append(_item("handshake", "never", sev))
        if sev != "ok":
            _chk(checks, f"no_handshake:{t}", sev, "no handshake",
                 "tx growing" if sending else "idle")
        hs_text = "hs never"
    else:
        age = max(0, wall - hs)
        if age > HS_STALE and sending:
            items.append(_item("handshake", f"{_age(age)} ago, sending", "crit"))
            detail = f"last handshake {_age(age)} ago, tx growing (keys rejected after 180 s)"
            _chk(checks, f"handshake_stale:{t}", "crit", "handshake stale", detail)
        elif age > HS_STALE:
            items.append(_item("handshake", f"{_age(age)} ago (idle)"))
        else:
            items.append(_item("handshake", f"{_age(age)} ago", tone="green"))
        hs_text = f"hs {_age(age)}"
    if rx is not None:                 # since the tunnel came up: received / sent
        items.append(_item("recv / sent", f"{_human(rx)}B / {_human(tx)}B"))
    return items, f"{t} up | {hs_text}", True


def _endpoint(st: State) -> dict:
    res = st.cmd("wg", "show", st.tunnel, "endpoints")
    if res.rc != 0:
        return _item("endpoint", _fail(res))
    ep = vpn.endpoint(res.out)
    return _item("endpoint", ep, ip=_ip(conns.split(ep)[0]))


def _live_mark(st: State, bad: list):
    """Live fwmark; unreadable (rc != 0) -> None + the reason in bad: no mismatch claim."""
    res = st.cmd("wg", "show", st.tunnel, "fwmark")
    if res.rc != 0:
        bad.append(_fail(res))
        return None
    return vpn.fwmark(res.out)


def _stale(st: State) -> bool:
    """A tunnel-dependent slow sample (endpoint, live fwmark, wg_fwmark set) is older
    than the sample that showed the last up / down (2026-11-03, host: after a reconnect
    the slow sources read the net unit's 'tunnel down' sample and kept it 30 s ->
    false fwmark crit)."""
    if st.changed is None:
        return False
    for argv in _tunnel_argvs(st):
        ts = st.seen_ts.get(argv)
        if ts is not None and ts < st.changed:
            return True
    return False


def _tunnel_argvs(st: State) -> tuple:
    t = st.tunnel
    return (("wg", "show", t, "endpoints"), ("wg", "show", t, "fwmark"),
            ("nft", "-j", "list", "set", *TABLE, "wg_fwmark"))


def _slow(st: State, up: bool) -> tuple:
    """Rarely changing sources: endpoint, fwmark (live + set), kill switch table.

    Run every SLOW s and when the tunnel goes up / down (collect). Their items
    and checks are kept and shown every tick until the next run. Samples of the
    tunnel-dependent ones older than the change (_stale): no claim, run again next tick.
    -> (endpoint item or None, items, checks).
    """
    checks, items, ep, mark, bad, unread = [], [], None, None, [], []
    kernel = up and not st.userspace   # userspace tunnel: no endpoint / live mark from wg
    for argv in _tunnel_argvs(st):
        st.seen_ts.pop(argv, None)     # _stale: only what this run read
    if kernel:
        ep = _safe(lambda: _endpoint(st), "wg", checks,
                   lambda e: _item("endpoint", e, "warn"))
        mark = _safe(lambda: _live_mark(st, unread), "wg", checks, bad.append)
    fw_checks = []
    if bad:                            # live fwmark parse error: no mismatch claim
        fm = _item("fwmark", f"live: {bad[0]}", "warn")
    elif unread:                       # live fwmark unreadable: no mismatch claim
        fm = _item("fwmark", f"live: {unread[0]}", "info")
    else:
        fm = _safe(lambda: _fwmark(st, mark, kernel, fw_checks), "fwmark", fw_checks,
                   lambda e: _item("fwmark", e, "warn"))
    st.slow_wait = kernel and _stale(st)
    if st.slow_wait:                   # from before the change: wait, claim nothing
        checks, ep = [], None
        fm = _item("fwmark", "waiting for a net unit sample newer than the tunnel change")
    else:
        checks += fw_checks
    if fm:
        items.append(fm)
    ks = st.cmd("nft", "-j", "-t", "list", "table", *KS_TABLE)
    items.append(_safe(lambda: _killswitch(st, checks, ks), "killswitch", checks,
                       lambda e: _item("kill switch", e, "warn")))
    items.append(_safe(lambda: _vpn_api(st, checks, ks), "vpn_api", checks,
                       lambda e: _item("vpn api", e, "warn")))
    return ep, items, checks


def _fwmark(st: State, mark, tunnel_up: bool, checks: list) -> dict | None:
    res = st.cmd("nft", "-j", "list", "set", *TABLE, "wg_fwmark")
    if res.rc != 0:
        if tunnel_up:
            _chk(checks, "fwmark_set", "crit", "wg_fwmark set missing", _fail(res))
            return _item("fwmark", f"set: {_fail(res)}", "crit")
        return None
    elems = nft.set_elems(res.out)
    if not tunnel_up:
        return _item("fwmark", "set " + (", ".join(hex(e) for e in elems) or "empty"))
    if mark is not None and mark in elems:
        return _item("fwmark", f"{hex(mark)} (in set)", tone="green")
    live = hex(mark) if mark is not None else "off"
    text = f"live {live}, set {', '.join(hex(e) for e in elems) or 'empty'}"
    _chk(checks, "fwmark", "crit", "fwmark mismatch", text)
    return _item("fwmark", text, "crit")


def _killswitch(st: State, checks: list, res) -> dict:
    """VPN kill switch = its nftables table (Mullvad: inet mullvad, kept while
    disconnected by lockdown mode). Drop policy on input, output, forward = on.
    Missing or open: warn (hostfw still rejects leaks in enforce)."""
    name = " ".join(KS_TABLE)
    if res.rc != 0:
        why = "missing" if nft.missing(res.err) else _fail(res)
        _chk(checks, "killswitch", "warn", f"kill switch {why}",
             f"table {name}: {why} (VPN app not running, or lockdown mode off "
             "while disconnected)")
        return _item("kill switch", f"{name} {why}", "warn")
    pol = nft.policies(res.out)
    open_ = [h for h in KS_HOOKS if pol.get(h) != "drop"]
    if open_:
        text = f"{name}: no drop policy on {', '.join(open_)}"
        _chk(checks, "killswitch", "warn", "kill switch open", text)
        return _item("kill switch", text, "warn")
    return _item("kill switch", f"{name} (drop)", tone="green")


def _vpn_api(st: State, checks: list, ks) -> dict:
    """Mullvad's API address (its kill switch rule, only there while not connected,
    kept from the last time seen) in hostfw's vpn_api4? Not: warn, the daemon's API
    calls outside the tunnel are blocked (out_leak) until `sudo hostfw api-update`."""
    if ks.rc == 0:
        try:
            seen = nft.api_addrs(ks.out)
        except ValueError:
            seen = []                  # the kill switch row reports it
        if seen:
            st.api_seen = (tuple(seen), st.wall())
    res = st.cmd("nft", "-j", "list", "set", *TABLE, "vpn_api4")
    if res.rc != 0:
        return _item("vpn api", f"vpn_api4: {_fail(res)}", "warn")    # table: hostfw box
    have = nft.addr_elems(res.out)
    if st.api_seen is None:
        return _item("vpn api", f"vpn_api4 {', '.join(have) or 'empty'} (Mullvad's not "
                     "seen yet: shown only while not connected)")
    want, ts = st.api_seen
    if all(a in have for a in want):
        return _item("vpn api", f"{', '.join(want)} (in vpn_api4)", tone="green",
                     ip=want[0])
    text = (f"Mullvad {', '.join(want)} (seen {st.hms(ts)}), "
            f"vpn_api4 {', '.join(have) or 'empty'}")
    _chk(checks, "vpn_api", "warn", "VPN API address changed",
         f"{text}. Not connected: sudo hostfw api-update")
    return _item("vpn api", text, "warn", ip=want[0])


def _uptime(st: State) -> float | None:
    try:
        with open(st.uptime_file, "rb") as f:
            return float(f.read(64).split()[0])
    except (OSError, ValueError, IndexError):
        return None


def _scan(st: State, *args) -> tuple:
    """Boot journal query with -g. -> (entries, problem or '')."""
    res = st.cmd("journalctl", "-b", "0", "_TRANSPORT=kernel", "-o", "json",
                 "--output-fields=MESSAGE", "-q", "--no-pager", *args, timeout=BOOT_TIMEOUT)
    cut = res.timed_out or res.truncated
    if res.rc != 0 and not cut and (res.out.strip() or res.err.strip()):
        return [], _fail(res)                          # rc 1, no output: no match
    entries, _cursor, _bad = journal.parse(res.out)
    return entries, ("cut" if cut else "")


def _boot_scan(st: State) -> None:
    """Once at start: leak lines and the first tunnel flow of this boot.

    The live reader starts at the newest entry, so leaks from before sectop
    started (pre-connect window) would never reach the out_leak box.
    """
    up = _uptime(st)
    st.boot = st.wall() - up if up is not None else None
    try:
        first, err1 = _scan(st, "--grep=^HFW-OUT-NEW:", "-n", "+1")
        leaks, err2 = _scan(st, "--grep=^HFW-OUT-LEAK:")
    except (ValueError, KeyError, TypeError) as e:
        st.boot_note = f"boot scan: {type(e).__name__}"
        return
    known = not err1
    st.tunnel_first = first[0].ts if first else None
    for e in leaks:
        if e.kind != "out_leak":
            continue
        st.leak_seen.add(e.cursor)
        if not known:
            ctx = "unknown"
        elif st.tunnel_first is None or e.ts < st.tunnel_first:
            ctx = "pre-connect"
        else:
            ctx = "after connect"
        st.leaks.appendleft((e, ctx))
    problems = [f"{what} {err}" for what, err in (("first flow", err1), ("leaks", err2)) if err]
    st.boot_note = "boot scan: " + ", ".join(problems) if problems else ""


def _leak_box(st: State, entries: list, up: bool, total, live: str, wall: float) -> dict:
    """out_leak box: boot scan + live leak lines, newest first, with context at line time."""
    st.track.add(wall, up)
    if st.tunnel_first is None:
        news = [e.ts for e in entries if e.kind == "out_new"]
        if news:
            st.tunnel_first = min(news)   # before the leak lines: journal order is not ts order
    st.tick_ctx = []
    for e in entries:
        if e.kind != "out_leak" or e.cursor in st.leak_seen:
            continue
        ctx = _line_ctx(st, e.ts)
        st.tick_ctx.append(ctx)
        st.leaks.appendleft((e, ctx))
    rows = []
    for e, ctx in list(st.leaks)[:LEAK_ROWS]:
        f = e.fields
        detail = [("meaning", CONTEXT_NOTE[ctx])]
        verdict = _verdict(e.kind, live, st.noscope)
        sev = leak_sev(ctx, verdict)
        if sev == "warn":
            detail.append(("blocked", BLOCKED_NOTE))
        if st.boot is not None:
            detail.append(("after boot", _since(e.ts - st.boot)))
        rows.append({
            "cells": [_when(e.ts), f.get("UID") or "-", f.get("PROTO", "-").lower(),
                      journal.dst(e), f.get("OUT") or "-",
                      ctx + (", blocked" if sev == "warn" else "")],
            "sev": sev, "tone": _tone(verdict), "ref": _ref(_flow_key(e)),
            "detail": [{"k": k, "v": v} for k, v in detail] + _audit_detail(st, e, verdict)})
        if _ip(f.get("DST", "")):
            rows[-1]["ip"] = _ip(f["DST"])
    title = f"out_leak {total if total is not None else '?'}"
    if len(st.leaks) > LEAK_ROWS:
        title += f"  (newest {LEAK_ROWS} of {len(st.leaks)} lines)"
    if st.boot_note:
        title += f"  ({st.boot_note})"
    sev = worst(*(r["sev"] for r in rows if r["sev"] != "info")) if rows else "ok"
    return {"id": "leak", "title": title, "type": "table", "columns": list(LEAK_COLUMNS), "types": list(LEAK_TYPES),
            "rows": rows, "sev": sev}


def _audit_detail(st: State, e, verdict: str) -> list:
    """Shown on enter: rule, verdict meaning, full time, every log field."""
    rule = e.kind + (f"  {st.comments[e.kind]}" if st.comments.get(e.kind) else "")
    out = [("rule", rule), ("verdict", f"{verdict}  {VERDICT_NOTE[verdict]}"),
           ("time", st.stamp(e.ts)), ("prefix", e.code)]
    out += [(k, v) for k, v in e.fields.items() if v]
    if e.flags:
        out.append(("flags", " ".join(e.flags)))
    return [{"k": k, "v": v} for k, v in out]


def _conns(st: State, checks: list) -> tuple:
    """-> (open sockets, error or ''). Sockets of a shared cgroup renamed (_name_shared)."""
    res = st.cmd("ss", "-tunaeH", "--cgroup", "state", "established")
    if res.rc != 0:
        _chk(checks, "ss", "warn", "ss error", _fail(res))
        return [], _fail(res)
    return _name_shared(st, conns.parse(res.out)), ""


class Peer:
    """One remote address: logged lines (audit) + open sockets (ss)."""

    def __init__(self, ts):
        self.first = self.last = ts
        self.new = self.drop = 0
        self.verdicts = collections.Counter()
        self.progs, self.uids, self.ports, self.ifaces = [], [], [], []


def _addr(text: str):
    """Remote address worth listing, or None (loopback, multicast, broadcast, junk)."""
    try:
        a = ipaddress.ip_address(text)
    except ValueError:
        return None
    if a.is_loopback or a.is_multicast or a.is_unspecified or str(a) == "255.255.255.255":
        return None
    return a


def _scope(a) -> str:
    if a.is_global:
        return "public"
    if a.version == 4 and a in CGNAT:
        return "shared (CGNAT)"
    if a.is_link_local:
        return "link-local"
    if a.version == 6 and a in ULA:
        return "unique local (ULA)"
    return "private" if a.is_private else "special"


def _add(lst: list, value: str, limit: int = MAX_SOCKS) -> None:
    if value and value not in lst and len(lst) < limit:
        lst.append(value)


def _peer(st: State, ip: str, ts: float) -> Peer:
    p = st.peers.pop(ip, None) or Peer(ts)
    st.peers[ip] = p                                        # most recent at the end
    p.last = max(p.last, ts)
    return p


def _peers(st: State, entries: list, cs: list, err: str, live: str, wall: float,
           names=None) -> dict:
    """peers box: one row per remote address, from log lines and open sockets."""
    names = names if names is not None else conns.index(cs)
    for e in entries:
        if e.kind in SEV and SEV[e.kind] is None:
            continue
        f = e.fields
        inbound = e.dir == "in"
        a = _addr(f.get("SRC" if inbound else "DST", ""))
        if a is None:
            continue
        p = _peer(st, str(a), e.ts)
        verdict = _verdict(e.kind, live, st.noscope)
        p.verdicts[verdict] += 1
        if verdict == "allow":
            p.new += 1
        else:
            p.drop += 1
        prog, iface = _prog(e, names)
        for name in prog.split(","):
            if _real(name):                                 # no guesses: they feed Names
                _add(p.progs, name)
        _add(p.uids, f.get("UID", ""))
        _add(p.ports, f.get("SPT" if inbound else "DPT", ""))
        _add(p.ifaces, iface)
    socks = collections.defaultdict(list)
    for c in cs:
        host, port = conns.split(c.peer)
        a = _addr(host)
        if a is None:
            continue
        socks[str(a)].append(c)
        p = _peer(st, str(a), wall)
        for name in c.procs:
            if _real(name):
                _add(p.progs, name)
        _add(p.ports, port)
    while len(st.peers) > MAX_PEERS:
        del st.peers[next(iter(st.peers))]                  # least recently seen out
    order = sorted(sorted(st.peers.items()), reverse=True,     # open first, then newest
                   key=lambda kv: (len(socks[kv[0]]) > 0, kv[1].last, len(socks[kv[0]])))
    rows = [_peer_row(st, ip, p, socks[ip]) for ip, p in order]
    n_open = sum(len(v) for v in socks.values())
    title = f"peers {len(rows)}  {n_open} open" + (f"  (ss: {err})" if err else "")
    return {"id": "peers", "title": title, "type": "table", "columns": list(PEER_COLUMNS), "types": list(PEER_TYPES),
            "rows": rows, "sev": "warn" if err else "ok"}


def _peer_row(st: State, ip: str, p: Peer, socks: list) -> dict:
    progs = p.progs[:MAX_PROGS]
    prog = ",".join(progs) + ("+" if len(p.progs) > MAX_PROGS else "") if progs else "?"
    if p.drop and not (p.new or socks):
        tone = "red"                                        # only dropped / blocked
    else:
        tone = "blue" if p.new or socks else "plain"
    detail = [("scope", _scope(ipaddress.ip_address(ip))),
              ("open now", f"{len(socks)} socket{'s' if len(socks) != 1 else ''}")]
    for c in socks[:MAX_SOCKS]:
        detail.append(("socket", f"{c.proto} {c.local} -> {c.peer}  "
                                 f"{','.join(c.procs) or '-'}"))
    detail += [("logged", f"{p.new} new flows, {p.drop} dropped / blocked lines"),
               ("verdicts", ", ".join(f"{v} {n}" for v, n in p.verdicts.most_common()) or "-"),
               ("first seen", st.stamp(p.first)), ("last seen", st.stamp(p.last)),
               ("programs", ", ".join(p.progs) or "-"), ("uids", ", ".join(p.uids) or "-"),
               ("ports", ", ".join(p.ports) or "-"), ("ifaces", ", ".join(p.ifaces) or "-")]
    row = {"cells": [ip, str(len(socks)), str(p.new), str(p.drop), prog, _when(p.last)],
           "tone": tone, "id": ip, "ip": ip, "detail": [{"k": k, "v": v} for k, v in detail]}
    if _progs(p.progs):
        row["progs"] = _progs(p.progs)
    return row


class App:
    """One program: logged lines (audit) + open sockets (ss)."""

    def __init__(self, ts):
        self.first = self.last = ts
        self.out = self.block = self.inb = 0       # logged lines
        self.kinds = collections.Counter()
        self.peers = collections.Counter()         # remote address -> logged lines
        self.uids = []


def _app_keys(e, prog: str) -> list:
    """Program keys of one log line: names from ss, '? uid N' when not matched,
    (inbound) / vm or the bridge's VM name / (forward) for lines without a program."""
    if e.dir == "in":
        return ["(inbound)"]
    if e.dir == "fwd":
        return [journal.vm_name(e) if journal.is_vm_kind(e.kind) else "(forward)"]
    names = [n for n in prog.split(",") if n not in ("?", "-", "")]
    return names or [f"? uid {e.fields.get('UID') or '-'}"]


def _app(st: State, key: str, ts: float) -> App:
    a = st.apps.pop(key, None) or App(ts)
    st.apps[key] = a                                        # most recent at the end
    a.last = max(a.last, ts)
    return a


def _apps(st: State, entries: list, cs: list, live: str, wall: float,
          names=None) -> dict:
    """programs box: one row per program, from log lines and open sockets."""
    names = names if names is not None else conns.index(cs)
    for e in entries:
        if e.kind in SEV and SEV[e.kind] is None:
            continue
        prog, _iface = _prog(e, names)
        remote = _remote(e)
        verdict = _verdict(e.kind, live, st.noscope)
        for key in _app_keys(e, prog):
            a = _app(st, key, e.ts)
            if e.dir == "in":
                a.inb += 1
            elif verdict == "allow":
                a.out += 1
            else:
                a.block += 1
            a.kinds[e.kind] += 1
            if remote and (remote in a.peers or len(a.peers) < MAX_APP_PEERS):
                a.peers[remote] += 1
            _add(a.uids, e.fields.get("UID", ""))
    socks = collections.defaultdict(list)
    for c in cs:
        for name in c.procs:
            socks[name].append(c)
            a = _app(st, name, wall)
            host = conns.split(c.peer)[0]
            if _addr(host) is not None and (host in a.peers or len(a.peers) < MAX_APP_PEERS):
                a.peers[host] += 0                          # known peer, no logged line
    while len(st.apps) > MAX_APPS:
        del st.apps[next(iter(st.apps))]                    # least recently seen out
    order = sorted(sorted(st.apps.items()), reverse=True,      # open first, then newest
                   key=lambda kv: (len(socks[kv[0]]) > 0, kv[1].last, len(socks[kv[0]])))
    rows = [_app_row(st, key, a, socks[key]) for key, a in order]
    n_open = sum(1 for key in st.apps if socks[key])
    return {"id": "programs", "title": f"programs {len(rows)}  {n_open} with open sockets",
            "type": "table", "columns": list(APP_COLUMNS), "types": list(APP_TYPES), "rows": rows}


def _app_row(st: State, key: str, a: App, socks: list) -> dict:
    other = APP_OTHER.get(key)
    if other:
        prog, pick, note = other
    elif vmnet.is_vm(key):
        prog, pick, note = key, key, f"traffic of the VM {vmnet.domain(key)}"
    elif key.startswith("? uid "):
        uid = key[len("? uid "):]
        user = "" if uid == "-" else _user(st, uid)
        prog, pick = (f"? {user}" if user else "?"), ("?" if uid == "-" else f"? {uid}")
        note = ("program unknown: kernel or no socket owner (no uid in the log line)"
                if uid == "-" else
                f"program unknown: uid {uid}{_named(st, uid)}, the flow closed before the next "
                "ss poll (a flow row's detail says why: short flow, discovery, not tcp / "
                "udp); " + _uid_note(st, uid))
    elif key.endswith("?") and "/" not in key:
        prog, pick = key, key
        note = st.guesses.get(key) or (f"guess: the flow closed before the next ss poll; "
                                       f"{key[:-1]} was the only program with sockets to "
                                       "its peer")
    else:
        prog, pick, note = key, key, ""
    shared = _shared_note(st, key, "warn" if socks else "ok")
    if a.block and not (a.out or a.inb or socks):
        tone = "red"                                        # only dropped / blocked
    else:
        tone = "blue" if a.out or socks else "plain"
    peers = sorted(a.peers.items(), key=lambda kv: (-kv[1], kv[0]))
    detail = []
    if note:
        detail.append(("note", note))
    detail += shared
    detail.append(("open now", f"{len(socks)} socket{'s' if len(socks) != 1 else ''}"))
    for c in socks[:MAX_SOCKS]:
        detail.append(("socket", f"{c.proto} {c.local} -> {c.peer}"))
    detail += [("logged", f"{a.out} allowed, {a.block} dropped / blocked, {a.inb} inbound lines"),
               ("kinds", ", ".join(f"{k} {n}" for k, n in a.kinds.most_common()) or "-"),
               ("peers", ", ".join(f"{ip} ({n or 'socket'})" for ip, n in peers[:MAX_SOCKS])
                or "-"),
               ("uids", ", ".join(a.uids) or "-"),
               ("first seen", st.stamp(a.first)), ("last seen", st.stamp(a.last))]
    uids = ",".join(a.uids[:MAX_PROGS]) + ("+" if len(a.uids) > MAX_PROGS else "")
    row = {"cells": [prog, uids or "-", str(len(socks)), str(a.out), str(a.block), str(a.inb),
                     str(len(a.peers)), _when(a.last)],
           "tone": tone, "id": key,
           "detail": [dict(zip(("k", "v", "sev"), d)) for d in detail]}
    if shared and socks:
        row["sev"] = "warn"            # yellow while open: system check shared_cgroup
    if PICK_RE.fullmatch(pick) and pick.strip():
        row["filter"] = pick                                # f follow / x hide (core/ui.py)
    if vmnet.is_vm(key):
        if vmnet.domain(key):
            row["progs"] = [vmnet.domain(key)]   # the domain: its QEMU process, unit, flows
    elif not other and not key.startswith("? uid ") and _progs([key]):
        row["progs"] = _progs([key])                        # c = program card
    return row


def _shared_note(st: State, key: str, sev: str) -> list:
    """Detail lines (k, v, sev) of a programs row from GNOME Shell's shared cgroup.
    sev: warn while the row has open sockets, else ok (the row is history)."""
    base, _sep, comm = key.partition("/")
    if not comm:
        return []
    if comm != "?":
        return [("shared cgroup", f"process {comm} runs in {base}'s cgroup, not in a scope "
                                  "of its own (name from the user helper)", sev),
                ("fix", "start it from its own unit (silverblue-privacy-hardening appunit); "
                        "system screen: check shared_cgroup")]
    strays = [procmod.label(c) for cg, c in st.shared.items()
              if c and procmod.program(cg) == base]
    out = [("shared cgroup", f"{base}'s cgroup also holds "
                             f"{'; '.join(strays) or 'processes not its own'}: the program "
                             "of this socket is unknown", sev)]
    if st.helper_notes:
        out.append(("user helper", "; ".join(st.helper_notes)[:200]))
    elif not st.users_seen():
        out.append(("user helper", "no data: sectop-user@<user>.service not running "
                                   "(docs/install.md)"))
    return out


def _note(items: list, key: str, err: str, value):
    items.append(_item(key, err, "warn"))
    return value


def _safe(fn, what: str, checks: list, default):
    """Parse errors in one source do not hide the others."""
    try:
        return fn()
    except (ValueError, KeyError, TypeError, IndexError) as e:
        err = f"{type(e).__name__}: {e}"
        _chk(checks, f"parse:{what}", "warn", f"{what} parse error", err)
        return default(err)


def _side(name: str) -> str:
    """Direction of a counter from its name: in / out / fwd (forwarded, VMs)."""
    if name in VM_DROPS:
        return "fwd"
    head = name.partition("_")[0]
    return head if head in ("in", "out", "fwd") else "out"


def _blocked(st: State, deltas: dict, now: float, live: str) -> dict:
    """hostfw item `blocked` (2026-11-28, was the blocked / tick spark): new packets of
    not-allowed counters (deny and zone kinds, not the hidden LAN noise) in the last
    WINDOW s, by direction."""
    n = {"in": 0, "out": 0, "fwd": 0}
    for name, d in deltas.items():
        if d > 0 and kind_sev(name):
            n[_side(name)] += d
    if any(n.values()):
        st.blocked.append((now, n["in"], n["out"], n["fwd"]))
    while st.blocked and st.blocked[0][0] <= now - WINDOW:
        st.blocked.popleft()
    t_in, t_out, t_fwd = (sum(b[i] for b in st.blocked) for i in (1, 2, 3))
    v = f"{t_in} in / {t_out} out" + (f" / {t_fwd} fwd" if t_fwd else "")
    return _item(BLOCKED_KEY, v)


# Alert detail per check (Snapshot check fields box / why / check, 2026-11-28): key
# family -> (box line, why this colour or None = by severity, what to check)
ADVICE = {
    "table": ("hostfw|table", "no hostfw table: this host has no egress filter of its own, "
              "only the firewalld zone", "sudo hostfw status; load it: sudo hostfw apply, "
              "then sudo hostfw enforce and sudo hostfw confirm"),
    "mode": ("hostfw|mode", "observe: not allowed traffic is only logged, not blocked, so "
             "a leak would leave", "sudo hostfw status (a test, or a rollback to observe?); "
             "back: sudo hostfw enforce, then sudo hostfw confirm within 3 min"),
    "boot_mode": ("hostfw|boot mode", None, "ls -l /etc/hostfw/mode: root's, not group / "
                  "other writable, at most 4 KiB"),
    "rollback_file": ("hostfw|rollback", None, "ls -l /run/hostfw/rollback; sudo hostfw status"),
    "rollback": ("hostfw|rollback", "a hostfw change waits for confirm: at the deadline "
                 "hostfw undoes it", "keep it: sudo hostfw confirm; else let it roll back"),
    "log_reader": ("hostfw|log reader", None, "new packets are still counted, their log "
                   "lines are not read: systemctl status sectop.service"),
    "tunnel_down": ("vpn|tunnel", None, "mullvad status; mullvad connect (the kill switch "
                    "and hostfw keep traffic in meanwhile)"),
    "no_handshake": ("vpn|handshake", None, "mullvad status; mullvad reconnect"),
    "handshake_stale": ("vpn|handshake", "no handshake for over 180 s while this host sends: "
                        "WireGuard rejects the keys, the tunnel is broken",
                        "mullvad status; mullvad reconnect"),
    "fwmark_set": ("vpn|fwmark", "no wg_fwmark set: hostfw cannot tell the VPN's own "
                   "relay packets from a leak", "sudo hostfw sync; sudo hostfw status"),
    "fwmark": ("vpn|fwmark", "the tunnel's mark is not in hostfw's wg_fwmark set: the "
               "VPN's relay packets look like a leak", "sudo hostfw sync (the NM dispatcher "
               "runs it on a new network)"),
    "killswitch": ("vpn|kill switch", "the VPN app's kill switch is missing or open; hostfw "
                   "in enforce still rejects leaks", "mullvad status; mullvad "
                   "lockdown-mode get (should be on)"),
    "vpn_api": ("vpn|vpn api", None, "mullvad disconnect; sudo hostfw api-update; "
                "mullvad connect"),
    "ss": ("programs", None, "programs and peers may be unnamed this tick: "
           "journalctl -u sectop.service -n 50"),
    "vm_table": ("hostfw|vm table", "the rules that keep VMs apart are not loaded",
                 "sudo systemctl restart harden-vmnet.service; journalctl -u harden-vmnet -n 20"),
    "vm_names": ("hostfw|vm table", "which VM a line is from is not known",
                 "ls -l /run/harden-vmnet; journalctl -u harden-vmnet-sync -n 20"),
    "parse": (None, "sectop could not read one source this tick: its box may be "
              "incomplete", "journalctl -u sectop.service -n 50 (the detail line says what)"),
}
# new:<kind>: why its colour (out_leak and in_vpn by context, below)
KIND_WHY = {
    "out_split": "a program tried to leave the tunnel (split tunneling): rejected in every "
                 "mode, still red",
    "out_dns": "DNS to a resolver that is not the VPN's: a DNS leak attempt",
    "out_noscope": "an app without its own scope (in GNOME Shell's cgroup) made a new flow",
    "fwd_vm_split": "a VM flow carried the split tunneling mark (it would leave around the "
                    "tunnel): rejected in every mode, still red",
    "fwd_vm_lan": "a VM sent to the LAN or outside the tunnel",
    "fwd_in": "forwarded traffic that is not from a VM",
    "vm_try": "a VM looked for another machine in its network (ARP, or a frame to it): nothing "
              "arrived; a program in it that looks around shows up here first",
    "vm_spoof": "a VM used a MAC or IPv4 address that is not its own: it pretended to be the "
                "host or another VM",
    "pair_deny": "somebody else on the bridge of two VMs that may talk, or one of them to "
                 "somebody else",
    "in_lan": "a new connection to this host from the LAN (the firewalld zone drops it)",
    "in_vpn": "a new connection to this host from the tunnel (the firewalld zone drops it)",
    "out_disco": "discovery chatter (mDNS, SSDP, LLMNR, ...): usually harmless",
    "out_share": "file sharing ports (SMB, NFS, ...): usually a program looking for shares",
    "out_lan": "this host to a LAN address that is not the router or an exception",
}
LEAK_WHY = {"crit": "it may have left outside the tunnel (mode observe or unknown)",
            "warn": "hostfw blocked it (enforce): an attempt, nothing left outside the tunnel",
            "info": "before the VPN connected this boot: expected for programs that start "
                    "early"}
NEW_CHECK = ("hostfw counters: enter on its row = the log card (every flow and packet "
             "this boot); the programs box shows which program")


def _advise(c: dict, live: str) -> dict:
    """A merged check + box / why / check (alert detail). Input not changed."""
    fam, _sep, rest = c["key"].partition(":")
    out = dict(c)
    if fam == "new":
        out.update(box_ref("counters", rest))
        if rest == "out_leak":
            why = LEAK_WHY.get(c["sev"])
        elif rest == "in_vpn" and c["sev"] == "info":
            why = (f"late replies from the tunnel's config service at a connect "
                   f"({SETUP_CTX})" if c["title"].endswith(f"({SETUP_CTX})")
                   else "late replies from peers this host talked to")
        else:
            why = KIND_WHY.get(rest)
        out["why"] = f"{rest}: {why}" if why else f"{rest}: {VERDICT_NOTE[_verdict(rest, live)]}"
        out["check"] = NEW_CHECK
        return out
    if fam == "hidden":
        out.update(box_ref("counters", rest))
        out["why"] = f"{rest}: many packets at once hide what else the VM tries"
        out["check"] = ("which VM: the title, or sudo harden-vmnet status; not you: shut the VM "
                        "down (virsh shutdown), look inside it from a copy of its disk")
        return out
    adv = ADVICE.get(fam)
    if adv is None:
        return out
    box, why, check = adv
    if fam == "mode" and live != "observe":
        why = ("the enforce chain is neither empty (observe) nor one reject rule (enforce): "
               "what hostfw does with not allowed traffic is unclear")
    if box:
        out.update(box_ref(*box.split("|", 1)))
    if why:
        out["why"] = why
    out["check"] = check
    return out


# hostfw rules list (2026-11-28): counter -> (what it matches, to where, for whom), in
# plain words; from hostfw.nft (silverblue-privacy-hardening firewall/docs/rules.md) and
# MATCH. Verdict and count come live (_verdict, the counter).
RULE = {
    "out_dns_vpn": ("DNS, tcp/udp 53 and 853", "the VPN's resolver, via the tunnel",
                    "any program"),
    "out_wg": ("the VPN's relay packets (WireGuard, VPN mark)", "the VPN relay, on the uplink",
               "the VPN daemon"),
    "out_vpn_api": ("https, tcp 443", "the VPN API address, on the uplink", "root (uid 0)"),
    "out_router_admin": ("the router's web page", "the router, while opened "
                         "(hostfw router-open)", "any program"),
    "out_lan_allow": ("anything", "LAN addresses set as exceptions (lan_allow4)",
                      "any program"),
    "out_lan_scan": ("a port / service scan (nmap)", "the LAN devices under scan, while it runs "
                     "(lan-scan.py --ports)", "the scan's own nmap service only"),
    "out_new": ("the first packets of each new connection", "outside, via the tunnel",
                "any program"),
    "fwd_vm_new": ("the first packets of each new VM connection", "outside, via the tunnel",
                   "VMs"),
    "out_dns": ("DNS, tcp/udp 53 and 853", "any resolver but the VPN's", "any program"),
    "out_disco": ("discovery: NetBIOS, SSDP, WS-Discovery, NAT-PMP, mDNS, LLMNR, Steam",
                  "the LAN / multicast", "any program"),
    "out_share": ("file sharing: FTP, RPC, SMB, AFP, NFS, TFTP", "anywhere but the VM bridge",
                  "any program"),
    "out_lan": ("anything", "private, link-local, CGNAT, multicast, broadcast addresses "
                "(not the router, not an exception)", "any program"),
    "out_leak": ("anything else", "outside, on the uplink around the tunnel", "any program"),
    "out_noscope": ("new connections", "anywhere", "apps in GNOME Shell's cgroup "
                    "(no scope of their own)"),
    "out_split": ("anything", "around the tunnel (split tunneling), not to a VM bridge",
                  "programs started with mullvad-exclude"),
    "fwd_vm_mss": ("the SYN and SYN-ACK of each new VM tcp connection",
                   "outside, via the tunnel (segment size clamped)", "VMs"),
    "fwd_vm_split": ("VM traffic with the split tunneling mark", "anywhere (it would take "
                     "the uplink)", "VMs"),
    "fwd_vm_lan": ("VM traffic", "the LAN / uplink, not via the tunnel", "VMs"),
    "fwd_in": ("new forwarded traffic", "onward, through this host",
               "anything that is not a VM"),
    "vm_try": ("ARP and frames of a VM", "a neighbour in its network", "VMs"),
    "vm_spoof": ("packets with a forged MAC or IPv4 address", "anywhere", "VMs"),
    "pair_deny": ("anything but the two VMs", "the bridge of a pair", "VMs"),
    "vm_other": ("IPv6, link-local IPv4, other protocols", "the host", "VMs"),
    "vm_cross": ("frames from VM port to VM port", "another VM", "VMs"),
    "in_noise": ("LAN broadcast / multicast", "this host, from the LAN", "LAN devices"),
    "in_disco": ("discovery ports (as out_disco)", "this host, any interface", "anyone"),
    "in_lan": ("new connections", "this host, from the LAN", "LAN devices"),
    "in_vpn": ("new connections", "this host, from the tunnel", "anyone via the VPN"),
}
VERDICT_WORD = {"allow": "allowed", "block": "blocked", "zone": "dropped (firewalld zone)",
                "pass": "logged only (observe)", "deny": "deny, mode unknown"}
SIDES = (("out", "out: this host to elsewhere"), ("fwd", "forward: through this host (VMs)"),
         ("in", "in: to this host"))
MAX_RULES = 32              # rule lines in the detail (MAX_DETAIL with the side headers)


def _rules_item(st: State, counters: dict, live: str) -> dict:
    """hostfw item `rules`: what each counter allows or blocks; enter = the list."""
    order = {n: i for i, n in enumerate(RULE)}
    names = sorted(counters, key=lambda n: (order.get(n, len(order)), n))
    verdicts = {n: _verdict(n, live, st.noscope) for n in names}
    n_by = collections.Counter(VERDICT_WORD[v] for v in verdicts.values())
    n_allow = sum(1 for v in verdicts.values() if v == "allow")
    value = f"{n_allow} allow / {len(names) - n_allow} deny"
    detail = [{"k": "counts", "v": f"{len(names)} counters: "
               + ", ".join(f"{c} {w}" for w, c in n_by.most_common())},
              {"k": "deny", "v": "not allowed: blocked, dropped or logged, by the mode"}]
    shown = 0
    for side, head in SIDES:
        mine = [n for n in names if _side(n) == side]
        if not mine:
            continue
        mine.sort(key=lambda n: (verdicts[n] != "allow", order.get(n, len(order)), n))
        detail.append({"k": "", "v": head})
        for n in mine:
            if shown >= MAX_RULES:
                break
            what, where, whom = RULE.get(n, (st.comments.get(n) or "not known to sectop",
                                            "-", "-"))
            pkts = counters[n][0]
            line = (f"{VERDICT_WORD[verdicts[n]]}, {pkts} pkt | {what} | to {where} | "
                    f"for {whom}")
            item = {"k": n, "v": line}
            if verdicts[n] != "allow" and pkts and kind_sev(n):
                item["sev"] = "info"                   # not allowed and seen: stands out
            detail.append(item)
            shown += 1
    if shown < len(names):
        detail.append({"k": "", "v": f"+{len(names) - shown} more: the counters box"})
    detail.append({"k": "count", "v": "packets since the table was loaded (this boot)"})
    return {"k": "rules", "v": value, "sev": "ok", "detail": detail}


MODE_WORD = {"enforce": "enforce = not allowed traffic is blocked (rejected) and logged",
             "observe": "observe = not allowed traffic is only logged, not blocked",
             "unknown": "unknown = the enforce chain is neither empty (observe) nor one "
                        "reject rule (enforce)"}
CHECK_STATUS = "sudo hostfw status (mode, rollback, sets, counters)"


def _explain(it: dict, live: str, noscope: str) -> dict:
    """A hostfw kv item + detail: meaning, this value in plain words, what to check
    (2026-11-28, enter on the row). Item not changed; the rules item has its own."""
    k, v = it["k"], it["v"]
    if it.get("detail"):
        return it
    lines = []
    if k == "table":
        lines = [("meaning", "hostfw's own nftables table (inet hostfw): this host's egress "
                             "filter, on top of the firewalld zone"),
                 ("this value", "loaded = its rules are in the kernel" if v == "loaded"
                  else f"{v} = no hostfw rules now, only the firewalld zone filters"),
                 ("check", CHECK_STATUS)]
    elif k == "mode":
        lines = [("meaning", "what hostfw does with traffic it does not allow"),
                 ("this value", MODE_WORD.get(v, v)),
                 ("check", "sudo hostfw status; to enforce: sudo hostfw enforce, then "
                           "sudo hostfw confirm within 3 min")]
    elif k == "noscope":
        lines = [("meaning", "out_noscope's own switch: new connections of apps in GNOME "
                             "Shell's cgroup (no scope of their own)"),
                 ("this value", {"enforce": "enforce = those are blocked and logged",
                                 "observe": "observe = those are only logged"}.get(
                                     v, "- = this ruleset has no such switch")),
                 ("check", "sudo hostfw noscope status")]
    elif k == "boot mode":
        lines = [("meaning", "/etc/hostfw/mode: the mode hostfw loads at boot (saved by "
                             "hostfw confirm)"),
                 ("this value", "- = no file: hostfw not set up for boot" if v == "-"
                  else (f"{v} = same as now" if v == live else
                        f"{v} = differs from now ({live}): after a reboot it is {v}")),
                 ("check", "keep the live mode for boot: sudo hostfw confirm")]
    elif k == "rollback":
        lines = [("meaning", "/run/hostfw/rollback: an undo waiting after hostfw enforce / "
                             "apply, unless confirmed"),
                 ("this value", "- = nothing waiting" if v == "-"
                  else f"{v} (not confirmed in time: hostfw runs the undo)"),
                 ("check", "keep the change: sudo hostfw confirm; " + CHECK_STATUS)]
    elif k == "vm table":
        lines = [("meaning", "nftables table bridge harden_vmnet: a VM reaches the host only, "
                             "under its own addresses (silverblue-privacy-hardening vmnet)"),
                 ("this value", "loaded = its rules are in the kernel" if v == "loaded" else v),
                 ("check", "sudo harden-vmnet status")]
    elif k == "log reader":
        lines = [("meaning", "sectop's reader of the kernel log lines hostfw writes "
                             "(HFW- prefix): the audit, programs and peers boxes"),
                 ("this value", "ok = reading" if v == "ok" else
                  f"{v} (counts still work, lines may be missing)"),
                 ("check", "systemctl status sectop.service")]
    elif k == BLOCKED_KEY:
        lines = [("meaning", "new packets of not-allowed counters in the last 10 min, by "
                             "direction (in, out, fwd = VMs); LAN noise (in_noise, in_disco) "
                             "not counted"),
                 ("this value", v + ", last 10 min" + ("" if live == "enforce" else
                                     f"; mode {live}: the out ones were logged, not blocked")),
                 ("check", "the counters box: rows with +new, enter = their log card; the "
                           "alerts box says which counter")]
    if not lines:
        return it
    return {**it, "detail": [{"k": a, "v": b} for a, b in lines]}


# --- module API -----------------------------------------------------------

def init(cfg: dict) -> State:
    unknown = set(cfg) - OPTIONS
    if unknown:
        raise ValueError(f"unknown option(s): {', '.join(sorted(unknown))}")
    tunnel = cfg.get("tunnel", DEFAULT_TUNNEL)
    hold = cfg.get("hold", HOLD)
    gateway = cfg.get("gateway", DEFAULT_GATEWAY)
    if not isinstance(tunnel, str) or not IFACE_RE.fullmatch(tunnel):
        raise ValueError("tunnel: interface name required")
    try:
        gateway = str(ipaddress.ip_address(gateway if isinstance(gateway, str) else ""))
    except ValueError:
        raise ValueError("gateway: IP address required") from None
    if hold is not None and (isinstance(hold, bool) or not isinstance(hold, (int, float))
                             or not 0 <= hold <= 3600):
        raise ValueError("hold: seconds 0..3600 required")
    st = State(tunnel=tunnel, hold=None if hold is None else float(hold), gateway=gateway)
    _boot_scan(st)
    return st


def collect(st: State, ctx) -> dict:
    now, wall = st.mono(), st.wall()
    checks, panels = [], []
    st.shared, st.helper, st.helper_notes = {}, None, []

    fw_items, counters, live = _safe(lambda: _hostfw(st, checks), "nft", checks,
                                     lambda e: ([_item("table", e, "warn")], None, "?"))
    counters = _safe(lambda: _vm_table(st, checks, fw_items, counters), "vm table", checks,
                     lambda e: counters)
    events, entries = _safe(lambda: _events(st, checks, fw_items, ctx, live), "journal", checks,
                            lambda e: _note(fw_items, "log reader", e, ([], [])))
    _recent(st, entries)
    totals, deltas = _safe(lambda: _deltas(st, counters), "counters", checks,
                           lambda e: ({}, {}))

    vpn_items, vpn_text, up = _safe(
        lambda: _vpn(st, checks, wall), "wg", checks,
        lambda e: ([_item("tunnel", e, "warn")], f"{st.tunnel} ?", False))
    if st.slow_up is not None and (up, st.userspace) != st.slow_up:
        hs = st.seen_ts.get(("wg", "show", st.tunnel, "latest-handshakes"))
        st.changed = hs if hs is not None else wall     # the sample that showed it
    if (st.slow_at is None or now >= st.slow_at or (up, st.userspace) != st.slow_up
            or st.slow_wait):
        st.slow = _slow(st, up)
        st.slow_at, st.slow_up = now + SLOW, (up, st.userspace)
    ep, slow_items, slow_checks = st.slow
    checks += slow_checks
    vpn_items = vpn_items[:1] + ([ep] if ep else []) + vpn_items[1:] + slow_items

    # the leak box sets the first tunnel flow, the tunnel track and this tick's leak
    # contexts: before the out_leak check
    leak = _safe(lambda: _leak_box(st, entries, up, totals.get("out_leak"), live, wall),
                 "leak", checks,
                 lambda e: {"id": "leak", "title": f"out_leak: {e}", "type": "table",
                            "columns": list(LEAK_COLUMNS), "types": list(LEAK_TYPES), "rows": [], "sev": "warn"})
    cs, ss_err = _safe(lambda: _conns(st, checks), "ss", checks, lambda e: ([], e))
    names = Names(st, cs)
    vpn_in = _safe(lambda: _in_vpn(st, entries, cs), "in_vpn", checks,
                   lambda e: ("warn", e, ""))
    _new_checks(st, deltas, up, vpn_in, now, checks, live, wall, entries)
    _safe(lambda: _hidden(st, counters, entries, ctx.journal_up and not ctx.journal_dropped,
                          wall, checks, st.hold), "hidden", checks, lambda e: None)
    fw_items.append(_safe(lambda: _blocked(st, deltas, now, live), "counters", checks,
                          lambda e: _item(BLOCKED_KEY, e, "warn")))
    table = _safe(lambda: _counter_panel(st, counters, deltas, now, live), "counters", checks,
                  lambda e: None)

    if counters is not None:
        fw_items.append(_safe(lambda: _rules_item(st, counters, live), "counters", checks,
                              lambda e: _item("rules", e, "warn")))
    fw_items = [_explain(it, live, st.noscope) for it in fw_items]
    panels.append({"id": "hostfw", "title": "hostfw", "type": "kv", "items": fw_items,
                   "sev": worst(*(i["sev"] for i in fw_items))})
    panels.append({"id": "vpn", "title": "vpn", "type": "kv", "items": vpn_items,
                   "sev": worst(*(i["sev"] for i in vpn_items))})
    if table:
        panels.append(table)
    panels.append(leak)
    panels.append(_safe(lambda: _apps(st, entries, cs, live, wall, names), "programs", checks,
                        lambda e: {"id": "programs", "title": f"programs: {e}",
                                   "type": "table", "columns": list(APP_COLUMNS), "types": list(APP_TYPES), "rows": [],
                                   "sev": "warn"}))
    panels.append(_safe(lambda: _peers(st, entries, cs, ss_err, live, wall, names), "peers",
                        checks,
                        lambda e: {"id": "peers", "title": f"peers: {e}", "type": "table",
                                   "columns": list(PEER_COLUMNS), "types": list(PEER_TYPES), "rows": [], "sev": "warn"}))
    audit = _safe(lambda: _audit(st, entries, names, live), "audit", checks,
                  lambda e: {"id": "audit", "title": f"audit: {e}", "type": "table",
                             "columns": list(AUDIT_COLUMNS), "types": list(AUDIT_TYPES), "rows": [], "sev": "warn"})
    audit["width"] = "full"                  # most columns: a row of its own, at the bottom
    panels.append(audit)

    checks = [_advise(c, live) for c in _merge(checks)]
    status = worst(*(c["sev"] for c in checks))
    n_leak = totals.get("out_leak")
    summary = " | ".join([live, vpn_text, f"leak {n_leak if n_leak is not None else '?'}"])
    problems = [c["title"] for c in checks if c["sev"] in ("warn", "crit")]
    if problems:
        summary += " | " + ", ".join(problems[:3])
    return {"v": 2, "status": status, "summary": summary, "panels": panels, "events": events,
            "checks": checks}
