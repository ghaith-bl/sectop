"""ports: every open port, in and out, by program (screen 4). docs/modules/ports.md

- in: TCP listeners and unconnected UDP sockets: port, open to (any address, one address,
  loopback), program, user, system or mine.
- out: programs and the remote ports they use: open sockets now + allowed new flows from
  hostfw's log lines (HFW-OUT-NEW ...), so a flow that closed before ss ran shows too.
  peek(): a line with an unknown socket is looked up at once, not at the next collect.
- names: the socket's systemd unit (ss). The kernel part (core/flowd.py, docs/flows.md, if
  installed) names what ss came too late for, and which program it was in a terminal or a
  login session; ports that were open between two collects come from it too.

expected / NEW: against the list the admin accepted (core/ports.py). NEW and open to the
network = red; NEW on loopback, on a port the kernel picked, or a program on a new remote
port = yellow. No list yet: nothing is judged ("not set").

Sources: `ss -tunaeH --cgroup` per collect and peek, no privilege; the journal follower;
/run/sectop-flows/flows.json; /proc for user names and the uid guess. The host's network namespace only.
"""

import collections
import ipaddress
import pwd
import re
import time
from dataclasses import dataclass, field

from core import dynuser, flowd, netd, userd, vmnet
from core import ports as known
from core import proc as procmod
from core.config import ConfigError
from core.module import MAX_ROWS, PICK_RE, PROG_RE, box_ref
from core.run import run as _run
from modules.firewall import conns, journal
from modules.firewall.shared import name_shared

NAME = "ports"
INTERVAL = 5.0             # peek() names a flow that is over before the next collect
JOURNAL = {"groups": [["_TRANSPORT=kernel"], flowd.JOURNAL_GROUP],
           "fields": flowd.JOURNAL_FIELDS}
BACKLOG = True             # program starts from before sectop: names of what runs already
TIMEOUT = 1.0
PEEK_TIMEOUT = 0.5
RANGE_FILE = "/proc/sys/net/ipv4/ip_local_port_range"
RANGE_DEFAULT = 32768
SETTLE = 10.0              # a socket on a port the kernel picked counts after this long: a
                           # client that waits for one UDP answer looks the same
GONE_KEEP = 3600.0         # a NEW listener that closed stays in the box this long
HOLD = 600.0
SOCK_KEEP = 30.0           # closed sockets remembered to name late log lines
MAX_SOCK = 4096
MAX_OUT = 400
MAX_CHECKS = 50
MAX_LIST = 10
MAX_PEERS = 100            # out: servers kept per row, MAX_LIST a line in the detail
MAX_VIA = 200
ACCEPT = "sudo ./install.sh --ports-accept (the admin's sectop clone)"
WAIT = 4.0                 # a line or a socket without a name waits for its event: the report
                           # is up to 0.2 s behind the kernel, a restart takes a second
TCP_BEFORE, UDP_BEFORE = 10.0, 120.0    # the event is at most this old at its log line
MAX_COOKIES = 20000
MAX_EVENTS = 20000
FLOW_SEV = {"flows_early": "warn"}      # the other problems of the kernel part: crit
GUEST = "/machine.slice/"             # cgroup of a VM's forwarded lines (no socket here)
ALLOWED = ("out_new", "out_router_admin", "out_lan_allow", "out_lan_scan", "fwd_vm_new")
LOGIN_UIDS = range(1000, 60514)       # people: login.defs + systemd-homed (systemd UIDS-GIDS)
OWN_DYNAMIC = {dynuser.hashed_uid(n): n for n in ("sectop-whois",)}
IN_COLUMNS = ["proto", "port", "open to", "program", "user", "owner", "state", "seen"]
IN_TYPES = ["text"] * 7 + ["age"]
OUT_COLUMNS = ["program", "user", "owner", "to port", "via", "open", "flows", "state", "last"]
OUT_TYPES = ["text"] * 5 + ["num", "num", "text", "age"]
STATE_TEXT = {"expected": "expected", "new": "NEW", "unset": "not set"}


@dataclass(frozen=True)
class Sock:
    proto: str
    state: str
    local: str
    peer: str
    uid: str
    cgroup: str
    ino: int
    procs: tuple = ()
    cookie: str = ""                    # the kernel's number of the socket, never used again


@dataclass
class Port:
    """One line of a box: same direction, protocol, port, scope, program, user."""
    key: str
    first: float
    last: float
    uid: str
    cgroup: str = ""
    open: int = 0                       # sockets now
    flows: int = 0                      # out: logged new flows since sectop started
    new_flows: int = 0                  # of this collect
    locals: list = field(default_factory=list)       # in: local addresses now
    conns: int = 0                      # in: connections accepted, now
    peers: collections.deque = field(default_factory=lambda: collections.deque(maxlen=MAX_LIST))
    nums: collections.deque = field(default_factory=lambda: collections.deque(maxlen=MAX_LIST))
    via: collections.deque = field(default_factory=lambda: collections.deque(maxlen=3))
    files: collections.deque = field(default_factory=lambda: collections.deque(maxlen=5))
    guess: bool = False                 # out: no socket ever named it, only the uid did

    @property
    def words(self) -> list:
        return self.key.split(" ")


def parse(text: str) -> list:
    """`ss -tunaeH --cgroup`: netid state recv-q send-q local peer [uid: ino: ... cgroup:].
    No uid: root (ss leaves 0 out)."""
    out = []
    for line in text.splitlines():
        f = line.split()
        if len(f) < 6 or f[0] not in ("tcp", "udp") or not (f[2].isdigit() and f[3].isdigit()):
            continue
        extra = {}
        for w in f[6:]:
            k, sep, v = w.partition(":")
            if sep:
                extra.setdefault(k, v)
        ino, uid, cg = extra.get("ino", ""), extra.get("uid", "0"), extra.get("cgroup", "")
        name = procmod.program(cg) if cg else None
        out.append(Sock(f[0], f[1], f[4], f[5], uid if uid.isdigit() else "0", cg,
                        int(ino) if ino.isdigit() and len(ino) < 20 else 0,
                        (name,) if name else (), extra.get("sk", "")))
    return out


def scope(local: str) -> str | None:
    """Local address -> any, any%<interface>, addr, loopback. None: not an address."""
    host, _ = conns.split(local)
    dev = local.rpartition(":")[0].strip("[]").partition("%")[2]
    if host == "*":
        host = "::"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if ip.is_unspecified:
        return f"any%{known.word(dev, 15)}" if dev else "any"
    return "loopback" if ip.is_loopback else "addr"


def _stamp(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


class State:
    def __init__(self, tunnel=netd.DEFAULT_TUNNEL, run=_run, wall=time.time, users=None,
                 path=known.KNOWN, owner=0, range_file=RANGE_FILE,
                 cgroup_root=procmod.CGROUP_ROOT, proc_root="/proc", getpw=pwd.getpwuid,
                 stamp=_stamp, flows=None, files=None, vms=None):
        self.tunnel, self.run, self.wall, self.stamp = tunnel, run, wall, stamp
        self.path, self.owner = path, owner
        self.range_file, self.getpw = range_file, getpw
        self.ss = netd.bin_path("ss")
        # modules/firewall/shared.py
        self.users = users if users is not None else userd.Reader()
        self.cgroup_root, self.proc_root = cgroup_root, proc_root
        self.helper, self.helper_notes, self.shared = None, [], {}
        self.uid_scan = None
        self.vms = vms if vms is not None else vmnet.Names()       # VM of a log line
        self.vm_users = {}              # VM name -> user of its process
        self.names = {}                 # uid -> user name seen (dynamic users vanish)
        self.ins, self.outs = {}, {}    # key -> Port
        self.recent = {}                # (proto, local, peer) -> (program, cgroup, time);
                                        # peer None: an unconnected UDP socket
        self.via = {}                   # local address -> interface (from log lines)
        # the kernel part's events
        self.flows = flows if flows is not None else flowd.Reader()
        self.files = files if files is not None else flowd.Files()
        self.cookies = collections.OrderedDict()        # cookie -> its last Flow with a program
        self.events = {}                # (proto, addr, port) -> [[Flow, used]]
        self.opened = []                # listen, udp bind of this collect
        self.unnamed = {}               # cookie -> since when it has no name
        self.waiting = []               # [(log entry, since)]
        self.dropped = 0                # out lines pushed out (MAX_OUT)


def init(cfg: dict) -> State:
    cfg = dict(cfg)
    tunnel = cfg.pop("tunnel", netd.DEFAULT_TUNNEL)
    if cfg:
        raise ValueError(f"unknown option(s): {', '.join(sorted(cfg))}")
    if not isinstance(tunnel, str) or not netd.IFACE_RE.fullmatch(tunnel):
        raise ValueError("tunnel: interface name required")
    return State(tunnel=tunnel)


# --- names ------------------------------------------------------------------------------

def _user(st: State, uid: str) -> str:
    n = int(uid)
    try:
        st.names[uid] = known.word(st.getpw(n).pw_name, 40)
    except (KeyError, OverflowError):
        if uid not in st.names:
            if n in OWN_DYNAMIC:
                return OWN_DYNAMIC[n]
            return "dynamic" if dynuser.DYNAMIC_MIN <= n <= dynuser.DYNAMIC_MAX else f"uid:{n}"
    return st.names[uid]


def owner(uid: str, cgroup: str) -> str:
    """system, mine (a person's account) or vm."""
    if "/machine.slice/" in cgroup:
        return "vm"
    return "mine" if int(uid) in LOGIN_UIDS else "system"


def _scan(st: State) -> dict:
    """uid -> Counter program of its processes, /proc read once per collect, lazy."""
    if st.uid_scan is None:
        st.uid_scan = procmod.by_uid(st.proc_root)
    return st.uid_scan


def _by_uid(st: State, uid: str) -> str | None:
    """The one program all processes of this uid belong to, else None."""
    progs = _scan(st).get(uid) or {}
    name = next(iter(progs)) if len(progs) == 1 else None
    return name or None


def _low(st: State) -> int:
    """First port the kernel picks from by itself (read each time: a sysctl)."""
    try:
        with open(st.range_file, "rb") as f:
            return int(f.read(64).split()[0])
    except (OSError, ValueError, IndexError):
        return RANGE_DEFAULT


# --- names from the kernel part -----------------------------------------------------------

def _split(prog: str) -> bool:
    """A name that says only where the program was started."""
    return prog in ("?", "vte-spawn") or procmod.SESSION_RE.fullmatch(prog) is not None


def _flow_name(st: State, f) -> tuple:
    """Event -> (program, what is known about its file)."""
    name, known_as = st.files.look(f.file)
    base = procmod.program(f.cgroup)
    if procmod.shared(f.cgroup):
        own = procmod.own((name or f.comm)[:15])
        return (base if own else f"{base}/{known.word(f.comm, 16)}"), known_as
    if base is None or _split(base):
        return f"{base or 'no-unit'}/{name or '?'}", known_as
    return base, known_as


def _by_cookie(st: State, name: str, cgroup: str, cookie: str) -> tuple:
    """Socket -> (program, cgroup, its file or ""): the unit's name, for a terminal or a
    session with the program."""
    f = st.cookies.get(cookie)
    if f is None:
        return name, cgroup, ""
    prog, known_as = _flow_name(st, f)
    return (prog, f.cgroup, known_as) if _split(name) else (name, cgroup, known_as)


def _take(st: State, now: float) -> None:
    """New events of the kernel part. Only the host's network namespace is on this screen."""
    st.opened = []
    for f in st.flows.read():
        if not f.host:
            continue
        if f.kind != flowd.LISTEN:
            st.cookies.pop(f.cookie, None)
            st.cookies[f.cookie] = f
        if f.kind == flowd.LISTEN or f.kind == flowd.BIND and f.proto == "udp":
            st.opened.append(f)
        elif f.kind != flowd.BIND:
            st.events.setdefault((f.proto, f.addr, f.port), []).append([f, False])
    while len(st.cookies) > MAX_COOKIES:
        st.cookies.popitem(last=False)
    n = 0
    for k, evs in list(st.events.items()):
        keep = TCP_BEFORE if k[0] == "tcp" else UDP_BEFORE
        evs[:] = [x for x in evs if now - x[0].ts <= keep + INTERVAL + WAIT]
        n += len(evs)
        if not evs:
            del st.events[k]
    while n > MAX_EVENTS:
        n -= len(st.events.pop(next(iter(st.events))))


def _event(st: State, e, proto: str, dst: tuple, uid: str):
    """The connect or first datagram behind a log line: same protocol, server, port and user,
    the last one before it that no other line has taken. None: there is none."""
    try:
        ip = ipaddress.ip_address(dst[0].strip("[]"))
        key = (proto, str(getattr(ip, "ipv4_mapped", None) or ip), int(dst[1]))
    except ValueError:
        return None
    before = TCP_BEFORE if proto == "tcp" else UDP_BEFORE
    near = [x for x in st.events.get(key, ()) if -0.5 <= e.ts - x[0].ts <= before]
    mine = [x for x in near if x[0].uid == int(uid)]
    if not mine and len({_flow_name(st, x[0])[0] for x in near}) == 1:
        mine = near                     # a socket made by one user, used by another
    if not mine:
        return None
    hit = max(mine, key=lambda x: (not x[1], x[0].ts))
    hit[1] = True
    return hit[0]


def _settle(st: State, socks: list, now: float) -> list:
    """Name the sockets by their events. One that should have an event and has none yet is
    left out for WAIT seconds: a name that changes would be a new line."""
    out, unnamed = [], {}
    for s in socks:
        name = ",".join(s.procs) or "?"
        if _split(name) and st.flows.up and s.cookie and s.cookie not in st.cookies:
            since = unnamed[s.cookie] = st.unnamed.get(s.cookie, now)
            if now - since < WAIT:
                continue
        out.append(s)
    st.unnamed = unnamed
    return out


# --- collect ----------------------------------------------------------------------------

def _touch(table: dict, key: str, now: float, uid: str, cgroup: str = "") -> Port:
    p = table.get(key)
    if p is None:
        p = table[key] = Port(key, now, now, uid)
    p.last, p.uid = max(p.last, now), uid
    p.cgroup = cgroup or p.cgroup
    return p


def _push(seq, value) -> None:
    """Newest last, once."""
    if value in seq:
        seq.remove(value)
    seq.append(value)


def _name(st: State, s: Sock) -> tuple:
    return _by_cookie(st, ",".join(s.procs) or "?", s.cgroup, s.cookie)


def _listeners(st: State, socks: list, now: float) -> set:
    """Fill st.ins. -> (proto, port) of the listeners (their accepted connections are not
    outgoing)."""
    low, served = _low(st), set()
    for p in st.ins.values():
        p.open, p.conns, p.locals = 0, 0, []
        p.peers.clear()
        p.nums.clear()
    for s in socks:
        if not (s.proto == "tcp" and s.state == "LISTEN"
                or s.proto == "udp" and s.state == "UNCONN"):
            continue
        sc, port = scope(s.local), conns.split(s.local)[1]
        if sc is None or not port.isdigit():
            continue
        # a kernel-picked port changes at every start. TCP open to the network keeps its
        # number: a listener there is never a client socket
        rnd = int(port) >= low and (s.proto == "udp" or sc == "loopback")
        if not rnd or s.proto == "tcp":
            served.add((s.proto, port))
        prog, cg, known_as = _name(st, s)
        key = " ".join(("in", s.proto, known.RANDOM if rnd else port, sc,
                        known.word(prog, 64), _user(st, s.uid)))
        p = _touch(st.ins, key, now, s.uid, cg)
        p.open += 1
        if known_as:
            _push(p.files, known_as)
        _push(p.nums, port)
        if s.local not in p.locals:
            p.locals.append(s.local)
    return served


def _between(st: State, socks: list) -> None:
    """Ports that were opened and closed again since the last collect: a closed row."""
    low, there = _low(st), {s.cookie for s in socks}
    for f in st.opened:
        by = st.cookies.get(f.cookie)
        if f.cookie in there or f.kind == flowd.BIND and (
                f.port >= low or f.port == 0 or by is None or by.kind != flowd.BIND):
            continue                      # still there; a client's socket
        local = f"[{f.addr}]:{f.port}" if ":" in f.addr else f"{f.addr}:{f.port}"
        sc = scope(local)
        if sc is None or f.proto == "tcp" and sc == "loopback" and f.port >= low:
            continue
        prog, known_as = _flow_name(st, by) if by else ("?", "")
        uid = str(by.uid) if by else "0"
        p = _touch(st.ins, " ".join(("in", f.proto, str(f.port), sc, known.word(prog, 64),
                                     _user(st, uid) if by else "?")), f.ts, uid,
                   by.cgroup if by else "")
        if known_as:
            _push(p.files, known_as)


def _out_port(proto: str, port: str) -> str:
    return known.HIGH if proto == "udp" and int(port) >= 1024 else port


def _out(st: State, now: float, proto: str, port: str, prog: str, user: str, uid: str,
         cgroup: str = "", known_as: str = "") -> Port:
    key = " ".join(("out", proto, _out_port(proto, port), "-", known.word(prog, 64), user))
    p = _touch(st.outs, key, now, uid, cgroup)
    if p.peers.maxlen != MAX_PEERS:
        p.peers = collections.deque(maxlen=MAX_PEERS)
    _push(p.nums, port)
    if known_as:
        _push(p.files, known_as)
    return p


def _connected(st: State, socks: list, served: set, now: float) -> None:
    for s in socks:
        if s.state != "ESTAB" and not (s.proto == "tcp" and s.state == "SYN-SENT"):
            continue
        (lh, lp), (ph, pp) = conns.split(s.local), conns.split(s.peer)
        if not pp.isdigit():
            continue
        if (s.proto, lp) in served:
            for p in st.ins.values():
                if p.open and p.words[1] == s.proto and lp in p.nums:
                    p.conns += 1
                    _push(p.peers, ph)
            continue
        try:
            ip = ipaddress.ip_address(ph)
        except ValueError:
            continue
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_loopback or ip.is_unspecified or ph == lh:
            continue                      # stays on this host
        prog, cg, known_as = _name(st, s)
        p = _out(st, now, s.proto, pp, prog, _user(st, s.uid), s.uid, cg, known_as)
        p.open += 1
        p.guess = False
        _push(p.peers, ph)
        dev = s.local.rpartition(":")[0].partition("%")[2].strip("]") or st.via.get(lh)
        if dev:
            _push(p.via, dev)


def _line_prog(st: State, e, proto: str, socks: dict, ports: dict) -> tuple:
    """-> (program, cgroup, its file, guess) of an outgoing log line: its socket (now or up
    to SOCK_KEEP ago: collect or peek()), the kernel part's event, an unconnected UDP socket
    on its local port, else the only program of its uid."""
    src, dst = conns.split(journal.src(e)), conns.split(journal.dst(e))
    uid, got = e.fields["UID"], None
    hit = socks.get((proto, src, dst)) or st.recent.get((proto, src, dst))
    if hit:
        got = _by_cookie(st, hit[0], hit[1], hit[-1])
        if not _split(got[0]):
            return (*got, False)
    f = _event(st, e, proto, dst, uid)
    if f is not None:
        prog, known_as = _flow_name(st, f)
        return prog, f.cgroup, known_as, False
    if got and got[0] != "?":
        return (*got, False)
    if proto == "udp":
        names = {(n, cg) for h, n, cg, _ck in ports.get(src[1], ()) if h == src[0]
                 or h in conns.WILDCARD}
        if len(names) == 1:
            return (*next(iter(names)), "", False)
        hit = _recent_udp(st, src)
        if hit:
            return hit[0], hit[1], "", False
    if dynuser.DYNAMIC_MIN <= int(uid) <= dynuser.DYNAMIC_MAX:
        user = _user(st, uid)
        return ("?" if user == "dynamic" else user), "", "", False
    name = _by_uid(st, uid)
    return (name, "", "", True) if name else ("?", "", "", False)


def _recent_udp(st: State, src: tuple) -> tuple | None:
    """Unconnected UDP socket on this local port up to SOCK_KEEP ago."""
    for host in (src[0], *conns.WILDCARD):
        hit = st.recent.get(("udp", (host, src[1]), None))
        if hit:
            return hit
    return None


def _remember(st: State, socks: list, now: float) -> tuple:
    """Keep the sockets' names in st.recent. -> (connected: key ->
    (program, cgroup, cookie), unconnected UDP: local port -> [(host, program, cgroup,
    cookie)])."""
    now_socks, udp = {}, collections.defaultdict(list)
    for s in socks:
        name = ",".join(s.procs)
        if not name and not (s.cookie and st.flows.active):
            continue
        name = name or "?"
        if s.state == "UNCONN" and s.proto == "udp":
            h, port = conns.split(s.local)
            name, cg, _known_as = _by_cookie(st, name, s.cgroup, s.cookie)
            if name != "?":
                udp[port].append((h, name, cg, s.cookie))
                _keep(st, ("udp", (h, port), None), name, cg, now, s.cookie)
        elif s.state != "LISTEN":
            key = (s.proto, conns.split(s.local), conns.split(s.peer))
            now_socks[key] = (name, s.cgroup, s.cookie)
            _keep(st, key, name, s.cgroup, now, s.cookie)
    for k in [k for k, v in st.recent.items() if now - v[2] > SOCK_KEEP]:
        del st.recent[k]
    while len(st.recent) > MAX_SOCK:
        del st.recent[next(iter(st.recent))]
    return now_socks, udp


def _keep(st: State, key: tuple, name: str, cgroup: str, now: float, cookie: str) -> None:
    st.recent.pop(key, None)
    st.recent[key] = (name, cgroup, now, cookie)                  # newest at the end


def _socks(st: State, timeout: float) -> tuple:
    """-> (ss Result, its sockets, None if ss failed)."""
    res = st.run([st.ss, "-tunaeH", "--cgroup"], timeout=timeout)
    if res.rc != 0 or res.timed_out:
        return res, None
    return res, name_shared(st, parse(res.out))


def peek(st: State, journal_entries: tuple) -> bool:
    """Core calls this as soon as log lines arrive (docs/module-interface.md, peek). A flow
    can be over before the next collect: read the sockets now, while its socket exists.
    -> True if ss ran (only for a line whose socket is not known yet)."""
    entries, _bad = journal.entries(journal_entries)
    known_all = True
    for e in entries:
        f = e.fields
        proto = f.get("PROTO", "").lower()
        if e.kind not in ALLOWED or e.dir == "fwd" or proto not in ("tcp", "udp") \
                or not f.get("UID", "").isdigit():
            continue
        _user(st, f["UID"])               # a dynamic user's name is gone with its unit
        src, dst = conns.split(journal.src(e)), conns.split(journal.dst(e))
        if not ((proto, src, dst) in st.recent or proto == "udp" and _recent_udp(st, src)):
            known_all = False
    if known_all:
        return False
    st.helper, st.helper_notes, st.shared = None, [], {}
    socks = _socks(st, PEEK_TIMEOUT)[1]
    if socks is not None:
        _remember(st, socks, st.wall())
    return True


def _flows(st: State, entries: list, socks: list, now: float) -> None:
    now_socks, udp = _remember(st, socks, now)
    waiting, st.waiting = st.waiting, []
    for e, since in waiting + [(e, now) for e in entries]:
        f = e.fields
        proto, port, uid = f.get("PROTO", "").lower(), f.get("DPT", ""), f.get("UID", "")
        if e.kind not in ALLOWED or proto not in ("tcp", "udp") or not port.isdigit():
            continue
        if e.dir == "fwd":
            p = _out(st, e.ts, proto, port, journal.vm_name(e), "-", "0", GUEST)
        elif uid.isdigit():
            prog, cg, known_as, guess = _line_prog(st, e, proto, now_socks, udp)
            if st.flows.active and (guess or _split(prog)) and now - since < WAIT \
                    and len(st.waiting) < MAX_EVENTS:
                st.waiting.append((e, since))
                continue
            rows = len(st.outs)
            p = _out(st, e.ts, proto, port, prog, _user(st, uid), uid, cg, known_as)
            p.guess = guess and (p.guess or len(st.outs) > rows)
            if f.get("SRC") and f.get("OUT"):
                st.via.pop(f["SRC"], None)
                st.via[f["SRC"]] = f["OUT"]
                while len(st.via) > MAX_VIA:
                    del st.via[next(iter(st.via))]
        else:
            continue                      # no socket owner: the kernel's own packet
        p.flows += 1
        p.new_flows += 1
        if f.get("DST"):
            _push(p.peers, conns.split(journal.dst(e))[0])
        if f.get("OUT"):
            _push(p.via, f["OUT"])


def _prune(st: State, accepted, now: float) -> None:
    for k, p in list(st.ins.items()):
        if not p.open and (accepted is None or known.covers(accepted, k) or now - p.last > GONE_KEEP
                           or p.last - p.first < SETTLE and p.words[2] == known.RANDOM):
            del st.ins[k]
    if len(st.outs) > MAX_OUT:              # expected and idle first, then the oldest
        order = sorted(st.outs.values(), key=lambda p: (
            bool(p.open), accepted is not None and not known.covers(accepted, p.key), p.last))
        for p in order[:len(st.outs) - MAX_OUT]:
            del st.outs[p.key]
            st.dropped += 1


# --- rows, checks -----------------------------------------------------------------------

def _state(key: str, accepted) -> str:
    return "unset" if accepted is None else "expected" if known.covers(accepted, key) \
        else "new"


def _sev(p: Port, state: str) -> str:
    if state != "new":
        return "ok"
    d, _proto, port, sc, _prog, _u = p.words
    return "crit" if d == "in" and sc != "loopback" and port != known.RANDOM else "warn"


def _roles(d: str, sc: str, who: str, state: str, via: str) -> list:
    """Colors of an ok row: cyan = a number or safe, pink = worth a look (a person's
    program, open to the network, not through the tunnel), grey = routine."""
    whose = {"mine": "peak", "vm": "name"}.get(who, "note")
    good = "value" if state == "expected" else "note"
    if d == "in":
        return ["note", "value", "note" if sc == "loopback" else "peak", "name", whose, whose,
                good, "note"]
    way = {"tunnel": "value", "-": "note"}.get(via, "peak")
    return ["name", whose, whose, "value", way, "value", "value", good, "note"]


def _vm_user(st: State, vm: str) -> str:
    """User of the VM's own process on this host (its scope: core/proc.py), - if not
    seen. vm: the domain's name."""
    if vm not in st.vm_users:
        for uid, progs in _scan(st).items():
            if uid != "0" and vm in progs:         # root: the unit that started the VM
                st.vm_users[vm] = _user(st, uid)
    return st.vm_users.get(vm, "-")


def _open_to(sc: str) -> str:
    return sc.replace("any", "ANY", 1).replace("%", " on ")


def _detail(st: State, p: Port, state: str, sev: str, accepted) -> list:
    d, proto, port, sc, prog, user = p.words
    out = []

    def add(k, v, s=""):
        out.append({"k": k, "v": v, **({"sev": s} if s else {})})
    if state == "new":
        what = ("a port open to the network that is not on the accepted list" if sev == "crit"
                else "not on the accepted list")
        add("why", what, sev)
        add("yours?", f"{ACCEPT}; not yours: c = program card, then stop the program")
    elif state == "unset":
        add("state", f"no accepted list yet: {ACCEPT}")
    if d == "in":
        add("open to", {"loopback": "programs on this machine only",
                        "addr": "whoever reaches this address, as far as the firewall lets "
                                "them (hostfw, firewalld)"}.get(
            sc, "every interface, as far as the firewall lets them (hostfw, firewalld)"))
        add("sockets", ", ".join(p.locals[:MAX_LIST]) if p.open else "closed now")
        add("connected", f"{p.conns} now" + (f": {', '.join(p.peers)}" if p.peers else ""))
        if port == known.RANDOM:
            add("port", "picked by the kernel, another one at every start; a UDP client that "
                        "waits for answers looks the same as a server")
    else:
        add("ports", ", ".join(f"{proto}/{n}" for n in reversed(p.nums)))
        to = list(reversed(p.peers))
        add("to", ", ".join(to[:MAX_LIST]) or "-")
        for i in range(MAX_LIST, len(to), MAX_LIST):
            add("before", ", ".join(to[i:i + MAX_LIST]))
    if p.cgroup == GUEST:
        if state == "expected" and prog.startswith(vmnet.PREFIX) and p.key not in accepted:
            add("accepted", "for every VM (the line with program vm)")
        add("inside", "a VM's own traffic: which program or user inside it is not visible "
                      "from this host; user = the account its process runs as here")
    add("owner", {"system": "a system account", "mine": "a person's account",
                  "vm": "a virtual machine"}[owner(p.uid, p.cgroup)]
        + ("" if user == "-" else f" ({user}, uid {p.uid})"))
    if p.guess:
        add("name", "guess: the flow closed before ss ran; the only program of this user")
    for f in reversed(p.files):
        add("program file", f)
    if prog == "?":
        add("name", "not known: the socket was gone before sectop could read it (a very short "
                    "flow), or it has no unit" + ("; the kernel part has no event for it"
                                                  if st.flows.active else ""))
        progs = {k: n for k, n in (_scan(st).get(p.uid) or {}).items() if k}
        if progs:
            add("could be", f"runs as {user} now: {procmod.label(progs)}")
    elif prog == "vte-spawn":
        add("name", "a command in a terminal tab; which one is known for connections made "
                    "since sectop started, with the kernel part (docs/flows.md)")
    elif p.cgroup and p.cgroup != GUEST:
        add("unit", p.cgroup.rsplit("/", 1)[-1] or "/")
    add("first seen", st.stamp(p.first) + " (since sectop started)")
    add("last seen", st.stamp(p.last))
    return out


def _row(st: State, p: Port, accepted) -> dict:
    d, proto, port, sc, prog, user = p.words
    state = _state(p.key, accepted)
    sev, who, via = _sev(p, state), owner(p.uid, p.cgroup), "-"
    guest = p.cgroup == GUEST
    vm = vmnet.domain(prog) if guest else ""
    if vm:
        user = _vm_user(st, vm)
    if d == "in":
        if port == known.RANDOM:
            port = ",".join(list(p.nums)[-2:]) + ("+" if len(p.nums) > 2 else "") or port
        text = STATE_TEXT[state] + ("" if p.open else " closed")
        cells = [proto, port, _open_to(sc), prog, user, who, text, f"{p.first:.3f}"]
    else:
        via = ",".join("tunnel" if v == st.tunnel else v for v in p.via) or "-"
        cells = [prog, user, who, f"{proto}/{port}", via, str(p.open), str(p.flows),
                 STATE_TEXT[state], f"{p.last:.3f}"]
    row = {"cells": cells, "sev": sev, "id": p.key, "detail": _detail(st, p, state, sev, accepted),
           "roles": _roles(d, sc, who, state, via)}
    if prog != "?":
        # c = card. A process in GNOME Shell's cgroup: the cgroup's program. A VM: its
        # domain name; not for `vm` (not known which VM)
        card = vm if guest else prog.partition("/")[0]
        if PROG_RE.fullmatch(card) and not p.guess:
            row["progs"] = [card]
        if PICK_RE.fullmatch(prog):
            row["filter"] = prog
    return row


def _check(p: Port, sev: str) -> dict:
    d, proto, port, sc, prog, user = p.words
    name = prog + ("" if user == "-" else f" ({user})")
    base = {"key": re.sub(r"[^A-Za-z0-9_.:/@%+-]", "_", p.key)[:128], "sev": sev,
            "hold": HOLD, **box_ref(d, p.key),
            "check": f"the {d} box row: enter = sockets, owner. Yours: {ACCEPT}"}
    if d == "in":
        where = "on loopback" if sc == "loopback" else f"open to {_open_to(sc)}"
        return {**base, "title": f"new port {proto}/{port} {where}: {name}"[:160],
                "detail": ", ".join(p.locals[:5]) if p.open else "closed now",
                "why": "red: a program opened a port to the network and it is not on the "
                       "accepted list" if sev == "crit" else
                       "yellow: not on the accepted list; loopback or a port the kernel "
                       "picked, nothing to act on unless the program is unknown"}
    return {**base, "title": f"{name} on a new outgoing port {proto}/{port}"[:160],
            "detail": f"to {', '.join(list(p.peers)[-3:]) or '-'}"[:300],
            "n": p.new_flows, "at": p.last,
            "why": "yellow: this program was not seen on this remote port before (accepted "
                   "list)"}


def collect(st: State, ctx) -> dict:
    now = st.wall()
    st.helper, st.helper_notes, st.shared, st.uid_scan = None, [], {}, None
    checks, notes = [], []

    def problem(key, title, detail, sev="warn", **more):
        checks.append({"key": key, "sev": sev, "title": title, "detail": detail[:300], **more})
        notes.append(title)
    st.files.feed(ctx.journal)
    _take(st, now)                          # before ss: what has an event by then is named
    for key, title, detail in st.flows.problems:
        problem(key, title, detail, FLOW_SEV.get(key, "crit"), hold=HOLD,
                check="docs/flows.md, Alerts; systemctl status sectop-flows")
    try:
        got = known.load(st.path, st.owner)
        accepted, bad = got if got is not None else (None, 0)
        if bad:
            problem("list_lines", f"accepted ports list: {bad} bad line(s)",
                    f"{st.path}: ignored; fix them or accept again")
    except (ConfigError, OSError) as e:
        accepted, bad = None, 0             # nothing judged, and it says so
        problem("list", "accepted ports list not used", str(e))
    for p in st.outs.values():
        p.open = p.new_flows = 0
    res, socks = _socks(st, TIMEOUT)
    good = socks is not None
    if good:
        named = _settle(st, socks, now)
        _connected(st, named, _listeners(st, named, now), now)
        _between(st, socks)
    else:
        socks = []
        problem("ss", "open ports not read", f"ss: {(res.err or f'rc {res.rc}').strip()}")
    entries, _bad = journal.entries(ctx.journal, st.vms)
    _flows(st, entries, socks, now)
    if not ctx.journal_up:
        notes.append("log reader down: open sockets only")
    if good:
        _prune(st, accepted, now)

    ins = [p for p in st.ins.values() if accepted is not None and known.covers(accepted, p.key)
           or p.words[2] != known.RANDOM or p.last - p.first >= SETTLE]
    outs = list(st.outs.values())
    rank = {"crit": 0, "warn": 1, "ok": 2}
    sev = {p.key: _sev(p, _state(p.key, accepted)) for p in ins + outs}
    ins.sort(key=lambda p: (rank[sev[p.key]], p.words[3] == "loopback", p.words[1],
                            int(p.words[2]) if p.words[2].isdigit() else 1 << 16, p.key))
    outs.sort(key=lambda p: (rank[sev[p.key]], not p.open, -p.last, p.key))
    checks += [_check(p, sev[p.key]) for p in sorted(ins + outs, key=lambda p: rank[sev[p.key]])
               if sev[p.key] != "ok"]
    unique = {c["key"]: c for c in reversed(checks)}
    checks = [c for c in checks if unique[c["key"]] is c][:MAX_CHECKS]

    live = [p for p in ins if p.open]
    outside = sum(p.words[3] != "loopback" for p in live)
    n_new = (sum(sev[p.key] != "ok" for p in ins), sum(sev[p.key] != "ok" for p in outs))
    young = len(st.ins) - len(ins)
    if accepted is None and not any(c["key"] == "list" for c in checks):
        notes.append("no accepted list yet: install.sh --ports-accept")
        checks.append({"key": "no_list", "sev": "info", "title": "ports: nothing judged yet",
                       "detail": "no accepted list: no red or yellow on the ports screen",
                       "check": ACCEPT})
    new = [str(sum(n_new)), *map(str, n_new)] if accepted is not None else ["-"] * 3
    tail = f"  ({'; '.join(notes)})" if notes else ""
    more = max(0, len(outs) - MAX_ROWS) + st.dropped
    panels = [
        {"id": "in", "title": f"in  listening {len(live)}  outside {outside}, loopback "
                              f"{len(live) - outside}, new {new[1]}"
                              + (f", {young} just opened" if young else ""),
         "type": "table", "width": "full", "columns": list(IN_COLUMNS), "types": list(IN_TYPES),
         "rows": [_row(st, p, accepted) for p in ins[:MAX_ROWS]]},
        {"id": "out", "title": f"out  programs {len({p.words[4] for p in outs})}  open "
                               f"{sum(p.open for p in outs)}, new {new[2]}"
                               + (f", {more} more lines not shown" if more else "")
                               + (f", kernel part {'on' if st.flows.up else 'DOWN'}, guard "
                                  f"{'on' if st.flows.guard else 'only notes'}"
                                  if st.flows.active else "")
                               + "  (not here: other network namespaces, e.g. sandboxes)",
         "type": "table", "width": "full", "columns": list(OUT_COLUMNS),
         "types": list(OUT_TYPES),
         "rows": [_row(st, p, accepted) for p in outs[:MAX_ROWS]]},
    ]
    sevs = {c["sev"] for c in checks}
    status = "crit" if "crit" in sevs else "warn" if "warn" in sevs else "info" if notes else "ok"
    return {"v": 2, "status": status, "panels": panels, "events": [], "checks": checks,
            "summary": f"in {len(live)} (outside {outside}) | out {len(outs)} | "
                       f"new {new[0]}{tail}"}


def close(st: State) -> None:
    pass
