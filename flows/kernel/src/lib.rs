//! sectop's kernel part (docs/flows.md).
//!
//! Watch: programs on the root cgroup see every `connect()`, every first datagram to a
//! destination, every `bind()` and `listen()`, at the moment it happens and in the process that
//! does it. They always return "allowed".
//!
//! Guard: programs on LSM hooks refuse to take the watch away: detach or replace a BPF link,
//! delete or rename one of our pins, unmount their file system. For everybody, root too, until
//! the next boot.
#![no_std]
#![deny(missing_docs, unsafe_op_in_unsafe_fn)]
#![feature(core_intrinsics)]
#![allow(internal_features, reason = "atomic_xadd: the BPF target has no core::sync::atomic adds")]

pub mod abi;
#[allow(dead_code, reason = "shared with starts.rs")]
mod bpf;

use abi::{BIND, CONNECT, Config, Event, LISTEN, PINS, RENAME, SEND, Tamper, UMOUNT, UNLINK};
use bpf::{ARRAY, LRU, Map, RING, lookup, read};

const AF_INET: u32 = 2;
const AF_INET6: u32 = 10;
const UDP: u32 = 17;
/// The same destination from the same socket again after this long: a new event. Shorter than
/// the 30 s after which the firewall can call the same datagrams a new flow.
const AGAIN: u64 = 20_000_000_000;
const ALLOW: i32 = 1;

#[unsafe(no_mangle)]
#[unsafe(link_section = "maps")]
static CONFIG: Map = Map::new(ARRAY, 4, size_of::<Config>(), 1);
#[unsafe(no_mangle)]
#[unsafe(link_section = "maps")]
static EVENTS: Map = Map::new(RING, 0, 0, 1 << 23);
#[unsafe(no_mangle)]
#[unsafe(link_section = "maps")]
static COUNT: Map = Map::new(ARRAY, 4, 8, 1);
#[unsafe(no_mangle)]
#[unsafe(link_section = "maps")]
static SENT: Map = Map::new(LRU, size_of::<Sent>(), 8, 16384);
#[unsafe(no_mangle)]
#[unsafe(link_section = "maps")]
static TAMPER: Map = Map::new(RING, 0, 0, 1 << 16);

/// `bpf_probe_read_kernel` and most others are for programs under the GPL only.
#[unsafe(no_mangle)]
#[unsafe(link_section = "license")]
static LICENSE: [u8; 4] = *b"GPL\0";

/// `struct bpf_sock_addr`, as far as it is used.
#[repr(C)]
struct SockAddr {
    user_family: u32,
    user_ip4: u32,
    user_ip6: [u32; 4],
    user_port: u32,
    family: u32,
    kind: u32,
    protocol: u32,
}

/// `struct bpf_sock`.
#[repr(C)]
struct Sock {
    bound_dev_if: u32,
    family: u32,
    kind: u32,
    protocol: u32,
    mark: u32,
    priority: u32,
    src_ip4: u32,
    src_ip6: [u32; 4],
    src_port: u32,
}

/// `struct bpf_sock_ops`, as far as it is used.
#[repr(C)]
struct SockOps {
    op: u32,
    args: [u32; 4],
    family: u32,
    remote_ip4: u32,
    local_ip4: u32,
    remote_ip6: [u32; 4],
    local_ip6: [u32; 4],
    remote_port: u32,
    local_port: u32,
}
const OP_LISTEN: u32 = 11;

#[repr(C)]
struct Sent {
    cookie: u64,
    addr: [u32; 4],
    port: u32,
    pad: u32,
}

/// One field of a context. Volatile: the verifier wants each one read by itself, at its size.
macro_rules! get {
    ($ctx:ident . $($field:tt)+) => {
        // SAFETY: the kernel gives a valid context; the verifier checks every read of it
        unsafe { (&raw const (*$ctx).$($field)+).read_volatile() }
    };
}

fn config() -> Option<&'static Config> {
    // SAFETY: null or the map's one value, there as long as the program
    unsafe { lookup::<u32, Config>(&CONFIG, &0).as_ref() }
}

/// What differs between the hooks.
struct What {
    kind: u32,
    proto: u32,
    family: u32,
    addr: [u32; 4],
    port: u32,
}

/// One event. Its number is taken first: with a full buffer the number is missing at the
/// reader, and the loss is seen.
#[inline(always)]
fn event<C>(ctx: *mut C, process: bool, w: &What) {
    let Some(cfg) = config() else { return };
    let count = lookup::<u32, u64>(&COUNT, &0);
    if count.is_null() {
        return;
    }
    // SAFETY: checked above
    let seq = unsafe { bpf::count(count) };
    let e = bpf::reserve::<Event>(&EVENTS);
    if e.is_null() {
        return;
    }
    // SAFETY: room for one Event, ours until submit; every field is written
    unsafe {
        (*e).seq = seq;
        (*e).time = bpf::now();
        (*e).cookie = bpf::socket_cookie(ctx);
        (*e).host = u32::from(bpf::netns_cookie(ctx) == cfg.netns);
        (*e).kind = w.kind;
        (*e).proto = w.proto;
        (*e).family = w.family;
        (*e).addr = w.addr;
        (*e).port = w.port;
        (*e).lport = if w.kind == BIND || w.kind == LISTEN { w.port } else { 0 };
        (*e).pad = 0;
        if process {
            let file = read(read(bpf::task() + cfg.task_mm) + cfg.mm_exe);
            let inode = read(file + cfg.file_inode);
            (*e).exe_ino = read(inode + cfg.inode_ino);
            (*e).exe_dev = device(read(inode + cfg.inode_sb), cfg);
            (*e).cgroup = bpf::cgroup();
            (*e).pid = bpf::pid();
            (*e).uid = bpf::uid();
            bpf::comm(&raw mut (*e).comm);
        } else {
            (*e).exe_ino = 0;
            (*e).exe_dev = 0;
            (*e).cgroup = 0;
            (*e).pid = 0;
            (*e).uid = 0;
            (*e).comm = [0; 16];
        }
        bpf::submit(e);
    }
}

#[allow(clippy::cast_possible_truncation, reason = "s_dev is 32 bits wide")]
#[inline(always)]
fn device(super_block: u64, cfg: &Config) -> u32 {
    read(super_block + cfg.sb_dev) as u32
}

#[inline(always)]
fn port(network_order: u32) -> u32 {
    #[allow(clippy::cast_possible_truncation, reason = "a port in the low 16 bits")]
    u32::from(u16::from_be(network_order as u16))
}

#[inline(always)]
fn target(ctx: *mut SockAddr, family: u32) -> [u32; 4] {
    if family == AF_INET {
        [get!(ctx.user_ip4), 0, 0, 0]
    } else {
        [get!(ctx.user_ip6[0]), get!(ctx.user_ip6[1]), get!(ctx.user_ip6[2]), get!(ctx.user_ip6[3])]
    }
}

#[inline(always)]
fn connect(ctx: *mut SockAddr, family: u32) -> i32 {
    let w = What {
        kind: CONNECT,
        proto: get!(ctx.protocol),
        family,
        addr: target(ctx, family),
        port: port(get!(ctx.user_port)),
    };
    event(ctx, true, &w);
    ALLOW
}

#[inline(always)]
fn send(ctx: *mut SockAddr, family: u32) -> i32 {
    let addr = target(ctx, family);
    let port = port(get!(ctx.user_port));
    // SAFETY: ctx is the context
    let key = Sent { cookie: unsafe { bpf::socket_cookie(ctx) }, addr, port, pad: 0 };
    let now = bpf::now();
    // SAFETY: null or the entry's value
    if let Some(last) = unsafe { lookup::<Sent, u64>(&SENT, &key).as_ref() }
        && now.wrapping_sub(*last) < AGAIN
    {
        return ALLOW;
    }
    bpf::update(&SENT, &key, &now);
    event(ctx, true, &What { kind: SEND, proto: UDP, family, addr, port });
    ALLOW
}

#[inline(always)]
fn bind(ctx: *mut Sock, family: u32) -> i32 {
    let addr = if family == AF_INET {
        [get!(ctx.src_ip4), 0, 0, 0]
    } else {
        [get!(ctx.src_ip6[0]), get!(ctx.src_ip6[1]), get!(ctx.src_ip6[2]), get!(ctx.src_ip6[3])]
    };
    let w = What { kind: BIND, proto: get!(ctx.protocol), family, addr, port: get!(ctx.src_port) };
    event(ctx, true, &w);
    ALLOW
}

macro_rules! program {
    ($section:literal, $name:ident, $ctx:ty, |$c:ident| $body:expr) => {
        #[unsafe(no_mangle)]
        #[unsafe(link_section = $section)]
        extern "C" fn $name($c: *mut $ctx) -> i32 {
            $body
        }
    };
}

program!("cgroup/connect4", connect4, SockAddr, |c| connect(c, AF_INET));
program!("cgroup/connect6", connect6, SockAddr, |c| connect(c, AF_INET6));
program!("cgroup/sendmsg4", sendmsg4, SockAddr, |c| send(c, AF_INET));
program!("cgroup/sendmsg6", sendmsg6, SockAddr, |c| send(c, AF_INET6));
program!("cgroup/post_bind4", bind4, Sock, |c| bind(c, AF_INET));
program!("cgroup/post_bind6", bind6, Sock, |c| bind(c, AF_INET6));
program!("sockops", listen, SockOps, |c| {
    if get!(c.op) == OP_LISTEN {
        let family = get!(c.family);
        let addr = if family == AF_INET {
            [get!(c.local_ip4), 0, 0, 0]
        } else {
            [get!(c.local_ip6[0]), get!(c.local_ip6[1]), get!(c.local_ip6[2]), get!(c.local_ip6[3])]
        };
        event(c, false, &What { kind: LISTEN, proto: 6, family, addr, port: get!(c.local_port) });
    }
    ALLOW
});

// --- guard ------------------------------------------------------------------------------

/// Note it, and -EPERM when the guard is on.
#[inline(always)]
fn refuse(cfg: &Config, what: u32) -> i32 {
    let on = cfg.guard == 1;
    let t = bpf::reserve::<Tamper>(&TAMPER);
    if !t.is_null() {
        // SAFETY: room for one Tamper, ours until submit; every field is written
        unsafe {
            (*t).time = bpf::now();
            (*t).what = what;
            (*t).refused = u32::from(on);
            (*t).pid = bpf::pid();
            (*t).uid = bpf::uid();
            bpf::comm(&raw mut (*t).comm);
            bpf::submit(t);
        }
    }
    if on { -1 } else { 0 }
}

/// Argument `n` of an LSM hook. Read through the helper, so that it is a plain number: with a
/// kernel pointer the verifier allows no offset that it does not know.
#[inline(always)]
fn argument(ctx: *mut u64, n: u64) -> u64 {
    read(ctx as u64 + 8 * n)
}

/// Is this directory entry one of our pins?
#[inline(always)]
fn ours(cfg: &Config, dentry: u64) -> bool {
    let inode = read(dentry + cfg.dentry_inode);
    if inode == 0 || u64::from(device(read(inode + cfg.inode_sb), cfg)) != cfg.pins_dev {
        return false;
    }
    let number = read(inode + cfg.inode_ino);
    let mut i = 0;
    while i < PINS {
        if number != 0 && cfg.pins[i] == number {
            return true;
        }
        i += 1;
    }
    false
}

program!("lsm/bpf", guard_bpf, u64, |c| {
    let Some(cfg) = config() else { return 0 };
    #[allow(clippy::cast_possible_truncation, reason = "int cmd")]
    let cmd = argument(c, 0) as u32;
    if cmd == abi::DETACH || cmd == abi::UPDATE { refuse(cfg, cmd) } else { 0 }
});
program!("lsm/inode_unlink", guard_unlink, u64, |c| {
    let Some(cfg) = config() else { return 0 };
    if ours(cfg, argument(c, 1)) { refuse(cfg, UNLINK) } else { 0 }
});
program!("lsm/inode_rename", guard_rename, u64, |c| {
    let Some(cfg) = config() else { return 0 };
    // the pin itself, or a file moved over it
    if ours(cfg, argument(c, 1)) || ours(cfg, argument(c, 3)) { refuse(cfg, RENAME) } else { 0 }
});
program!("lsm/sb_umount", guard_umount, u64, |c| {
    let Some(cfg) = config() else { return 0 };
    // the host's own mounts and their peers. Copies in the mount namespace of a service come
    // and go
    let mount = argument(c, 0) - cfg.mount_mnt;
    let id = read(mount + cfg.mount_id) & 0xffff_ffff;
    let group = read(mount + cfg.mount_group) & 0xffff_ffff;
    let mut i = 0;
    while i < abi::MOUNTS {
        if cfg.mounts[i] != 0 && cfg.mounts[i] == id
            || cfg.mounts[i + 1] != 0 && cfg.mounts[i + 1] == group
        {
            return refuse(cfg, UMOUNT);
        }
        i += 2;
    }
    0
});
