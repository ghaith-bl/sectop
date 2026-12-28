//! sectop's second kernel part (docs/starts.md): which programs and libraries come from a place
//! that somebody else than root can write to, from memory, or from a deleted file.
//!
//! It only counts and notes. There is no path in here that refuses anything: every program
//! returns 0.
#![no_std]
#![deny(missing_docs, unsafe_op_in_unsafe_fn)]
#![feature(core_intrinsics)]
#![allow(internal_features, reason = "atomic_xadd: the BPF target has no core::sync::atomic adds")]

#[path = "starts_abi.rs"]
pub mod abi;
#[allow(dead_code, reason = "shared with the network watch")]
mod bpf;

use abi::{
    CHANGED, Config, DEEP, DEEPEST, FOLDER, FUSE, GONE, LIBRARY, MEMORY, NAME, NAMES, NAMESPACE,
    OPEN, OWNER, PROGRAM, Start,
};
use bpf::{ARRAY, Map, RING, lookup, read};

const EXEC: u64 = 4;
const FUSE_MAGIC: u64 = 0x6573_5546;

#[unsafe(no_mangle)]
#[unsafe(link_section = "maps")]
static CONFIG: Map = Map::new(ARRAY, 4, size_of::<Config>(), 1);
#[unsafe(no_mangle)]
#[unsafe(link_section = "maps")]
static STARTS: Map = Map::new(RING, 0, 0, 1 << 22);
#[unsafe(no_mangle)]
#[unsafe(link_section = "maps")]
static COUNT: Map = Map::new(ARRAY, 4, 8, abi::COUNTS);

/// `bpf_probe_read_kernel` is for programs under the GPL only.
#[unsafe(no_mangle)]
#[unsafe(link_section = "license")]
static LICENSE: [u8; 4] = *b"GPL\0";

#[allow(clippy::cast_possible_truncation, reason = "the low half is what is wanted")]
#[inline(always)]
fn low(number: u64) -> u32 {
    number as u32
}

/// Four bytes at `address`.
#[inline(always)]
fn word(address: u64) -> u32 {
    low(read(address))
}

/// One more in counter `n`: the number before.
#[inline(always)]
fn count(n: u32) -> Option<u64> {
    let at = lookup::<u32, u64>(&COUNT, &n);
    // SAFETY: a value of the map, checked
    if at.is_null() { None } else { Some(unsafe { bpf::count(at) }) }
}

/// Not 0: somebody else than root can write here. One number without a branch: the verifier
/// follows every branch in a loop, and with one per folder it would never come to an end.
#[inline(always)]
fn open(cfg: &Config, inode: u64) -> u32 {
    let mode = word(inode + cfg.inode_mode);
    let group = 0_u32.wrapping_sub(mode >> 4 & 1); // all bits set when the group may write
    mode & 0o002 | word(inode + cfg.inode_gid) & group
}

/// Why this file would have to be refused, 0 = it would not.
#[inline(always)]
fn judge(cfg: &Config, inode: u64, dentry: u64) -> u32 {
    // first the way up, then the questions: see `open`
    let mut folders = 0;
    let mut at = dentry;
    let mut deep = DEEP;
    let mut n = 0;
    while n < DEEPEST {
        let up = read(at + cfg.dentry_parent);
        if up == at {
            deep = 0;
            break;
        }
        at = up;
        let folder = read(at + cfg.dentry_inode);
        folders |= open(cfg, folder) | word(folder + cfg.inode_uid);
        n += 1;
    }
    let sb = read(inode + cfg.inode_sb);
    let mut why = deep;
    if folders != 0 {
        why |= FOLDER;
    }
    if word(inode + cfg.inode_uid) != 0 {
        why |= OWNER;
    }
    if open(cfg, inode) != 0 {
        why |= OPEN;
    }
    if word(inode + cfg.inode_nlink) == 0 {
        why |= if read(dentry + cfg.dentry_parent) == dentry { MEMORY } else { GONE };
    }
    if read(sb + cfg.sb_magic) == FUSE_MAGIC {
        why |= FUSE;
    }
    if word(read(sb + cfg.sb_ns) + cfg.ns_level) != 0 {
        why |= NAMESPACE;
    }
    why
}

#[inline(always)]
fn look(cfg: &Config, file: u64, kind: u32) {
    let inode = read(file + cfg.file_inode);
    // the low half as 64 bits: for a u32 that is made wider LLVM writes `r1 = w9`, which clang
    // does not read
    let dev = read(read(inode + cfg.inode_sb) + cfg.sb_dev) & 0xffff_ffff;
    count(kind + 1);
    if dev == cfg.image {
        return;
    }
    let exe = read(read(bpf::task() + cfg.task_mm) + cfg.mm_exe);
    if kind != PROGRAM && exe != 0 && read(exe + cfg.file_inode) == inode {
        return; // the program's own file: noted when it was started
    }
    let dentry = read(file + cfg.file_dentry);
    let why = judge(cfg, inode, dentry);
    if why == 0 {
        return;
    }
    // the number first: with a full buffer it is missing at the reader, and the loss is seen
    let Some(seq) = count(0) else { return };
    let e = bpf::reserve::<Start>(&STARTS);
    if e.is_null() {
        return;
    }
    // SAFETY: room for one Start, ours until submit; every byte of it is written
    unsafe {
        bpf::zero(e);
        (*e).seq = seq;
        (*e).cgroup = bpf::cgroup();
        (*e).dev = low(dev);
        (*e).pid = bpf::pid();
        (*e).uid = bpf::uid();
        (*e).kind = kind;
        (*e).why = why;
        (*e).owner = word(inode + cfg.inode_uid);
        if exe != 0 {
            let name = read(read(exe + cfg.file_dentry) + cfg.dentry_name);
            bpf::text::<NAME>(&raw mut (*e).caller, name);
        }
        let mut at = dentry;
        let mut n = 0;
        while n < NAMES {
            bpf::text::<NAME>(&raw mut (*e).names[n], read(at + cfg.dentry_name));
            let up = read(at + cfg.dentry_parent);
            if up == at {
                break;
            }
            at = up;
            n += 1;
        }
        bpf::submit(e);
    }
}

fn config() -> Option<&'static Config> {
    // SAFETY: null or the map's one value, there as long as the program
    unsafe { lookup::<u32, Config>(&CONFIG, &0).as_ref() }
}

/// Argument `n` of an LSM hook, as a plain number.
#[inline(always)]
fn argument(ctx: *mut u64, n: u64) -> u64 {
    read(ctx as u64 + 8 * n)
}

macro_rules! program {
    ($section:literal, $name:ident, |$c:ident, $cfg:ident| $body:expr) => {
        #[unsafe(no_mangle)]
        #[unsafe(link_section = $section)]
        extern "C" fn $name($c: *mut u64) -> i32 {
            if let Some($cfg) = config() {
                $body
            }
            0
        }
    };
}

program!("lsm/bprm_check_security", start, |c, cfg| {
    look(cfg, read(argument(c, 0) + cfg.bprm_file), PROGRAM);
});
program!("lsm/mmap_file", library, |c, cfg| {
    let file = argument(c, 0);
    if file != 0 && argument(c, 2) & EXEC != 0 {
        look(cfg, file, LIBRARY);
    }
});
program!("lsm/file_mprotect", changed, |c, cfg| {
    if argument(c, 2) & EXEC != 0 {
        let file = read(argument(c, 0) + cfg.vma_file);
        if file != 0 {
            look(cfg, file, CHANGED);
        }
    }
});
