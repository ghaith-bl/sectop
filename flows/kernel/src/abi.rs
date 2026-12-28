//! What the kernel part and the two programs agree on. The same file is compiled into both.

/// `Event::kind`: `connect()` of a TCP or UDP socket.
pub const CONNECT: u32 = 1;
/// `Event::kind`: a datagram sent without `connect()`; once per socket and destination.
pub const SEND: u32 = 2;
/// `Event::kind`: `bind()` to a port.
pub const BIND: u32 = 3;
/// `Event::kind`: `listen()` on a TCP socket. No process fields: joined by the cookie.
pub const LISTEN: u32 = 4;

/// The guard refused (or only noted) `BPF_LINK_DETACH`, `BPF_LINK_UPDATE`: the bpf command.
pub const DETACH: u32 = 34;
/// See `DETACH`.
pub const UPDATE: u32 = 29;
/// The guard: one of our pins was to be deleted.
pub const UNLINK: u32 = 1001;
/// The guard: one of our pins was to be renamed.
pub const RENAME: u32 = 1002;
/// The guard: the file system with our pins, or what it is on, was to be unmounted.
pub const UMOUNT: u32 = 1003;
/// Room in `Config::mounts`: four mounts.
pub const MOUNTS: usize = 8;

/// One network event. Numbers in host byte order unless noted.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Event {
    /// One more than the event before, over all kinds: a gap is a lost event.
    pub seq: u64,
    /// Time since the boot, sleep not counted (`CLOCK_MONOTONIC`), ns.
    pub time: u64,
    /// The socket's cookie (`ss -e` prints it as `sk:`).
    pub cookie: u64,
    /// The cgroup's id (its inode number).
    pub cgroup: u64,
    /// Inode number of the program's file.
    pub exe_ino: u64,
    /// Device of the program's file, as the kernel keeps it (major << 20 | minor).
    pub exe_dev: u32,
    /// Process id (tgid).
    pub pid: u32,
    /// User id.
    pub uid: u32,
    /// `CONNECT` ...
    pub kind: u32,
    /// IPPROTO.
    pub proto: u32,
    /// `AF_INET` or `AF_INET6`: how to read `addr`.
    pub family: u32,
    /// The other side (`CONNECT`, `SEND`), else the local address. Network byte order.
    pub addr: [u32; 4],
    /// Port of `addr`.
    pub port: u32,
    /// Local port, 0 = not known yet.
    pub lport: u32,
    /// 1 = in the host's network namespace.
    pub host: u32,
    /// Zero.
    pub pad: u32,
    /// The thread's name: any program can write what it likes here.
    pub comm: [u8; 16],
}

/// One look of the guard at something it is there to stop.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Tamper {
    /// Time since the boot, ns.
    pub time: u64,
    /// `DETACH` ...
    pub what: u32,
    /// 1 = refused, 0 = only noted.
    pub refused: u32,
    /// Process id (tgid).
    pub pid: u32,
    /// User id.
    pub uid: u32,
    /// The thread's name.
    pub comm: [u8; 16],
}

/// Most pins the guard can look after.
pub const PINS: usize = 24;

/// Written once by the loader, then frozen: nobody can change it afterwards, root included.
/// The offsets are of this very kernel, from its BTF.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Config {
    /// `task_struct.mm`
    pub task_mm: u64,
    /// `mm_struct.exe_file`
    pub mm_exe: u64,
    /// `file.f_inode`
    pub file_inode: u64,
    /// `inode.i_ino`
    pub inode_ino: u64,
    /// `inode.i_sb`
    pub inode_sb: u64,
    /// `super_block.s_dev`
    pub sb_dev: u64,
    /// `dentry.d_inode`
    pub dentry_inode: u64,
    /// `mount.mnt`: the hooks get this part of the structure
    pub mount_mnt: u64,
    /// `mount.mnt_id`
    pub mount_id: u64,
    /// `mount.mnt_group_id`
    pub mount_group: u64,
    /// Cookie of the host's network namespace.
    pub netns: u64,
    /// 1 = the guard refuses, 0 = it only notes.
    pub guard: u64,
    /// Device of the file system with the pins.
    pub pins_dev: u64,
    /// Inode numbers of the pins, 0 = none.
    pub pins: [u64; PINS],
    /// The mounts the pins need: id, peer group (0 = none), id, peer group ... 0 = no more.
    pub mounts: [u64; MOUNTS],
}
