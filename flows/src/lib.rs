//! What the loader and the reader share. docs/flows.md

#[path = "../kernel/src/abi.rs"]
pub mod abi;
pub mod btf;
pub mod cgroup;
pub mod event;
pub mod mounts;
pub mod report;
pub mod selftest;
pub mod starts;
pub mod sys;

/// The BPF file system, mounted by systemd at boot.
pub const BPFFS: &str = "/sys/fs/bpf";
/// Folder of the pins, on the BPF file system. Made by the unit, closed to other users.
pub const PINS: &str = "/sys/fs/bpf/sectop";
/// The programs on the root cgroup: (name in the kernel part, name of the pin).
pub const HOOKS: [&str; 7] =
    ["connect4", "connect6", "sendmsg4", "sendmsg6", "bind4", "bind6", "listen"];
/// The guard: (program, LSM hook).
pub const GUARD: [(&str, &str); 4] = [
    ("guard_bpf", "bpf"),
    ("guard_unlink", "inode_unlink"),
    ("guard_rename", "inode_rename"),
    ("guard_umount", "sb_umount"),
];
/// The pinned maps: (name in the kernel part, name of the pin).
pub const MAPS: [(&str, &str); 3] =
    [("CONFIG", "config"), ("EVENTS", "events"), ("TAMPER", "tamper")];
