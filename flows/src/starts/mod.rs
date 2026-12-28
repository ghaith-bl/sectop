//! What the loader and the reader of the second kernel part share. docs/starts.md

#[path = "../../kernel/src/starts_abi.rs"]
pub mod abi;
pub mod event;
pub mod places;
pub mod report;

/// Folder of the pins, on the BPF file system.
pub const PINS: &str = "/sys/fs/bpf/sectop-starts";
/// (program, LSM hook); the pin has the program's name.
pub const HOOKS: [(&str, &str); 3] =
    [("start", "bprm_check_security"), ("library", "mmap_file"), ("changed", "file_mprotect")];
/// The pinned maps: (name in the kernel part, name of the pin).
pub const MAPS: [(&str, &str); 2] = [("STARTS", "starts"), ("COUNT", "count")];
/// The settings: pinned last, so its pin says that the rest is there.
pub const CONFIG: (&str, &str) = ("CONFIG", "config");
