//! What the kernel part `starts` and its two programs agree on. Compiled into both.

/// `Start::kind`: a program or `#!` script was started.
pub const PROGRAM: u32 = 0;
/// `Start::kind`: a file was mapped as code: a library, a plugin.
pub const LIBRARY: u32 = 1;
/// `Start::kind`: a mapped file was turned into code afterwards.
pub const CHANGED: u32 = 2;

/// `Start::why`, bits. The file belongs to another user than root.
pub const OWNER: u32 = 1;
/// The file can be written by others, or by a group that is not root's.
pub const OPEN: u32 = 2;
/// The same for a folder on the way to it: whoever may write there can put another file.
pub const FOLDER: u32 = 4;
/// A memory file: it was never on a disk.
pub const MEMORY: u32 = 8;
/// The file is deleted.
pub const GONE: u32 = 16;
/// A file system that a user program serves (FUSE): an `AppImage`, for example.
pub const FUSE: u32 = 32;
/// A file system that was mounted inside a user namespace: a rootless container.
pub const NAMESPACE: u32 = 64;
/// More folders than the kernel part looks at.
pub const DEEP: u32 = 128;

/// Folders looked at on the way up.
pub const DEEPEST: usize = 32;
/// Names that are kept of a path, the file's own first.
pub const NAMES: usize = 12;
/// Room for one name, with the zero at its end.
pub const NAME: usize = 64;

/// One start that a block would have to decide about. Numbers in host byte order.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Start {
    /// One more than the event before: a gap is a lost event.
    pub seq: u64,
    /// Id of the cgroup (its inode number).
    pub cgroup: u64,
    /// Device of the file, as the kernel keeps it (major << 20 | minor).
    pub dev: u32,
    /// Process id (tgid).
    pub pid: u32,
    /// User id of the process.
    pub uid: u32,
    /// `PROGRAM` ...
    pub kind: u32,
    /// `OWNER` ...
    pub why: u32,
    /// Owner of the file.
    pub owner: u32,
    /// Name of the program that does it: of its file, not what the process calls itself.
    pub caller: [u8; NAME],
    /// The path inside its file system, the last name first; a name that is too long is cut.
    pub names: [[u8; NAME]; NAMES],
}

/// Counters in the map `COUNT`: events, then the looks of each hook by `Start::kind`.
pub const COUNTS: u32 = 4;

/// Written once by the loader, then frozen. The offsets are of this very kernel (BTF).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Config {
    /// Device of the OS image's file system, read only: its files are not looked at.
    pub image: u64,
    /// `linux_binprm.file`
    pub bprm_file: u64,
    /// `vm_area_struct.vm_file`
    pub vma_file: u64,
    /// `task_struct.mm`
    pub task_mm: u64,
    /// `mm_struct.exe_file`
    pub mm_exe: u64,
    /// `file.f_inode`
    pub file_inode: u64,
    /// `file.f_path.dentry`
    pub file_dentry: u64,
    /// `dentry.d_parent`
    pub dentry_parent: u64,
    /// `dentry.d_inode`
    pub dentry_inode: u64,
    /// `dentry.d_name.name`
    pub dentry_name: u64,
    /// `inode.i_sb`
    pub inode_sb: u64,
    /// `inode.i_mode`
    pub inode_mode: u64,
    /// `inode.i_uid`
    pub inode_uid: u64,
    /// `inode.i_gid`
    pub inode_gid: u64,
    /// `inode.i_nlink`
    pub inode_nlink: u64,
    /// `super_block.s_dev`
    pub sb_dev: u64,
    /// `super_block.s_magic`
    pub sb_magic: u64,
    /// `super_block.s_user_ns`
    pub sb_ns: u64,
    /// `user_namespace.level`
    pub ns_level: u64,
}
