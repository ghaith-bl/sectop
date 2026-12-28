//! The system calls that std and aya do not offer. The only unsafe code of the two programs.
#![allow(unsafe_code)]

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::net::UnixDatagram;
use std::time::Duration;

use crate::abi::Config;

const BPF_MAP_FREEZE: libc::c_int = 22;
const SO_NETNS_COOKIE: libc::c_int = 71;

// SAFETY: repr(C), only u64 fields, no padding, every bit pattern is a value
unsafe impl aya::Pod for Config {}
// SAFETY: as above
unsafe impl aya::Pod for crate::starts::abi::Config {}

/// From now on nobody can write to this map with a system call, until it is gone.
///
/// # Errors
/// The kernel's.
pub fn freeze(map: BorrowedFd<'_>) -> io::Result<()> {
    let attr = [map.as_raw_fd().unsigned_abs(), 0];
    // SAFETY: BPF_MAP_FREEZE reads map_fd, the first four bytes of attr; its size is passed on
    let r =
        unsafe { libc::syscall(libc::SYS_bpf, BPF_MAP_FREEZE, attr.as_ptr(), size_of_val(&attr)) };
    if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// Cookie of this process's network namespace.
///
/// # Errors
/// The kernel's.
pub fn netns_cookie() -> io::Result<u64> {
    let socket = UnixDatagram::unbound()?;
    let mut cookie = 0_u64;
    let mut size: libc::socklen_t = 8;
    // SAFETY: cookie is 8 writable bytes, size says so
    let r = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_NETNS_COOKIE,
            (&raw mut cookie).cast(),
            &raw mut size,
        )
    };
    if r == 0 && size == 8 { Ok(cookie) } else { Err(io::Error::last_os_error()) }
}

/// Time since the boot without sleep: the clock of the kernel part's events.
#[must_use]
pub fn monotonic() -> Duration {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: t is a valid timespec to write to
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut t) };
    Duration::new(t.tv_sec.unsigned_abs(), u32::try_from(t.tv_nsec).unwrap_or(0))
}

/// Wait until one of `fds` has something to read, `most` at the longest. A signal ends the
/// wait early.
pub fn wait(fds: [BorrowedFd<'_>; 2], most: Duration) {
    let mut p = fds.map(|fd| libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 });
    let ms = libc::c_int::try_from(most.as_millis()).unwrap_or(1000);
    // SAFETY: two valid pollfd
    unsafe { libc::poll(p.as_mut_ptr(), 2, ms) };
}
