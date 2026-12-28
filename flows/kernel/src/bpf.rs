//! The kernel's helpers and maps (uapi/linux/bpf.h), as little as the programs need.

use core::intrinsics::{AtomicOrdering, atomic_xadd};
use core::mem::transmute;
use core::ptr::from_ref;

/// A map definition in the section `maps`: type, key size, value size, entries, flags.
#[repr(C)]
pub struct Map {
    kind: u32,
    key: u32,
    value: u32,
    max: u32,
    flags: u32,
}

/// `BPF_MAP_TYPE_ARRAY`
pub const ARRAY: u32 = 2;
/// `BPF_MAP_TYPE_LRU_HASH`
pub const LRU: u32 = 9;
/// `BPF_MAP_TYPE_RINGBUF`
pub const RING: u32 = 27;

impl Map {
    /// Only the loader reads these numbers.
    #[must_use]
    pub const fn new(kind: u32, key: usize, value: usize, max: u32) -> Self {
        #[allow(clippy::cast_possible_truncation, reason = "sizes of a few bytes")]
        Self { kind, key: key as u32, value: value as u32, max, flags: 0 }
    }
}

// A helper is called by its number: the address of the function type is that number, and the
// verifier refuses the program if number, arguments or types are not the kernel's.
macro_rules! helper {
    ($number:literal, fn($($arg:ty),*) $(-> $ret:ty)?) => {
        // SAFETY: a call to a small constant address is how BPF calls a helper; checked at load
        unsafe { transmute::<usize, unsafe extern "C" fn($($arg),*) $(-> $ret)?>($number) }
    };
}

/// The value of `key`, null when there is none.
#[inline(always)]
pub fn lookup<K, V>(map: &Map, key: &K) -> *mut V {
    let f = helper!(1, fn(*const Map, *const K) -> *mut V);
    // SAFETY: map and key are valid; the verifier checks their sizes against the map
    unsafe { f(from_ref(map), from_ref(key)) }
}

/// Set `key` to `value`.
#[inline(always)]
pub fn update<K, V>(map: &Map, key: &K, value: &V) {
    let f = helper!(2, fn(*const Map, *const K, *const V, u64) -> i64);
    // SAFETY: as in lookup
    unsafe { f(from_ref(map), from_ref(key), from_ref(value), 0) };
}

/// Time since the boot, ns.
#[inline(always)]
pub fn now() -> u64 {
    let f = helper!(5, fn() -> u64);
    // SAFETY: no arguments
    unsafe { f() }
}

/// Process id (tgid) of the caller.
#[inline(always)]
pub fn pid() -> u32 {
    let f = helper!(14, fn() -> u64);
    // SAFETY: no arguments
    (unsafe { f() } >> 32) as u32
}

/// User id of the caller.
#[inline(always)]
#[allow(clippy::cast_possible_truncation, reason = "low half = uid, high half = gid")]
pub fn uid() -> u32 {
    let f = helper!(15, fn() -> u64);
    // SAFETY: no arguments
    (unsafe { f() }) as u32
}

/// The caller's thread name into `out`.
///
/// # Safety
/// `out` is 16 writable bytes.
#[inline(always)]
pub unsafe fn comm(out: *mut [u8; 16]) {
    let f = helper!(16, fn(*mut [u8; 16], u32) -> i64);
    // SAFETY: the caller's promise
    unsafe { f(out, 16) };
}

/// The caller's `task_struct`, as a number.
#[inline(always)]
pub fn task() -> u64 {
    let f = helper!(35, fn() -> u64);
    // SAFETY: no arguments
    unsafe { f() }
}

/// Cookie of the socket behind a program's context.
///
/// # Safety
/// `ctx` is the program's context.
#[inline(always)]
pub unsafe fn socket_cookie<C>(ctx: *mut C) -> u64 {
    let f = helper!(46, fn(*mut C) -> u64);
    // SAFETY: the caller's promise
    unsafe { f(ctx) }
}

/// Id of the caller's cgroup.
#[inline(always)]
pub fn cgroup() -> u64 {
    let f = helper!(80, fn() -> u64);
    // SAFETY: no arguments
    unsafe { f() }
}

/// Cookie of the socket's network namespace.
///
/// # Safety
/// `ctx` is the program's context.
#[inline(always)]
pub unsafe fn netns_cookie<C>(ctx: *mut C) -> u64 {
    let f = helper!(122, fn(*mut C) -> u64);
    // SAFETY: the caller's promise
    unsafe { f(ctx) }
}

/// Eight bytes of kernel memory at `address`, 0 when it cannot be read: the kernel checks the
/// address, a wrong one is an error of the helper and no fault.
#[inline(always)]
pub fn read(address: u64) -> u64 {
    let f = helper!(113, fn(*mut u64, u32, u64) -> i64);
    let mut value = 0;
    // SAFETY: value is eight writable bytes
    if unsafe { f(&raw mut value, 8, address) } != 0 {
        return 0;
    }
    value
}

/// Room for one `T` in a ring buffer, null when it is full.
#[inline(always)]
pub fn reserve<T>(ring: &Map) -> *mut T {
    let f = helper!(131, fn(*const Map, u64, u64) -> *mut T);
    // SAFETY: a valid map; the verifier makes sure that the room is given back by submit
    unsafe { f(from_ref(ring), size_of::<T>() as u64, 0) }
}

/// Hand `record` to the reader.
///
/// # Safety
/// `record` came from `reserve`, is filled and not used any more.
#[inline(always)]
pub unsafe fn submit<T>(record: *mut T) {
    let f = helper!(132, fn(*mut T, u64));
    // SAFETY: the caller's promise
    unsafe { f(record, 0) };
}

/// Add one, return the number before. `SeqCst`: with a weaker order LLVM writes an add that
/// returns nothing, and every number was wrong (seen 2026-12-27).
///
/// # Safety
/// `counter` points into a map's value.
#[inline(always)]
pub unsafe fn count(counter: *mut u64) -> u64 {
    // SAFETY: the caller's promise
    unsafe { atomic_xadd::<u64, u64, { AtomicOrdering::SeqCst }>(counter, 1) }
}

/// The text at `address` (kernel memory) into `out`, cut to its size, with a zero at the end.
///
/// # Safety
/// `out` is `N` writable bytes.
#[inline(always)]
#[allow(clippy::cast_possible_truncation, reason = "a size of a few bytes")]
pub unsafe fn text<const N: usize>(out: *mut [u8; N], address: u64) {
    let f = helper!(115, fn(*mut [u8; N], u32, u64) -> i64);
    // SAFETY: the caller's promise; the kernel checks the address
    unsafe { f(out, N as u32, address) };
}

/// Zeros over a whole `T`, eight bytes at a time: BPF has no memset.
///
/// # Safety
/// `out` is a writable `T`, its size and alignment a multiple of eight.
#[inline(always)]
pub unsafe fn zero<T>(out: *mut T) {
    let mut n = 0;
    while n < size_of::<T>() / 8 {
        // SAFETY: inside T. Volatile: no loop that the compiler takes for a memset
        unsafe { out.cast::<u64>().add(n).write_volatile(0) };
        n += 1;
    }
}
