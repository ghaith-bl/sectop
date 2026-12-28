//! From (device, path inside its file system) to a path as everybody writes it, with the mounts
//! of this process.

use std::fs;

use super::abi::{MEMORY, NAMES, Start};
use super::event::name;

struct Mount {
    dev: u32,
    /// The folder of the file system that is mounted there.
    root: Vec<u8>,
    point: Vec<u8>,
}

/// The mounts, read again when a device is not known.
#[derive(Default)]
pub struct Places(Vec<Mount>);

/// `\040` and the like, `proc_pid_mountinfo(5)`.
fn unescape(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((first, more)) = rest.split_first() {
        rest = more;
        let code = (*first == b'\\').then(|| more.split_at_checked(3)).flatten().and_then(
            |(digits, after)| {
                Some((u8::from_str_radix(str::from_utf8(digits).ok()?, 8).ok()?, after))
            },
        );
        if let Some((byte, after)) = code {
            out.push(byte);
            rest = after;
        } else {
            out.push(*first);
        }
    }
    out
}

fn mount(line: &str) -> Option<Mount> {
    let mut words = line.split(' ').skip(2);
    let (major, minor) = words.next()?.split_once(':')?;
    let (major, minor): (u32, u32) = (major.parse().ok()?, minor.parse().ok()?);
    let dev = major.checked_mul(1 << 20)?.checked_add(minor)?;
    Some(Mount { dev, root: unescape(words.next()?), point: unescape(words.next()?) })
}

/// `path` without the folder `root` in front.
fn below<'a>(path: &'a [u8], root: &[u8]) -> Option<&'a [u8]> {
    let root = if root == b"/" { b"" } else { root };
    path.strip_prefix(root).filter(|rest| rest.is_empty() || rest.starts_with(b"/"))
}

impl Places {
    /// From the text of `mountinfo`.
    #[must_use]
    pub fn parse(info: &str) -> Self {
        Self(info.lines().filter_map(mount).collect())
    }

    fn find(&self, dev: u32, path: &[u8]) -> Option<Vec<u8>> {
        let mounts = self.0.iter().filter(|m| m.dev == dev);
        let (m, rest) = mounts
            .filter_map(|m| Some((m, below(path, &m.root)?)))
            // the longest root is the nearest mount; ostree has some twice, the second time below
            // /sysroot: the short way
            .min_by_key(|(m, rest)| (rest.len(), m.point.len()))?;
        let point = if m.point == b"/" { &b""[..] } else { &m.point };
        Some([point, rest].concat())
    }

    /// The path of a start's file.
    pub fn path(&mut self, e: &Start) -> Vec<u8> {
        let [own, folders @ ..] = &e.names;
        if e.why & MEMORY != 0 {
            return name(own).to_vec();
        }
        // the last name is the file system's root, `/`; without it the path was longer
        let names: Vec<&[u8]> =
            folders.iter().map(|n| name(n)).take_while(|n| !n.is_empty()).collect();
        let whole = names.last() == Some(&&b"/"[..]);
        let mut path = Vec::new();
        for n in names.iter().rev().filter(|n| **n != b"/").chain([&name(own)]) {
            path.push(b'/');
            path.extend_from_slice(n);
        }
        if !whole && names.len() >= NAMES.saturating_sub(1) {
            return [b"...", &path[..]].concat();
        }
        if let Some(found) = self.find(e.dev, &path) {
            return found;
        }
        // a file system that came after the last look, or one of another mount namespace
        if let Ok(info) = fs::read_to_string("/proc/self/mountinfo") {
            *self = Self::parse(&info);
        }
        self.find(e.dev, &path).unwrap_or_else(|| [b"(not mounted here)", &path[..]].concat())
    }
}

#[cfg(test)]
mod tests {
    use super::Places;
    use crate::starts::abi::{NAME, NAMES, Start};

    const INFO: &str = "\
46 1 0:34 / / ro,relatime shared:1 - overlay composefs ro
50 46 0:32 /root /sysroot rw - btrfs /dev/x rw
60 46 0:32 /home /var/home rw - btrfs /dev/x rw
61 60 0:32 /home/a/deep /var/home/a/b\\040c rw - btrfs /dev/x rw
70 46 0:38 / /tmp rw - tmpfs tmpfs rw
306 304 253:4 / /sysroot ro - xfs /dev/x rw
412 306 253:4 /os/var /sysroot/os/var ro - xfs /dev/x rw
520 304 253:4 /os/var /var ro,noexec,relatime shared:374 master:134 - xfs /dev/x rw
71 46 0:38 /private/tmp /tmp rw - tmpfs tmpfs rw
bad line
";

    fn start(minor: u32, why: u32, names: &[&str]) -> Start {
        let mut e = Start {
            seq: 0,
            cgroup: 0,
            dev: minor,
            pid: 0,
            uid: 0,
            kind: 0,
            why,
            owner: 0,
            caller: [0; NAME],
            names: [[0; NAME]; NAMES],
        };
        for (to, from) in e.names.iter_mut().zip(names) {
            to[..from.len()].copy_from_slice(from.as_bytes());
        }
        e
    }

    #[test]
    fn paths() {
        let mut p = Places::parse(INFO);
        let mut path = |e: &Start| String::from_utf8(p.path(e)).unwrap();
        assert_eq!(path(&start(38, 2, &["t", "/"])), "/tmp/t");
        assert_eq!(path(&start(32, 1, &["x", "bin", "a", "home", "/"])), "/var/home/a/bin/x");
        assert_eq!(path(&start(32, 1, &["x", "deep", "a", "home", "/"])), "/var/home/a/b c/x");
        let vda4 = (253 << 20) | 4;
        assert_eq!(path(&start(vda4, 1, &["x", "home", "var", "os", "/"])), "/var/home/x");
        assert_eq!(path(&start(vda4, 1, &["x", "os", "/"])), "/sysroot/os/x");
        assert_eq!(path(&start(1, 8, &["memfd:x"])), "memfd:x");
        assert_eq!(path(&start(32, 1, &["n"; NAMES])), format!("...{}", "/n".repeat(NAMES)));
        // last: it reads the real mounts of this process. A number no machine has: a small one
        // can be a real file system where the tests run
        let none = (4095 << 20) | 1;
        assert_eq!(path(&start(none, 1, &["x", "homes", "/"])), "(not mounted here)/homes/x");
    }
}
