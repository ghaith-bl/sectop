//! One look at the watched places.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::places::{Place, skipped};

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("the open(2) flags below are those of Linux on x86_64");
const O_NONBLOCK: i32 = 0o4000;
const O_NOFOLLOW: i32 = 0o400_000;

const MAX_ENTRIES: usize = 6000;
const MAX_SIG: usize = 700;
const MAX_FILE: u64 = 64 * 1024 * 1024;
const ABSENT: &str = "absent";
const UNREADABLE: &str = "unreadable";

/// Path (raw bytes) to signature.
pub type Entries = BTreeMap<Vec<u8>, String>;

/// Raw bytes to printable ASCII: 0x20..0x7e stay (not the backslash), any other is `\xHH`.
#[must_use]
pub fn esc(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw {
        if (0x20..=0x7e).contains(&b) && b != b'\\' {
            out.push(char::from(b));
        } else {
            // writing to a String cannot fail
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    out
}

/// sha256 of a regular file, never through a link; only the size of a very big one.
fn digest(path: &Path, buf: &mut [u8]) -> io::Result<String> {
    let file = OpenOptions::new().read(true).custom_flags(O_NOFOLLOW | O_NONBLOCK).open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::other("not a regular file any more"));
    }
    if meta.len() > MAX_FILE {
        return Ok(format!("size-{}", meta.len()));
    }
    hash(file, buf)
}

fn hash(file: File, buf: &mut [u8]) -> io::Result<String> {
    let mut h = Sha256::new();
    let mut input = file.take(MAX_FILE.saturating_add(1));
    loop {
        let n = match input.read(buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        h.update(buf.get(..n).unwrap_or_default());
    }
    let mut out = String::with_capacity(64);
    for b in h.finalize() {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

/// One entry: `type mode uid:gid [sha256]`, or `l -> target`.
fn sig(path: &Path, meta: &Metadata, buf: &mut [u8]) -> String {
    let kind = meta.file_type();
    if kind.is_symlink() {
        return fs::read_link(path).map_or_else(
            |_| UNREADABLE.to_owned(),
            |target| {
                let mut s = format!("l -> {}", esc(target.as_os_str().as_bytes()));
                s.truncate(MAX_SIG); // ASCII: any place is a character boundary
                s
            },
        );
    }
    let head = format!("{:o} {}:{}", meta.mode() & 0o7777, meta.uid(), meta.gid());
    if kind.is_dir() {
        format!("d {head}")
    } else if kind.is_file() {
        digest(path, buf).map_or_else(|_| UNREADABLE.to_owned(), |sha| format!("f {head} {sha}"))
    } else {
        format!("o {head}")
    }
}

struct Walk<'a> {
    root: &'a Path,
    out: Entries,
    buf: &'a mut [u8],
}

impl Walk<'_> {
    /// `rel` (absolute, below the root) and what is in it.
    fn visit(&mut self, rel: Vec<u8>, depth: u32) {
        if skipped(&rel) || self.out.len() > MAX_ENTRIES {
            return;
        }
        let mut full = self.root.as_os_str().as_bytes().to_vec();
        full.extend_from_slice(&rel);
        let path = PathBuf::from(OsString::from_vec(full));
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => return,
            Err(_) => {
                self.out.insert(rel, UNREADABLE.to_owned());
                return;
            }
        };
        self.out.insert(rel.clone(), sig(&path, &meta, self.buf));
        let (Some(below), true) = (depth.checked_sub(1), meta.is_dir()) else {
            return;
        };
        let child = |name: &[u8]| [rel.as_slice(), b"/", name].concat();
        let names: io::Result<Vec<OsString>> =
            fs::read_dir(&path).and_then(|d| d.map(|e| e.map(|e| e.file_name())).collect());
        let Ok(mut names) = names else {
            self.out.insert(child(b"*"), UNREADABLE.to_owned());
            return;
        };
        names.sort_unstable();
        for name in names {
            self.visit(child(name.as_bytes()), below);
        }
    }
}

fn walk(root: &Path, places: impl Iterator<Item = Place>, buf: &mut [u8]) -> Entries {
    let mut w = Walk { root, out: Entries::new(), buf };
    for (path, depth) in places {
        w.visit(path.as_bytes().to_vec(), depth);
    }
    w.out
}

/// What differs from the image (`<root>/usr/etc`). A file the image ships and /etc does not
/// have: `absent`. Outside /etc: everything, but no folders under /run.
#[must_use]
pub fn scan(places: &[Place], root: &Path, buf: &mut [u8]) -> Entries {
    let mut now = walk(root, places.iter().copied(), buf);
    let image = root.join("usr");
    let ships = if image.join("etc").is_dir() {
        walk(&image, places.iter().copied().filter(|p| p.0.starts_with("/etc/")), buf)
    } else {
        Entries::new()
    };
    let gone: Vec<_> = ships.keys().filter(|p| !now.contains_key(*p)).cloned().collect();
    now.retain(|p, s| ships.get(p) != Some(s) && !(p.starts_with(b"/run/") && s.starts_with("d ")));
    now.extend(gone.into_iter().map(|p| (p, ABSENT.to_owned())));
    now
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;

    use super::{Entries, esc, scan};
    use crate::places::Place;

    /// A new folder, removed at the end.
    struct Tree(PathBuf);

    impl Tree {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("sectop-watch-{name}-{}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }

        fn file(&self, path: &str, text: &[u8], mode: u32) {
            let path = self.0.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, text).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        }

        fn look(&self, places: &[Place]) -> Entries {
            scan(places, &self.0, &mut [0; 7]) // a small buffer: many reads for one file
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn get(e: &Entries, path: &str) -> String {
        e.get(path.as_bytes()).cloned().unwrap_or_default()
    }

    #[test]
    fn escapes() {
        assert_eq!(esc(b"a b~"), "a b~");
        assert_eq!(esc(b"a\\\n\t\x7f\xc3\xa9"), "a\\x5c\\x0a\\x09\\x7f\\xc3\\xa9");
    }

    #[test]
    fn sha256_known_answers() {
        // FIPS 180-4 examples of NIST: empty, one block, two blocks
        let t = Tree::new("sha");
        t.file("etc/x/0", b"", 0o644);
        t.file("etc/x/1", b"abc", 0o4755);
        t.file("etc/x/2", b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 0o600);
        let e = t.look(&[("/etc/x", 1)]);
        let end = |p: &str, sha: &str| assert!(get(&e, p).ends_with(sha), "{p}: {}", get(&e, p));
        end("/etc/x/0", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        end("/etc/x/1", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        end("/etc/x/2", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
        assert!(get(&e, "/etc/x/1").starts_with("f 4755 "));
    }

    #[test]
    fn only_what_differs_from_the_image() {
        let t = Tree::new("image");
        t.file("usr/etc/d/same", b"1", 0o644);
        t.file("etc/d/same", b"1", 0o644);
        t.file("usr/etc/d/other", b"1", 0o644);
        t.file("etc/d/other", b"2", 0o644);
        t.file("usr/etc/d/mode", b"1", 0o644);
        t.file("etc/d/mode", b"1", 0o666);
        t.file("usr/etc/d/removed", b"1", 0o644);
        t.file("etc/d/mine", b"1", 0o644);
        t.file("run/d/u", b"1", 0o644);
        let e = t.look(&[("/etc/d", 1), ("/run/d", 1), ("/etc/none", 3)]);
        let names: Vec<_> = e.keys().map(|k| String::from_utf8_lossy(k).into_owned()).collect();
        assert_eq!(
            names,
            ["/etc/d/mine", "/etc/d/mode", "/etc/d/other", "/etc/d/removed", "/run/d/u"]
        );
        assert_eq!(get(&e, "/etc/d/removed"), "absent");
    }

    #[test]
    fn links_are_not_followed_and_depth_ends() {
        let t = Tree::new("links");
        t.file("secret", b"1", 0o600);
        t.file("etc/d/a/b/c", b"1", 0o644);
        symlink(t.0.join("secret"), t.0.join("etc/d/link")).unwrap();
        symlink("z".repeat(900), t.0.join("etc/d/long")).unwrap();
        symlink("a", t.0.join("etc/d/dir")).unwrap();
        let e = t.look(&[("/etc/d", 2)]);
        assert!(get(&e, "/etc/d/link").starts_with("l -> /"));
        assert_eq!(get(&e, "/etc/d/long").len(), 700);
        assert_eq!(get(&e, "/etc/d/dir"), "l -> a");
        assert!(e.contains_key(b"/etc/d/a/b".as_slice()));
        assert!(!e.contains_key(b"/etc/d/a/b/c".as_slice()));
        assert!(!e.keys().any(|k| k.starts_with(b"/etc/d/dir/")));
    }

    #[test]
    fn very_big_file_only_its_size() {
        let t = Tree::new("big");
        t.file("etc/big", b"", 0o644);
        fs::File::options()
            .write(true)
            .open(t.0.join("etc/big"))
            .unwrap()
            .set_len(65 << 20)
            .unwrap();
        assert!(get(&t.look(&[("/etc/big", 0)]), "/etc/big").ends_with(" size-68157440"));
    }
}
