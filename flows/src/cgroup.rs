//! Cgroup id -> path. The id is the inode number of the cgroup's folder.

use std::collections::HashMap;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirEntryExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MOST: usize = 20_000;
const DEEPEST: usize = 24;
const PAUSE: Duration = Duration::from_millis(200);

/// The paths known so far. A cgroup that is gone keeps its name: ids are not used again
/// before the next boot.
pub struct Cgroups {
    root: PathBuf,
    names: HashMap<u64, Vec<u8>>,
    looked: Option<Instant>,
}

impl Cgroups {
    /// `root`: where cgroup2 is mounted.
    #[must_use]
    pub fn new(root: &Path) -> Self {
        let mut c = Self { root: root.to_path_buf(), names: HashMap::new(), looked: None };
        c.look();
        c
    }

    fn look(&mut self) {
        if self.names.len() > MOST {
            self.names.clear();
        }
        if let Ok(meta) = fs::metadata(&self.root) {
            self.names.insert(meta.ino(), b"/".to_vec());
        }
        let root = self.root.clone();
        self.walk(&root, &mut Vec::new(), 0);
        self.looked = Some(Instant::now());
    }

    fn walk(&mut self, dir: &Path, path: &mut Vec<u8>, depth: usize) {
        let Ok(entries) = fs::read_dir(dir) else { return };
        for e in entries.flatten() {
            if !e.file_type().is_ok_and(|t| t.is_dir()) || depth >= DEEPEST {
                continue;
            }
            let length = path.len();
            path.push(b'/');
            path.extend_from_slice(e.file_name().as_bytes());
            self.names.insert(e.ino(), path.clone());
            self.walk(&e.path(), path, depth.saturating_add(1));
            path.truncate(length);
        }
    }

    /// The path, empty when the cgroup was gone before it could be looked up.
    pub fn path(&mut self, id: u64) -> &[u8] {
        // unknown ids one after the other: one look serves them all
        if !self.names.contains_key(&id) && self.looked.is_none_or(|t| t.elapsed() > PAUSE) {
            self.look();
        }
        self.names.get(&id).map_or(b"", Vec::as_slice)
    }
}

#[cfg(test)]
mod tests {
    use super::{Cgroups, PAUSE};
    use std::fs;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn finds_new_ones_and_keeps_old_names() {
        let root = std::env::temp_dir().join(format!("sectop-cg-{}", std::process::id()));
        fs::create_dir_all(root.join("a.slice/b.service")).unwrap();
        let id = |p: &str| fs::metadata(root.join(p)).unwrap().ino();
        let mut c = Cgroups::new(&root);
        let old = id("a.slice/b.service");
        assert_eq!(c.path(old), b"/a.slice/b.service");
        assert_eq!(c.path(id("")), b"/");
        fs::create_dir(root.join("a.slice/new.scope")).unwrap();
        std::thread::sleep(PAUSE * 2);
        assert_eq!(c.path(id("a.slice/new.scope")), b"/a.slice/new.scope");
        assert_eq!(c.path(1), b"");
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(c.path(old), b"/a.slice/b.service");
    }
}
