//! The mounts that keep the pins alive: the BPF file system and what it is mounted on. A
//! service with a mount namespace of its own unmounts copies of them all the time (systemd
//! builds its sandboxes that way), so the guard has to know the host's own ones.

/// Most mounts that are looked after.
pub const MOST: usize = crate::abi::MOUNTS / 2;

struct Mount<'a> {
    id: u64,
    parent: u64,
    /// Peer group: an unmount in one of the peers happens in all of them. 0 = none.
    group: u64,
    point: &'a str,
}

/// One line of `proc_pid_mountinfo(5)`: id, parent, device, root, mount point, options, then
/// optional fields up to a `-`.
fn mount(line: &str) -> Option<Mount<'_>> {
    let mut words = line.split(' ');
    let id = words.next()?.parse().ok()?;
    let parent = words.next()?.parse().ok()?;
    let point = words.nth(2)?;
    let group = words
        .skip(1)
        .take_while(|w| *w != "-")
        .find_map(|w| w.strip_prefix("shared:"))
        .map_or(Some(0), |n| n.parse().ok())?;
    Some(Mount { id, parent, group, point })
}

/// (id, peer group) of the mount at `point` and of those below it, without the root file
/// system: whoever unmounts that one has no running system left to hide in.
#[must_use]
pub fn holding(mountinfo: &str, point: &str) -> Option<Vec<(u64, u64)>> {
    let all: Vec<Mount<'_>> = mountinfo.lines().filter_map(mount).collect();
    // the last one of several on the same point is on top
    let mut at = all.iter().rfind(|m| m.point == point)?;
    let mut out = Vec::new();
    while at.point != "/" {
        out.push((at.id, at.group));
        at = all.iter().find(|m| m.id == at.parent)?;
        if out.len() > MOST {
            return None;
        }
    }
    Some(out)
}

/// Device of the file system on top at `point`, as the kernel keeps it (major << 20 | minor).
#[must_use]
pub fn device(mountinfo: &str, point: &str) -> Option<u32> {
    let line = mountinfo.lines().rfind(|l| mount(l).is_some_and(|m| m.point == point))?;
    let (major, minor) = line.split(' ').nth(2)?.split_once(':')?;
    let (major, minor): (u32, u32) = (major.parse().ok()?, minor.parse().ok()?);
    major.checked_mul(1 << 20)?.checked_add(minor)
}

#[cfg(test)]
mod tests {
    use super::{device, holding};

    const INFO: &str = "\
46 1 0:34 / / ro,relatime shared:1 - overlay composefs ro
49 46 0:25 / /sys rw,nosuid shared:8 - sysfs sysfs rw
53 49 0:31 / /sys/fs/bpf rw,nosuid shared:12 master:3 - bpf bpf rw,mode=700
54 49 0:20 / /sys/kernel/config rw - configfs configfs rw
bad line
";

    #[test]
    fn the_mount_and_what_it_is_on() {
        assert_eq!(holding(INFO, "/sys/fs/bpf"), Some(vec![(53, 12), (49, 8)]));
        assert_eq!(holding(INFO, "/sys/kernel/config"), Some(vec![(54, 0), (49, 8)]));
        assert_eq!(holding(INFO, "/nowhere"), None);
        assert_eq!((device(INFO, "/"), device(INFO, "/no")), (Some(34), None));
        let twice = format!("{INFO}60 53 0:40 / /sys/fs/bpf rw shared:30 - bpf bpf rw\n");
        assert_eq!(holding(&twice, "/sys/fs/bpf"), Some(vec![(60, 30), (53, 12), (49, 8)]));
        assert_eq!(holding("7 6 0:1 / /a rw - x x x\n", "/a"), None);
    }
}
