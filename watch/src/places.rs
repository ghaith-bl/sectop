//! The places that are watched, and what is left out of them. The same lists as ROOT, OTHER and
//! SKIP of core/sysd.py, where each reason stands (`tests/test_sysd_rust.py` compares them).

/// A path and how many levels below it are looked at.
pub type Place = (&'static str, u32);

/// Code or rules that run as root, or decide who may: red.
pub const ROOT: &[Place] = &[
    ("/etc/systemd", 5),
    ("/etc/crontab", 0),
    ("/etc/anacrontab", 0),
    ("/etc/cron.d", 1),
    ("/etc/cron.hourly", 1),
    ("/etc/cron.daily", 1),
    ("/etc/cron.weekly", 1),
    ("/etc/cron.monthly", 1),
    ("/etc/cron.allow", 0),
    ("/etc/cron.deny", 0),
    ("/var/spool/cron", 1),
    ("/var/spool/at", 1),
    ("/etc/profile", 0),
    ("/etc/profile.d", 1),
    ("/etc/bashrc", 0),
    ("/etc/bash_completion.d", 1),
    ("/etc/environment", 0),
    ("/etc/zshrc", 0),
    ("/etc/zshenv", 0),
    ("/etc/zprofile", 0),
    ("/etc/csh.cshrc", 0),
    ("/etc/csh.login", 0),
    ("/etc/sudoers", 0),
    ("/etc/sudoers.d", 1),
    ("/etc/sudo.conf", 0),
    ("/etc/pam.d", 1),
    ("/etc/security", 2),
    ("/etc/polkit-1", 3),
    ("/etc/ssh", 2),
    ("/etc/passwd", 0),
    ("/etc/group", 0),
    ("/etc/shadow", 0),
    ("/etc/gshadow", 0),
    ("/etc/subuid", 0),
    ("/etc/subgid", 0),
    ("/etc/login.defs", 0),
    ("/etc/nsswitch.conf", 0),
    ("/etc/hosts", 0),
    ("/etc/udev", 2),
    ("/etc/modprobe.d", 1),
    ("/etc/modules-load.d", 1),
    ("/etc/depmod.d", 1),
    ("/etc/ld.so.preload", 0),
    ("/etc/ld.so.conf", 0),
    ("/etc/ld.so.conf.d", 1),
    ("/etc/dracut.conf", 0),
    ("/etc/dracut.conf.d", 1),
    ("/etc/default", 1),
    ("/etc/grub.d", 1),
    ("/etc/kernel", 3),
    ("/etc/sysctl.conf", 0),
    ("/etc/sysctl.d", 1),
    ("/etc/tmpfiles.d", 1),
    ("/etc/NetworkManager/dispatcher.d", 2),
    ("/etc/NetworkManager/conf.d", 1),
    ("/etc/dbus-1", 2),
    ("/etc/yum.repos.d", 1),
    ("/etc/pki/rpm-gpg", 1),
    ("/etc/ostree", 2),
    ("/etc/rpm-ostreed.conf", 0),
    ("/etc/dnf", 3),
    ("/etc/rc.local", 0),
    ("/etc/rc.d", 3),
    ("/etc/gitconfig", 0),
    ("/etc/audit", 2),
    ("/etc/selinux/config", 0),
    ("/etc/selinux/semanage.conf", 0),
    ("/etc/firewalld", 2),
    ("/etc/nftables", 2),
    ("/etc/hostfw", 2),
    ("/etc/sectop", 1),
    ("/etc/fstab", 0),
    ("/etc/crypttab", 0),
    ("/var/usrlocal", 8),
    ("/var/roothome/.bashrc", 0),
    ("/var/roothome/.bash_profile", 0),
    ("/var/roothome/.bash_login", 0),
    ("/var/roothome/.profile", 0),
    ("/var/roothome/.bash_logout", 0),
    ("/var/roothome/.bashrc.d", 1),
    ("/var/roothome/.ssh", 1),
    ("/var/roothome/.config/systemd", 4),
    ("/var/roothome/.config/autostart", 1),
    ("/var/roothome/.local/bin", 2),
];

/// The desktop session's start files, and what is gone after a reboot: yellow.
pub const OTHER: &[Place] = &[
    ("/etc/xdg/autostart", 1),
    ("/etc/containers", 3),
    ("/etc/flatpak", 2),
    ("/run/systemd/system", 3),
    ("/run/systemd/transient", 2),
    ("/run/systemd/generator", 2),
    ("/run/systemd/generator.early", 2),
    ("/run/systemd/generator.late", 2),
    ("/run/systemd/system.control", 2),
    ("/run/udev/rules.d", 1),
    ("/run/sysctl.d", 1),
    ("/run/tmpfiles.d", 1),
    ("/run/modprobe.d", 1),
    ("/run/modules-load.d", 1),
    ("/run/polkit-1/rules.d", 1),
];

/// Left out, each for a reason (core/sysd.py, SKIP).
#[must_use]
pub fn skipped(path: &[u8]) -> bool {
    if path.ends_with(b"/__pycache__") && !path.contains(&b'\n') {
        return true;
    }
    if let Some(name) = below(path, b"/etc/sectop/") {
        return own_list(name);
    }
    if let Some(rest) = below(path, b"/var/usrlocal/lib/") {
        // sectop's own code: install.sh --verify and AIDE watch it
        return rest == b"sectop"
            || rest.strip_prefix(b"sectop.").is_some_and(|r| !r.contains(&b'\n'));
    }
    if let Some(name) = below(path, b"/run/systemd/transient/") {
        return transient(name);
    }
    if weight(path) {
        return true;
    }
    if let Some(name) = below(path, b"/run/systemd/system.control/") {
        return name.strip_suffix(b".d").is_some_and(one_name);
    }
    if let Some(name) = below(path, b"/etc/systemd/system.control/") {
        return name.strip_prefix(b"user").and_then(|r| r.split_first()).is_some_and(|(sep, r)| {
            b"-@.".contains(sep) && r.strip_suffix(b".d").is_some_and(maybe_name)
        });
    }
    matches!(
        path,
        b"/etc/udev/hwdb.bin" | b"/etc/audit/audit.rules" | b"/etc/audit/audit.rules.prev"
    )
}

fn below<'a>(path: &'a [u8], dir: &[u8]) -> Option<&'a [u8]> {
    path.strip_prefix(dir)
}

fn maybe_name(s: &[u8]) -> bool {
    !s.contains(&b'/')
}

fn one_name(s: &[u8]) -> bool {
    !s.is_empty() && maybe_name(s)
}

/// The lists the accept commands write.
fn own_list(name: &[u8]) -> bool {
    if matches!(name, b"lan-devices.txt" | b"lan.key") {
        return true;
    }
    let name = name.strip_suffix(b".tmp").unwrap_or(name);
    let name = name.strip_prefix(b".").unwrap_or(name);
    name.strip_suffix(b"-known.txt")
        .is_some_and(|n| !n.is_empty() && n.iter().all(|b| b.is_ascii_lowercase() || *b == b'-'))
}

/// A scope holds processes that run already; dbus-broker numbers the units it makes.
fn transient(name: &[u8]) -> bool {
    let scope = name.strip_suffix(b".d").unwrap_or(name);
    if scope.strip_suffix(b".scope").is_some_and(one_name) {
        return true;
    }
    let Some(rest) = name.strip_prefix(b"dbus-:").and_then(|r| r.strip_suffix(b".service")) else {
        return false;
    };
    let mut parts = rest.rsplitn(2, |b| *b == b'@');
    let (Some(number), Some(head)) = (parts.next(), parts.next()) else {
        return false;
    };
    let mut head = head.splitn(2, |b| *b == b'-');
    let (Some(bus), Some(unit)) = (head.next(), head.next()) else {
        return false;
    };
    !number.is_empty()
        && number.iter().all(u8::is_ascii_digit)
        && !bus.is_empty()
        && bus.iter().all(|b| b.is_ascii_digit() || *b == b'.')
        && !unit.is_empty()
        && unit.iter().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(b))
}

/// Resource weights the login manager sets for each session.
fn weight(path: &[u8]) -> bool {
    let Some(rest) = below(path, b"/etc/systemd/system.control/")
        .or_else(|| below(path, b"/run/systemd/system.control/"))
    else {
        return false;
    };
    matches!(
        rest.rsplit(|b| *b == b'/').next(),
        Some(
            b"50-CPUWeight.conf"
                | b"50-IOWeight.conf"
                | b"50-MemoryLow.conf"
                | b"50-MemoryMin.conf"
        )
    )
}

#[cfg(test)]
mod tests {
    use super::{OTHER, ROOT, skipped};

    #[test]
    fn places_are_absolute() {
        for (path, _) in ROOT.iter().chain(OTHER) {
            assert!(
                path.starts_with('/') && !path.ends_with('/') && !path.contains("//"),
                "{path}"
            );
        }
    }

    #[test]
    fn left_out() {
        for p in [
            "/etc/systemd/system.control/user-1000.slice.d/50-CPUWeight.conf",
            "/run/systemd/system.control/user-1000.slice.d",
            "/etc/systemd/system.control/user@1000.service.d",
            "/etc/udev/hwdb.bin",
            "/etc/audit/audit.rules.prev",
            "/etc/sectop/system-known.txt",
            "/etc/sectop/.home-known.txt.tmp",
            "/etc/sectop/lan.key",
            "/var/usrlocal/lib/sectop",
            "/var/usrlocal/lib/sectop.old",
            "/run/systemd/transient/app-x.scope.d",
            "/run/systemd/transient/dbus-:1.2-org.a.B@14.service",
            "/var/usrlocal/share/x/__pycache__",
        ] {
            assert!(skipped(p.as_bytes()), "{p}");
        }
    }

    #[test]
    fn looked_at() {
        for p in [
            "/etc/systemd/system.control/x.service.d/50-CPUWeight.conf.bak",
            "/etc/systemd/system.control/x.service.d/50-Exec.conf",
            "/etc/systemd/system.control/users.d",
            "/etc/systemd/system.control/user@/x.d",
            "/run/systemd/system.control/.d",
            "/etc/sectop/sectop.toml",
            "/etc/sectop/Known-known.txt",
            "/var/usrlocal/lib/sectopx",
            "/var/usrlocal/lib/sectop/x",
            "/run/systemd/transient/x.service",
            "/run/systemd/transient/.scope",
            "/run/systemd/transient/dbus-:1.2-org.a.B@.service",
            "/run/systemd/transient/dbus-:1.2-org.a.B@1x.service",
            "/etc/udev/hwdb.bin.d",
            "/etc/a\n/__pycache__",
            "/etc/__pycache__x",
        ] {
            assert!(!skipped(p.as_bytes()), "{p}");
        }
    }
}
