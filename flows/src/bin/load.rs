//! sectop-flows-load: puts the kernel part in place, once per boot, and ends. The only one of
//! the two programs with capabilities (`CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON`), for about a
//! second. Run by sectop-flows-load.service only.
//!
//!   sectop-flows-load          load, attach, pin, freeze. Loaded already: nothing to do
//!   sectop-flows-load unload   take it out again; only while the guard is not on
//!   sectop-flows-load state    guard: on, log; none = not loaded (install.sh)

use std::env;
use std::error::Error;
use std::fmt::Display;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aya::maps::{Array, Map, MapData};
use aya::programs::links::FdLink;
use aya::programs::{CgroupAttachMode, Lsm, Program};
use aya::{Btf, Ebpf};
use sectop_flows::abi::{self, Config};
use sectop_flows::{BPFFS, GUARD, HOOKS, MAPS, PINS, btf, mounts, sys};

/// The kernel part, built from kernel/ by build.sh.
static KERNEL: &[u8] = aya::include_bytes_aligned!(env!("SECTOP_KERNEL"));
const CGROUPS: &str = "/sys/fs/cgroup";
/// The host's mounts: of process 1, this one has a mount namespace of its own.
const MOUNTS: &str = "/proc/1/mountinfo";
const BTF: &str = "/sys/kernel/btf/vmlinux";

type Res<T> = Result<T, Box<dyn Error>>;

/// Say where it went wrong.
trait At<T> {
    fn at(self, what: impl Display) -> Res<T>;
}

impl<T, E: Error> At<T> for Result<T, E> {
    fn at(self, what: impl Display) -> Res<T> {
        self.map_err(|e| {
            // the causes too: aya puts the verifier's words there
            let mut text = format!("{what}: {e}");
            let mut cause = e.source();
            while let Some(c) = cause {
                text = format!("{text}: {c}");
                cause = c.source();
            }
            text.into()
        })
    }
}

fn pin(name: &str) -> PathBuf {
    Path::new(PINS).join(name)
}

/// Is a complete kernel part there? The pins' numbers are the last thing the loader writes.
fn loaded() -> Option<Config> {
    let map = Map::Array(MapData::from_pin(pin("config")).ok()?);
    let config = Array::<_, Config>::try_from(map).ok()?.get(&0, 0).ok()?;
    (config.pins.first() != Some(&0)).then_some(config)
}

fn remove_pins() -> Res<()> {
    for entry in fs::read_dir(PINS).at(PINS)? {
        let path = entry.at(PINS)?.path();
        fs::remove_file(&path).map_err(|e| match e.kind() {
            ErrorKind::PermissionDenied => {
                "the guard is on: the kernel part stays until the next boot".into()
            }
            _ => format!("{}: {e}", path.display()),
        })?;
    }
    Ok(())
}

/// Offsets of this kernel, network namespace of the host; the guard is still off.
fn config() -> Res<Config> {
    let data = fs::read(BTF).at(BTF)?;
    let btf = btf::Btf::parse(&data).ok_or("the kernel's BTF: not readable")?;
    let offset = |structure: &str, field: &str| {
        btf.offset(structure, field).ok_or_else(|| format!("no {structure}.{field} in the BTF"))
    };
    Ok(Config {
        task_mm: offset("task_struct", "mm")?,
        mm_exe: offset("mm_struct", "exe_file")?,
        file_inode: offset("file", "f_inode")?,
        inode_ino: offset("inode", "i_ino")?,
        inode_sb: offset("inode", "i_sb")?,
        sb_dev: offset("super_block", "s_dev")?,
        dentry_inode: offset("dentry", "d_inode")?,
        mount_mnt: offset("mount", "mnt")?,
        mount_id: offset("mount", "mnt_id")?,
        mount_group: offset("mount", "mnt_group_id")?,
        netns: sys::netns_cookie().at("network namespace")?,
        guard: 0,
        pins_dev: 0,
        pins: [0; abi::PINS],
        mounts: [0; abi::MOUNTS],
    })
}

fn write_config(ebpf: &mut Ebpf, config: &Config) -> Res<()> {
    let map = ebpf.map_mut("CONFIG").ok_or("no map CONFIG")?;
    Array::<_, Config>::try_from(map).at("CONFIG")?.set(0, config, 0).at("CONFIG")?;
    Ok(())
}

fn load(guard: bool) -> Res<()> {
    let mut config = config()?;
    let mut ebpf = Ebpf::load(KERNEL).at("maps")?;
    write_config(&mut ebpf, &config)?;
    for (map, name) in MAPS {
        ebpf.map_mut(map).ok_or("a map is missing")?.pin(pin(name)).at(name)?;
    }

    let root = File::open(CGROUPS).at(CGROUPS)?;
    // a link always lets other programs on the same hook run too
    let mode = CgroupAttachMode::Single;
    for name in HOOKS {
        let link: FdLink = match ebpf.program_mut(name).ok_or("a program is missing")? {
            Program::CgroupSockAddr(p) => {
                p.load().at(name)?;
                let id = p.attach(&root, mode).at(name)?;
                p.take_link(id).at(name)?.try_into().at(name)?
            }
            Program::CgroupSock(p) => {
                p.load().at(name)?;
                let id = p.attach(&root, mode).at(name)?;
                p.take_link(id).at(name)?.try_into().at(name)?
            }
            Program::SockOps(p) => {
                p.load().at(name)?;
                let id = p.attach(&root, mode).at(name)?;
                p.take_link(id).at(name)?.try_into().at(name)?
            }
            _ => return Err(format!("{name}: another kind of program than expected").into()),
        };
        link.pin(pin(name)).at(name)?;
    }
    let types = Btf::from_sys_fs().at(BTF)?;
    for (name, hook) in GUARD {
        let p: &mut Lsm =
            ebpf.program_mut(name).ok_or("a guard program is missing")?.try_into().at(name)?;
        p.load(hook, &types).at(name)?;
        let id = p.attach().at(name)?;
        let link: FdLink = p.take_link(id).at(name)?.into();
        link.pin(pin(name)).at(name)?;
    }

    // the guard learns what it looks after, then its settings are closed for good
    let dev = fs::metadata(PINS).at(PINS)?.dev();
    config.pins_dev = (u64::from(libc::major(dev)) << 20) | u64::from(libc::minor(dev));
    config.guard = u64::from(guard);
    let names = HOOKS.iter().chain(GUARD.iter().map(|(n, _)| n)).chain(MAPS.iter().map(|(_, n)| n));
    let mut slots = config.pins.iter_mut();
    for name in names {
        *slots.next().ok_or("more pins than the guard has room for")? =
            fs::symlink_metadata(pin(name)).at(name)?.ino();
    }
    *slots.next().ok_or("no room for the folder of the pins")? = fs::metadata(PINS).at(PINS)?.ino();
    let info = fs::read_to_string(MOUNTS).at(MOUNTS)?;
    let mounts = mounts::holding(&info, BPFFS).ok_or("the mounts below the pins: not found")?;
    for (to, (id, group)) in config.mounts.as_chunks_mut().0.iter_mut().zip(mounts) {
        *to = [id, group];
    }
    write_config(&mut ebpf, &config)?;
    let Some(Map::Array(map)) = ebpf.map("CONFIG") else { return Err("no map CONFIG".into()) };
    sys::freeze(map.fd().as_fd()).at("freeze CONFIG")?;
    Ok(())
}

fn run() -> Res<Option<String>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let state = |c: &Config| if c.guard == 1 { "on" } else { "only notes" };
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["state"] => {
            let guard = loaded().map(|c| if c.guard == 1 { "on" } else { "log" });
            println!("{}", guard.unwrap_or("none"));
            Ok(None)
        }
        ["unload"] => {
            remove_pins()?;
            Ok(Some("kernel part taken out".into()))
        }
        [] => {
            if let Some(c) = loaded() {
                return Ok(Some(format!("in place since this boot, guard {}", state(&c))));
            }
            let guard = match env::var("GUARD").as_deref() {
                Ok("on") => true,
                Ok("log") => false,
                _ => return Err("GUARD= on or log (sectop-flows-load.service)".into()),
            };
            remove_pins()?; // of a loader that did not get to the end
            if let Err(e) = load(guard) {
                let _ = remove_pins();
                return Err(e);
            }
            let c = loaded().ok_or("loaded, but its settings cannot be read back")?;
            Ok(Some(format!("loaded, guard {}", state(&c))))
        }
        _ => {
            Err("usage: sectop-flows-load [unload | state]   (run by sectop-flows-load.service)"
                .into())
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(text) => {
            if let Some(text) = text {
                println!("sectop-flows-load: {text}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            let text: String = e.to_string().chars().take(3000).collect();
            eprintln!("sectop-flows-load: {text}");
            ExitCode::FAILURE
        }
    }
}
