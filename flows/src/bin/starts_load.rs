//! sectop-starts-load: puts the second kernel part (kernel/src/starts.rs) in place, once per
//! boot, and ends. Capabilities `CAP_BPF` and `CAP_PERFMON`, for about a second. Run by
//! sectop-starts-load.service only.
//!
//!   sectop-starts-load          load, attach, pin, freeze. Loaded already: nothing to do
//!   sectop-starts-load unload   take it out again

use std::env;
use std::error::Error;
use std::fs;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aya::maps::{Array, Map};
use aya::programs::Lsm;
use aya::programs::links::FdLink;
use aya::{Btf, Ebpf};
use sectop_flows::starts::abi::Config;
use sectop_flows::starts::{CONFIG, HOOKS, MAPS, PINS};
use sectop_flows::{btf, mounts, sys};

/// The kernel part, built from kernel/ by build.sh.
static KERNEL: &[u8] = aya::include_bytes_aligned!(env!("SECTOP_STARTS"));
const MOUNTS: &str = "/proc/1/mountinfo";
const BTF: &str = "/sys/kernel/btf/vmlinux";

type Res<T> = Result<T, Box<dyn Error>>;

fn pin(name: &str) -> PathBuf {
    Path::new(PINS).join(name)
}

fn remove_pins() -> Res<()> {
    for entry in fs::read_dir(PINS)? {
        fs::remove_file(entry?.path())?;
    }
    Ok(())
}

fn config() -> Res<Config> {
    let data = fs::read(BTF)?;
    let btf = btf::Btf::parse(&data).ok_or("the kernel's BTF: not readable")?;
    let offset = |structure: &str, field: &str| {
        btf.offset(structure, field).ok_or_else(|| format!("no {structure}.{field} in the BTF"))
    };
    let add = |a: u64, b: u64| a.checked_add(b).ok_or("an offset out of range");
    let image = mounts::device(&fs::read_to_string(MOUNTS)?, "/").ok_or("no mount at /")?;
    Ok(Config {
        image: u64::from(image),
        bprm_file: offset("linux_binprm", "file")?,
        vma_file: offset("vm_area_struct", "vm_file")?,
        task_mm: offset("task_struct", "mm")?,
        mm_exe: offset("mm_struct", "exe_file")?,
        file_inode: offset("file", "f_inode")?,
        file_dentry: add(offset("file", "f_path")?, offset("path", "dentry")?)?,
        dentry_parent: offset("dentry", "d_parent")?,
        dentry_inode: offset("dentry", "d_inode")?,
        dentry_name: add(offset("dentry", "d_name")?, offset("qstr", "name")?)?,
        inode_sb: offset("inode", "i_sb")?,
        inode_mode: offset("inode", "i_mode")?,
        inode_uid: offset("inode", "i_uid")?,
        inode_gid: offset("inode", "i_gid")?,
        inode_nlink: offset("inode", "i_nlink")?,
        sb_dev: offset("super_block", "s_dev")?,
        sb_magic: offset("super_block", "s_magic")?,
        sb_ns: offset("super_block", "s_user_ns")?,
        ns_level: offset("user_namespace", "level")?,
    })
}

fn load() -> Res<()> {
    let config = config()?;
    let mut ebpf = Ebpf::load(KERNEL)?;
    let map = ebpf.map_mut(CONFIG.0).ok_or("no map CONFIG")?;
    Array::<_, Config>::try_from(map)?.set(0, &config, 0)?;
    let Some(Map::Array(map)) = ebpf.map(CONFIG.0) else { return Err("no map CONFIG".into()) };
    sys::freeze(map.fd().as_fd())?;
    for (map, name) in MAPS {
        ebpf.map_mut(map).ok_or("a map is missing")?.pin(pin(name))?;
    }
    let types = Btf::from_sys_fs()?;
    for (name, hook) in HOOKS {
        let p: &mut Lsm = ebpf.program_mut(name).ok_or("a program is missing")?.try_into()?;
        p.load(hook, &types)?;
        let id = p.attach()?;
        let link: FdLink = p.take_link(id)?.into();
        link.pin(pin(name))?;
    }
    ebpf.map_mut(CONFIG.0).ok_or("no map CONFIG")?.pin(pin(CONFIG.1))?;
    Ok(())
}

fn run() -> Res<&'static str> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["unload"] => {
            remove_pins()?;
            Ok("taken out")
        }
        [] if fs::exists(pin(CONFIG.1))? => Ok("in place since this boot"),
        [] => {
            remove_pins()?; // of a loader that did not get to the end
            if let Err(e) = load() {
                let _ = remove_pins();
                return Err(e);
            }
            Ok("loaded, it only counts and notes")
        }
        _ => Err("usage: sectop-starts-load [unload]   (run by sectop-starts-load.service)".into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(text) => {
            println!("sectop-starts-load: {text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            // the causes too: aya puts the verifier's words there
            let mut text = e.to_string();
            let mut cause = e.source();
            while let Some(c) = cause {
                text = format!("{text}: {c}");
                cause = c.source();
            }
            // of a long text the end: there the verifier says what it does not like
            let skip = text.chars().count().saturating_sub(3000);
            eprintln!("sectop-starts-load: {}", text.chars().skip(skip).collect::<String>());
            ExitCode::FAILURE
        }
    }
}
