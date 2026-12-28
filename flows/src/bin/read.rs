//! sectop-flows: reads what the kernel part saw and writes it to /run for the collector. No
//! capability, no network, no file of anybody: the two ring buffers are open to its user.
//! No arguments. Run by sectop-flows.service only.

use std::env;
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{self, ExitCode};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aya::maps::{Array, Map, MapData, RingBuf};
use sectop_flows::abi::{Config, Event};
use sectop_flows::cgroup::Cgroups;
use sectop_flows::report::{self, Report};
use sectop_flows::selftest::{self, Seen};
use sectop_flows::{PINS, event, sys};

const CGROUPS: &str = "/sys/fs/cgroup";
/// At most one report per this time; without news one per `BEAT`.
const GAP: Duration = Duration::from_millis(200);
const BEAT: Duration = Duration::from_secs(5);

type Res<T> = Result<T, Box<dyn Error>>;

fn map(name: &str) -> Res<MapData> {
    let path = Path::new(PINS).join(name);
    MapData::from_pin(&path)
        .map_err(|e| format!("{}: {e} (sectop-flows-load.service ran?)", path.display()).into())
}

/// The folder systemd made for this unit: of its own user, not root, closed to others and not
/// writable by the group.
fn run_dir(var: Option<OsString>) -> Res<PathBuf> {
    let dir = PathBuf::from(var.ok_or("no RUNTIME_DIRECTORY: started by sectop-flows.service?")?);
    let meta = fs::symlink_metadata(&dir)?;
    if !dir.is_absolute() || !meta.is_dir() || meta.uid() == 0 || meta.mode() & 0o027 != 0 {
        return Err(format!("{}: not the folder of a system user, 0750", dir.display()).into());
    }
    Ok(dir)
}

fn wall() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default()
}

fn run() -> Res<()> {
    let dir = run_dir(env::var_os("RUNTIME_DIRECTORY"))?;
    let config = Array::<_, Config>::try_from(Map::Array(map("config")?))?.get(&0, 0)?;
    let mut events = RingBuf::try_from(Map::RingBuf(map("events")?))?;
    let mut tamper = RingBuf::try_from(Map::RingBuf(map("tamper")?))?;
    let mut cgroups = Cgroups::new(Path::new(CGROUPS));
    let mut report =
        Report::new(config.pins.first().copied().unwrap_or_default(), config.guard == 1);
    if let Ok(old) = fs::read_to_string(dir.join(report::FILE)) {
        report.go_on(&old);
    }

    let me = process::id();
    let mut seen = Seen::default();
    let mut want = selftest::act();
    let mut beat = Instant::now();
    loop {
        // take events and write them down at once: what is not in the report yet waits in the
        // kernel's buffer, also while this program is started again
        let boot = wall().saturating_sub(sys::monotonic());
        while let Some(item) = events.next() {
            let e: Event = event::event(&item)
                .ok_or("events of another version: the kernel part changes with the next boot")?;
            drop(item);
            let n = report.number(e.seq);
            if !seen.own(&e, me) {
                report.flow(n, &e, cgroups.path(e.cgroup), boot);
            }
        }
        report.drained();
        while let Some(item) = tamper.next() {
            let t = event::tamper(&item).ok_or("guard notes of another version")?;
            report.tamper(&t, boot);
        }
        if beat.elapsed() >= BEAT {
            report.settle();
            report.dead = want & !seen.take();
            if report.dead == 0 && want != 0 {
                report.alive = wall();
            }
            want = selftest::act();
            beat = Instant::now();
        }
        report::write(&dir, &report.json(wall()))?;
        thread::sleep(GAP);
        let most = BEAT.saturating_sub(beat.elapsed()).max(Duration::from_millis(20));
        sys::wait([events.as_fd(), tamper.as_fd()], most);
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sectop-flows: {e}");
            ExitCode::FAILURE
        }
    }
}
