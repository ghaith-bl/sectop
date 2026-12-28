//! sectop-starts: sums up what the second kernel part noted, in the unit's state folder. No
//! capability, no network. No arguments. Run by sectop-starts.service only.

use std::env;
use std::error::Error;
use std::fs;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aya::maps::{Array, Map, MapData, RingBuf};
use sectop_flows::cgroup::Cgroups;
use sectop_flows::report::write_as;
use sectop_flows::starts::report::{FILE, Report};
use sectop_flows::starts::{MAPS, PINS, event, places::Places};
use sectop_flows::sys;

const CGROUPS: &str = "/sys/fs/cgroup";
/// At most one report per this time: it goes to the disk.
const GAP: Duration = Duration::from_secs(30);

type Res<T> = Result<T, Box<dyn Error>>;

fn map(name: &str) -> Res<MapData> {
    let path = Path::new(PINS).join(name);
    MapData::from_pin(&path)
        .map_err(|e| format!("{}: {e} (sectop-starts-load.service ran?)", path.display()).into())
}

/// The folder systemd made for this unit: of its own user, not root, closed to others.
fn state_dir() -> Res<PathBuf> {
    let dir = env::var_os("STATE_DIRECTORY").ok_or("no STATE_DIRECTORY: started by its unit?")?;
    let dir = PathBuf::from(dir);
    let meta = fs::symlink_metadata(&dir)?;
    if !dir.is_absolute() || !meta.is_dir() || meta.uid() == 0 || meta.mode() & 0o077 != 0 {
        return Err(format!("{}: not the folder of a system user, 0700", dir.display()).into());
    }
    Ok(dir)
}

fn wall() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default()
}

fn run() -> Res<()> {
    let dir = state_dir()?;
    let [(_, starts), (_, count_pin)] = MAPS;
    let mut ring = RingBuf::try_from(Map::RingBuf(map(starts)?))?;
    let count = Array::<_, u64>::try_from(Map::Array(map(count_pin)?))?;
    let mut cgroups = Cgroups::new(Path::new(CGROUPS));
    let mut places = Places::default();
    let mut report = match fs::read_to_string(dir.join(FILE)) {
        Ok(text) => Report::parse(&text).ok_or("report.json: not one of this version")?,
        Err(_) => Report::new(wall()),
    };

    report.of(fs::metadata(Path::new(PINS).join(count_pin))?.ino());

    // what the counters stood at: this program can be started again while the kernel part goes on
    let looks =
        || -> Res<[u64; 3]> { Ok([count.get(&1, 0)?, count.get(&2, 0)?, count.get(&3, 0)?]) };
    let mut before = looks()?;
    let mut written: Option<Instant> = None;
    loop {
        while let Some(item) = ring.next() {
            let e = event::event(&item).ok_or("notes of another version: after the next boot")?;
            drop(item);
            report.number(e.seq);
            let file = places.path(&e);
            report.add(&e, &file, cgroups.path(e.cgroup), wall());
        }
        if written.is_none_or(|t| t.elapsed() >= GAP) {
            let now = looks()?;
            for ((sum, new), old) in report.looked.iter_mut().zip(now).zip(before) {
                *sum = sum.saturating_add(new.saturating_sub(old));
            }
            before = now;
            write_as(&dir, FILE, 0o600, &report.json(wall()))?;
            written = Some(Instant::now());
        }
        sys::wait([ring.as_fd(), ring.as_fd()], Duration::from_secs(5));
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sectop-starts: {e}");
            ExitCode::FAILURE
        }
    }
}
