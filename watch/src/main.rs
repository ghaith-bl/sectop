//! sectop-system: a look at the watched places every ten seconds, the report in /run.
//! No arguments, no network, starts no program. Run by sectop-system.service only
//! (deploy/sectop-system-rust.conf).

use std::env;
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread::sleep;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sectop_system::places::{OTHER, ROOT};
use sectop_system::report;
use sectop_system::scan::scan;

const INTERVAL: Duration = Duration::from_secs(10);
const BUFFER: usize = 64 * 1024;

/// The folder systemd made for this unit (`RuntimeDirectory=`): of the unit's own user, not
/// root, closed to others and not writable by the group.
fn run_dir(var: Option<OsString>) -> Result<PathBuf, Box<dyn Error>> {
    let dir = PathBuf::from(var.ok_or("no RUNTIME_DIRECTORY: started by sectop-system.service?")?);
    let meta = fs::symlink_metadata(&dir)?;
    if !dir.is_absolute() || !meta.is_dir() || meta.uid() == 0 || meta.mode() & 0o027 != 0 {
        return Err(format!("{}: not the folder of a system user, 0750", dir.display()).into());
    }
    Ok(dir)
}

fn look(dir: &Path, buf: &mut [u8]) -> Result<(), Box<dyn Error>> {
    // before the look: the accept command waits for a report whose look began after it did
    let start = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let here = Path::new("");
    let groups = [("root", scan(ROOT, here, buf)), ("other", scan(OTHER, here, buf))];
    report::write(dir, &report::json(start, &groups))?;
    Ok(())
}

fn main() -> ExitCode {
    let dir = match run_dir(env::var_os("RUNTIME_DIRECTORY")) {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("sectop-system: {e}");
            return ExitCode::from(2);
        }
    };
    let mut buf = vec![0; BUFFER];
    let mut problem = String::new();
    loop {
        // a problem is logged once, not every ten seconds; the old report goes stale meanwhile
        let now = look(&dir, &mut buf).map_or_else(|e| e.to_string(), |()| String::new());
        if now != problem {
            eprintln!("sectop-system: {}", if now.is_empty() { "writing again" } else { &now });
            problem = now;
        }
        sleep(INTERVAL);
    }
}
