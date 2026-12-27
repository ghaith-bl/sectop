//! report.json, version 1 (core/sysd.py reads it).

use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, ErrorKind, Write as _};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use crate::scan::{Entries, esc};

const MODE: u32 = 0o640;

/// The report as JSON. Every string is printable ASCII (`esc`), so only `"` and `\` need a `\`.
#[must_use]
pub fn json(ts: Duration, groups: &[(&str, Entries)]) -> String {
    let mut out =
        format!("{{\"v\":1,\"ts\":{}.{:06},\"groups\":{{", ts.as_secs(), ts.subsec_micros());
    for (i, (name, entries)) in groups.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        quote(&mut out, name);
        out.push_str(":[");
        for (k, (path, sig)) in entries.iter().enumerate() {
            out.push_str(if k > 0 { ",[" } else { "[" });
            quote(&mut out, &esc(path));
            out.push(',');
            quote(&mut out, sig);
            out.push(']');
        }
        out.push(']');
    }
    out.push_str("}}");
    out
}

fn quote(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        if matches!(c, '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
}

/// Replace `dir/report.json` whole: a new file beside it, then renamed over it.
///
/// # Errors
/// The file cannot be written; the old report stays.
pub fn write(dir: &Path, text: &str) -> io::Result<()> {
    let tmp = dir.join(".report.json.tmp");
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut f = OpenOptions::new().write(true).create_new(true).mode(MODE).open(&tmp)?;
    f.set_permissions(Permissions::from_mode(MODE))?;
    f.write_all(text.as_bytes())?;
    drop(f);
    fs::rename(&tmp, dir.join("report.json"))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    use super::{json, write};
    use crate::scan::Entries;

    #[test]
    fn text() {
        let e: Entries = [(b"/a\"\xff".to_vec(), "l -> \\x41".to_owned())].into();
        assert_eq!(
            json(Duration::new(7, 5_000), &[("root", e), ("other", Entries::new())]),
            r#"{"v":1,"ts":7.000005,"groups":{"root":[["/a\"\\xff","l -> \\x41"]],"other":[]}}"#
        );
    }

    #[test]
    fn replaces_the_file_whole() {
        let dir = std::env::temp_dir().join(format!("sectop-watch-report-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join(".report.json.tmp"), "left over").unwrap();
        for text in ["one", "two"] {
            write(&dir, text).unwrap();
            assert_eq!(fs::read_to_string(dir.join("report.json")).unwrap(), text);
        }
        let mode = fs::metadata(dir.join("report.json")).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o640);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }
}
