//! `flows.json`, version 1 (core/flowd.py reads it): the events of the last minute, and how the
//! watch itself is doing.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, ErrorKind, Write as _};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use crate::abi::{Event, Tamper};
use crate::event::address;
use crate::selftest;

/// File name in the unit's folder.
pub const FILE: &str = "flows.json";
const MODE: u32 = 0o640;
/// Events stay this long: several reads of the collector.
const KEEP: Duration = Duration::from_secs(60);
const MOST: usize = 5000;
const MOST_TAMPER: usize = 50;

/// All that is in the report.
#[derive(Default)]
pub struct Report {
    /// Which kernel part: another one starts its numbers again.
    pub load: u64,
    /// Events that came.
    pub next: u64,
    /// Events that never came.
    pub lost: u64,
    /// Events that were pushed out of the report before their minute was over.
    pub early: u64,
    /// Is the guard on?
    pub guard: bool,
    /// Hooks whose last self test failed.
    pub dead: u32,
    /// Time of the last self test that was complete.
    pub alive: Duration,
    /// Events the kernel part has numbered, as far as seen.
    top: u64,
    /// The fewest numbers that were missing at one time since the last `settle`.
    least: u64,
    flows: VecDeque<(Duration, String)>,
    tamper: VecDeque<String>,
}

/// Printable ASCII without `"` and `\`, the rest as `?`.
fn plain(bytes: &[u8]) -> impl Iterator<Item = char> {
    bytes.iter().map(|b| match b {
        b' '..=b'~' if *b != b'"' => char::from(*b),
        _ => '?',
    })
}

/// A cgroup's name can hold systemd's `\x2d`: kept, as JSON writes it.
pub(crate) fn path(bytes: &[u8]) -> String {
    plain(bytes).flat_map(|c| if c == '\\' { vec!['\\', '\\'] } else { vec![c] }).collect()
}

pub(crate) fn comm(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    plain(bytes.get(..end).unwrap_or_default()).map(|c| if c == '\\' { '?' } else { c }).collect()
}

fn seconds(t: Duration) -> String {
    format!("{}.{:06}", t.as_secs(), t.subsec_micros())
}

impl Report {
    /// An empty report.
    #[must_use]
    pub fn new(load: u64, guard: bool) -> Self {
        Self { load, guard, ..Self::default() }
    }

    /// One event came, with the kernel's number `seq` (the first one is 0). Its number here is
    /// the order of arrival: the kernel's can be the other way round, when two processors take
    /// a number each and the second one is faster to the buffer (seen 2026-12-28).
    pub fn number(&mut self, seq: u64) -> u64 {
        let n = self.next;
        self.next = n.saturating_add(1);
        self.top = self.top.max(seq.saturating_add(1));
        n
    }

    /// Numbers that did not come and are not called lost yet.
    fn missing(&self) -> u64 {
        self.top.saturating_sub(self.next).saturating_sub(self.lost)
    }

    /// The buffer is empty now: how many are missing?
    pub fn drained(&mut self) {
        // one that was called lost came after all
        self.lost = self.lost.min(self.top.saturating_sub(self.next));
        self.least = self.least.min(self.missing());
    }

    /// Every few seconds: what was missing all the time since the last call is lost. One that
    /// is only on its way is there at the next look.
    pub fn settle(&mut self) {
        self.lost = self.lost.saturating_add(self.least);
        self.least = self.missing();
    }

    /// One event; `n`: its number here, `boot`: wall clock time of the boot.
    pub fn flow(&mut self, n: u64, e: &Event, cgroup: &[u8], boot: Duration) {
        let ts = boot.saturating_add(Duration::from_nanos(e.time));
        let text = format!(
            "[{},{},{},{},\"{}\",{},{},{},{},{},\"{:x}\",\"{}\",{},{},{},\"{}\"]",
            n,
            seconds(ts),
            e.kind,
            e.proto,
            address(e),
            e.port,
            e.lport,
            e.host,
            e.uid,
            e.pid,
            e.cookie,
            path(cgroup),
            e.exe_ino,
            e.exe_dev >> 20,
            e.exe_dev & 0xf_ffff,
            comm(&e.comm)
        );
        self.flows.push_back((ts, text));
        if self.flows.len() > MOST {
            self.flows.pop_front();
            self.early = self.early.saturating_add(1);
        }
    }

    /// One note of the guard.
    pub fn tamper(&mut self, t: &Tamper, boot: Duration) {
        let ts = boot.saturating_add(Duration::from_nanos(t.time));
        let text = format!(
            "[{},{},{},{},{},\"{}\"]",
            seconds(ts),
            t.what,
            t.refused,
            t.pid,
            t.uid,
            comm(&t.comm)
        );
        self.tamper.push_back(text);
        if self.tamper.len() > MOST_TAMPER {
            self.tamper.pop_front();
        }
    }

    /// The whole report, without the events that are too old.
    pub fn json(&mut self, now: Duration) -> String {
        while self.flows.front().is_some_and(|(ts, _)| now.saturating_sub(*ts) > KEEP) {
            self.flows.pop_front();
        }
        let mut out = String::with_capacity(self.flows.len().saturating_mul(200).max(4096));
        let _ = write!(
            out,
            "{{\"v\":1,\"ts\":{},\"load\":{},\"next\":{},\"lost\":{},\"open\":{},\"early\":{},\"guard\":{},\"alive\":{},\"dead\":[",
            seconds(now),
            self.load,
            self.next,
            self.lost,
            self.missing(),
            self.early,
            self.guard,
            seconds(self.alive),
        );
        let dead: Vec<String> =
            selftest::names(self.dead).iter().map(|n| format!("\"{n}\"")).collect();
        out.push_str(&dead.join(","));
        out.push_str("],\n");
        lines(&mut out, TAMPER, self.tamper.iter());
        out.push_str(",\n");
        lines(&mut out, FLOWS, self.flows.iter().map(|(_, f)| f));
        out.push_str("}\n");
        out
    }

    /// Go on where the reader before this one stopped, with its report: the collector may not
    /// have read it yet. The events since then wait in the kernel's buffer. Not when the kernel
    /// part is another one.
    pub fn go_on(&mut self, old: &str) {
        let number = |key: &str| {
            let (_, rest) = old.split_once(key)?;
            rest.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
        };
        let (Some(load), Some(next), Some(lost), Some(open), Some(early)) = (
            number("\"load\":"),
            number("\"next\":"),
            number("\"lost\":"),
            number("\"open\":"),
            number("\"early\":"),
        ) else {
            return;
        };
        if load != self.load {
            return;
        }
        (self.next, self.lost, self.early) = (next, lost, early);
        self.top = next.saturating_add(lost).saturating_add(open);
        let mut section = "";
        for line in old.lines() {
            let entry = line.trim_end_matches(',');
            if line == TAMPER || line == FLOWS {
                section = line;
            } else if entry.starts_with('[') && section == TAMPER {
                self.tamper.push_back(entry.to_owned());
            } else if entry.starts_with('[') && section == FLOWS {
                let ts = entry.split(',').nth(1).and_then(|t| t.parse().ok());
                let ts = ts.and_then(|t| Duration::try_from_secs_f64(t).ok());
                self.flows.push_back((ts.unwrap_or_default(), entry.to_owned()));
            }
        }
    }
}

const TAMPER: &str = "\"tamper\":[";
const FLOWS: &str = "\"flows\":[";

/// One entry per line; no entry has a line break in it (`plain`).
fn lines<'a>(out: &mut String, head: &str, entries: impl Iterator<Item = &'a String>) {
    out.push_str(head);
    for (i, entry) in entries.enumerate() {
        out.push_str(if i > 0 { ",\n" } else { "\n" });
        out.push_str(entry);
    }
    out.push_str("\n]");
}

/// Replace the report whole: a new file beside it, then renamed over it.
///
/// # Errors
/// The file cannot be written; the old report stays.
pub fn write(dir: &Path, text: &str) -> io::Result<()> {
    write_as(dir, FILE, MODE, text)
}

/// `write` for any file name and mode.
///
/// # Errors
/// As `write`.
pub fn write_as(dir: &Path, name: &str, mode: u32, text: &str) -> io::Result<()> {
    let tmp = dir.join(format!(".{name}.tmp"));
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut f = OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
    f.set_permissions(Permissions::from_mode(mode))?;
    f.write_all(text.as_bytes())?;
    drop(f);
    fs::rename(&tmp, dir.join(name))
}

#[cfg(test)]
mod tests {
    use super::Report;
    use crate::abi::{Event, Tamper};
    use std::time::Duration;

    const E: Event = Event {
        seq: 0,
        time: 1_500_000_000,
        cookie: 0x1f,
        cgroup: 5,
        exe_ino: 77,
        exe_dev: (8 << 20) | 3,
        pid: 42,
        uid: 1000,
        kind: 1,
        proto: 6,
        family: 2,
        addr: [u32::from_ne_bytes([192, 0, 2, 1]), 0, 0, 0],
        port: 443,
        lport: 0,
        host: 1,
        pad: 0,
        comm: *b"a\"b\\c\xff\0zzzzzzzzz",
    };

    /// Two looks, a few seconds apart.
    fn look(r: &mut Report) {
        for _ in 0..2 {
            r.drained();
            r.settle();
        }
    }

    #[test]
    fn text() {
        let mut r = Report { load: 9, guard: true, dead: 1, ..Report::default() };
        r.flow(0, &E, b"/a.slice/app-x\\x2dy-1.scope", Duration::from_secs(100));
        r.tamper(
            &Tamper { time: 0, what: 34, refused: 1, pid: 9, uid: 0, comm: [0; 16] },
            Duration::ZERO,
        );
        assert_eq!(
            r.json(Duration::from_secs(102)),
            concat!(
                r#"{"v":1,"ts":102.000000,"load":9,"next":0,"lost":0,"open":0,"early":0,"guard":true,"alive":0.000000,"#,
                "\"dead\":[\"connect4\"],\n\"tamper\":[\n[0.000000,34,1,9,0,\"\"]\n],\n\"flows\":[\n",
                r#"[0,101.500000,1,6,"192.0.2.1",443,0,1,1000,42,"1f","/a.slice/app-x\\x2dy-1.scope","#,
                "77,8,3,\"a?b?c?\"]\n]}\n"
            )
        );
        assert!(r.json(Duration::from_secs(200)).ends_with("\"flows\":[\n]}\n"));
    }

    #[test]
    fn gaps_are_counted_over_a_restart_too() {
        let mut r = Report::default();
        for seq in [0, 1, 2, 5] {
            r.number(seq);
        }
        look(&mut r);
        assert_eq!((r.next, r.lost, r.missing()), (4, 2, 0));
        r.number(7);
        r.flow(3, &E, b"/],[", Duration::ZERO);
        r.flow(4, &E, b"/b", Duration::from_secs(9));
        r.tamper(
            &Tamper { time: 0, what: 34, refused: 1, pid: 9, uid: 0, comm: [0; 16] },
            Duration::ZERO,
        );
        let old = r.json(Duration::ZERO);
        let mut again = Report::default();
        again.go_on(&old);
        assert_eq!(again.json(Duration::ZERO), old);
        again.number(8);
        look(&mut again);
        assert_eq!((again.next, again.lost), (6, 3));
        let mut other = Report::new(1, false);
        other.go_on(&old);
        other.go_on("{\"next\":x");
        assert_eq!((other.next, other.lost, other.flows.len()), (0, 0, 0));
    }

    #[test]
    fn another_order_is_no_loss() {
        let mut r = Report::default();
        assert_eq!([0, 2, 1, 4].map(|seq| r.number(seq)), [0, 1, 2, 3]);
        r.drained();
        r.settle();
        assert_eq!((r.lost, r.missing()), (0, 1)); // 3 is on its way
        r.drained();
        r.number(3);
        r.drained();
        r.settle();
        assert_eq!((r.lost, r.missing()), (0, 0));
        // very late: called lost, then taken back
        r.number(6);
        look(&mut r);
        assert_eq!(r.lost, 1);
        r.number(5);
        r.drained();
        assert_eq!((r.lost, r.missing()), (0, 0));
        r.number(8);
        look(&mut r);
        assert_eq!(r.lost, 1);
    }

    #[test]
    fn a_full_report_says_so() {
        let mut r = Report::default();
        for _ in 0..super::MOST + 3 {
            r.flow(0, &E, b"/", Duration::ZERO);
        }
        assert_eq!(r.early, 3);
    }
}
