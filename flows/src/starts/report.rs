//! `report.json`, version 1: every start and library that a block would refuse, equal ones as
//! one line with a number. Kept over reboots in the unit's state folder.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::time::Duration;

use super::abi::Start;
use super::event::name;
use crate::report::{comm, path};

/// File name in the unit's folder.
pub const FILE: &str = "report.json";
/// Different lines at most; more are only counted.
pub const MOST: usize = 5000;

struct Line {
    first: u64,
    last: u64,
    n: u64,
    /// The unit of the last one.
    cgroup: String,
}

/// The sums since `since`.
#[derive(Default)]
pub struct Report {
    /// When the sums begin.
    pub since: Duration,
    /// Starts and libraries looked at, by `Start::kind`, over all boots.
    pub looked: [u64; 3],
    /// Which kernel part the numbers are of: another one starts again.
    pub load: u64,
    /// The number the next note should have.
    pub next: u64,
    /// Notes the kernel part could not hand over.
    pub lost: u64,
    /// Notes that found no room in the report.
    pub more: u64,
    lines: HashMap<String, Line>,
}

impl Report {
    /// An empty report.
    #[must_use]
    pub fn new(since: Duration) -> Self {
        Self { since, ..Self::default() }
    }

    /// The kernel part that is loaded now.
    pub fn of(&mut self, load: u64) {
        if self.load != load {
            (self.load, self.next) = (load, 0);
        }
    }

    /// A note came with the kernel's number `seq`. A gap counts as lost; two processors can
    /// deliver theirs in the other order, then the late one is taken back.
    pub fn number(&mut self, seq: u64) {
        if seq < self.next {
            self.lost = self.lost.saturating_sub(1);
            return;
        }
        self.lost = self.lost.saturating_add(seq.saturating_sub(self.next));
        self.next = seq.saturating_add(1);
    }

    /// One note: `file`: its path, `cgroup`: of the process.
    pub fn add(&mut self, e: &Start, file: &[u8], cgroup: &[u8], now: Duration) {
        let key = format!(
            "{},{},{},{},\"{}\",\"{}\"",
            e.kind,
            e.why,
            e.uid,
            e.owner,
            path(file),
            comm(name(&e.caller))
        );
        if !self.lines.contains_key(&key) && self.lines.len() >= MOST {
            self.more = self.more.saturating_add(1);
            return;
        }
        let at = now.as_secs();
        let line = self.lines.entry(key).or_insert(Line {
            first: at,
            last: at,
            n: 0,
            cgroup: String::new(),
        });
        line.last = at;
        line.n = line.n.saturating_add(1);
        line.cgroup = path(cgroup);
    }

    /// The whole report. One line per entry; no entry has a line break in it.
    #[must_use]
    pub fn json(&self, now: Duration) -> String {
        let [programs, libraries, changed] = self.looked;
        let mut out = format!(
            "{{\"v\":1,\"ts\":{},\"since\":{},\"programs\":{programs},\"libraries\":{libraries},\"changed\":{changed},\"load\":{},\"next\":{},\"lost\":{},\"more\":{},\"starts\":[",
            now.as_secs(),
            self.since.as_secs(),
            self.load,
            self.next,
            self.lost,
            self.more
        );
        let mut lines: Vec<_> = self.lines.iter().collect();
        lines.sort_unstable_by_key(|(key, _)| *key);
        for (i, (key, l)) in lines.into_iter().enumerate() {
            let comma = if i > 0 { "," } else { "" };
            let _ = write!(out, "{comma}\n[{},{},{},{key},\"{}\"]", l.n, l.first, l.last, l.cgroup);
        }
        out.push_str("\n]}\n");
        out
    }

    /// Go on with an older report. `None`: not one of this version.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (head, rest) = text.split_once("\"starts\":[")?;
        let number = |key: &str| -> Option<u64> {
            let (_, rest) = head.split_once(&format!("\"{key}\":"))?;
            rest.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
        };
        if number("v")? != 1 {
            return None;
        }
        let mut lines = HashMap::new();
        for entry in rest.lines().filter(|l| l.starts_with('[')) {
            let entry = entry.trim_end_matches(',').strip_prefix('[')?.strip_suffix("\"]")?;
            let mut parts = entry.splitn(4, ',');
            let mut next = || parts.next()?.parse().ok();
            let (n, first, last) = (next()?, next()?, next()?);
            let (key, cgroup) = parts.next()?.rsplit_once(",\"")?;
            lines.insert(key.to_owned(), Line { first, last, n, cgroup: cgroup.to_owned() });
        }
        Some(Self {
            since: Duration::from_secs(number("since")?),
            looked: [number("programs")?, number("libraries")?, number("changed")?],
            load: number("load")?,
            next: number("next")?,
            lost: number("lost")?,
            more: number("more")?,
            lines,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{MOST, Report};
    use crate::starts::abi::{NAME, NAMES, Start};
    use std::time::Duration;

    const E: Start = Start {
        seq: 0,
        cgroup: 0,
        dev: 0,
        pid: 1,
        uid: 1000,
        kind: 1,
        why: 5,
        owner: 1000,
        caller: [b'a'; NAME],
        names: [[0; NAME]; NAMES],
    };

    #[test]
    fn sums_and_the_way_back() {
        let mut r = Report {
            since: Duration::from_secs(9),
            looked: [1, 2, 3],
            lost: 4,
            ..Report::default()
        };
        r.add(&E, b"/home/a/x\",\"[\\", b"/a.scope", Duration::from_secs(10));
        r.add(&E, b"/home/a/x\",\"[\\", b"/b\\x2d.scope", Duration::from_secs(20));
        r.add(&E, b"/tmp/y", b"/", Duration::from_secs(30));
        let text = r.json(Duration::from_secs(40));
        let a = "a".repeat(64);
        assert_eq!(
            text,
            format!(
                "{{\"v\":1,\"ts\":40,\"since\":9,\"programs\":1,\"libraries\":2,\"changed\":3,\"load\":0,\"next\":0,\"lost\":4,\"more\":0,\"starts\":[\n\
                 [2,10,20,1,5,1000,1000,\"/home/a/x?,?[\\\\\",\"{a}\",\"/b\\\\x2d.scope\"],\n\
                 [1,30,30,1,5,1000,1000,\"/tmp/y\",\"{a}\",\"/\"]\n]}}\n"
            )
        );
        let again = Report::parse(&text).unwrap();
        assert_eq!(again.json(Duration::from_secs(40)), text);
        assert!(Report::parse("{\"v\":2").is_none() && Report::parse("").is_none());
        for n in 0..text.len() {
            let _ = Report::parse(text.get(..n).unwrap_or_default());
        }
    }

    #[test]
    fn numbers() {
        let mut r = Report::new(Duration::ZERO);
        r.of(7);
        for seq in [0, 2, 1, 5] {
            r.number(seq);
        }
        assert_eq!((r.lost, r.next), (2, 6));
        r.of(7);
        assert_eq!(r.next, 6);
        r.of(8);
        assert_eq!((r.lost, r.next), (2, 0));
    }

    #[test]
    fn full() {
        let mut r = Report::default();
        for n in 0..MOST + 3 {
            r.add(&E, format!("/{n}").as_bytes(), b"/", Duration::ZERO);
        }
        assert_eq!((r.lines.len(), r.more), (MOST, 3));
    }
}
