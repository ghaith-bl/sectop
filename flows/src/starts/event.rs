//! Records of the kernel part's ring buffer.

use super::abi::{NAME, NAMES, Start};
use crate::event::Fields;

/// `None`: another size, so a kernel part of another version.
#[must_use]
pub fn event(data: &[u8]) -> Option<Start> {
    if data.len() != size_of::<Start>() {
        return None;
    }
    let mut f = Fields(data);
    let mut e = Start {
        seq: f.long()?,
        cgroup: f.long()?,
        dev: f.word()?,
        pid: f.word()?,
        uid: f.word()?,
        kind: f.word()?,
        why: f.word()?,
        owner: f.word()?,
        caller: f.take()?,
        names: [[0; NAME]; NAMES],
    };
    for name in &mut e.names {
        *name = f.take()?;
    }
    Some(e)
}

/// The text of a name up to its zero.
#[must_use]
pub fn name(bytes: &[u8]) -> &[u8] {
    bytes.split(|b| *b == 0).next().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::{event, name};
    use crate::starts::abi::Start;

    #[test]
    fn fields() {
        // no hidden padding: the fields one after the other are the whole record
        assert_eq!(size_of::<Start>(), 16 + 6 * 4 + 64 * 13);
        let mut raw = vec![0_u8; size_of::<Start>()];
        raw[0] = 7;
        raw[32] = 65;
        raw[40..44].copy_from_slice(b"bash");
        raw[104..106].copy_from_slice(b"t1");
        raw[168..171].copy_from_slice(b"tmp");
        let e = event(&raw).unwrap();
        assert_eq!((e.seq, e.why, name(&e.caller)), (7, 65, &b"bash"[..]));
        assert_eq!((name(&e.names[0]), name(&e.names[1])), (&b"t1"[..], &b"tmp"[..]));
        assert!(event(&raw[1..]).is_none());
        assert_eq!(name(&[b'a'; 64]).len(), 64);
    }
}
