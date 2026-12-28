//! Records of the kernel part's two ring buffers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::abi::{Event, Tamper};

/// Takes the fields off a record one after the other.
pub(crate) struct Fields<'a>(pub(crate) &'a [u8]);

impl Fields<'_> {
    pub(crate) fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*head)
    }
    pub(crate) fn long(&mut self) -> Option<u64> {
        self.take().map(u64::from_ne_bytes)
    }
    pub(crate) fn word(&mut self) -> Option<u32> {
        self.take().map(u32::from_ne_bytes)
    }
}

/// `None`: another size, so a kernel part of another version.
#[must_use]
pub fn event(data: &[u8]) -> Option<Event> {
    if data.len() != size_of::<Event>() {
        return None;
    }
    let mut f = Fields(data);
    Some(Event {
        seq: f.long()?,
        time: f.long()?,
        cookie: f.long()?,
        cgroup: f.long()?,
        exe_ino: f.long()?,
        exe_dev: f.word()?,
        pid: f.word()?,
        uid: f.word()?,
        kind: f.word()?,
        proto: f.word()?,
        family: f.word()?,
        addr: [f.word()?, f.word()?, f.word()?, f.word()?],
        port: f.word()?,
        lport: f.word()?,
        host: f.word()?,
        pad: f.word()?,
        comm: f.take()?,
    })
}

/// `None`: as `event`.
#[must_use]
pub fn tamper(data: &[u8]) -> Option<Tamper> {
    if data.len() != size_of::<Tamper>() {
        return None;
    }
    let mut f = Fields(data);
    Some(Tamper {
        time: f.long()?,
        what: f.word()?,
        refused: f.word()?,
        pid: f.word()?,
        uid: f.word()?,
        comm: f.take()?,
    })
}

/// The event's address; an IPv4 one in an IPv6 socket as IPv4.
#[must_use]
pub fn address(e: &Event) -> IpAddr {
    let mut bytes = [0; 16];
    for (to, from) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(e.addr) {
        *to = from.to_ne_bytes();
    }
    if e.family == 2 {
        let [first, ..] = e.addr;
        return IpAddr::V4(Ipv4Addr::from(first.to_ne_bytes()));
    }
    IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical()
}

#[cfg(test)]
mod tests {
    use super::{address, event, tamper};
    use crate::abi::{Event, Tamper};

    #[test]
    fn sizes() {
        // no hidden padding: the fields one after the other are the whole record
        assert_eq!(size_of::<Event>(), 112);
        assert_eq!(size_of::<Tamper>(), 40);
        assert!(event(&[0; 111]).is_none() && event(&[0; 113]).is_none());
        assert!(tamper(&[0; 39]).is_none());
    }

    #[test]
    fn fields_and_addresses() {
        let mut raw = [0_u8; 112];
        raw[0] = 7;
        raw[60] = 2;
        raw[64..68].copy_from_slice(&[192, 0, 2, 1]);
        raw[96..100].copy_from_slice(b"curl");
        let e = event(&raw).unwrap();
        assert_eq!((e.seq, address(&e).to_string()), (7, "192.0.2.1".to_owned()));
        assert_eq!(&e.comm[..5], b"curl\0");
        raw[60] = 10;
        raw[64..80].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 192, 0, 2, 9]);
        assert_eq!(address(&event(&raw).unwrap()).to_string(), "192.0.2.9");
        raw[64] = 0x20;
        assert_eq!(address(&event(&raw).unwrap()).to_string(), "2000::ffff:c000:209");
    }
}
