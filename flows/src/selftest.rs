//! Proof that the watch works: the reader itself does what the hooks are there to see, every
//! few seconds, and waits for its own events. In a network namespace of its own (the unit's
//! `PrivateNetwork=`): nothing leaves the machine.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};

use crate::abi::{BIND, CONNECT, Event, LISTEN, SEND};

/// One bit per hook: kind and family.
#[must_use]
pub fn bit(kind: u32, family: u32) -> u32 {
    let v6 = u32::from(family == 10);
    match kind {
        CONNECT => 1 << v6,
        SEND => 4 << v6,
        BIND => 16 << v6,
        LISTEN => 64 << v6,
        _ => 0,
    }
}

/// Names of the hooks in `bits`.
#[must_use]
pub fn names(bits: u32) -> Vec<&'static str> {
    ["connect4", "connect6", "sendmsg4", "sendmsg6", "bind4", "bind6", "listen4", "listen6"]
        .into_iter()
        .enumerate()
        .filter(|(i, _)| bits & (1 << i) != 0)
        .map(|(_, n)| n)
        .collect()
}

/// Do it once. -> the bits of the hooks that must report it. A family that is switched off
/// is left out.
#[must_use]
pub fn act() -> u32 {
    let mut want = 0;
    for (family, any, there) in [
        (
            2,
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
        ),
        (
            10,
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 9)),
        ),
    ] {
        if let Ok(udp) = UdpSocket::bind(any) {
            want |= bit(BIND, family) | bit(SEND, family) | bit(CONNECT, family);
            // no route in an empty namespace: refused after the hook, that is all it takes
            let _ = udp.send_to(b"", there);
            let _ = udp.connect(there);
        }
        if TcpListener::bind(any).is_ok() {
            want |= bit(LISTEN, family);
        }
    }
    want
}

/// What the reader's own events say so far.
#[derive(Default)]
pub struct Seen {
    bits: u32,
    cookies: Vec<u64>,
}

impl Seen {
    /// Is `e` one of our own? Then it is noted, and no news for anybody else.
    pub fn own(&mut self, e: &Event, pid: u32) -> bool {
        let own = if e.kind == LISTEN { self.cookies.contains(&e.cookie) } else { e.pid == pid };
        if own {
            self.bits |= bit(e.kind, e.family);
            if e.kind == BIND {
                self.cookies.push(e.cookie);
            }
        }
        own
    }

    /// The bits since the last call.
    pub fn take(&mut self) -> u32 {
        self.cookies.clear();
        std::mem::take(&mut self.bits)
    }
}

#[cfg(test)]
mod tests {
    use super::{act, bit, names};
    use crate::abi::{BIND, CONNECT, LISTEN, SEND};

    #[test]
    fn a_bit_for_every_hook() {
        let mut all = 0;
        for kind in [CONNECT, SEND, BIND, LISTEN] {
            for family in [2, 10] {
                assert_eq!(all & bit(kind, family), 0);
                all |= bit(kind, family);
            }
        }
        assert_eq!((all, names(all).len(), names(1), bit(9, 2)), (255, 8, vec!["connect4"], 0));
        assert_eq!(act() & 0b0101_0101, 0b0101_0101);
    }
}
