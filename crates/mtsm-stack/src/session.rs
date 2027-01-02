//! Sessions (Matter Core spec 4.13): the unsecured session used while PASE or CASE runs, and the
//! secure unicast sessions they establish, with their keys, message counters and the peer's
//! reliability parameters.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use mtsm_proto::sc::SessionParams;

/// Messages remembered behind the highest counter seen, for duplicate detection (spec 4.6.5.1).
pub const COUNTER_WINDOW: u32 = 32;

/// Where a session's messages go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Channel {
    Udp(SocketAddr),
    /// An in-order, reliable link (BTP over Bluetooth, or a test pipe): no MRP on it.
    Link(u32),
}

impl Channel {
    pub fn uses_mrp(&self) -> bool {
        matches!(self, Channel::Udp(_))
    }
}

/// A session's identity in the stack's tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SessionKey {
    /// A secure session, by the local session id the peer addresses.
    Secure(u16),
    /// The unsecured session of one handshake, by mtsm's ephemeral node id in it.
    Unsecured(u64),
}

/// Which handshake made a secure session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    Pase,
    Case,
}

/// Duplicate detection for one peer's counters (spec 4.6.5).
#[derive(Clone, Debug, Default)]
pub struct ReceptionState {
    max: Option<u32>,
    /// Bit i set: counter `max - 1 - i` was seen.
    window: u32,
}

impl ReceptionState {
    /// Whether `counter` is the newest accepted so far.
    pub fn is_newest(&self, counter: u32) -> bool {
        self.max == Some(counter)
    }

    /// Whether `counter` is new; records it. Encrypted unicast sessions refuse counters behind
    /// the window; `rollover` allows them (unsecured sessions: a peer may restart).
    pub fn accept(&mut self, counter: u32, rollover: bool) -> bool {
        let Some(max) = self.max else {
            self.max = Some(counter);
            self.window = 0;
            return true;
        };
        if counter == max {
            return false;
        }
        let ahead = counter.wrapping_sub(max);
        if ahead < 0x8000_0000 {
            // A newer counter: slide the window.
            let shift = ahead;
            self.window = if shift > COUNTER_WINDOW {
                0
            } else {
                let w = if shift == COUNTER_WINDOW {
                    0
                } else {
                    self.window << shift
                };
                w | (1u32 << (shift - 1))
            };
            self.max = Some(counter);
            return true;
        }
        let behind = max.wrapping_sub(counter);
        if behind <= COUNTER_WINDOW {
            let bit = 1u32 << (behind - 1);
            if self.window & bit != 0 {
                return false;
            }
            self.window |= bit;
            return true;
        }
        if rollover {
            self.max = Some(counter);
            self.window = 0;
            return true;
        }
        false
    }
}

/// A secure unicast session.
pub struct SecureSession {
    pub kind: SessionKind,
    pub local_session_id: u16,
    pub peer_session_id: u16,
    pub encrypt_key: [u8; 16],
    pub decrypt_key: [u8; 16],
    pub attestation_challenge: [u8; 16],
    /// mtsm's node id in the session (0 for PASE).
    pub local_node_id: u64,
    /// The peer's node id (0 for PASE).
    pub peer_node_id: u64,
    pub fabric_index: Option<u8>,
    /// Where the peer last proved to be.
    pub channel: Channel,
    /// Where it may be now, by an announcement nobody vouches for: every other retransmission
    /// goes there, and the peer's answer makes it the channel.
    pub offered: Option<Channel>,
    pub peer_params: SessionParams,
    pub counter: u32,
    pub reception: ReceptionState,
    pub last_heard: Option<Instant>,
    pub created: Instant,
    /// CASE resumption: the id and shared secret, kept for a later Sigma1 with resumption.
    pub resumption: Option<([u8; 16], [u8; 32])>,
}

impl SecureSession {
    pub fn next_counter(&mut self) -> u32 {
        self.counter = self.counter.wrapping_add(1);
        self.counter
    }

    /// Whether the peer is in its active period (spec 4.12.2.1): heard within its threshold.
    pub fn peer_active(&self) -> bool {
        self.last_heard
            .is_some_and(|t| t.elapsed() < Duration::from_millis(u64::from(self.peer_params.threshold())))
    }
}

/// The unsecured session of one handshake.
pub struct UnsecuredSession {
    pub local_node_id: u64,
    pub peer_node_id: Option<u64>,
    pub channel: Channel,
    pub reception: ReceptionState,
    pub peer_params: SessionParams,
    pub last_heard: Option<Instant>,
    pub created: Instant,
}

impl UnsecuredSession {
    pub fn peer_active(&self) -> bool {
        self.last_heard
            .is_some_and(|t| t.elapsed() < Duration::from_millis(u64::from(self.peer_params.threshold())))
    }
}

/// Session keys derived after PASE or CASE: `(I2R, R2I, attestation challenge)`.
pub fn split_keys(okm: &[u8; 48]) -> ([u8; 16], [u8; 16], [u8; 16]) {
    let mut i2r = [0u8; 16];
    let mut r2i = [0u8; 16];
    let mut ch = [0u8; 16];
    i2r.copy_from_slice(&okm[0..16]);
    r2i.copy_from_slice(&okm[16..32]);
    ch.copy_from_slice(&okm[32..48]);
    (i2r, r2i, ch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_window() {
        let mut r = ReceptionState::default();
        assert!(r.accept(100, false));
        assert!(!r.accept(100, false));
        assert!(r.accept(101, false));
        assert!(r.accept(99, false));
        assert!(!r.accept(99, false));
        assert!(r.accept(140, false));
        assert!(!r.accept(101, false)); // behind the window now
        assert!(r.accept(139, false));
        assert!(!r.accept(139, false));
        assert!(r.accept(5, true)); // an unsecured peer restarted
        assert!(r.accept(6, true));
    }

    #[test]
    fn counter_wraps() {
        let mut r = ReceptionState::default();
        assert!(r.accept(u32::MAX, false));
        assert!(r.accept(0, false));
        assert!(!r.accept(u32::MAX, false));
    }
}
