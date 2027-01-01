//! The Bluetooth Transport Protocol (Matter Core Specification 4.19): Matter messages over a GATT
//! write characteristic (C1, central to peripheral) and an indication characteristic (C2,
//! peripheral to central).
//!
//! Three layers:
//! - the codec: [`HandshakeRequest`], [`HandshakeResponse`] and [`Packet`];
//! - [`Session`], a state machine without I/O: segmentation and reassembly, sequence numbers,
//!   acknowledgements, the receive window and the timers, all driven by explicit calls with the
//!   current time;
//! - [`BtpChannel`], the async central over any [`GattLink`]: it performs the handshake and runs
//!   one task that moves packets between the link and the session.
//!
//! Every packet carries a sequence number and is acknowledged, stand-alone acknowledgements
//! included; an acknowledgement waits at most [`SEND_ACK_TIMEOUT`], or goes at once when the
//! receive window runs low. A peer that leaves a packet unacknowledged for [`ACK_TIMEOUT`] ends
//! the session, and so does [`IDLE_TIMEOUT`] without Matter data in either direction.

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, sleep_until, timeout};
use tracing::debug;

use crate::lock;

/// The BTP version spoken (Matter 1.0 and later).
pub const BTP_VERSION: u8 = 4;
/// The smallest segment: the minimum ATT_MTU of 23 less the 3-byte ATT header.
pub const MIN_SEGMENT: u16 = 20;
/// The largest segment (an ATT_MTU of 247 less the ATT header).
pub const MAX_SEGMENT: u16 = 244;
/// The smallest segment size a peripheral may select that leaves room for data after the
/// largest header (5 bytes); real peripherals select 17 or more.
pub const MIN_SELECTED_SEGMENT: u16 = 8;
/// Limit: the receive window offered (packets the peer may send before our acknowledgement);
/// the reference implementation offers the same.
pub const WINDOW_SIZE: u8 = 6;
/// Limit: the largest Matter message sent or reassembled.
pub const MAX_MESSAGE: usize = 4096;
/// Limit: messages queued in a session for sending.
pub const SEND_QUEUE: usize = 4;
/// Limit: messages buffered by a [`BtpChannel`] in each direction between the caller and its
/// task.
pub const CHANNEL_QUEUE: usize = 4;
/// How long the central waits for the handshake response after subscribing to C2.
pub const CONN_RSP_TIMEOUT: Duration = Duration::from_secs(15);
/// A packet left unacknowledged this long ends the session (4.19.4.8).
pub const ACK_TIMEOUT: Duration = Duration::from_secs(15);
/// The longest a received packet waits for its acknowledgement.
pub const SEND_ACK_TIMEOUT: Duration = Duration::from_millis(2500);
/// A central ends the session after this long without Matter data in either direction.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// With this many free slots or fewer left in the receive window, a pending acknowledgement
/// goes at once.
pub const IMMEDIATE_ACK_THRESHOLD: u8 = 2;
/// [`BtpChannel::close`] waits this long for the link to close.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

const FLAG_HANDSHAKE: u8 = 0x40;
const FLAG_MANAGEMENT: u8 = 0x20;
const FLAG_ACK: u8 = 0x08;
const FLAG_END: u8 = 0x04;
const FLAG_CONTINUE: u8 = 0x02;
const FLAG_BEGIN: u8 = 0x01;
const HANDSHAKE_HEADER: u8 = FLAG_HANDSHAKE | FLAG_MANAGEMENT | FLAG_END | FLAG_BEGIN;
const HANDSHAKE_OPCODE: u8 = 0x6C;

/// The segment size for an ATT_MTU: the MTU less the 3-byte ATT header, within
/// [`MIN_SEGMENT`]..=[`MAX_SEGMENT`] (4.19.3.1.4).
pub fn segment_size_for_mtu(att_mtu: u16) -> u16 {
    att_mtu.saturating_sub(3).clamp(MIN_SEGMENT, MAX_SEGMENT)
}

/// Why a BTP session failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BtpError {
    Malformed(&'static str),
    /// The handshake offers no version this implementation speaks.
    NoCommonVersion,
    /// A packet out of sequence.
    Sequence {
        expected: u8,
        got: u8,
    },
    /// An acknowledgement of a packet never sent.
    BadAck(u8),
    /// The peer left a packet unacknowledged for [`ACK_TIMEOUT`].
    AckTimeout,
    /// No Matter data for [`IDLE_TIMEOUT`].
    IdleTimeout,
    /// A message longer than [`MAX_MESSAGE`].
    TooLarge(usize),
    /// An empty message cannot be sent.
    Empty,
    /// More than [`SEND_QUEUE`] messages are waiting.
    QueueFull,
    Closed,
}

impl fmt::Display for BtpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BtpError::Malformed(why) => write!(f, "BTP: {why}"),
            BtpError::NoCommonVersion => write!(f, "BTP: no common protocol version"),
            BtpError::Sequence { expected, got } => {
                write!(f, "BTP: sequence number {got}, expected {expected}")
            }
            BtpError::BadAck(n) => write!(f, "BTP: acknowledgement {n} of a packet never sent"),
            BtpError::AckTimeout => write!(f, "BTP: the peer stopped acknowledging"),
            BtpError::IdleTimeout => write!(f, "BTP: session idle"),
            BtpError::TooLarge(n) => write!(f, "BTP: message of {n} bytes too large"),
            BtpError::Empty => write!(f, "BTP: empty message"),
            BtpError::QueueFull => write!(f, "BTP: send queue full"),
            BtpError::Closed => write!(f, "BTP: session closed"),
        }
    }
}

impl std::error::Error for BtpError {}

impl From<BtpError> for io::Error {
    fn from(e: BtpError) -> io::Error {
        let kind = match e {
            BtpError::AckTimeout | BtpError::IdleTimeout => io::ErrorKind::TimedOut,
            BtpError::TooLarge(_) | BtpError::Empty => io::ErrorKind::InvalidInput,
            BtpError::QueueFull => io::ErrorKind::WouldBlock,
            BtpError::Closed => io::ErrorKind::BrokenPipe,
            _ => io::ErrorKind::InvalidData,
        };
        io::Error::new(kind, e)
    }
}

/// The central's handshake request (4.19.4.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeRequest {
    /// Up to 8 versions, the preferred first; 0 is not a version.
    pub versions: Vec<u8>,
    /// The ATT_MTU (segment size) the central offers.
    pub mtu: u16,
    pub window: u8,
}

impl HandshakeRequest {
    pub fn encode(&self) -> [u8; 9] {
        let mut out = [HANDSHAKE_HEADER, HANDSHAKE_OPCODE, 0, 0, 0, 0, 0, 0, self.window];
        for (i, v) in self.versions.iter().take(8).enumerate() {
            out[2 + i / 2] |= (v & 0x0F) << if i % 2 == 0 { 0 } else { 4 };
        }
        out[6..8].copy_from_slice(&self.mtu.to_le_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Result<HandshakeRequest, BtpError> {
        if data.len() < 9 {
            return Err(BtpError::Malformed("handshake request too short"));
        }
        if data[0] != HANDSHAKE_HEADER {
            return Err(BtpError::Malformed("handshake request header"));
        }
        if data[1] != HANDSHAKE_OPCODE {
            return Err(BtpError::Malformed("handshake request opcode"));
        }
        let versions: Vec<u8> = data[2..6]
            .iter()
            .flat_map(|b| [b & 0x0F, b >> 4])
            .filter(|v| *v != 0)
            .collect();
        if versions.is_empty() {
            return Err(BtpError::Malformed("handshake request without versions"));
        }
        Ok(HandshakeRequest {
            versions,
            mtu: u16::from_le_bytes([data[6], data[7]]),
            window: data[8],
        })
    }
}

/// The peripheral's handshake response (4.19.4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandshakeResponse {
    pub version: u8,
    /// The segment size selected.
    pub segment_size: u16,
    /// The window size selected, used in both directions.
    pub window: u8,
}

impl HandshakeResponse {
    pub fn encode(&self) -> [u8; 6] {
        let mtu = self.segment_size.to_le_bytes();
        [
            HANDSHAKE_HEADER,
            HANDSHAKE_OPCODE,
            self.version & 0x0F,
            mtu[0],
            mtu[1],
            self.window,
        ]
    }

    pub fn decode(data: &[u8]) -> Result<HandshakeResponse, BtpError> {
        if data.len() < 6 {
            return Err(BtpError::Malformed("handshake response too short"));
        }
        if data[0] != HANDSHAKE_HEADER {
            return Err(BtpError::Malformed("handshake response header"));
        }
        if data[1] != HANDSHAKE_OPCODE {
            return Err(BtpError::Malformed("handshake response opcode"));
        }
        Ok(HandshakeResponse {
            version: data[2] & 0x0F,
            segment_size: u16::from_le_bytes([data[3], data[4]]),
            window: data[5],
        })
    }
}

/// Whether a C2 value is a handshake response (so a central can tell it from stray data).
pub fn is_handshake_response(data: &[u8]) -> bool {
    data.len() == 6 && data[0] == HANDSHAKE_HEADER && data[1] == HANDSHAKE_OPCODE
}

/// A data or acknowledgement packet (4.19.4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet<'a> {
    /// The acknowledged sequence number (the `A` flag).
    pub ack: Option<u8>,
    pub seq: u8,
    /// `B`: the first segment of a message; carries the message length.
    pub begin: bool,
    /// `C`: a later segment.
    pub cont: bool,
    /// `E`: the last segment.
    pub end: bool,
    pub message_len: Option<u16>,
    pub payload: &'a [u8],
}

impl<'a> Packet<'a> {
    pub fn decode(data: &'a [u8]) -> Result<Packet<'a>, BtpError> {
        let (&flags, mut rest) = data.split_first().ok_or(BtpError::Malformed("empty packet"))?;
        if flags & (FLAG_HANDSHAKE | FLAG_MANAGEMENT) != 0 {
            return Err(BtpError::Malformed(
                "handshake or management packet inside a session",
            ));
        }
        let mut byte = || -> Result<u8, BtpError> {
            let (&b, r) = rest
                .split_first()
                .ok_or(BtpError::Malformed("packet truncated"))?;
            rest = r;
            Ok(b)
        };
        let ack = if flags & FLAG_ACK != 0 {
            Some(byte()?)
        } else {
            None
        };
        let seq = byte()?;
        let begin = flags & FLAG_BEGIN != 0;
        let message_len = if begin {
            Some(u16::from_le_bytes([byte()?, byte()?]))
        } else {
            None
        };
        Ok(Packet {
            ack,
            seq,
            begin,
            cont: flags & FLAG_CONTINUE != 0,
            end: flags & FLAG_END != 0,
            message_len,
            payload: rest,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, BtpError> {
        if self.begin && self.cont {
            return Err(BtpError::Malformed("beginning and continuing segment at once"));
        }
        if self.end && !self.begin && !self.cont {
            return Err(BtpError::Malformed(
                "ending segment that neither begins nor continues",
            ));
        }
        if (self.begin || self.cont) && self.payload.is_empty() {
            return Err(BtpError::Malformed("segment without payload"));
        }
        if self.begin != self.message_len.is_some() {
            return Err(BtpError::Malformed(
                "message length belongs to the beginning segment",
            ));
        }
        let mut flags = 0;
        for (on, bit) in [
            (self.ack.is_some(), FLAG_ACK),
            (self.end, FLAG_END),
            (self.cont, FLAG_CONTINUE),
            (self.begin, FLAG_BEGIN),
        ] {
            if on {
                flags |= bit;
            }
        }
        let mut out = Vec::with_capacity(5 + self.payload.len());
        out.push(flags);
        if let Some(a) = self.ack {
            out.push(a);
        }
        out.push(self.seq);
        if let Some(l) = self.message_len {
            out.extend_from_slice(&l.to_le_bytes());
        }
        out.extend_from_slice(self.payload);
        Ok(out)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Central,
    Peripheral,
}

/// A BTP session after the handshake: a state machine without I/O. Feed it received packets
/// ([`Session::receive`]) and timer expiries ([`Session::on_timer`] at
/// [`Session::next_deadline`]); take the packets to write with [`Session::next_packet`] after
/// each call. An error closes the session.
#[derive(Debug)]
pub struct Session {
    role: Role,
    segment: usize,
    window: u8,
    queue: VecDeque<Vec<u8>>,
    /// Bytes of the front message already sent.
    sent_of_front: usize,
    last_sent: u8,
    /// The newest sequence number the peer acknowledged.
    last_ack_rx: u8,
    last_rx: u8,
    /// The newest received sequence number we acknowledged.
    last_ack_sent: u8,
    reassembly: Option<(usize, Vec<u8>)>,
    ack_rx_deadline: Option<Instant>,
    send_ack_deadline: Option<Instant>,
    ack_due: bool,
    idle_deadline: Option<Instant>,
    closed: bool,
}

impl Session {
    /// The central's session from the peripheral's handshake response; `max_segment` is the
    /// largest segment our side of the link carries (from our ATT_MTU), which the peripheral's
    /// selection may not exceed. A smaller selection is obeyed, whatever it is: the peripheral
    /// knows what it can receive.
    pub fn central(response: &[u8], max_segment: u16, now: Instant) -> Result<Session, BtpError> {
        let r = HandshakeResponse::decode(response)?;
        if r.version != BTP_VERSION {
            return Err(BtpError::NoCommonVersion);
        }
        if r.window == 0 {
            return Err(BtpError::Malformed("window size 0"));
        }
        let segment = r.segment_size.min(max_segment).min(MAX_SEGMENT);
        if segment < MIN_SELECTED_SEGMENT {
            return Err(BtpError::Malformed("segment size too small"));
        }
        Ok(Session {
            role: Role::Central,
            segment: usize::from(segment),
            window: r.window,
            queue: VecDeque::new(),
            sent_of_front: 0,
            last_sent: 255,
            last_ack_rx: 255,
            // The handshake response counts as the peripheral's packet 0, still to acknowledge.
            last_rx: 0,
            last_ack_sent: 255,
            reassembly: None,
            ack_rx_deadline: None,
            send_ack_deadline: Some(now + SEND_ACK_TIMEOUT),
            ack_due: false,
            idle_deadline: Some(now + IDLE_TIMEOUT),
            closed: false,
        })
    }

    /// The peripheral's session from the central's handshake request, and the response to write
    /// (counting as our packet 0). `max_segment` is what the link can carry, if known.
    pub fn peripheral(
        request: &[u8],
        max_segment: Option<u16>,
        now: Instant,
    ) -> Result<(Session, [u8; 6]), BtpError> {
        let r = HandshakeRequest::decode(request)?;
        if !r.versions.contains(&BTP_VERSION) {
            return Err(BtpError::NoCommonVersion);
        }
        if r.window == 0 {
            return Err(BtpError::Malformed("window size 0"));
        }
        let segment = match max_segment {
            Some(max) if max > MIN_SEGMENT => {
                if r.mtu <= MIN_SEGMENT {
                    max.min(MAX_SEGMENT)
                } else {
                    r.mtu.min(max).min(MAX_SEGMENT)
                }
            }
            _ => MIN_SEGMENT,
        };
        let response = HandshakeResponse {
            version: BTP_VERSION,
            segment_size: segment,
            window: r.window,
        }
        .encode();
        let session = Session {
            role: Role::Peripheral,
            segment: usize::from(segment),
            window: r.window,
            queue: VecDeque::new(),
            sent_of_front: 0,
            last_sent: 0,
            last_ack_rx: 255,
            last_rx: 255,
            last_ack_sent: 255,
            reassembly: None,
            ack_rx_deadline: Some(now + ACK_TIMEOUT),
            send_ack_deadline: None,
            ack_due: false,
            idle_deadline: None,
            closed: false,
        };
        Ok((session, response))
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn segment_size(&self) -> u16 {
        self.segment as u16
    }

    pub fn window(&self) -> u8 {
        self.window
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Whether [`Session::queue`] would take another message.
    pub fn can_queue(&self) -> bool {
        !self.closed && self.queue.len() < SEND_QUEUE
    }

    /// Whether everything sent has been acknowledged and nothing waits.
    pub fn is_idle(&self) -> bool {
        self.queue.is_empty() && self.last_sent == self.last_ack_rx
    }

    /// Queues a Matter message for sending.
    pub fn queue(&mut self, message: Vec<u8>) -> Result<(), BtpError> {
        if self.closed {
            return Err(BtpError::Closed);
        }
        if message.is_empty() {
            return Err(BtpError::Empty);
        }
        if message.len() > MAX_MESSAGE {
            return Err(BtpError::TooLarge(message.len()));
        }
        if self.queue.len() >= SEND_QUEUE {
            return Err(BtpError::QueueFull);
        }
        self.queue.push_back(message);
        Ok(())
    }

    /// Handles a received packet; returns the Matter message it completes, if any.
    pub fn receive(&mut self, data: &[u8], now: Instant) -> Result<Option<Vec<u8>>, BtpError> {
        if self.closed {
            return Err(BtpError::Closed);
        }
        let r = self.receive_packet(data, now);
        if r.is_err() {
            self.closed = true;
        }
        r
    }

    fn receive_packet(&mut self, data: &[u8], now: Instant) -> Result<Option<Vec<u8>>, BtpError> {
        // Some centrals count the ATT header into the segment size; accept those 3 bytes.
        if data.len() > self.segment + 3 {
            return Err(BtpError::Malformed("packet longer than the segment size"));
        }
        let p = Packet::decode(data)?;
        if p.payload.is_empty() && p.ack.is_none() {
            return Err(BtpError::Malformed("packet without data or acknowledgement"));
        }
        let expected = self.last_rx.wrapping_add(1);
        if p.seq != expected {
            return Err(BtpError::Sequence { expected, got: p.seq });
        }
        self.last_rx = p.seq;
        if self.send_ack_deadline.is_none() {
            self.send_ack_deadline = Some(now + SEND_ACK_TIMEOUT);
        }
        if let Some(ack) = p.ack {
            let in_flight = self.last_sent.wrapping_sub(self.last_ack_rx);
            if ack.wrapping_sub(self.last_ack_rx) > in_flight {
                return Err(BtpError::BadAck(ack));
            }
            self.last_ack_rx = ack;
            self.ack_rx_deadline = if ack == self.last_sent {
                None
            } else {
                Some(now + ACK_TIMEOUT)
            };
        }
        if p.begin {
            if self.reassembly.is_some() {
                return Err(BtpError::Malformed("a message begins before the last one ended"));
            }
            let len = usize::from(p.message_len.unwrap_or(0));
            if len > MAX_MESSAGE {
                return Err(BtpError::TooLarge(len));
            }
            if p.payload.len() > len {
                return Err(BtpError::Malformed("segment longer than its message"));
            }
            let mut buf = Vec::with_capacity(len);
            buf.extend_from_slice(p.payload);
            self.reassembly = Some((len, buf));
        } else if p.cont || p.end {
            let Some((len, buf)) = &mut self.reassembly else {
                return Err(BtpError::Malformed("a continuing segment without a beginning"));
            };
            if p.payload.is_empty() {
                return Err(BtpError::Malformed("a continuing segment without payload"));
            }
            if buf.len() + p.payload.len() > *len {
                return Err(BtpError::Malformed("segments longer than their message"));
            }
            buf.extend_from_slice(p.payload);
        }
        if !p.payload.is_empty() && self.role == Role::Central {
            self.idle_deadline = Some(now + IDLE_TIMEOUT);
        }
        if p.end {
            let Some((len, buf)) = self.reassembly.take() else {
                return Err(BtpError::Malformed("an ending segment without a beginning"));
            };
            if buf.len() != len {
                return Err(BtpError::Malformed("message shorter than its length"));
            }
            return Ok(Some(buf));
        }
        Ok(None)
    }

    fn local_free(&self) -> u8 {
        self.window
            .saturating_sub(self.last_rx.wrapping_sub(self.last_ack_sent))
    }

    /// The next packet to write, if the window allows one: the next segment of the front
    /// message (carrying a pending acknowledgement), or a stand-alone acknowledgement when one
    /// is due. Call until it returns `None`.
    pub fn next_packet(&mut self, now: Instant) -> Option<Vec<u8>> {
        if self.closed {
            return None;
        }
        let pending_ack = self.last_rx != self.last_ack_sent;
        let in_flight = self.last_sent.wrapping_sub(self.last_ack_rx);
        let free = self.window.saturating_sub(in_flight);
        let ack = pending_ack.then_some(self.last_rx);
        // 4.19.4.7: the last free slot of the peer's window is kept for a packet that
        // acknowledges, so that two full windows cannot deadlock.
        if let Some(front) = self.queue.front()
            && (free > 1 || (free == 1 && pending_ack))
        {
            let begin = self.sent_of_front == 0;
            let header = 2 + if begin { 2 } else { 0 } + usize::from(pending_ack);
            let remaining = front.len() - self.sent_of_front;
            let take = remaining.min(self.segment.saturating_sub(header).max(1));
            let end = take == remaining;
            let seq = self.last_sent.wrapping_add(1);
            let packet = Packet {
                ack,
                seq,
                begin,
                cont: !begin,
                end,
                message_len: begin.then_some(front.len() as u16),
                payload: &front[self.sent_of_front..self.sent_of_front + take],
            }
            .encode()
            .ok()?;
            self.sent_of_front += take;
            if end {
                self.queue.pop_front();
                self.sent_of_front = 0;
            }
            self.sent(seq, pending_ack, true, now);
            return Some(packet);
        }
        if pending_ack && free >= 1 && (self.ack_due || self.local_free() <= IMMEDIATE_ACK_THRESHOLD) {
            let seq = self.last_sent.wrapping_add(1);
            let packet = Packet {
                ack,
                seq,
                begin: false,
                cont: false,
                end: false,
                message_len: None,
                payload: &[],
            }
            .encode()
            .ok()?;
            self.sent(seq, true, false, now);
            return Some(packet);
        }
        None
    }

    fn sent(&mut self, seq: u8, acked: bool, data: bool, now: Instant) {
        self.last_sent = seq;
        if acked {
            self.last_ack_sent = self.last_rx;
            self.send_ack_deadline = None;
            self.ack_due = false;
        }
        if self.ack_rx_deadline.is_none() {
            self.ack_rx_deadline = Some(now + ACK_TIMEOUT);
        }
        if data && self.role == Role::Central {
            self.idle_deadline = Some(now + IDLE_TIMEOUT);
        }
    }

    /// When [`Session::on_timer`] is next due.
    pub fn next_deadline(&self) -> Option<Instant> {
        if self.closed {
            return None;
        }
        [self.ack_rx_deadline, self.send_ack_deadline, self.idle_deadline]
            .into_iter()
            .flatten()
            .min()
    }

    /// Handles the timers due at `now`.
    pub fn on_timer(&mut self, now: Instant) -> Result<(), BtpError> {
        if self.closed {
            return Err(BtpError::Closed);
        }
        if let Some(d) = self.ack_rx_deadline
            && d <= now
        {
            if self.last_sent != self.last_ack_rx {
                self.closed = true;
                return Err(BtpError::AckTimeout);
            }
            self.ack_rx_deadline = None;
        }
        if let Some(d) = self.send_ack_deadline
            && d <= now
        {
            self.send_ack_deadline = None;
            self.ack_due = self.last_rx != self.last_ack_sent;
        }
        if let Some(d) = self.idle_deadline
            && d <= now
        {
            self.closed = true;
            return Err(BtpError::IdleTimeout);
        }
        Ok(())
    }
}

/// A GATT connection to a Matter peripheral as BTP needs it.
pub trait GattLink: Send + 'static {
    /// Writes one packet to C1 (a write with response).
    fn write(&mut self, data: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
    /// Enables indications on C2.
    fn subscribe(&mut self) -> impl Future<Output = io::Result<()>> + Send;
    /// The next C2 indication. Must be cancel-safe: dropping the future before it completes
    /// loses nothing.
    fn indication(&mut self) -> impl Future<Output = io::Result<Vec<u8>>> + Send;
    /// Unsubscribes from C2 and disconnects; errors are not reported.
    fn close(&mut self) -> impl Future<Output = ()> + Send;
}

/// A BTP session as a central over a [`GattLink`]: Matter messages in and out. One task per
/// channel runs the session; it ends, closing the link, on [`BtpChannel::close`], on a session
/// error, on a link error, or when the channel is dropped.
pub struct BtpChannel {
    commands: mpsc::Sender<Vec<u8>>,
    close: mpsc::Sender<oneshot::Sender<()>>,
    incoming: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    ended: Arc<Mutex<Option<(io::ErrorKind, String)>>>,
    segment_size: u16,
    additional_data: Option<Vec<u8>>,
}

impl BtpChannel {
    /// Performs the handshake over `link` (write the request to C1, subscribe to C2, wait
    /// [`CONN_RSP_TIMEOUT`] for the response) and starts the session task. `att_mtu` is the
    /// link's ATT_MTU when known; the request carries it (0 when unknown, which leaves the
    /// choice to the peripheral), and the peripheral selects the segment size from it.
    /// `additional_data` is what C3 held, if it was read.
    pub async fn open<L: GattLink>(
        mut link: L,
        att_mtu: Option<u16>,
        additional_data: Option<Vec<u8>>,
    ) -> io::Result<BtpChannel> {
        let max_segment = att_mtu.map_or(MAX_SEGMENT, segment_size_for_mtu);
        let request = HandshakeRequest {
            versions: vec![BTP_VERSION],
            mtu: att_mtu.unwrap_or(0),
            window: WINDOW_SIZE,
        }
        .encode();
        let response = match timeout(CONN_RSP_TIMEOUT, handshake(&mut link, &request)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                link.close().await;
                return Err(e);
            }
            Err(_) => {
                link.close().await;
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "BTP: no handshake response",
                ));
            }
        };
        let session = match Session::central(&response, max_segment, Instant::now()) {
            Ok(s) => s,
            Err(e) => {
                link.close().await;
                return Err(e.into());
            }
        };
        debug!(
            "BTP: session with segment size {} and window {}",
            session.segment_size(),
            session.window()
        );
        let segment_size = session.segment_size();
        let runtime = match tokio::runtime::Handle::try_current() {
            Ok(r) => r,
            Err(_) => {
                link.close().await;
                return Err(io::Error::other("BTP needs a Tokio runtime"));
            }
        };
        let (commands, commands_rx) = mpsc::channel(CHANNEL_QUEUE);
        let (close, close_rx) = mpsc::channel(1);
        let (incoming_tx, incoming) = mpsc::channel(CHANNEL_QUEUE);
        let ended = Arc::new(Mutex::new(None));
        runtime.spawn(drive(
            link,
            session,
            commands_rx,
            close_rx,
            incoming_tx,
            ended.clone(),
        ));
        Ok(BtpChannel {
            commands,
            close,
            incoming: tokio::sync::Mutex::new(incoming),
            ended,
            segment_size,
            additional_data,
        })
    }

    /// The negotiated segment size.
    pub fn segment_size(&self) -> u16 {
        self.segment_size
    }

    /// The additional commissioning data read from C3, if any.
    pub fn additional_data(&self) -> Option<&[u8]> {
        self.additional_data.as_deref()
    }

    fn ended_error(&self) -> io::Error {
        match lock(&self.ended).as_ref() {
            Some((kind, why)) => io::Error::new(*kind, why.clone()),
            None => io::Error::new(io::ErrorKind::BrokenPipe, "BTP: session closed"),
        }
    }

    /// Queues a Matter message; waits while [`CHANNEL_QUEUE`] messages are already waiting.
    pub async fn send(&self, message: &[u8]) -> io::Result<()> {
        if message.is_empty() {
            return Err(BtpError::Empty.into());
        }
        if message.len() > MAX_MESSAGE {
            return Err(BtpError::TooLarge(message.len()).into());
        }
        self.commands
            .send(message.to_vec())
            .await
            .map_err(|_| self.ended_error())
    }

    /// The next Matter message received; an error once the session has ended.
    pub async fn recv(&self) -> io::Result<Vec<u8>> {
        self.incoming
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| self.ended_error())
    }

    /// Ends the session and closes the link.
    pub async fn close(&self) {
        let (done, wait) = oneshot::channel();
        if self.close.send(done).await.is_ok() {
            let _ = timeout(CLOSE_TIMEOUT, wait).await;
        }
    }
}

async fn handshake<L: GattLink>(link: &mut L, request: &[u8]) -> io::Result<Vec<u8>> {
    link.write(request).await?;
    link.subscribe().await?;
    loop {
        let data = link.indication().await?;
        if is_handshake_response(&data) {
            return Ok(data);
        }
        debug!(
            "BTP: ignoring {} bytes on C2 before the handshake response",
            data.len()
        );
    }
}

async fn sleep_until_opt(at: Option<Instant>) {
    match at {
        Some(at) => sleep_until(at).await,
        None => std::future::pending().await,
    }
}

async fn drive<L: GattLink>(
    mut link: L,
    mut session: Session,
    mut commands: mpsc::Receiver<Vec<u8>>,
    mut close: mpsc::Receiver<oneshot::Sender<()>>,
    incoming: mpsc::Sender<Vec<u8>>,
    ended: Arc<Mutex<Option<(io::ErrorKind, String)>>>,
) {
    let mut closer = None;
    let result = run_session(
        &mut link,
        &mut session,
        &mut commands,
        &mut close,
        &incoming,
        &mut closer,
    )
    .await;
    let why = match result {
        Ok(()) => (io::ErrorKind::BrokenPipe, "BTP: session closed".to_string()),
        Err(e) => {
            debug!("BTP: session ended: {e}");
            (e.kind(), e.to_string())
        }
    };
    *lock(&ended) = Some(why);
    drop(incoming);
    link.close().await;
    if let Some(done) = closer {
        let _ = done.send(());
    }
}

async fn run_session<L: GattLink>(
    link: &mut L,
    session: &mut Session,
    commands: &mut mpsc::Receiver<Vec<u8>>,
    close: &mut mpsc::Receiver<oneshot::Sender<()>>,
    incoming: &mpsc::Sender<Vec<u8>>,
    closer: &mut Option<oneshot::Sender<()>>,
) -> io::Result<()> {
    // A received message the caller has no room for yet; while it waits, nothing more is read,
    // so the peer's window fills and it stops sending.
    let mut pending: Option<Vec<u8>> = None;
    loop {
        while let Some(packet) = session.next_packet(Instant::now()) {
            link.write(&packet).await?;
        }
        let deadline = session.next_deadline();
        tokio::select! {
            done = close.recv() => {
                *closer = done;
                return Ok(());
            }
            r = link.indication(), if pending.is_none() => {
                let data = r?;
                if let Some(message) = session.receive(&data, Instant::now())? {
                    match incoming.try_send(message) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(m)) => pending = Some(m),
                        Err(mpsc::error::TrySendError::Closed(_)) => return Ok(()),
                    }
                }
            }
            permit = incoming.reserve(), if pending.is_some() => match permit {
                Ok(permit) => {
                    if let Some(m) = pending.take() {
                        permit.send(m);
                    }
                }
                Err(_) => return Ok(()),
            },
            message = commands.recv(), if session.can_queue() => match message {
                Some(m) => session.queue(m)?,
                None => return Ok(()),
            },
            _ = sleep_until_opt(deadline) => session.on_timer(Instant::now())?,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const PAYLOAD: &str = "0400000049b6a902a9a5773dbb8cafd90120a7c7000015300120cb0c120a3499327ddaec4ebe60889df0f1bf80d8a4dea1dd6ffef16ef58ecafe25028e17240300280418";

    // ---- codec (matter.js BtpCodecTest) ----

    #[test]
    fn handshake_codec() {
        let r = HandshakeRequest::decode(&hex("656c04000000b90006")).unwrap();
        assert_eq!(
            r,
            HandshakeRequest {
                versions: vec![4],
                mtu: 185,
                window: 6
            }
        );
        let r = HandshakeRequest::decode(&hex("656c54060000b90006")).unwrap();
        assert_eq!(r.versions, vec![4, 5, 6]);
        assert_eq!(r.encode().to_vec(), hex("656c54060000b90006"));
        assert_eq!(HandshakeRequest::decode(&r.encode()).unwrap(), r);
        assert_eq!(
            HandshakeResponse {
                version: 4,
                segment_size: 256,
                window: 6
            }
            .encode()
            .to_vec(),
            hex("656c04000106")
        );
        assert!(is_handshake_response(&hex("656c04f40005")));
        assert!(!is_handshake_response(&hex("656c04f400")));
        assert!(!is_handshake_response(&hex("656c04000000b90006")));
        assert!(!is_handshake_response(&hex("0d6c04f40005")));
        assert!(!is_handshake_response(&hex("650004f40005")));
        assert!(HandshakeRequest::decode(&hex("0d6c04000000b90006")).is_err());
        assert!(HandshakeRequest::decode(&hex("656d04000000b90006")).is_err());
        assert!(HandshakeRequest::decode(&hex("656c00000000b90006")).is_err());
        assert!(HandshakeRequest::decode(&hex("656c0400")).is_err());
    }

    #[test]
    fn packet_codec() {
        let payload = hex(PAYLOAD);
        let wire = hex(&format!("0d00004400{PAYLOAD}"));
        let p = Packet::decode(&wire).unwrap();
        assert_eq!(
            p,
            Packet {
                ack: Some(0),
                seq: 0,
                begin: true,
                cont: false,
                end: true,
                message_len: Some(0x44),
                payload: &payload
            }
        );
        assert_eq!(p.encode().unwrap(), wire);
        let p = Packet {
            ack: None,
            seq: 0,
            begin: false,
            cont: true,
            end: true,
            message_len: None,
            payload: &payload,
        };
        assert_eq!(p.encode().unwrap(), hex(&format!("0600{PAYLOAD}")));
        let p = Packet {
            ack: None,
            seq: 0,
            begin: true,
            cont: false,
            end: true,
            message_len: Some(0x44),
            payload: &payload,
        };
        assert_eq!(p.encode().unwrap(), hex(&format!("05004400{PAYLOAD}")));
        let p = Packet {
            ack: Some(0),
            seq: 0,
            begin: false,
            cont: true,
            end: true,
            message_len: None,
            payload: &payload,
        };
        assert_eq!(p.encode().unwrap(), hex(&format!("0e0000{PAYLOAD}")));
        // management bit
        assert!(Packet::decode(&hex(&format!("6500004400{PAYLOAD}"))).is_err());
        // encode validation
        let bad = |begin, cont, end, len: Option<u16>, payload: &'static [u8]| {
            Packet {
                ack: None,
                seq: 0,
                begin,
                cont,
                end,
                message_len: len,
                payload,
            }
            .encode()
            .is_err()
        };
        assert!(bad(true, true, false, Some(1), b"x"));
        assert!(bad(false, false, true, None, b"x"));
        assert!(bad(true, false, false, None, b"x"));
        assert!(bad(false, true, false, Some(1), b"x"));
        assert!(bad(true, false, false, Some(1), b""));
        assert!(Packet::decode(&[]).is_err());
        assert!(Packet::decode(&[0x09, 0x00]).is_err());
    }

    #[test]
    fn segment_sizes() {
        assert_eq!(segment_size_for_mtu(23), 20);
        assert_eq!(segment_size_for_mtu(0), 20);
        assert_eq!(segment_size_for_mtu(185), 182);
        assert_eq!(segment_size_for_mtu(247), 244);
        assert_eq!(segment_size_for_mtu(517), 244);
    }

    // ---- session (matter.js BtpSessionHandlerTest, peripheral side) ----

    fn peripheral(max: Option<u16>) -> (Session, Vec<u8>, Instant) {
        let now = Instant::now();
        let (s, r) = Session::peripheral(&hex("656c04000000b90006"), max, now).unwrap();
        (s, r.to_vec(), now)
    }

    fn data(ack: Option<u8>, seq: u8, payload: &[u8]) -> Vec<u8> {
        Packet {
            ack,
            seq,
            begin: true,
            cont: false,
            end: true,
            message_len: Some(payload.len() as u16),
            payload,
        }
        .encode()
        .unwrap()
    }

    fn drain(s: &mut Session, now: Instant) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| s.next_packet(now)).collect()
    }

    #[test]
    fn handshake_responses() {
        let now = Instant::now();
        let resp = |req: &str, max| Session::peripheral(&hex(req), max, now).map(|(_, r)| r.to_vec());
        assert_eq!(
            resp("656c04000000b90006", Some(100)).unwrap(),
            hex("656c04640006")
        );
        assert_eq!(
            resp("656c04000000000006", Some(100)).unwrap(),
            hex("656c04640006")
        );
        assert_eq!(resp("656c04000000000006", None).unwrap(), hex("656c04140006"));
        assert_eq!(resp("656c04000000b90006", Some(20)).unwrap(), hex("656c04140006"));
        assert_eq!(
            resp("656c05000000000006", Some(100)),
            Err(BtpError::NoCommonVersion)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn one_segment_message_and_answer() {
        let (mut s, _, now) = peripheral(Some(20));
        let got = s
            .receive(&data(Some(0), 0, &hex("010203040506070809")), now)
            .unwrap();
        assert_eq!(got, Some(hex("010203040506070809")));
        assert!(drain(&mut s, now).is_empty());
        s.queue(hex("090807060504030201")).unwrap();
        assert_eq!(drain(&mut s, now), vec![hex("0d00010900090807060504030201")]);
    }

    #[tokio::test(start_paused = true)]
    async fn two_segment_message_and_answer() {
        let (mut s, _, now) = peripheral(Some(20));
        let first = Packet {
            ack: Some(0),
            seq: 0,
            begin: true,
            cont: false,
            end: false,
            message_len: Some(16),
            payload: &hex("010203040506070809010203040506"),
        };
        let second = Packet {
            ack: None,
            seq: 1,
            begin: false,
            cont: true,
            end: true,
            message_len: None,
            payload: &hex("07"),
        };
        assert_eq!(s.receive(&first.encode().unwrap(), now).unwrap(), None);
        assert_eq!(
            s.receive(&second.encode().unwrap(), now).unwrap(),
            Some(hex("01020304050607080901020304050607"))
        );
        s.queue(hex("030201090807060504030201090807060504")).unwrap();
        assert_eq!(
            drain(&mut s, now),
            vec![hex("0901011200030201090807060504030201090807"), hex("0602060504")]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stand_alone_ack_after_the_timeout() {
        let (mut s, _, now) = peripheral(Some(20));
        s.receive(&data(Some(0), 0, &hex("010203040506070809")), now)
            .unwrap();
        assert!(drain(&mut s, now).is_empty());
        let due = s.next_deadline().unwrap();
        assert_eq!(due, now + SEND_ACK_TIMEOUT);
        s.on_timer(due).unwrap();
        assert_eq!(drain(&mut s, due), vec![hex("080001")]);
        // Nothing more is due until the peer acknowledges; the ack timer runs.
        assert_eq!(s.next_deadline(), Some(due + ACK_TIMEOUT));
    }

    #[tokio::test(start_paused = true)]
    async fn ack_timeout_closes() {
        let (mut s, _, now) = peripheral(Some(20));
        // No acknowledgement of our handshake response.
        s.receive(&data(None, 0, &hex("010203040506070809")), now)
            .unwrap();
        s.queue(hex("090807060504030201")).unwrap();
        assert_eq!(drain(&mut s, now).len(), 1);
        let later = now + ACK_TIMEOUT;
        assert_eq!(s.on_timer(later), Err(BtpError::AckTimeout));
        assert!(s.is_closed());
        assert!(s.next_packet(later).is_none());
        assert_eq!(s.queue(vec![1]), Err(BtpError::Closed));
    }

    #[tokio::test(start_paused = true)]
    async fn protocol_errors_close() {
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("another handshake", hex("656c04000000b90006")),
            ("management opcode", hex("2d6c04000000b90006")),
            ("length mismatch", {
                let p = Packet {
                    ack: Some(0),
                    seq: 0,
                    begin: true,
                    cont: false,
                    end: true,
                    message_len: Some(8),
                    payload: &hex("010203040506070809"),
                };
                p.encode().unwrap()
            }),
            (
                "too large for the segment",
                data(Some(0), 0, &hex("01020304050607080901020304050607080901")),
            ),
            ("sequence", data(Some(0), 1, &hex("010203"))),
            ("ack out of window", data(Some(5), 0, &hex("010203"))),
            ("continuation first", {
                Packet {
                    ack: Some(0),
                    seq: 0,
                    begin: false,
                    cont: true,
                    end: false,
                    message_len: None,
                    payload: &hex("0102"),
                }
                .encode()
                .unwrap()
            }),
            ("nothing", hex("0000")),
        ];
        for (what, packet) in cases {
            let (mut s, _, now) = peripheral(Some(20));
            assert!(s.receive(&packet, now).is_err(), "{what}");
            assert!(s.is_closed(), "{what}");
        }
        // A beginning while a message is being reassembled.
        let (mut s, _, now) = peripheral(Some(20));
        let begin = |seq| {
            Packet {
                ack: None,
                seq,
                begin: true,
                cont: false,
                end: false,
                message_len: Some(10),
                payload: &hex("0102"),
            }
            .encode()
            .unwrap()
        };
        assert_eq!(s.receive(&begin(0), now), Ok(None));
        assert!(s.receive(&begin(1), now).is_err());
        // Continuations longer than the declared length.
        let (mut s, _, now) = peripheral(Some(20));
        let first = Packet {
            ack: Some(0),
            seq: 0,
            begin: true,
            cont: false,
            end: false,
            message_len: Some(3),
            payload: &hex("0102"),
        };
        let second = Packet {
            ack: None,
            seq: 1,
            begin: false,
            cont: true,
            end: true,
            message_len: None,
            payload: &hex("030405"),
        };
        assert_eq!(s.receive(&first.encode().unwrap(), now), Ok(None));
        assert!(s.receive(&second.encode().unwrap(), now).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn sequence_numbers_wrap() {
        let (mut s, _, now) = peripheral(Some(20));
        // The peer acknowledges each of our answers in its next message.
        let mut peer_seq: u8 = 0;
        let mut acked: u8 = 0;
        for i in 0..600u32 {
            let msg = (i as u16).to_le_bytes();
            let got = s.receive(&data(Some(acked), peer_seq, &msg), now).unwrap();
            assert_eq!(got.as_deref(), Some(&msg[..]));
            s.queue(msg.to_vec()).unwrap();
            let out = drain(&mut s, now);
            assert_eq!(out.len(), 1);
            let p = Packet::decode(&out[0]).unwrap();
            assert_eq!(p.ack, Some(peer_seq));
            assert_eq!(p.payload, &msg[..]);
            acked = p.seq;
            peer_seq = peer_seq.wrapping_add(1);
        }
        assert!(!s.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn reserves_the_last_window_slot() {
        let now = Instant::now();
        let mut c = Session::central(&hex("656c04f40004"), 244, now).unwrap();
        assert_eq!((c.segment_size(), c.window()), (244, 4));
        for i in 0..4u8 {
            c.queue(vec![i; 5]).unwrap();
        }
        let out = drain(&mut c, now);
        // The first carries the acknowledgement of the handshake response; the fourth would
        // take the last slot without acknowledging anything, so it waits.
        assert_eq!(out.len(), 3);
        assert_eq!(Packet::decode(&out[0]).unwrap().ack, Some(0));
        assert_eq!(Packet::decode(&out[1]).unwrap().ack, None);
        // The peer acknowledges all three.
        let ack = Packet {
            ack: Some(2),
            seq: 1,
            begin: false,
            cont: false,
            end: false,
            message_len: None,
            payload: &[],
        };
        assert_eq!(c.receive(&ack.encode().unwrap(), now), Ok(None));
        let out = drain(&mut c, now);
        assert_eq!(out.len(), 1);
        let p = Packet::decode(&out[0]).unwrap();
        assert_eq!((p.ack, p.seq, p.payload), (Some(1), 3, &[3u8; 5][..]));
        assert!(!c.is_idle());
    }

    #[tokio::test(start_paused = true)]
    async fn acknowledges_at_once_when_the_window_runs_low() {
        let (mut s, _, now) = peripheral(Some(20));
        let seg = |seq: u8, begin: bool, end: bool| {
            Packet {
                ack: (seq == 0).then_some(0),
                seq,
                begin,
                cont: !begin,
                end,
                message_len: begin.then_some(8),
                payload: &[seq, seq],
            }
            .encode()
            .unwrap()
        };
        assert_eq!(s.receive(&seg(0, true, false), now), Ok(None));
        assert!(drain(&mut s, now).is_empty());
        assert_eq!(s.receive(&seg(1, false, false), now), Ok(None));
        assert_eq!(s.receive(&seg(2, false, false), now), Ok(None));
        assert!(drain(&mut s, now).is_empty());
        assert_eq!(
            s.receive(&seg(3, false, true), now),
            Ok(Some(vec![0, 0, 1, 1, 2, 2, 3, 3]))
        );
        // Four unacknowledged packets leave two free slots: acknowledge now.
        assert_eq!(drain(&mut s, now), vec![hex("080301")]);
    }

    #[tokio::test(start_paused = true)]
    async fn central_segments_large_messages() {
        let now = Instant::now();
        // The peripheral selects a larger segment than offered: ours wins.
        let mut c = Session::central(&hex("656c04f40006"), 50, now).unwrap();
        assert_eq!(c.segment_size(), 50);
        let msg: Vec<u8> = (0..200u32).map(|i| i as u8).collect();
        c.queue(msg.clone()).unwrap();
        let out = drain(&mut c, now);
        // 45 + 48 + 48 + 48 + 11 bytes
        assert_eq!(out.len(), 5);
        let mut whole = Vec::new();
        for (i, pkt) in out.iter().enumerate() {
            assert!(pkt.len() <= 50);
            let d = Packet::decode(pkt).unwrap();
            assert_eq!(d.seq, i as u8);
            assert_eq!(d.begin, i == 0);
            assert_eq!(d.end, i == 4);
            whole.extend_from_slice(d.payload);
        }
        assert_eq!(whole, msg);
        // A sixth packet would take the last slot of the window without acknowledging.
        c.queue(vec![1]).unwrap();
        assert!(drain(&mut c, now).is_empty());
        assert!(Session::central(&hex("656c03f40006"), 244, now).is_err());
        assert!(Session::central(&hex("656c04f40000"), 244, now).is_err());
        assert!(Session::central(&hex("656c04000006"), 244, now).is_err());
        // A peripheral that selects less than 20 (ATT_MTU 20 less 3) is obeyed.
        let small = Session::central(&hex("656c04110006"), 20, now).unwrap();
        assert_eq!(small.segment_size(), 17);
        // Our own limit caps a peripheral that selects more than we can carry.
        let capped = Session::central(&hex("656c04f40006"), 182, now).unwrap();
        assert_eq!(capped.segment_size(), 182);
    }

    #[tokio::test(start_paused = true)]
    async fn queue_limits() {
        let now = Instant::now();
        let mut c = Session::central(&hex("656c04f40006"), 244, now).unwrap();
        assert_eq!(c.queue(vec![]), Err(BtpError::Empty));
        assert_eq!(
            c.queue(vec![0; MAX_MESSAGE + 1]),
            Err(BtpError::TooLarge(MAX_MESSAGE + 1))
        );
        for _ in 0..SEND_QUEUE {
            c.queue(vec![1]).unwrap();
        }
        assert!(!c.can_queue());
        assert_eq!(c.queue(vec![1]), Err(BtpError::QueueFull));
        // Idle timeout of a central.
        let mut idle = Session::central(&hex("656c04f40006"), 244, now).unwrap();
        idle.on_timer(now + SEND_ACK_TIMEOUT).unwrap();
        assert_eq!(drain(&mut idle, now + SEND_ACK_TIMEOUT), vec![hex("080000")]);
        let peer_ack = Packet {
            ack: Some(0),
            seq: 1,
            begin: false,
            cont: false,
            end: false,
            message_len: None,
            payload: &[],
        };
        idle.receive(&peer_ack.encode().unwrap(), now + SEND_ACK_TIMEOUT)
            .unwrap();
        assert_eq!(idle.on_timer(now + IDLE_TIMEOUT), Err(BtpError::IdleTimeout));
    }

    // ---- the channel over a fake GATT pipe ----

    struct PipeLink {
        to_device: mpsc::Sender<Vec<u8>>,
        from_device: mpsc::Receiver<Vec<u8>>,
        subscribed: Option<oneshot::Sender<()>>,
        closed: Arc<AtomicBool>,
    }

    impl GattLink for PipeLink {
        async fn write(&mut self, data: &[u8]) -> io::Result<()> {
            self.to_device
                .send(data.to_vec())
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
        }
        async fn subscribe(&mut self) -> io::Result<()> {
            if let Some(s) = self.subscribed.take() {
                let _ = s.send(());
            }
            Ok(())
        }
        async fn indication(&mut self) -> io::Result<Vec<u8>> {
            self.from_device
                .recv()
                .await
                .ok_or_else(|| io::Error::from(io::ErrorKind::ConnectionReset))
        }
        async fn close(&mut self) {
            self.closed.store(true, Ordering::SeqCst);
        }
    }

    /// A Matter device's BTP side that answers every message with its bytes reversed.
    async fn fake_device(
        mut rx: mpsc::Receiver<Vec<u8>>,
        tx: mpsc::Sender<Vec<u8>>,
        subscribed: oneshot::Receiver<()>,
        max_segment: Option<u16>,
        respond: bool,
    ) {
        let Some(request) = rx.recv().await else { return };
        let _ = subscribed.await;
        if !respond {
            // Hold the pipe open without answering.
            while rx.recv().await.is_some() {}
            return;
        }
        let (mut s, response) = Session::peripheral(&request, max_segment, Instant::now()).unwrap();
        tx.send(response.to_vec()).await.unwrap();
        loop {
            while let Some(p) = s.next_packet(Instant::now()) {
                if tx.send(p).await.is_err() {
                    return;
                }
            }
            tokio::select! {
                d = rx.recv() => match d {
                    None => return,
                    Some(d) => match s.receive(&d, Instant::now()) {
                        Ok(Some(mut m)) => { m.reverse(); s.queue(m).unwrap(); }
                        Ok(None) => {}
                        Err(e) => panic!("device: {e}"),
                    },
                },
                _ = sleep_until_opt(s.next_deadline()) => {
                    if s.on_timer(Instant::now()).is_err() { return; }
                }
            }
        }
    }

    fn pipe(respond: bool, max_segment: Option<u16>) -> (PipeLink, Arc<AtomicBool>) {
        let (to_device, device_rx) = mpsc::channel(8);
        let (device_tx, from_device) = mpsc::channel(8);
        let (sub_tx, sub_rx) = oneshot::channel();
        let closed = Arc::new(AtomicBool::new(false));
        tokio::spawn(fake_device(device_rx, device_tx, sub_rx, max_segment, respond));
        (
            PipeLink {
                to_device,
                from_device,
                subscribed: Some(sub_tx),
                closed: closed.clone(),
            },
            closed,
        )
    }

    #[tokio::test]
    async fn channel_exchanges_messages() {
        let (link, closed) = pipe(true, Some(100));
        let ch = BtpChannel::open(link, Some(247), Some(vec![7])).await.unwrap();
        assert_eq!(ch.segment_size(), 100);
        assert_eq!(ch.additional_data(), Some(&[7u8][..]));
        for len in [1usize, 50, 97, 98, 300, 1280, MAX_MESSAGE] {
            let msg: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
            ch.send(&msg).await.unwrap();
            let mut back = ch.recv().await.unwrap();
            back.reverse();
            assert_eq!(back, msg, "{len} bytes");
        }
        assert!(ch.send(&[]).await.is_err());
        assert!(ch.send(&vec![0; MAX_MESSAGE + 1]).await.is_err());
        ch.close().await;
        assert!(closed.load(Ordering::SeqCst));
        assert!(ch.recv().await.is_err());
        assert!(ch.send(&[1]).await.is_err());
    }

    #[tokio::test]
    async fn channel_wraps_sequence_numbers_with_small_segments() {
        let (link, _) = pipe(true, None);
        let ch = BtpChannel::open(link, Some(23), None).await.unwrap();
        assert_eq!(ch.segment_size(), 20);
        // An unknown ATT_MTU (0 in the request) leaves the choice to the peripheral.
        let (other, _) = pipe(true, Some(100));
        let unknown = BtpChannel::open(other, None, None).await.unwrap();
        assert_eq!(unknown.segment_size(), 100);
        unknown.send(&[1, 2, 3]).await.unwrap();
        assert_eq!(unknown.recv().await.unwrap(), vec![3, 2, 1]);
        for i in 0..150u32 {
            let msg = format!("message {i} with some length").into_bytes();
            ch.send(&msg).await.unwrap();
            let mut back = ch.recv().await.unwrap();
            back.reverse();
            assert_eq!(back, msg);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn channel_handshake_times_out() {
        let (link, closed) = pipe(false, None);
        let err = BtpChannel::open(link, Some(247), None).await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(closed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn channel_reports_a_lost_link() {
        let (to_device, mut device_rx) = mpsc::channel(8);
        let (device_tx, from_device) = mpsc::channel(8);
        let closed = Arc::new(AtomicBool::new(false));
        let link = PipeLink {
            to_device,
            from_device,
            subscribed: None,
            closed: closed.clone(),
        };
        let device = tokio::spawn(async move {
            let request = device_rx.recv().await.unwrap();
            // The request carries the central's ATT_MTU, as peripherals expect.
            let decoded = HandshakeRequest::decode(&request).unwrap();
            assert_eq!(
                decoded,
                HandshakeRequest {
                    versions: vec![BTP_VERSION],
                    mtu: 247,
                    window: WINDOW_SIZE
                }
            );
            let (_, response) = Session::peripheral(&request, Some(244), Instant::now()).unwrap();
            device_tx.send(vec![0x01, 0x02]).await.unwrap(); // stray data before the response
            device_tx.send(response.to_vec()).await.unwrap();
            // Then the device goes away.
            drop(device_tx);
            device_rx
        });
        let ch = BtpChannel::open(link, Some(247), None).await.unwrap();
        let _rx = device.await.unwrap();
        let err = ch.recv().await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert!(closed.load(Ordering::SeqCst));
        drop(ch);
    }
}
