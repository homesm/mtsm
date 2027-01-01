//! The message layer at work: one UDP socket for every peer (plus in-order links for Bluetooth),
//! the session tables, encryption, duplicate detection, the message reliability protocol (MRP,
//! spec 4.12) and exchanges (spec 4.10).
//!
//! Nothing here polls. Every reliable message gets a task that sleeps until its next
//! retransmission and ends when the acknowledgement arrives; an acknowledgement owed to the peer
//! rides on the next message of its exchange or goes out alone after 200 ms.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use mtsm_proto::message::{Destination, MAX_UDP_MESSAGE, MIC_LEN, MessageHeader, ProtocolHeader};
use mtsm_proto::sc::{self, SessionParams, StatusReport};
use tokio::net::UdpSocket;
use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::{debug, trace, warn};

use crate::cr;
use crate::error::{Error, Result};
use crate::session::{Channel, ReceptionState, SecureSession, SessionKey, SessionKind, UnsecuredSession};

/// Secure sessions held at once (one per device, plus commissioning).
pub const MAX_SECURE_SESSIONS: usize = 256;
/// Handshakes (unsecured sessions) running at once.
pub const MAX_UNSECURED_SESSIONS: usize = 16;
/// Exchanges open at once.
pub const MAX_EXCHANGES: usize = 512;
/// Messages queued on one exchange before more are dropped.
pub const EXCHANGE_QUEUE: usize = 8;
/// Exchanges the peers opened, waiting for the controller to take them.
pub const INCOMING_QUEUE: usize = 64;
/// Session-closed notifications buffered for slow listeners.
pub const EVENTS_QUEUE: usize = 64;

/// MRP constants (spec 4.12.8).
pub mod mrp {
    pub const MAX_TRANSMISSIONS: u32 = 5;
    pub const BACKOFF_BASE: f64 = 1.6;
    pub const BACKOFF_JITTER: f64 = 0.25;
    pub const BACKOFF_MARGIN: f64 = 1.1;
    pub const BACKOFF_THRESHOLD: u32 = 1;
    pub const STANDALONE_ACK_MS: u64 = 200;
    /// Time a peer may take to answer once it has the request (spec: expected processing time).
    pub const PROCESSING_MS: u64 = 2000;
    /// Margin added to every computed response time.
    pub const RESPONSE_BUFFER_MS: u64 = 5000;
    /// Response time on a link without MRP (Bluetooth).
    pub const LINK_RESPONSE_MS: u64 = 30_000;
}

/// One retransmission interval (spec 4.12.2.1), in milliseconds.
pub fn retransmission_ms(base_ms: u32, transmission: u32, jitter: f64) -> u64 {
    let exp = transmission.saturating_sub(mrp::BACKOFF_THRESHOLD);
    let v = f64::from(base_ms)
        * mrp::BACKOFF_MARGIN
        * mrp::BACKOFF_BASE.powi(exp as i32)
        * (1.0 + jitter.clamp(0.0, 1.0) * mrp::BACKOFF_JITTER);
    v as u64
}

/// The longest time all transmissions of one message take to reach a peer with `params`.
pub fn max_delivery_ms(params: &SessionParams, mut active: bool) -> u64 {
    let mut total = 0u64;
    for n in 0..mrp::MAX_TRANSMISSIONS {
        if active && total > u64::from(params.threshold()) {
            active = false;
        }
        let base = if active { params.active() } else { params.idle() };
        total += retransmission_ms(base, n, 1.0);
    }
    total
}

/// An encoded message, where it goes, and for a reliable one its counter, the signal that stops
/// its retransmissions and its base retransmission interval.
type Encoded = (Vec<u8>, Channel, Option<(u32, oneshot::Receiver<()>, u32)>);

/// A message as an exchange receives it.
#[derive(Clone, Debug)]
pub struct Message {
    pub protocol_id: u16,
    pub opcode: u8,
    pub payload: Vec<u8>,
    pub counter: u32,
}

impl Message {
    pub fn is(&self, protocol_id: u16, opcode: u8) -> bool {
        self.protocol_id == protocol_id && self.opcode == opcode
    }

    /// The status report this message carries, when it is one.
    pub fn status_report(&self) -> Option<StatusReport> {
        if self.is(sc::PROTOCOL_ID, sc::opcode::STATUS_REPORT) {
            StatusReport::decode(&self.payload).ok()
        } else {
            None
        }
    }
}

enum ExchangeEvent {
    Message(Message),
    Failed(Error),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ExchangeKey {
    session: SessionKey,
    id: u16,
    /// mtsm opened the exchange.
    initiator: bool,
}

struct ExchangeSlot {
    tx: mpsc::Sender<ExchangeEvent>,
    /// A peer message on this exchange not yet acknowledged.
    pending_ack: Option<u32>,
    ack_timer: bool,
}

/// What the stack reports about sessions.
#[derive(Clone, Debug)]
pub enum SessionEvent {
    /// The session is gone: the peer closed it, it was evicted, or mtsm closed it.
    Closed { key: SessionKey, peer_node_id: u64 },
}

/// A summary of a secure session for the layers above.
#[derive(Clone, Debug)]
pub struct SessionInfo {
    pub kind: SessionKind,
    pub local_node_id: u64,
    pub peer_node_id: u64,
    pub fabric_index: Option<u8>,
    pub channel: Channel,
    pub peer_params: SessionParams,
    pub attestation_challenge: [u8; 16],
    pub resumption: Option<([u8; 16], [u8; 32])>,
    pub created: Instant,
    pub last_heard: Option<Instant>,
}

/// What a new secure session is made of.
pub struct NewSecureSession {
    pub kind: SessionKind,
    pub local_session_id: u16,
    pub peer_session_id: u16,
    pub i2r: [u8; 16],
    pub r2i: [u8; 16],
    pub attestation_challenge: [u8; 16],
    pub local_node_id: u64,
    pub peer_node_id: u64,
    pub fabric_index: Option<u8>,
    pub channel: Channel,
    pub peer_params: SessionParams,
    /// mtsm initiated the handshake (it always does): it encrypts with I2R.
    pub initiator: bool,
    pub resumption: Option<([u8; 16], [u8; 32])>,
}

struct State {
    secure: HashMap<u16, SecureSession>,
    unsecured: HashMap<u64, UnsecuredSession>,
    exchanges: HashMap<ExchangeKey, ExchangeSlot>,
    /// Reliable messages awaiting their acknowledgement: (session, counter) → stop signal.
    retransmits: HashMap<(SessionKey, u32), oneshot::Sender<()>>,
    unsecured_counter: u32,
    next_exchange_id: u16,
    links: HashMap<u32, mpsc::Sender<Vec<u8>>>,
    next_link_id: u32,
}

struct Inner {
    udp: Option<Arc<UdpSocket>>,
    state: Mutex<State>,
    incoming: mpsc::Sender<Exchange>,
    events: broadcast::Sender<SessionEvent>,
    local_params: SessionParams,
}

/// The message layer. Cheap to clone.
#[derive(Clone)]
pub struct Stack {
    inner: Arc<Inner>,
}

/// What the stack hands the controller when it starts.
pub struct StackParts {
    pub stack: Stack,
    /// Exchanges peers opened (subscription reports, events).
    pub incoming: mpsc::Receiver<Exchange>,
}

fn v6_mapped(a: SocketAddr) -> SocketAddr {
    match a {
        SocketAddr::V4(v4) => SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0)),
        v6 => v6,
    }
}

fn unmapped(a: SocketAddr) -> SocketAddr {
    match a {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn bind_udp(port: u16) -> std::io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_only_v6(false)?;
    s.set_nonblocking(true)?;
    s.bind(&SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port).into())?;
    UdpSocket::from_std(s.into())
}

impl Stack {
    /// Binds the UDP socket (`port` 0 for any) and starts receiving.
    pub async fn start(port: u16) -> Result<StackParts> {
        let sock = match bind_udp(port) {
            Ok(s) => s,
            // A controller needs no fixed port (devices answer where it sends from): when the
            // port is taken, another one serves as well.
            Err(e) if port != 0 => {
                warn!("UDP port {port} is not free ({e}); using another port");
                bind_udp(0).map_err(|e| Error::Io(format!("cannot bind a UDP port: {e}")))?
            }
            Err(e) => return Err(Error::Io(format!("cannot bind a UDP port: {e}"))),
        };
        Ok(Stack::with_socket(Some(Arc::new(sock))))
    }

    /// A stack without UDP, for links only (tests).
    pub fn links_only() -> StackParts {
        Stack::with_socket(None)
    }

    fn with_socket(udp: Option<Arc<UdpSocket>>) -> StackParts {
        let (incoming, incoming_rx) = mpsc::channel(INCOMING_QUEUE);
        let (events, _) = broadcast::channel(EVENTS_QUEUE);
        let state = State {
            secure: HashMap::new(),
            unsecured: HashMap::new(),
            exchanges: HashMap::new(),
            retransmits: HashMap::new(),
            unsecured_counter: cr::random_u32() & 0x0fff_ffff,
            next_exchange_id: cr::random_u16(),
            links: HashMap::new(),
            next_link_id: 1,
        };
        let stack = Stack {
            inner: Arc::new(Inner {
                udp: udp.clone(),
                state: Mutex::new(state),
                incoming,
                events,
                local_params: SessionParams::ours(),
            }),
        };
        if let Some(sock) = udp {
            let weak = Arc::downgrade(&stack.inner);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 1600];
                loop {
                    let r = sock.recv_from(&mut buf).await;
                    let Some(inner) = weak.upgrade() else { break };
                    match r {
                        Ok((n, from)) => {
                            let stack = Stack { inner };
                            stack.on_datagram(&buf[..n], Channel::Udp(unmapped(from)));
                        }
                        Err(e) => {
                            // ICMP errors surface here on some systems; they do not stop the socket.
                            trace!("udp receive: {e}");
                        }
                    }
                }
            });
        }
        StackParts {
            stack,
            incoming: incoming_rx,
        }
    }

    /// The UDP port the stack listens on.
    pub fn local_port(&self) -> Option<u16> {
        self.inner
            .udp
            .as_ref()
            .and_then(|s| s.local_addr().ok())
            .map(|a| a.port())
    }

    pub fn local_params(&self) -> SessionParams {
        self.inner.local_params
    }

    pub fn session_events(&self) -> broadcast::Receiver<SessionEvent> {
        self.inner.events.subscribe()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.inner.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    // -----------------------------------------------------------------------------------------
    // Links (Bluetooth, tests)

    /// Registers an in-order link; what arrives on it is passed to [`Stack::on_link_message`].
    pub fn add_link(&self, tx: mpsc::Sender<Vec<u8>>) -> u32 {
        let mut st = self.lock();
        let id = st.next_link_id;
        st.next_link_id = st.next_link_id.wrapping_add(1).max(1);
        st.links.insert(id, tx);
        id
    }

    pub fn remove_link(&self, id: u32) {
        self.lock().links.remove(&id);
    }

    pub fn on_link_message(&self, id: u32, data: &[u8]) {
        self.on_datagram(data, Channel::Link(id));
    }

    fn transmit(&self, channel: &Channel, bytes: Vec<u8>) {
        match channel {
            Channel::Udp(addr) => {
                if let Some(sock) = &self.inner.udp {
                    if bytes.len() > MAX_UDP_MESSAGE {
                        warn!("message of {} bytes to {addr} exceeds the UDP limit", bytes.len());
                    }
                    if let Err(e) = sock.try_send_to(&bytes, v6_mapped(*addr)) {
                        debug!("udp send to {addr}: {e}");
                    }
                }
            }
            Channel::Link(id) => {
                let tx = self.lock().links.get(id).cloned();
                if let Some(tx) = tx
                    && tx.try_send(bytes).is_err()
                {
                    debug!("link {id} is full or closed");
                }
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Sessions

    /// Starts the unsecured session of a handshake with the peer on `channel`.
    pub fn new_unsecured(&self, channel: Channel, peer_params: SessionParams) -> Result<SessionKey> {
        let mut st = self.lock();
        if st.unsecured.len() >= MAX_UNSECURED_SESSIONS {
            return Err(Error::Busy("handshakes"));
        }
        let mut id = cr::random_u64();
        while id == 0 || st.unsecured.contains_key(&id) {
            id = cr::random_u64();
        }
        st.unsecured.insert(
            id,
            UnsecuredSession {
                local_node_id: id,
                peer_node_id: None,
                channel,
                reception: ReceptionState::default(),
                peer_params,
                last_heard: None,
                created: Instant::now(),
            },
        );
        Ok(SessionKey::Unsecured(id))
    }

    /// A free local session id for a handshake to offer.
    pub fn allocate_session_id(&self) -> u16 {
        let st = self.lock();
        loop {
            let id = cr::random_u16();
            if id != 0 && !st.secure.contains_key(&id) {
                return id;
            }
        }
    }

    pub fn set_unsecured_peer_params(&self, key: SessionKey, params: SessionParams) {
        if let SessionKey::Unsecured(id) = key
            && let Some(s) = self.lock().unsecured.get_mut(&id)
        {
            s.peer_params = params;
        }
    }

    /// Adds a secure session established by PASE or CASE.
    pub fn add_secure(&self, n: NewSecureSession) -> Result<SessionKey> {
        let mut st = self.lock();
        if st.secure.len() >= MAX_SECURE_SESSIONS {
            return Err(Error::Busy("secure sessions"));
        }
        if st.secure.contains_key(&n.local_session_id) {
            return Err(Error::Invalid("session id in use".into()));
        }
        let (encrypt_key, decrypt_key) = if n.initiator {
            (n.i2r, n.r2i)
        } else {
            (n.r2i, n.i2r)
        };
        st.secure.insert(
            n.local_session_id,
            SecureSession {
                kind: n.kind,
                local_session_id: n.local_session_id,
                peer_session_id: n.peer_session_id,
                encrypt_key,
                decrypt_key,
                attestation_challenge: n.attestation_challenge,
                local_node_id: n.local_node_id,
                peer_node_id: n.peer_node_id,
                fabric_index: n.fabric_index,
                channel: n.channel,
                offered: None,
                peer_params: n.peer_params,
                counter: cr::random_u32() & 0x0fff_ffff,
                reception: ReceptionState::default(),
                last_heard: Some(Instant::now()),
                created: Instant::now(),
                resumption: n.resumption,
            },
        );
        Ok(SessionKey::Secure(n.local_session_id))
    }

    pub fn session_info(&self, key: SessionKey) -> Option<SessionInfo> {
        let st = self.lock();
        match key {
            SessionKey::Secure(id) => st.secure.get(&id).map(|s| SessionInfo {
                kind: s.kind,
                local_node_id: s.local_node_id,
                peer_node_id: s.peer_node_id,
                fabric_index: s.fabric_index,
                channel: s.channel.clone(),
                peer_params: s.peer_params,
                attestation_challenge: s.attestation_challenge,
                resumption: s.resumption,
                created: s.created,
                last_heard: s.last_heard,
            }),
            SessionKey::Unsecured(_) => None,
        }
    }

    pub fn is_open(&self, key: SessionKey) -> bool {
        let st = self.lock();
        match key {
            SessionKey::Secure(id) => st.secure.contains_key(&id),
            SessionKey::Unsecured(id) => st.unsecured.contains_key(&id),
        }
    }

    /// Names an address where a session's peer may be now (mDNS said so, without proof). The
    /// session moves there once the peer answers from it.
    pub fn offer_channel(&self, key: SessionKey, channel: Channel) {
        if let SessionKey::Secure(id) = key
            && let Some(s) = self.lock().secure.get_mut(&id)
            && s.channel != channel
        {
            s.offered = Some(channel);
        }
    }

    pub fn set_peer_params(&self, key: SessionKey, params: SessionParams) {
        if let SessionKey::Secure(id) = key
            && let Some(s) = self.lock().secure.get_mut(&id)
        {
            s.peer_params = params;
        }
    }

    /// Closes a session: its exchanges fail with `SessionClosed`. With `tell_peer`, a
    /// CloseSession status report goes out first (best effort).
    pub fn close(&self, key: SessionKey, tell_peer: bool) {
        if tell_peer
            && matches!(key, SessionKey::Secure(_))
            && let Ok(ex) = self.exchange(key)
        {
            let _ = ex.send_unreliable(
                sc::PROTOCOL_ID,
                sc::opcode::STATUS_REPORT,
                &StatusReport::close_session().encode(),
            );
        }
        self.drop_session(key);
    }

    fn drop_session(&self, key: SessionKey) {
        let mut failed = Vec::new();
        let peer = {
            let mut st = self.lock();
            let peer = match key {
                SessionKey::Secure(id) => st.secure.remove(&id).map(|s| s.peer_node_id),
                SessionKey::Unsecured(id) => st.unsecured.remove(&id).map(|s| s.peer_node_id.unwrap_or(0)),
            };
            let keys: Vec<ExchangeKey> = st
                .exchanges
                .keys()
                .filter(|k| k.session == key)
                .copied()
                .collect();
            for k in keys {
                if let Some(slot) = st.exchanges.remove(&k) {
                    failed.push(slot.tx);
                }
            }
            st.retransmits.retain(|(s, _), _| *s != key);
            peer
        };
        for tx in failed {
            let _ = tx.try_send(ExchangeEvent::Failed(Error::SessionClosed));
        }
        if let (Some(peer_node_id), SessionKey::Secure(_)) = (peer, key) {
            let _ = self.inner.events.send(SessionEvent::Closed { key, peer_node_id });
        }
    }

    /// Every secure session with this peer node id.
    pub fn sessions_of(&self, peer_node_id: u64) -> Vec<SessionKey> {
        self.lock()
            .secure
            .values()
            .filter(|s| s.kind == SessionKind::Case && s.peer_node_id == peer_node_id)
            .map(|s| SessionKey::Secure(s.local_session_id))
            .collect()
    }

    /// Closes `key` when the guard goes; with `tell_peer` the device is told.
    pub fn guard(&self, key: SessionKey, tell_peer: bool) -> SessionGuard {
        SessionGuard {
            stack: self.clone(),
            key: Some(key),
            tell_peer,
        }
    }

    /// How long to wait for an answer on `key` after a request went out.
    pub fn response_timeout(&self, key: SessionKey, processing_ms: u64) -> Duration {
        let st = self.lock();
        let (channel, params, active) = match key {
            SessionKey::Secure(id) => match st.secure.get(&id) {
                Some(s) => (s.channel.clone(), s.peer_params, s.peer_active()),
                None => return Duration::from_secs(1),
            },
            SessionKey::Unsecured(id) => match st.unsecured.get(&id) {
                Some(s) => (s.channel.clone(), s.peer_params, s.peer_active()),
                None => return Duration::from_secs(1),
            },
        };
        let ms = if channel.uses_mrp() {
            max_delivery_ms(&params, active)
                + max_delivery_ms(&self.inner.local_params, true)
                + processing_ms
                + mrp::RESPONSE_BUFFER_MS
        } else {
            mrp::LINK_RESPONSE_MS.max(processing_ms) + mrp::RESPONSE_BUFFER_MS
        };
        Duration::from_millis(ms)
    }

    // -----------------------------------------------------------------------------------------
    // Exchanges

    /// Opens an exchange on a session.
    pub fn exchange(&self, session: SessionKey) -> Result<Exchange> {
        let (tx, rx) = mpsc::channel(EXCHANGE_QUEUE);
        let key = {
            let mut st = self.lock();
            let open = match session {
                SessionKey::Secure(id) => st.secure.contains_key(&id),
                SessionKey::Unsecured(id) => st.unsecured.contains_key(&id),
            };
            if !open {
                return Err(Error::SessionClosed);
            }
            if st.exchanges.len() >= MAX_EXCHANGES {
                return Err(Error::Busy("exchanges"));
            }
            let mut id = st.next_exchange_id;
            loop {
                id = id.wrapping_add(1);
                if !st.exchanges.contains_key(&ExchangeKey {
                    session,
                    id,
                    initiator: true,
                }) {
                    break;
                }
            }
            st.next_exchange_id = id;
            let key = ExchangeKey {
                session,
                id,
                initiator: true,
            };
            st.exchanges.insert(
                key,
                ExchangeSlot {
                    tx,
                    pending_ack: None,
                    ack_timer: false,
                },
            );
            key
        };
        Ok(Exchange {
            stack: self.clone(),
            key,
            rx,
            first: None,
        })
    }

    /// Encodes a message for an exchange; registers its retransmission when it needs an ack.
    fn encode(
        &self,
        key: ExchangeKey,
        protocol_id: u16,
        opcode: u8,
        payload: &[u8],
        reliable: bool,
        ack_only: Option<u32>,
    ) -> Result<Encoded> {
        let mut st = self.lock();
        let ack = match ack_only {
            Some(c) => Some(c),
            None => st.exchanges.get_mut(&key).and_then(|s| s.pending_ack.take()),
        };
        let mut ph = ProtocolHeader::new(protocol_id, opcode, key.id, key.initiator);
        ph.ack = ack;
        let mut out = Vec::with_capacity(payload.len() + 64);
        let (channel, counter, base_interval) = match key.session {
            SessionKey::Secure(id) => {
                let s = st.secure.get_mut(&id).ok_or(Error::SessionClosed)?;
                ph.needs_ack = reliable && s.channel.uses_mrp();
                let counter = s.next_counter();
                let header = MessageHeader::unicast(s.peer_session_id, counter);
                header.encode_into(&mut out);
                let mut plain = Vec::with_capacity(payload.len() + 16);
                ph.encode_into(&mut plain);
                plain.extend_from_slice(payload);
                let nonce = header.nonce(s.local_node_id);
                let sealed = cr::encrypt(&s.encrypt_key, &nonce, &out, &plain)?;
                out.extend_from_slice(&sealed);
                let base = if s.peer_active() {
                    s.peer_params.active()
                } else {
                    s.peer_params.idle()
                };
                (s.channel.clone(), counter, base)
            }
            SessionKey::Unsecured(id) => {
                st.unsecured_counter = st.unsecured_counter.wrapping_add(1);
                let counter = st.unsecured_counter;
                let s = st.unsecured.get(&id).ok_or(Error::SessionClosed)?;
                ph.needs_ack = reliable && s.channel.uses_mrp();
                let mut header = MessageHeader::unicast(0, counter);
                header.source = Some(s.local_node_id);
                header.destination = Destination::None;
                header.encode_into(&mut out);
                ph.encode_into(&mut out);
                out.extend_from_slice(payload);
                let base = if s.peer_active() {
                    s.peer_params.active()
                } else {
                    s.peer_params.idle()
                };
                (s.channel.clone(), counter, base)
            }
        };
        let retx = if ph.needs_ack {
            let (stop_tx, stop_rx) = oneshot::channel();
            st.retransmits.insert((key.session, counter), stop_tx);
            Some((counter, stop_rx, base_interval))
        } else {
            None
        };
        Ok((out, channel, retx))
    }

    fn send_on(
        &self,
        key: ExchangeKey,
        protocol_id: u16,
        opcode: u8,
        payload: &[u8],
        reliable: bool,
    ) -> Result<()> {
        let (bytes, channel, retx) = self.encode(key, protocol_id, opcode, payload, reliable, None)?;
        if let Some((counter, stop, base)) = retx {
            self.spawn_retransmit(key, counter, bytes.clone(), channel.clone(), stop, base);
        }
        self.transmit(&channel, bytes);
        Ok(())
    }

    fn spawn_retransmit(
        &self,
        key: ExchangeKey,
        counter: u32,
        bytes: Vec<u8>,
        channel: Channel,
        mut stop: oneshot::Receiver<()>,
        base_ms: u32,
    ) {
        let weak = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            for n in 0..mrp::MAX_TRANSMISSIONS {
                let wait = retransmission_ms(base_ms, n, f64::from(cr::random_u16()) / 65535.0);
                tokio::select! {
                    _ = &mut stop => return,
                    _ = tokio::time::sleep(Duration::from_millis(wait)) => {}
                }
                let Some(inner) = weak.upgrade() else { return };
                let stack = Stack { inner };
                if n + 1 < mrp::MAX_TRANSMISSIONS {
                    let ch = stack
                        .retransmission_channel(key.session, n)
                        .unwrap_or_else(|| channel.clone());
                    trace!("retransmitting counter {counter} ({})", n + 1);
                    stack.transmit(&ch, bytes.clone());
                } else {
                    let tx = {
                        let mut st = stack.lock();
                        st.retransmits.remove(&(key.session, counter));
                        st.exchanges.get(&key).map(|s| s.tx.clone())
                    };
                    debug!("counter {counter} was never acknowledged");
                    if let Some(tx) = tx {
                        let _ = tx.try_send(ExchangeEvent::Failed(Error::NoAck));
                    }
                }
            }
        });
    }

    /// Where retransmission `n` (from 0) goes: the session may have moved meanwhile, and an
    /// address offered to it gets every other one.
    fn retransmission_channel(&self, session: SessionKey, n: u32) -> Option<Channel> {
        let st = self.lock();
        match session {
            SessionKey::Secure(id) => st.secure.get(&id).map(|s| match &s.offered {
                Some(offered) if n.is_multiple_of(2) => offered.clone(),
                _ => s.channel.clone(),
            }),
            SessionKey::Unsecured(id) => st.unsecured.get(&id).map(|s| s.channel.clone()),
        }
    }

    fn send_standalone_ack(&self, key: ExchangeKey, counter: u32) {
        match self.encode(
            key,
            sc::PROTOCOL_ID,
            sc::opcode::STANDALONE_ACK,
            &[],
            false,
            Some(counter),
        ) {
            Ok((bytes, channel, _)) => self.transmit(&channel, bytes),
            Err(e) => trace!("standalone ack: {e}"),
        }
    }

    fn arm_ack_timer(&self, key: ExchangeKey) {
        let weak = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(mrp::STANDALONE_ACK_MS)).await;
            let Some(inner) = weak.upgrade() else { return };
            let stack = Stack { inner };
            let owed = {
                let mut st = stack.lock();
                match st.exchanges.get_mut(&key) {
                    Some(slot) => {
                        slot.ack_timer = false;
                        slot.pending_ack.take()
                    }
                    None => None,
                }
            };
            if let Some(c) = owed {
                stack.send_standalone_ack(key, c);
            }
        });
    }

    // -----------------------------------------------------------------------------------------
    // Receiving

    fn on_datagram(&self, data: &[u8], from: Channel) {
        let Ok((header, hlen)) = MessageHeader::decode(data) else {
            trace!("dropping a datagram without a valid header");
            return;
        };
        if header.group || header.control {
            return;
        }
        let (session, plain) = if header.session_id == 0 {
            // An unsecured message to one of mtsm's handshakes.
            let Destination::Node(dest) = header.destination else {
                return;
            };
            let mut st = self.lock();
            let Some(s) = st.unsecured.get_mut(&dest) else {
                return;
            };
            if s.channel != from {
                if let (Channel::Udp(_), Channel::Udp(_)) = (&s.channel, &from) {
                    // Answers may come from another address of the same device.
                    s.channel = from.clone();
                } else {
                    return;
                }
            }
            if header.source.is_some() {
                s.peer_node_id = header.source;
            }
            let fresh = s.reception.accept(header.counter, true);
            s.last_heard = Some(Instant::now());
            let session = SessionKey::Unsecured(dest);
            if !fresh {
                drop(st);
                self.ack_duplicate(session, header.counter, &data[hlen..]);
                return;
            }
            (session, data[hlen..].to_vec())
        } else {
            let mut st = self.lock();
            let Some(s) = st.secure.get_mut(&header.session_id) else {
                trace!("message for unknown session {}", header.session_id);
                return;
            };
            if data.len() < hlen + MIC_LEN {
                return;
            }
            let nonce = header.nonce(s.peer_node_id);
            let plain = match cr::decrypt(&s.decrypt_key, &nonce, &data[..hlen], &data[hlen..]) {
                Ok(p) => p,
                Err(_) => {
                    trace!("message on session {} failed authentication", header.session_id);
                    return;
                }
            };
            let fresh = s.reception.accept(header.counter, false);
            s.last_heard = Some(Instant::now());
            // An authenticated message tells where the peer is now, but only the newest one: an
            // old one can come from anybody who recorded it.
            if fresh && s.reception.is_newest(header.counter) {
                s.offered = None;
                if let (Channel::Udp(_), Channel::Udp(_)) = (&s.channel, &from)
                    && s.channel != from
                {
                    debug!("session {} peer moved to {:?}", header.session_id, from);
                    s.channel = from.clone();
                }
            }
            let session = SessionKey::Secure(header.session_id);
            if !fresh {
                drop(st);
                self.ack_duplicate(session, header.counter, &plain);
                return;
            }
            (session, plain)
        };
        let Ok((ph, at)) = ProtocolHeader::decode(&plain) else {
            return;
        };
        if ph.vendor_id != 0 {
            return;
        }
        let payload = plain[at..].to_vec();
        self.on_message(session, header.counter, ph, payload);
    }

    /// A duplicate that asks for an acknowledgement is acknowledged again (spec 4.12.5.2.2):
    /// the first acknowledgement was lost.
    fn ack_duplicate(&self, session: SessionKey, counter: u32, plain: &[u8]) {
        if let Ok((ph, _)) = ProtocolHeader::decode(plain)
            && ph.needs_ack
            && !(ph.protocol_id == sc::PROTOCOL_ID && ph.opcode == sc::opcode::STANDALONE_ACK)
        {
            let key = ExchangeKey {
                session,
                id: ph.exchange_id,
                initiator: !ph.initiator,
            };
            self.send_standalone_ack(key, counter);
        }
    }

    fn on_message(&self, session: SessionKey, counter: u32, ph: ProtocolHeader, payload: Vec<u8>) {
        let key = ExchangeKey {
            session,
            id: ph.exchange_id,
            initiator: !ph.initiator,
        };
        let mut closed = false;
        let mut deliver_new = None;
        let mut arm = false;
        {
            let mut st = self.lock();
            if let Some(acked) = ph.ack
                && let Some(stop) = st.retransmits.remove(&(session, acked))
            {
                let _ = stop.send(());
            }
            if ph.protocol_id == sc::PROTOCOL_ID && ph.opcode == sc::opcode::STANDALONE_ACK {
                return;
            }
            if ph.protocol_id == sc::PROTOCOL_ID
                && ph.opcode == sc::opcode::STATUS_REPORT
                && matches!(session, SessionKey::Secure(_))
                && let Ok(r) = StatusReport::decode(&payload)
                && r.protocol_id == u32::from(sc::PROTOCOL_ID)
                && r.protocol_code == sc::code::CLOSE_SESSION
            {
                closed = true;
            }
            let msg = Message {
                protocol_id: ph.protocol_id,
                opcode: ph.opcode,
                payload,
                counter,
            };
            match st.exchanges.get_mut(&key) {
                Some(slot) => {
                    if ph.needs_ack {
                        slot.pending_ack = Some(counter);
                        if !slot.ack_timer {
                            slot.ack_timer = true;
                            arm = true;
                        }
                    }
                    if slot.tx.try_send(ExchangeEvent::Message(msg)).is_err() {
                        debug!("exchange {} is full; message dropped", key.id);
                    }
                }
                None if ph.initiator && !closed => {
                    if st.exchanges.len() >= MAX_EXCHANGES {
                        return;
                    }
                    let (tx, rx) = mpsc::channel(EXCHANGE_QUEUE);
                    let pending_ack = if ph.needs_ack { Some(counter) } else { None };
                    st.exchanges.insert(
                        key,
                        ExchangeSlot {
                            tx,
                            pending_ack,
                            ack_timer: pending_ack.is_some(),
                        },
                    );
                    arm = pending_ack.is_some();
                    deliver_new = Some(Exchange {
                        stack: self.clone(),
                        key,
                        rx,
                        first: Some(msg),
                    });
                }
                None => {
                    // A late message on an exchange that is over: acknowledge it, drop it.
                    if ph.needs_ack {
                        drop(st);
                        self.send_standalone_ack(key, counter);
                    }
                }
            }
        }
        if arm {
            self.arm_ack_timer(key);
        }
        if let Some(ex) = deliver_new
            && let Err(e) = self.inner.incoming.try_send(ex)
        {
            // Dropping the exchange acknowledges the message; the peer's report is lost and the
            // subscription logic recovers from the data version.
            debug!("incoming exchange queue: {e}");
        }
        if closed {
            debug!("peer closed session {session:?}");
            self.drop_session(session);
        }
    }
}

/// A session of a piece of work that can fail or be dropped at any point (a person stops it, a
/// time limit passes): its place in the tables is free again however the work ends.
pub struct SessionGuard {
    stack: Stack,
    key: Option<SessionKey>,
    tell_peer: bool,
}

impl SessionGuard {
    /// The work is done and the session stays open.
    pub fn keep(mut self) {
        self.key = None;
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            self.stack.close(key, self.tell_peer);
        }
    }
}

/// One exchange: a request and its answers, or a report the peer sent.
pub struct Exchange {
    stack: Stack,
    key: ExchangeKey,
    rx: mpsc::Receiver<ExchangeEvent>,
    /// For an exchange the peer opened: the message that opened it.
    first: Option<Message>,
}

impl Exchange {
    pub fn session(&self) -> SessionKey {
        self.key.session
    }

    pub fn id(&self) -> u16 {
        self.key.id
    }

    pub fn stack(&self) -> &Stack {
        &self.stack
    }

    /// The message that opened an exchange the peer started.
    pub fn take_first(&mut self) -> Option<Message> {
        self.first.take()
    }

    /// Sends a message reliably (MRP on UDP).
    pub fn send(&self, protocol_id: u16, opcode: u8, payload: &[u8]) -> Result<()> {
        self.stack.send_on(self.key, protocol_id, opcode, payload, true)
    }

    /// Sends a message that asks for no acknowledgement.
    pub fn send_unreliable(&self, protocol_id: u16, opcode: u8, payload: &[u8]) -> Result<()> {
        self.stack.send_on(self.key, protocol_id, opcode, payload, false)
    }

    /// The next message on the exchange.
    pub async fn recv(&mut self, timeout: Duration) -> Result<Message> {
        if let Some(m) = self.first.take() {
            return Ok(m);
        }
        match tokio::time::timeout(timeout, self.rx.recv()).await {
            Err(_) => Err(Error::Timeout("response")),
            Ok(None) => Err(Error::SessionClosed),
            Ok(Some(ExchangeEvent::Message(m))) => Ok(m),
            Ok(Some(ExchangeEvent::Failed(e))) => Err(e),
        }
    }

    /// Sends a request and waits for the answer, for the time the session's peer needs.
    pub async fn request(&mut self, protocol_id: u16, opcode: u8, payload: &[u8]) -> Result<Message> {
        self.request_with(protocol_id, opcode, payload, mrp::PROCESSING_MS)
            .await
    }

    pub async fn request_with(
        &mut self,
        protocol_id: u16,
        opcode: u8,
        payload: &[u8],
        processing_ms: u64,
    ) -> Result<Message> {
        self.send(protocol_id, opcode, payload)?;
        let timeout = self.stack.response_timeout(self.key.session, processing_ms);
        self.recv(timeout).await
    }

    /// The time an answer may take on this exchange's session.
    pub fn response_timeout(&self, processing_ms: u64) -> Duration {
        self.stack.response_timeout(self.key.session, processing_ms)
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        let owed = {
            let mut st = self.stack.lock();
            st.exchanges.remove(&self.key).and_then(|s| s.pending_ack)
        };
        if let Some(c) = owed {
            self.stack.send_standalone_ack(self.key, c);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retransmission_schedule() {
        // 300 ms active interval: 330, 330, 528, 844.8, 1351.68 ms without jitter.
        assert_eq!(retransmission_ms(300, 0, 0.0), 330);
        assert_eq!(retransmission_ms(300, 1, 0.0), 330);
        assert_eq!(retransmission_ms(300, 2, 0.0), 528);
        assert_eq!(retransmission_ms(300, 3, 0.0), 844);
        assert_eq!(retransmission_ms(300, 2, 1.0), 660);
        let p = SessionParams::default();
        let total = max_delivery_ms(&p, true);
        assert!(total > 4000 && total < 9000, "{total}");
    }

    /// Two stacks on this machine with one session between them: `(ours, peer's)`.
    async fn pair() -> ((Stack, SessionKey), (Stack, SessionKey)) {
        let a = Stack::start(0).await.unwrap().stack;
        let b = Stack::start(0).await.unwrap().stack;
        let at = |s: &Stack| Channel::Udp(SocketAddr::from(([127, 0, 0, 1], s.local_port().unwrap())));
        let end = |ours: bool, channel: Channel| NewSecureSession {
            kind: SessionKind::Case,
            local_session_id: if ours { 1 } else { 2 },
            peer_session_id: if ours { 2 } else { 1 },
            i2r: [1; 16],
            r2i: [2; 16],
            attestation_challenge: [3; 16],
            local_node_id: if ours { 10 } else { 20 },
            peer_node_id: if ours { 20 } else { 10 },
            fabric_index: None,
            channel,
            peer_params: SessionParams::default(),
            initiator: ours,
            resumption: None,
        };
        let ka = a.add_secure(end(true, at(&b))).unwrap();
        let kb = b.add_secure(end(false, at(&a))).unwrap();
        ((a, ka), (b, kb))
    }

    #[tokio::test]
    async fn only_a_new_packet_moves_a_session() {
        let ((a, ka), (b, kb)) = pair().await;
        let ex = b.exchange(kb).unwrap();
        let packet = || b.encode(ex.key, 1, 1, &[], false, None).unwrap().0;
        let from = |port: u16| Channel::Udp(SocketAddr::from(([127, 0, 0, 1], port)));
        let (first, second) = (packet(), packet());
        a.on_datagram(&second, from(1001));
        assert_eq!(a.session_info(ka).unwrap().channel, from(1001));
        // The same packet again, and one from before it, from elsewhere.
        a.on_datagram(&second, from(1002));
        assert_eq!(a.session_info(ka).unwrap().channel, from(1001));
        a.on_datagram(&first, from(1003));
        assert_eq!(a.session_info(ka).unwrap().channel, from(1001));
    }
}
