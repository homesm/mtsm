//! An mDNS querier and cache for Matter's DNS-SD services (Matter Core Specification 4.3):
//! commissionable nodes (`_matterc._udp`) and operational nodes (`_matter._tcp`).
//!
//! [`Mdns::start`] opens the sockets and starts one background task. The task receives every
//! mDNS response, keeps the Matter records of it in a bounded cache, and turns announcements into
//! [`Mdns::operational_events`] and [`Mdns::commissionable_events`], so that a controller learns
//! of new addresses and of devices coming back without asking. Queries ([`Mdns::browse_commissionable`],
//! [`Mdns::resolve_operational`], [`Mdns::browse_operational`]) run in the caller's task: they
//! send questions with exponential retransmission and wake on cache changes.
//!
//! Nothing polls. The background task wakes on a datagram, on the next record expiry, and every
//! [`RESCAN_INTERVAL`] to read the interface list again (the only periodic timer: it notices
//! interfaces that appeared, came back or went away and joins the groups on them). A query also
//! re-reads the list when it is older than [`RESCAN_ON_QUERY`].
//!
//! Responses are always asked for by multicast (the QU bit is never set): another mDNS
//! responder sharing port 5353 could otherwise receive the unicast answer instead of us.

mod cache;
mod net;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{broadcast, watch};
use tokio::time::{Instant, MissedTickBehavior, sleep_until};
use tracing::{debug, warn};

use crate::dns::{
    self, FLAG_RESPONSE, Message, OPCODE_MASK, Question, RData, Record, name_ends_with, name_eq, rtype,
};
use crate::lock;
use cache::{Cache, Entry};
use net::Iface;

/// The mDNS port.
pub const MDNS_PORT: u16 = 5353;
/// The IPv4 mDNS group.
pub const MDNS_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
/// The IPv6 mDNS group.
pub const MDNS_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
/// The service of commissionable nodes.
pub const COMMISSIONABLE_SERVICE: &str = "_matterc._udp.local";
/// The service of operational nodes.
pub const OPERATIONAL_SERVICE: &str = "_matter._tcp.local";

/// Limit: records in the cache (the sender with the most records loses
/// the one closest to expiry).
pub const MAX_CACHE_RECORDS: usize = 512;
/// Limit: the TTL a record is kept for at most, in seconds (75 minutes, the longest DNS-SD
/// uses).
pub const MAX_TTL: u32 = 4500;
/// Limit: events queued per subscriber of [`Mdns::operational_events`] and
/// [`Mdns::commissionable_events`]; a subscriber that falls behind loses the oldest.
pub const EVENT_QUEUE: usize = 64;
/// Limit: events produced by one received datagram.
pub const MAX_EVENTS_PER_PACKET: usize = 16;
/// Limit: the size of a query datagram (fits an IPv6 minimum MTU); longer ones are split.
pub const MAX_QUERY_PACKET: usize = 1232;
/// Limit: questions in one query datagram.
pub const MAX_QUESTIONS_PER_PACKET: usize = 16;
/// Limit: follow-up questions (SRV, TXT, A, AAAA of instances seen) asked per round of a query.
pub const MAX_FOLLOWUPS: usize = 32;
/// Limit: known answers sent with one query.
pub const MAX_KNOWN_ANSWERS: usize = 32;
/// Limit: interfaces mDNS runs on.
pub const MAX_INTERFACES: usize = 16;
/// Limit: addresses reported for one node.
pub const MAX_NODE_ADDRESSES: usize = 16;
/// Limit: nodes one browse returns.
pub const MAX_BROWSE_RESULTS: usize = 64;
/// How often the background task reads the interface list again.
pub const RESCAN_INTERVAL: Duration = Duration::from_secs(60);
/// A query reads the interface list again when it is older than this.
pub const RESCAN_ON_QUERY: Duration = Duration::from_secs(5);
/// The first retransmission of a query; each later one waits twice as long.
pub const FIRST_RETRANSMIT: Duration = Duration::from_secs(1);
/// The longest wait between two transmissions of a query.
pub const MAX_RETRANSMIT: Duration = Duration::from_secs(30);
/// A browse for a specific device returns this long after the first complete fresh match, to
/// pick up the other answers of the same burst.
pub const BROWSE_SETTLE: Duration = Duration::from_millis(300);
/// After a receive error that is not a stray ICMP report, the task waits this long.
const ERROR_BACKOFF: Duration = Duration::from_millis(200);

/// Where and how mDNS runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MdnsConfig {
    /// Interface names; `None` uses every running non-loopback interface (loopback when there
    /// is no other).
    pub interfaces: Option<Vec<String>>,
    pub ipv4: bool,
    pub ipv6: bool,
    /// [`MDNS_PORT`] except in tests.
    pub port: u16,
}

impl Default for MdnsConfig {
    fn default() -> Self {
        MdnsConfig {
            interfaces: None,
            ipv4: true,
            ipv6: true,
            port: MDNS_PORT,
        }
    }
}

/// Which commissionable nodes a browse looks for. Each but [`CommissionableFilter::Any`] also
/// asks for the DNS-SD subtype that selects it (4.3.1.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommissionableFilter {
    Any,
    /// Nodes in commissioning mode (`_CM`).
    CommissioningMode,
    LongDiscriminator(u16),
    ShortDiscriminator(u8),
    Vendor(u16),
    DeviceType(u32),
    /// The instance name (16 hex digits), without the service.
    InstanceName(String),
}

impl CommissionableFilter {
    fn subtype(&self) -> Option<String> {
        let s = match self {
            CommissionableFilter::Any | CommissionableFilter::InstanceName(_) => return None,
            CommissionableFilter::CommissioningMode => "_CM".to_string(),
            CommissionableFilter::LongDiscriminator(d) => format!("_L{d}"),
            CommissionableFilter::ShortDiscriminator(d) => format!("_S{d}"),
            CommissionableFilter::Vendor(v) => format!("_V{v}"),
            CommissionableFilter::DeviceType(t) => format!("_T{t}"),
        };
        Some(format!("{s}._sub.{COMMISSIONABLE_SERVICE}"))
    }

    /// Filters that name one device: the browse returns once it is found.
    fn is_specific(&self) -> bool {
        matches!(
            self,
            CommissionableFilter::LongDiscriminator(_)
                | CommissionableFilter::ShortDiscriminator(_)
                | CommissionableFilter::InstanceName(_)
        )
    }

    pub fn matches(&self, n: &CommissionableNode) -> bool {
        match self {
            CommissionableFilter::Any => true,
            CommissionableFilter::CommissioningMode => n.commissioning_mode != 0,
            CommissionableFilter::LongDiscriminator(d) => n.discriminator == *d,
            CommissionableFilter::ShortDiscriminator(s) => ((n.discriminator >> 8) & 0x0F) as u8 == *s,
            CommissionableFilter::Vendor(v) => n.vendor_id == Some(*v),
            CommissionableFilter::DeviceType(t) => n.device_type == Some(*t),
            CommissionableFilter::InstanceName(i) => n.instance.eq_ignore_ascii_case(i),
        }
    }
}

/// A commissionable node (4.3.1): its SRV, TXT and address records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommissionableNode {
    /// The instance name, without the service.
    pub instance: String,
    /// The SRV target host.
    pub host: String,
    pub port: u16,
    /// Global and ULA IPv6 first, then link-local IPv6 (with the scope of the interface the
    /// record arrived on), then IPv4.
    pub addresses: Vec<SocketAddr>,
    /// `D`: the long discriminator.
    pub discriminator: u16,
    /// `VP`
    pub vendor_id: Option<u16>,
    /// `VP`
    pub product_id: Option<u16>,
    /// `CM`: 0 not in commissioning mode, 1 basic, 2 enhanced.
    pub commissioning_mode: u8,
    /// `DT`
    pub device_type: Option<u32>,
    /// `DN`
    pub device_name: Option<String>,
    /// `RI`
    pub rotating_id: Option<String>,
    /// `PH`
    pub pairing_hint: Option<u32>,
    /// `PI`
    pub pairing_instruction: Option<String>,
    /// `SII`: the idle retransmission interval in milliseconds.
    pub sii: Option<u32>,
    /// `SAI`: the active retransmission interval in milliseconds.
    pub sai: Option<u32>,
    /// `SAT`: the active threshold in milliseconds.
    pub sat: Option<u16>,
    /// `T`: the supported TCP roles bitmap (bit 1 client, bit 2 server); 0 when absent.
    pub tcp: u16,
    /// `ICD`: the node is a long idle time ICD.
    pub icd: bool,
}

/// An operational node (4.3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationalNode {
    pub compressed_fabric_id: u64,
    pub node_id: u64,
    pub host: String,
    pub port: u16,
    /// Ordered as in [`CommissionableNode::addresses`].
    pub addresses: Vec<SocketAddr>,
    pub sii: Option<u32>,
    pub sai: Option<u32>,
    pub sat: Option<u16>,
    pub tcp: u16,
    pub icd: bool,
    /// Seconds the SRV record has left.
    pub ttl: u32,
}

/// The instance name of an operational node: `<CFID>-<NODEID>._matter._tcp.local`, 16 upper-case
/// hex digits each.
pub fn operational_instance(compressed_fabric_id: u64, node_id: u64) -> String {
    format!("{compressed_fabric_id:016X}-{node_id:016X}.{OPERATIONAL_SERVICE}")
}

/// The subtype that lists the operational nodes of one fabric.
pub fn fabric_subtype(compressed_fabric_id: u64) -> String {
    format!("_I{compressed_fabric_id:016X}._sub.{OPERATIONAL_SERVICE}")
}

/// The handle of a running mDNS querier; clones share it. The background task ends when the last
/// clone is dropped.
#[derive(Clone)]
pub struct Mdns {
    inner: Arc<Inner>,
}

struct Inner {
    shared: Arc<Shared>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Shared {
    config: MdnsConfig,
    sockets: net::Sockets,
    state: Mutex<State>,
    changed: watch::Sender<u64>,
    operational: broadcast::Sender<OperationalNode>,
    commissionable: broadcast::Sender<CommissionableNode>,
}

struct State {
    cache: Cache,
    interfaces: Vec<Iface>,
    scanned: Option<Instant>,
}

impl Mdns {
    /// Opens the sockets, joins the groups and starts the background task. Must be called
    /// inside a Tokio runtime. Fails only when neither an IPv4 nor an IPv6 socket can be opened.
    pub fn start(config: MdnsConfig) -> io::Result<Mdns> {
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|_| io::Error::other("mDNS needs a Tokio runtime"))?;
        let _enter = runtime.enter();
        let sockets = net::Sockets::open(&config)?;
        let shared = Arc::new(Shared {
            config,
            sockets,
            state: Mutex::new(State {
                cache: Cache::default(),
                interfaces: Vec::new(),
                scanned: None,
            }),
            changed: watch::Sender::new(0),
            operational: broadcast::Sender::new(EVENT_QUEUE),
            commissionable: broadcast::Sender::new(EVENT_QUEUE),
        });
        shared.rescan();
        let task = runtime.spawn(run(shared.clone()));
        Ok(Mdns {
            inner: Arc::new(Inner { shared, task }),
        })
    }

    fn shared(&self) -> &Shared {
        &self.inner.shared
    }

    /// Every operational announcement or answer heard (for any fabric) that resolves to at least
    /// one address.
    pub fn operational_events(&self) -> broadcast::Receiver<OperationalNode> {
        self.shared().operational.subscribe()
    }

    /// Every commissionable announcement or answer heard that is complete (SRV, TXT with `D` and
    /// `CM`, an address).
    pub fn commissionable_events(&self) -> broadcast::Receiver<CommissionableNode> {
        self.shared().commissionable.subscribe()
    }

    /// Reads the interface list now (for an application that knows the network changed).
    pub fn rescan_interfaces(&self) {
        self.shared().rescan();
    }

    /// The interface names in use.
    pub fn interfaces(&self) -> Vec<String> {
        lock(&self.shared().state)
            .interfaces
            .iter()
            .map(|i| i.name.clone())
            .collect()
    }

    /// Records in the cache.
    pub fn cached_records(&self) -> usize {
        lock(&self.shared().state).cache.len()
    }

    /// An operational node from the cache alone, without asking the network.
    pub fn cached_operational(&self, compressed_fabric_id: u64, node_id: u64) -> Option<OperationalNode> {
        let st = lock(&self.shared().state);
        let instance = operational_instance(compressed_fabric_id, node_id);
        operational_node(&st.cache, &instance, Instant::now()).map(|(n, _)| n)
    }

    /// Looks for commissionable nodes. For [`CommissionableFilter::LongDiscriminator`],
    /// [`CommissionableFilter::ShortDiscriminator`] and [`CommissionableFilter::InstanceName`]
    /// the browse returns [`BROWSE_SETTLE`] after the first match answered during this browse;
    /// otherwise it collects until `timeout`. Matches already in the cache count too.
    pub async fn browse_commissionable(
        &self,
        filter: CommissionableFilter,
        timeout: Duration,
    ) -> Vec<CommissionableNode> {
        let mut primary = vec![(COMMISSIONABLE_SERVICE.to_string(), rtype::PTR)];
        if let Some(sub) = filter.subtype() {
            primary.push((sub, rtype::PTR));
        }
        if let CommissionableFilter::InstanceName(i) = &filter {
            let name = format!("{i}.{COMMISSIONABLE_SERVICE}");
            primary.push((name.clone(), rtype::SRV));
            primary.push((name, rtype::TXT));
        }
        let config = self.shared().config.clone();
        let mut first: Option<Instant> = None;
        // A browse for one device wants a fresh answer, so it sends no known answers.
        let known_answers = !filter.is_specific();
        let found = self
            .query(primary, timeout, known_answers, |st, start, now, last| {
                let nodes = commissionable_nodes(&st.cache, &filter, start, now);
                if filter.is_specific() && nodes.iter().any(|(_, fresh)| *fresh) {
                    let at = *first.get_or_insert(now);
                    if now >= at + BROWSE_SETTLE {
                        return Step::Done(nodes);
                    }
                }
                if last {
                    return Step::Done(nodes);
                }
                let ask = followups(&st.cache, COMMISSIONABLE_SERVICE, |_| true, &config, now);
                Step::Wait {
                    ask,
                    until: first.map(|at| at + BROWSE_SETTLE),
                }
            })
            .await;
        found.unwrap_or_default().into_iter().map(|(n, _)| n).collect()
    }

    /// Resolves an operational node: asks for its SRV and TXT records (and its addresses) and
    /// returns as soon as an answer arrives. If none arrives before `timeout`, the cached node,
    /// if any, is returned.
    pub async fn resolve_operational(
        &self,
        compressed_fabric_id: u64,
        node_id: u64,
        timeout: Duration,
    ) -> Option<OperationalNode> {
        let instance = operational_instance(compressed_fabric_id, node_id);
        let primary = vec![(instance.clone(), rtype::SRV), (instance.clone(), rtype::TXT)];
        let config = self.shared().config.clone();
        self.query(primary, timeout, false, |st, start, now, last| {
            if let Some((node, received)) = operational_node(&st.cache, &instance, now)
                && (received >= start || last)
            {
                return Step::Done(node);
            }
            let ask = followups(
                &st.cache,
                OPERATIONAL_SERVICE,
                |i| name_eq(i, &instance),
                &config,
                now,
            );
            Step::Wait { ask, until: None }
        })
        .await
    }

    /// Every operational node of one fabric that answers before `timeout` (or is cached).
    pub async fn browse_operational(
        &self,
        compressed_fabric_id: u64,
        timeout: Duration,
    ) -> Vec<OperationalNode> {
        let primary = vec![(fabric_subtype(compressed_fabric_id), rtype::PTR)];
        let prefix = format!("{compressed_fabric_id:016X}-");
        let config = self.shared().config.clone();
        let of_fabric = |i: &str| {
            i.get(..prefix.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(&prefix))
        };
        self.query(primary, timeout, true, |st, _start, now, last| {
            if last {
                let mut nodes = Vec::new();
                for instance in instances(&st.cache, OPERATIONAL_SERVICE, now) {
                    if nodes.len() >= MAX_BROWSE_RESULTS {
                        break;
                    }
                    if of_fabric(&instance)
                        && let Some((n, _)) = operational_node(&st.cache, &instance, now)
                    {
                        nodes.push(n);
                    }
                }
                return Step::Done(nodes);
            }
            Step::Wait {
                ask: followups(&st.cache, OPERATIONAL_SERVICE, of_fabric, &config, now),
                until: None,
            }
        })
        .await
        .unwrap_or_default()
    }

    /// The query loop shared by every lookup: sends `primary` at once and again after 1 s, 2 s,
    /// 4 s, … (at most [`MAX_RETRANSMIT`] apart; with the cached PTR records as known answers
    /// when `known_answers`), asks the follow-up questions `step` returns as soon as they come
    /// up, and evaluates `step` after every cache change until it is done or `timeout` passes
    /// (then `step` is called a last time with `last` set).
    async fn query<T>(
        &self,
        primary: Vec<(String, u16)>,
        timeout: Duration,
        known_answers: bool,
        mut step: impl FnMut(&State, Instant, Instant, bool) -> Step<T>,
    ) -> Option<T> {
        let shared = self.shared();
        shared.rescan_if_older(RESCAN_ON_QUERY);
        let start = Instant::now();
        let deadline = start + timeout;
        let mut changed = shared.changed.subscribe();
        let mut next_send = start;
        let mut interval = FIRST_RETRANSMIT;
        let mut asked: Vec<(String, u16)> = Vec::new();
        loop {
            let now = Instant::now();
            let last = now >= deadline;
            let outcome = {
                let st = lock(&shared.state);
                step(&st, start, now, last)
            };
            let (ask, until) = match outcome {
                Step::Done(v) => return Some(v),
                Step::Wait { ask, until } => (ask, until),
            };
            if last {
                return None;
            }
            let mut out: Vec<(String, u16)> = Vec::new();
            let primary_round = now >= next_send;
            if primary_round {
                out.extend(primary.iter().cloned());
                next_send = now + interval;
                interval = (interval * 2).min(MAX_RETRANSMIT);
                asked.clear();
            }
            for q in ask.into_iter().take(MAX_FOLLOWUPS) {
                if asked.len() < MAX_FOLLOWUPS * 4 && !asked.iter().any(|a| a.1 == q.1 && name_eq(&a.0, &q.0))
                {
                    asked.push(q.clone());
                    out.push(q);
                }
            }
            if !out.is_empty() {
                shared.send_questions(&out, primary_round && known_answers).await;
            }
            let mut wake = next_send.min(deadline);
            if let Some(u) = until {
                wake = wake.min(u);
            }
            tokio::select! {
                r = changed.changed() => if r.is_err() { sleep_until(wake).await },
                _ = sleep_until(wake) => {}
            }
        }
    }
}

enum Step<T> {
    Done(T),
    /// Not yet: ask these follow-up questions and look again on a change, a retransmission, the
    /// deadline or at `until`.
    Wait {
        ask: Vec<(String, u16)>,
        until: Option<Instant>,
    },
}

impl Shared {
    fn rescan_if_older(&self, age: Duration) {
        let due = lock(&self.state).scanned.is_none_or(|t| t.elapsed() >= age);
        if due {
            self.rescan();
        }
    }

    /// Reads the interface list, joins the groups on every interface in it (again: an interface
    /// that went down and up may have lost its memberships) and leaves the ones that went away.
    fn rescan(&self) {
        let found = match net::list_interfaces(&self.config) {
            Ok(f) => f,
            Err(e) => {
                warn!("mDNS: cannot list interfaces: {e}");
                lock(&self.state).scanned = Some(Instant::now());
                return;
            }
        };
        let mut st = lock(&self.state);
        for iface in &found {
            self.sockets.join(iface);
        }
        for gone in st
            .interfaces
            .iter()
            .filter(|o| !found.iter().any(|f| f.name == o.name))
        {
            debug!("mDNS: interface {} went away", gone.name);
            self.sockets.leave(gone);
        }
        if st.interfaces != found {
            let names: Vec<&str> = found.iter().map(|i| i.name.as_str()).collect();
            debug!("mDNS: interfaces {names:?}");
        }
        if found.is_empty() {
            debug!("mDNS: no usable interface");
        }
        st.interfaces = found;
        st.scanned = Some(Instant::now());
    }

    /// Sends a query for `questions` on every interface; with `known_answers`, the PTR records
    /// already cached go along (RFC 6762 §7.1) so that responders do not repeat them.
    async fn send_questions(&self, questions: &[(String, u16)], known_answers: bool) {
        let now = Instant::now();
        let (ifaces, answers) = {
            let st = lock(&self.state);
            let mut answers: Vec<Record> = Vec::new();
            if known_answers {
                for (name, t) in questions.iter().filter(|(_, t)| *t == rtype::PTR) {
                    for e in st.cache.of(name, *t, now) {
                        let left = e.remaining(now);
                        if answers.len() < MAX_KNOWN_ANSWERS && left > e.ttl / 2 {
                            answers.push(Record::new(e.name.clone(), left, e.data.clone()));
                        }
                    }
                }
            }
            (st.interfaces.clone(), answers)
        };
        if ifaces.is_empty() {
            return;
        }
        // The known answers go with the first datagram, which holds the PTR questions.
        let mut answers = Some(answers);
        for chunk in questions.chunks(MAX_QUESTIONS_PER_PACKET) {
            let mut m = Message::query();
            m.questions = chunk.iter().map(|(n, t)| Question::new(n.clone(), *t)).collect();
            m.answers = answers.take().unwrap_or_default();
            let mut bytes = m.encode();
            if bytes.as_ref().is_ok_and(|b| b.len() > MAX_QUERY_PACKET) {
                m.answers.clear();
                bytes = m.encode();
            }
            match bytes {
                Ok(b) => self.sockets.send(&ifaces, &b).await,
                Err(e) => debug!("mDNS: cannot encode a query: {e}"),
            }
        }
    }

    fn received(&self, data: &[u8], src: SocketAddr) {
        // RFC 6762 §6: responses from another port are not mDNS responses.
        if data.len() < 12 || src.port() != self.config.port {
            return;
        }
        let flags = u16::from_be_bytes([data[2], data[3]]);
        if flags & FLAG_RESPONSE == 0 || flags & OPCODE_MASK != 0 {
            return;
        }
        let Ok(msg) = Message::decode(data) else {
            return;
        };
        let now = Instant::now();
        let mut operational = Vec::new();
        let mut commissionable = Vec::new();
        {
            let mut st = lock(&self.state);
            let scope = net::scope_for(&st.interfaces, src);
            let Some(affected) = merge(&mut st.cache, &msg, scope, src.ip(), now) else {
                return;
            };
            // Nodes are only built for someone who listens.
            let want_operational = self.operational.receiver_count() > 0;
            let want_commissionable = self.commissionable.receiver_count() > 0;
            for instance in affected.iter().take(MAX_EVENTS_PER_PACKET) {
                match instance_service(instance) {
                    Some(OPERATIONAL_SERVICE) if want_operational => {
                        if let Some((n, _)) = operational_node(&st.cache, instance, now) {
                            operational.push(n);
                        }
                    }
                    Some(COMMISSIONABLE_SERVICE) if want_commissionable => {
                        if let Some((n, _)) = commissionable_node(&st.cache, instance, now) {
                            commissionable.push(n);
                        }
                    }
                    _ => {}
                }
            }
        }
        self.changed.send_modify(|g| *g = g.wrapping_add(1));
        for n in operational {
            let _ = self.operational.send(n);
        }
        for n in commissionable {
            let _ = self.commissionable.send(n);
        }
    }

    fn purge(&self) {
        let purged = lock(&self.state).cache.purge(Instant::now());
        if purged {
            self.changed.send_modify(|g| *g = g.wrapping_add(1));
        }
    }
}

async fn recv(sock: Option<&tokio::net::UdpSocket>, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    match sock {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

async fn sleep_until_opt(at: Option<Instant>) {
    match at {
        Some(at) => sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// The background task.
async fn run(shared: Arc<Shared>) {
    let mut buf4 = vec![0u8; dns::MAX_MESSAGE];
    let mut buf6 = vec![0u8; dns::MAX_MESSAGE];
    let mut rescan = tokio::time::interval_at(Instant::now() + RESCAN_INTERVAL, RESCAN_INTERVAL);
    rescan.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        let expiry = lock(&shared.state).cache.next_expiry();
        let event = tokio::select! {
            r = recv(shared.sockets.v4.as_ref(), &mut buf4) => Event::V4(r),
            r = recv(shared.sockets.v6.as_ref(), &mut buf6) => Event::V6(r),
            _ = rescan.tick() => Event::Rescan,
            _ = sleep_until_opt(expiry) => Event::Expiry,
        };
        let (result, buf) = match event {
            Event::V4(r) => (r, &buf4),
            Event::V6(r) => (r, &buf6),
            Event::Rescan => {
                shared.rescan();
                continue;
            }
            Event::Expiry => {
                shared.purge();
                continue;
            }
        };
        match result {
            Ok((n, src)) => shared.received(&buf[..n.min(buf.len())], src),
            Err(e) => match e.kind() {
                // Windows reports ICMP port-unreachable for earlier sends this way.
                io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock => {}
                _ => {
                    debug!("mDNS: receive failed: {e}");
                    tokio::time::sleep(ERROR_BACKOFF).await;
                }
            },
        }
    }
}

enum Event {
    V4(io::Result<(usize, SocketAddr)>),
    V6(io::Result<(usize, SocketAddr)>),
    Rescan,
    Expiry,
}

/// `name` without `.<service>`, when it is a name under one of the Matter services.
fn under_service(name: &str) -> Option<(&str, &'static str)> {
    for service in [COMMISSIONABLE_SERVICE, OPERATIONAL_SERVICE] {
        if name.len() > service.len() + 1 && name_ends_with(name, service) {
            return name
                .get(..name.len() - service.len() - 1)
                .map(|head| (head, service));
        }
    }
    None
}

/// The Matter service an instance name belongs to: `<instance>.<service>` with a single
/// instance label that does not start with `_`.
fn instance_service(name: &str) -> Option<&'static str> {
    let (head, service) = under_service(name)?;
    (!head.is_empty() && !head.starts_with('_') && !head.contains('.')).then_some(service)
}

/// Whether `name` owns the PTR records of a Matter service: the service itself or one of its
/// subtypes (`_X._sub.<service>`).
fn service_ptr_owner(name: &str) -> Option<&'static str> {
    for service in [COMMISSIONABLE_SERVICE, OPERATIONAL_SERVICE] {
        if name_eq(name, service) {
            return Some(service);
        }
    }
    let (head, service) = under_service(name)?;
    let label = head.len().checked_sub(5).and_then(|n| {
        let (label, sub) = (head.get(..n)?, head.get(n..)?);
        sub.eq_ignore_ascii_case("._sub").then_some(label)
    })?;
    (label.len() > 1 && label.starts_with('_') && !label.contains('.')).then_some(service)
}

/// Puts the Matter records of a response into the cache. Returns `None` when the response holds
/// none, else the instances that its records (goodbyes aside) announce or update.
fn merge(cache: &mut Cache, msg: &Message, scope: u32, sender: IpAddr, now: Instant) -> Option<Vec<String>> {
    let targets: Vec<&str> = msg
        .answers
        .iter()
        .chain(msg.additionals.iter())
        .filter_map(|r| match &r.data {
            RData::Srv(s) if instance_service(&r.name).is_some() => Some(s.target.as_str()),
            _ => None,
        })
        .collect();
    let mut affected: Vec<String> = Vec::new();
    let mut kept = false;
    let mut touch = |name: &str, r: &Record| {
        kept = true;
        let announces = r.ttl > 0;
        if announces
            && affected.len() < MAX_EVENTS_PER_PACKET * 2
            && !affected.iter().any(|a| name_eq(a, name))
        {
            affected.push(name.to_string());
        }
    };
    for r in msg.answers.iter().chain(msg.additionals.iter()) {
        let mut record_scope = 0;
        match &r.data {
            RData::Ptr(target) => {
                let Some(service) = service_ptr_owner(&r.name) else {
                    continue;
                };
                if instance_service(target) != Some(service) {
                    continue;
                }
                cache.insert(r, 0, sender, now);
                touch(target, r);
                continue;
            }
            RData::Srv(_) | RData::Txt(_) => {
                if instance_service(&r.name).is_none() {
                    continue;
                }
                cache.insert(r, 0, sender, now);
                touch(&r.name, r);
                continue;
            }
            RData::A(a) => {
                if !net::usable_address(IpAddr::V4(*a)) {
                    continue;
                }
            }
            RData::Aaaa(a) => {
                if !net::usable_address(IpAddr::V6(*a)) {
                    continue;
                }
                if a.is_unicast_link_local() {
                    if scope == 0 {
                        // Unusable without knowing the interface.
                        continue;
                    }
                    record_scope = scope;
                }
            }
            _ => continue,
        }
        // An address record: only for hosts that Matter instances point at.
        if !targets.iter().any(|t| name_eq(t, &r.name)) && !cache.has_srv_target(&r.name) {
            continue;
        }
        cache.insert(r, record_scope, sender, now);
        let owners: Vec<String> = cache
            .iter()
            .filter(|e| matches!(&e.data, RData::Srv(s) if name_eq(&s.target, &r.name)))
            .map(|e| e.name.clone())
            .collect();
        for o in owners {
            touch(&o, r);
        }
    }
    kept.then_some(affected)
}

/// The instances of `service` the cache knows of (from PTR targets and SRV/TXT owners).
fn instances(cache: &Cache, service: &str, now: Instant) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for e in cache.iter().filter(|e| e.expires > now) {
        let name = match &e.data {
            RData::Ptr(t) => t.as_str(),
            RData::Srv(_) | RData::Txt(_) => e.name.as_str(),
            _ => continue,
        };
        if instance_service(name) == Some(service_static(service)) && !out.iter().any(|o| name_eq(o, name)) {
            out.push(name.to_string());
        }
    }
    out
}

fn service_static(service: &str) -> &'static str {
    if name_eq(service, OPERATIONAL_SERVICE) {
        OPERATIONAL_SERVICE
    } else {
        COMMISSIONABLE_SERVICE
    }
}

/// The questions that would complete the instances of `service` selected by `wanted`: their SRV
/// and TXT records, and the addresses of their hosts.
fn followups(
    cache: &Cache,
    service: &str,
    wanted: impl Fn(&str) -> bool,
    config: &MdnsConfig,
    now: Instant,
) -> Vec<(String, u16)> {
    let mut ask = Vec::new();
    for instance in instances(cache, service, now) {
        if ask.len() >= MAX_FOLLOWUPS {
            break;
        }
        if !wanted(instance_label(&instance)) && !wanted(&instance) {
            continue;
        }
        let srv = cache.newest(&instance, rtype::SRV, now);
        if srv.is_none() {
            ask.push((instance.clone(), rtype::SRV));
        }
        if cache.newest(&instance, rtype::TXT, now).is_none() {
            ask.push((instance.clone(), rtype::TXT));
        }
        if let Some(Entry {
            data: RData::Srv(s), ..
        }) = srv
        {
            let has_address = cache.of(&s.target, rtype::AAAA, now).next().is_some()
                || cache.of(&s.target, rtype::A, now).next().is_some();
            if !has_address {
                if config.ipv6 {
                    ask.push((s.target.clone(), rtype::AAAA));
                }
                if config.ipv4 {
                    ask.push((s.target.clone(), rtype::A));
                }
            }
        }
    }
    ask.truncate(MAX_FOLLOWUPS);
    ask
}

fn instance_label(instance: &str) -> &str {
    instance.split('.').next().unwrap_or(instance)
}

/// The addresses of `host`, ordered: global/ULA IPv6, link-local IPv6, IPv4; newest first within
/// each group. Also returns when the newest of them was received.
fn addresses_of(cache: &Cache, host: &str, port: u16, now: Instant) -> (Vec<SocketAddr>, Option<Instant>) {
    let mut found: Vec<(u8, Instant, SocketAddr)> = Vec::new();
    for e in cache
        .of(host, rtype::AAAA, now)
        .chain(cache.of(host, rtype::A, now))
    {
        let (rank, addr) = match e.data {
            RData::Aaaa(a) if a.is_unicast_link_local() => {
                (1, SocketAddr::V6(SocketAddrV6::new(a, port, 0, e.scope)))
            }
            RData::Aaaa(a) => (0, SocketAddr::V6(SocketAddrV6::new(a, port, 0, 0))),
            RData::A(a) => (2, SocketAddr::from((a, port))),
            _ => continue,
        };
        if !found.iter().any(|f| f.2 == addr) {
            found.push((rank, e.received, addr));
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    let newest = found.iter().map(|f| f.1).max();
    (
        found.into_iter().take(MAX_NODE_ADDRESSES).map(|f| f.2).collect(),
        newest,
    )
}

/// The value of a TXT key (keys ignore ASCII case, 4.3.1); a key without `=` has an empty value.
fn txt_value<'a>(entries: &'a [Vec<u8>], key: &str) -> Option<&'a str> {
    entries.iter().find_map(|e| {
        let (k, v) = match e.iter().position(|b| *b == b'=') {
            Some(i) => (&e[..i], &e[i + 1..]),
            None => (&e[..], &[][..]),
        };
        if k.eq_ignore_ascii_case(key.as_bytes()) {
            std::str::from_utf8(v).ok()
        } else {
            None
        }
    })
}

/// A decimal TXT value without leading zeros, at most `max` (4.3.1).
fn txt_decimal(entries: &[Vec<u8>], key: &str, max: u64) -> Option<u64> {
    let v = txt_value(entries, key)?;
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) || (v.len() > 1 && v.starts_with('0')) {
        return None;
    }
    v.parse::<u64>().ok().filter(|n| *n <= max)
}

struct Common {
    sii: Option<u32>,
    sai: Option<u32>,
    sat: Option<u16>,
    tcp: u16,
    icd: bool,
}

fn common_txt(txt: &[Vec<u8>]) -> Common {
    Common {
        sii: txt_decimal(txt, "SII", 3_600_000).map(|n| n as u32),
        sai: txt_decimal(txt, "SAI", 3_600_000).map(|n| n as u32),
        sat: txt_decimal(txt, "SAT", 0xFFFF)
            .filter(|n| *n != 0)
            .map(|n| n as u16),
        tcp: txt_decimal(txt, "T", 0xFFFF).unwrap_or(0) as u16,
        icd: txt_decimal(txt, "ICD", 1) == Some(1),
    }
}

fn txt_string(txt: &[Vec<u8>], key: &str) -> Option<String> {
    txt_value(txt, key).map(str::to_string)
}

/// Builds an operational node from the cache; also returns when its SRV record or newest
/// address was received, whichever is older (the node is fresh when both are).
fn operational_node(cache: &Cache, instance: &str, now: Instant) -> Option<(OperationalNode, Instant)> {
    let (cfid, node) = parse_operational_label(instance_label(instance))?;
    let srv_entry = cache.newest(instance, rtype::SRV, now)?;
    let RData::Srv(srv) = &srv_entry.data else {
        return None;
    };
    let (addresses, newest) = addresses_of(cache, &srv.target, srv.port, now);
    let newest = newest?;
    let empty = Vec::new();
    let txt = match cache.newest(instance, rtype::TXT, now).map(|e| &e.data) {
        Some(RData::Txt(t)) => t,
        _ => &empty,
    };
    let c = common_txt(txt);
    Some((
        OperationalNode {
            compressed_fabric_id: cfid,
            node_id: node,
            host: srv.target.clone(),
            port: srv.port,
            addresses,
            sii: c.sii,
            sai: c.sai,
            sat: c.sat,
            tcp: c.tcp,
            icd: c.icd,
            ttl: srv_entry.remaining(now),
        },
        srv_entry.received.min(newest),
    ))
}

fn parse_operational_label(label: &str) -> Option<(u64, u64)> {
    let (cfid, node) = label.split_once('-')?;
    if cfid.len() != 16 || node.len() != 16 {
        return None;
    }
    Some((
        u64::from_str_radix(cfid, 16).ok()?,
        u64::from_str_radix(node, 16).ok()?,
    ))
}

/// Builds a commissionable node from the cache; also returns when its newest SRV or TXT record
/// was received.
fn commissionable_node(cache: &Cache, instance: &str, now: Instant) -> Option<(CommissionableNode, Instant)> {
    let srv_entry = cache.newest(instance, rtype::SRV, now)?;
    let RData::Srv(srv) = &srv_entry.data else {
        return None;
    };
    let txt_entry = cache.newest(instance, rtype::TXT, now)?;
    let RData::Txt(txt) = &txt_entry.data else {
        return None;
    };
    let discriminator = txt_decimal(txt, "D", 0x0FFF)? as u16;
    let commissioning_mode = txt_decimal(txt, "CM", 0xFF)? as u8;
    let (addresses, _) = addresses_of(cache, &srv.target, srv.port, now);
    if addresses.is_empty() {
        return None;
    }
    let (vendor_id, product_id) = match txt_value(txt, "VP") {
        Some(vp) => {
            let (v, p) = vp.split_once('+').map_or((vp, None), |(v, p)| (v, Some(p)));
            let v = decimal(v, 0xFFFF).map(|n| n as u16);
            let p = p.and_then(|p| decimal(p, 0xFFFF)).map(|n| n as u16);
            (v, if v.is_some() { p } else { None })
        }
        None => (None, None),
    };
    let c = common_txt(txt);
    Some((
        CommissionableNode {
            instance: instance_label(instance).to_string(),
            host: srv.target.clone(),
            port: srv.port,
            addresses,
            discriminator,
            vendor_id,
            product_id,
            commissioning_mode,
            device_type: txt_decimal(txt, "DT", 0xFFFF_FFFF).map(|n| n as u32),
            device_name: txt_string(txt, "DN"),
            rotating_id: txt_string(txt, "RI"),
            pairing_hint: txt_decimal(txt, "PH", 0xFFFF_FFFF)
                .filter(|n| *n != 0)
                .map(|n| n as u32),
            pairing_instruction: txt_string(txt, "PI"),
            sii: c.sii,
            sai: c.sai,
            sat: c.sat,
            tcp: c.tcp,
            icd: c.icd,
        },
        srv_entry.received.max(txt_entry.received),
    ))
}

fn decimal(v: &str, max: u64) -> Option<u64> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) || (v.len() > 1 && v.starts_with('0')) {
        return None;
    }
    v.parse::<u64>().ok().filter(|n| *n <= max)
}

/// The complete commissionable nodes matching `filter`, each with whether it was answered since
/// `start`.
fn commissionable_nodes(
    cache: &Cache,
    filter: &CommissionableFilter,
    start: Instant,
    now: Instant,
) -> Vec<(CommissionableNode, bool)> {
    let mut out = Vec::new();
    for instance in instances(cache, COMMISSIONABLE_SERVICE, now) {
        if out.len() >= MAX_BROWSE_RESULTS {
            break;
        }
        if let Some((n, received)) = commissionable_node(cache, &instance, now)
            && filter.matches(&n)
        {
            out.push((n, received >= start));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENDER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
    use crate::dns::Srv;

    const INSTANCE: &str = "D559AF361549A9A2-0000000000000009._matter._tcp.local";
    const HOST: &str = "DCA632A0295F0000.local";

    fn srv(name: &str, target: &str, ttl: u32) -> Record {
        Record {
            cache_flush: true,
            ..Record::new(
                name,
                ttl,
                RData::Srv(Srv {
                    priority: 0,
                    weight: 0,
                    port: 5540,
                    target: target.into(),
                }),
            )
        }
    }

    fn txt(name: &str, entries: &[&str]) -> Record {
        Record::new(
            name,
            4500,
            RData::Txt(entries.iter().map(|e| e.as_bytes().to_vec()).collect()),
        )
    }

    fn operational_response() -> Message {
        Message {
            answers: vec![Record::new(OPERATIONAL_SERVICE, 120, RData::Ptr(INSTANCE.into()))],
            additionals: vec![
                Record::new(HOST, 120, RData::A(Ipv4Addr::new(192, 168, 200, 46))),
                Record::new(
                    HOST,
                    120,
                    RData::Aaaa("fe80::9580:b733:6f54:9f43".parse().unwrap()),
                ),
                Record::new(HOST, 120, RData::Aaaa("fd11:22::1".parse().unwrap())),
                srv(INSTANCE, HOST, 120),
                txt(INSTANCE, &["SII=5000", "SAI=300", "T=1", "SAT=0", "ICD=1"]),
                // Not ours: kept out of the cache.
                Record::new(
                    "_airplay._tcp.local",
                    120,
                    RData::Ptr("TV._airplay._tcp.local".into()),
                ),
                Record::new("tv.local", 120, RData::A(Ipv4Addr::new(192, 168, 200, 9))),
            ],
            ..Message::response()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn merges_an_operational_announcement() {
        let mut cache = Cache::default();
        let now = Instant::now();
        let affected = merge(&mut cache, &operational_response(), 3, SENDER, now);
        assert_eq!(affected, Some(vec![INSTANCE.to_string()]));
        assert_eq!(cache.len(), 6);
        let (node, received) = operational_node(&cache, INSTANCE, now).unwrap();
        assert_eq!(received, now);
        assert_eq!(node.compressed_fabric_id, 0xD559_AF36_1549_A9A2);
        assert_eq!(node.node_id, 9);
        assert_eq!(node.port, 5540);
        assert_eq!(node.host, HOST);
        assert_eq!(
            node.addresses,
            vec![
                "[fd11:22::1]:5540".parse::<SocketAddr>().unwrap(),
                SocketAddr::V6(SocketAddrV6::new(
                    "fe80::9580:b733:6f54:9f43".parse().unwrap(),
                    5540,
                    0,
                    3
                )),
                "192.168.200.46:5540".parse().unwrap(),
            ]
        );
        assert_eq!(
            (node.sii, node.sai, node.sat, node.tcp, node.icd),
            (Some(5000), Some(300), None, 1, true)
        );
        assert_eq!(node.ttl, 120);
        // A goodbye of the SRV record removes the node.
        let mut bye = Message::response();
        bye.answers.push(srv(INSTANCE, HOST, 0));
        // A goodbye concerns Matter but announces nothing.
        assert_eq!(merge(&mut cache, &bye, 3, SENDER, now), Some(vec![]));
        assert!(operational_node(&cache, INSTANCE, now).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn link_local_without_scope_is_dropped() {
        let mut cache = Cache::default();
        let now = Instant::now();
        merge(&mut cache, &operational_response(), 0, SENDER, now);
        let (node, _) = operational_node(&cache, INSTANCE, now).unwrap();
        assert_eq!(node.addresses.len(), 2);
        assert!(
            node.addresses
                .iter()
                .all(|a| !matches!(a, SocketAddr::V6(v) if v.ip().is_unicast_link_local()))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn addresses_arriving_later_are_matched_to_the_instance() {
        let mut cache = Cache::default();
        let now = Instant::now();
        let mut first = Message::response();
        first.answers.push(srv(INSTANCE, HOST, 120));
        assert_eq!(
            merge(&mut cache, &first, 0, SENDER, now),
            Some(vec![INSTANCE.to_string()])
        );
        assert!(operational_node(&cache, INSTANCE, now).is_none());
        let config = MdnsConfig::default();
        let ask = followups(&cache, OPERATIONAL_SERVICE, |_| true, &config, now);
        assert_eq!(
            ask,
            vec![
                (INSTANCE.to_string(), rtype::TXT),
                (HOST.to_string(), rtype::AAAA),
                (HOST.to_string(), rtype::A)
            ]
        );
        let mut second = Message::response();
        second.answers.push(Record::new(
            HOST.to_ascii_lowercase(),
            120,
            RData::A(Ipv4Addr::new(10, 1, 2, 3)),
        ));
        assert_eq!(
            merge(&mut cache, &second, 0, SENDER, now),
            Some(vec![INSTANCE.to_string()])
        );
        let (node, _) = operational_node(&cache, INSTANCE, now).unwrap();
        assert_eq!(
            node.addresses,
            vec!["10.1.2.3:5540".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(node.sii, None);
        // Unrelated hosts stay out.
        let mut third = Message::response();
        third.answers.push(Record::new(
            "other.local",
            120,
            RData::A(Ipv4Addr::new(10, 1, 2, 4)),
        ));
        assert_eq!(merge(&mut cache, &third, 0, SENDER, now), None);
    }

    fn commissionable_response(instance: &str, d: u16) -> Message {
        let name = format!("{instance}.{COMMISSIONABLE_SERVICE}");
        let host = format!("{instance}-host.local");
        Message {
            answers: vec![
                Record::new(COMMISSIONABLE_SERVICE, 4500, RData::Ptr(name.clone())),
                Record::new(
                    format!("_L{d}._sub.{COMMISSIONABLE_SERVICE}"),
                    4500,
                    RData::Ptr(name.clone()),
                ),
            ],
            additionals: vec![
                srv(&name, &host, 120),
                txt(
                    &name,
                    &[
                        "VP=4874+83",
                        "DT=266",
                        "DN=Eve Energy",
                        "SII=800",
                        "SAI=800",
                        "T=0",
                        &format!("D={d}"),
                        "CM=2",
                        "RI=0900669ED4F3C8043FCD77A39EEBD96F672A",
                        "PH=36",
                        "PI=",
                    ],
                ),
                Record::new(host.clone(), 120, RData::Aaaa("2001:db8::7".parse().unwrap())),
            ],
            ..Message::response()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn builds_commissionable_nodes_and_filters_them() {
        let mut cache = Cache::default();
        let now = Instant::now();
        merge(
            &mut cache,
            &commissionable_response("3BE0FCD63F79EEC2", 2391),
            0,
            SENDER,
            now,
        );
        merge(
            &mut cache,
            &commissionable_response("1111111111111111", 3840),
            0,
            SENDER,
            now,
        );
        let all = commissionable_nodes(&cache, &CommissionableFilter::Any, now, now);
        assert_eq!(all.len(), 2);
        let n = &all.iter().find(|(n, _)| n.discriminator == 2391).unwrap().0;
        assert_eq!(n.instance, "3BE0FCD63F79EEC2");
        assert_eq!(
            (n.vendor_id, n.product_id, n.device_type),
            (Some(4874), Some(83), Some(266))
        );
        assert_eq!(n.device_name.as_deref(), Some("Eve Energy"));
        assert_eq!(
            n.rotating_id.as_deref(),
            Some("0900669ED4F3C8043FCD77A39EEBD96F672A")
        );
        assert_eq!(
            (n.pairing_hint, n.pairing_instruction.as_deref()),
            (Some(36), Some(""))
        );
        assert_eq!(
            (n.commissioning_mode, n.sii, n.sai, n.tcp, n.icd),
            (2, Some(800), Some(800), 0, false)
        );
        assert_eq!(
            n.addresses,
            vec!["[2001:db8::7]:5540".parse::<SocketAddr>().unwrap()]
        );
        let one = |f: CommissionableFilter| commissionable_nodes(&cache, &f, now, now).len();
        assert_eq!(one(CommissionableFilter::LongDiscriminator(3840)), 1);
        assert_eq!(one(CommissionableFilter::ShortDiscriminator(15)), 1);
        assert_eq!(one(CommissionableFilter::ShortDiscriminator(9)), 1);
        assert_eq!(one(CommissionableFilter::ShortDiscriminator(1)), 0);
        assert_eq!(one(CommissionableFilter::Vendor(4874)), 2);
        assert_eq!(one(CommissionableFilter::DeviceType(266)), 2);
        assert_eq!(one(CommissionableFilter::CommissioningMode), 2);
        assert_eq!(
            one(CommissionableFilter::InstanceName("3be0fcd63f79eec2".into())),
            1
        );
        // Freshness relative to the browse start.
        let later = now + Duration::from_secs(1);
        assert!(!commissionable_nodes(&cache, &CommissionableFilter::Any, later, later)[0].1);
    }

    #[test]
    fn txt_parsing() {
        let t: Vec<Vec<u8>> = ["d=0840", "CM=2", "flag", "VP=65521+32769", "SII=3600001"]
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect();
        assert_eq!(txt_value(&t, "D"), Some("0840"));
        assert_eq!(txt_decimal(&t, "D", 4095), None);
        assert_eq!(txt_decimal(&t, "cm", 255), Some(2));
        assert_eq!(txt_value(&t, "FLAG"), Some(""));
        assert_eq!(txt_decimal(&t, "SII", 3_600_000), None);
        assert_eq!(txt_value(&t, "missing"), None);
    }

    #[test]
    fn names() {
        assert_eq!(
            operational_instance(0xD559AF361549A9A2, 9),
            "D559AF361549A9A2-0000000000000009._matter._tcp.local"
        );
        assert_eq!(
            fabric_subtype(0xD559AF361549A9A2),
            "_ID559AF361549A9A2._sub._matter._tcp.local"
        );
        assert_eq!(instance_service(INSTANCE), Some(OPERATIONAL_SERVICE));
        assert_eq!(
            instance_service("ABC._MATTERC._UDP.LOCAL"),
            Some(COMMISSIONABLE_SERVICE)
        );
        assert_eq!(instance_service("_L1._sub._matterc._udp.local"), None);
        assert_eq!(instance_service(OPERATIONAL_SERVICE), None);
        assert_eq!(
            service_ptr_owner("_matterc._udp.local"),
            Some(COMMISSIONABLE_SERVICE)
        );
        assert_eq!(
            service_ptr_owner("_L3840._SUB._matterc._udp.local"),
            Some(COMMISSIONABLE_SERVICE)
        );
        assert_eq!(
            service_ptr_owner("_ID559AF361549A9A2._sub._matter._tcp.local"),
            Some(OPERATIONAL_SERVICE)
        );
        assert_eq!(service_ptr_owner("x._sub._matter._tcp.local"), None);
        assert_eq!(service_ptr_owner("_services._dns-sd._udp.local"), None);
        assert_eq!(
            parse_operational_label("D559AF361549A9A2-0000000000000009"),
            Some((0xD559AF361549A9A2, 9))
        );
        assert_eq!(parse_operational_label("D559AF361549A9A2-09"), None);
        assert_eq!(
            CommissionableFilter::LongDiscriminator(3840).subtype().as_deref(),
            Some("_L3840._sub._matterc._udp.local")
        );
        assert_eq!(CommissionableFilter::Any.subtype(), None);
    }
}
