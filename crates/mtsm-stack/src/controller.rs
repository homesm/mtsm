//! The controller: mtsm's networks (each its own fabric), their nodes, one CASE session and one
//! wildcard subscription per node, the attribute cache, commissioning, and the commands people
//! and programs send. Node ids are unique across every network, so a node is known by its id.
//!
//! Each node has a task that connects, subscribes and then sleeps until the subscription's
//! liveness deadline; a report moves the deadline, an mDNS announcement or a closed session
//! wakes the task early. Nothing is read on a timer.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mtsm_crypto::cert::MAX_OPERATIONAL_NODE_ID;
use mtsm_proto::im::{AttributePath, CommandPath, EventFilter, EventPath, Interest, Status, WriteItem};
use mtsm_proto::sc::SessionParams;
use mtsm_tlv::Value;
use tokio::sync::{Notify, Semaphore, broadcast, mpsc, oneshot};
use tracing::{debug, info, warn};

use crate::clusters::{
    admin_commissioning as ac, icd_management, operational_credentials as oc, power_source,
    thread_diagnostics,
};
use crate::commission::{self, AttestationPolicy, NetworkCredentials, Step};
use crate::error::{Error, Result};
use crate::exchange::{Exchange, MAX_UNSECURED_SESSIONS, SessionEvent, Stack};
use crate::fabric::{
    CONTROLLER_NODE_ID, DEFAULT_ADMIN_VENDOR_ID, FIRST_DEVICE_NODE_ID, Fabric, FabricRecord,
};
use crate::im::{self, InvokeOutcome};
use crate::node::{AttrKey, Batch, Change, Node, NodeEvent};
use crate::session::{Channel, SessionKey};

/// Nodes on all networks at most.
pub const MAX_NODES: usize = 1000;
/// Networks (fabrics) at most.
pub const MAX_NETWORKS: usize = 16;
/// Controller events buffered for slow listeners; a listener that falls further behind is told
/// it lagged and resynchronises from the cache.
pub const EVENTS_QUEUE: usize = 2048;
/// Reconnect waits: the first, the growth factor, the longest.
pub const RECONNECT_FIRST: Duration = Duration::from_secs(15);
pub const RECONNECT_MAX: Duration = Duration::from_secs(600);
/// An online node that announces itself is read at most this often to see whether it restarted.
pub const PROBE_EVERY: Duration = Duration::from_secs(60);
/// Nodes in a handshake at once; the others wait for their turn (a start with many devices). One
/// place of the stack's stays free for adding a device.
pub const MAX_CONNECTING: usize = MAX_UNSECURED_SESSIONS - 1;
/// Devices in commissioning mode one code is tried with at most.
pub const MAX_CANDIDATES: usize = 4;
/// Addresses of a device one attempt to connect tries at most.
pub const MAX_CONNECT_ADDRESSES: usize = 4;
/// Failed attempts before a node is reported unavailable.
pub const FAILURES_BEFORE_UNAVAILABLE: u32 = 2;
/// How long after a change a node is written to storage. Values are only a cache (the device
/// tells them again), so a metering device costs one write an hour. An event's number goes sooner:
/// after a power cut the device sends the events after the stored one again.
pub const VALUE_FLUSH: Duration = Duration::from_secs(3600);
pub const EVENT_FLUSH: Duration = Duration::from_secs(300);
pub const STRUCTURE_FLUSH: Duration = Duration::from_secs(2);
/// A subscription that lived this long was a working one.
pub const STEADY_AFTER: Duration = Duration::from_secs(60);
/// Time for the first subscription of a new node (its interview) to finish.
pub const INTERVIEW_TIMEOUT: Duration = Duration::from_secs(180);
/// Setting keys in storage.
pub const SETTING_NEXT_NODE_ID: &str = "next_node_id";
pub const SETTING_WIFI: &str = "wifi_credentials";
pub const SETTING_THREAD: &str = "thread_dataset";
/// The networks stopped on request: their ids, 8 bytes each (little-endian), at most
/// [`MAX_NETWORKS`].
pub const SETTING_STOPPED: &str = "stopped_networks";

/// Tells when a write is on disk, or why it is not. A caller that does not need to know drops it.
pub type Saved = oneshot::Receiver<std::result::Result<(), String>>;

async fn on_disk(saved: Saved) -> std::result::Result<(), String> {
    saved
        .await
        .unwrap_or_else(|_| Err("the database has stopped".into()))
}

/// What the controller writes to storage. Calls must not block: the program queues them. A
/// network, a new node and a setting must survive a power cut once they are written; the later
/// records of a node are a cache.
pub trait Storage: Send + Sync + 'static {
    /// Saves a network's fabric under its network id.
    fn save_fabric(&self, network_id: u64, record: &FabricRecord) -> Saved;
    fn delete_fabric(&self, network_id: u64);
    fn save_node(&self, node_id: u64, record: Vec<u8>) -> Saved;
    fn delete_node(&self, node_id: u64);
    fn save_setting(&self, key: &str, value: Option<Vec<u8>>);
}

/// What storage held at start.
#[derive(Default)]
pub struct Restored {
    pub fabrics: Vec<FabricRecord>,
    pub nodes: Vec<Vec<u8>>,
    pub settings: HashMap<String, Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct ControllerConfig {
    /// 0: any free port.
    pub udp_port: u16,
    pub min_interval_floor_s: u16,
    /// For mains-powered devices; battery, sleepy and ICD devices get longer ceilings.
    pub max_interval_ceiling_s: u16,
    pub attestation: AttestationPolicy,
    pub country: [u8; 2],
    /// The label of new networks.
    pub fabric_label: String,
    pub vendor_id: u16,
}

/// A network as listeners see it.
#[derive(Clone, Debug)]
pub struct NetworkInfo {
    /// The compressed fabric id.
    pub id: u64,
    pub fabric_id: u64,
    pub name: String,
    pub label: String,
    pub vendor_id: u16,
    pub controller_node_id: u64,
    pub nodes: usize,
    pub online: usize,
    pub created_ms: u64,
    /// The first network: the one commissioning uses when none is named.
    pub primary: bool,
    /// Stopped on request: nothing connects to its nodes until it is started.
    pub stopped: bool,
}

impl Default for ControllerConfig {
    fn default() -> Self {
        ControllerConfig {
            udp_port: 0,
            min_interval_floor_s: 0,
            max_interval_ceiling_s: 60,
            attestation: AttestationPolicy::Warn,
            country: *b"XX",
            fabric_label: "mtsm".into(),
            vendor_id: DEFAULT_ADMIN_VENDOR_ID,
        }
    }
}

/// What the controller tells its listeners.
#[derive(Clone, Debug)]
pub enum ControllerEvent {
    NodeAdded(u64),
    /// The node's structure or identity changed (an interview, endpoints).
    NodeUpdated(u64),
    NodeRemoved(u64),
    Availability {
        node_id: u64,
        available: bool,
    },
    Attribute {
        node_id: u64,
        key: AttrKey,
        value: Option<Value>,
    },
    Event {
        node_id: u64,
        event: NodeEvent,
    },
    EndpointAdded {
        node_id: u64,
        endpoint: u16,
    },
    EndpointRemoved {
        node_id: u64,
        endpoint: u16,
    },
    Commissioning {
        op: u64,
        step: Step,
    },
    /// Wi-Fi or Thread credentials changed.
    CredentialsChanged,
    /// A network was created, renamed or removed.
    NetworksChanged,
}

/// The connection state of a node, for people.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnState {
    Connecting,
    Subscribing,
    Online,
    Waiting,
    /// Its network is stopped.
    Stopped,
}

impl ConnState {
    pub fn name(self) -> &'static str {
        match self {
            ConnState::Connecting => "connecting",
            ConnState::Subscribing => "subscribing",
            ConnState::Online => "online",
            ConnState::Waiting => "waiting",
            ConnState::Stopped => "stopped",
        }
    }
}

/// A node as listeners see it.
#[derive(Clone, Debug)]
pub struct NodeStatus {
    pub available: bool,
    pub state: ConnState,
    pub subscription_max_interval_s: Option<u16>,
    pub last_report_ago: Option<Duration>,
    pub failures: u32,
    pub last_error: Option<String>,
}

struct Entry {
    node: Node,
    available: bool,
    state: ConnState,
    session: Option<SessionKey>,
    subscription: Option<im::Subscription>,
    last_report: Option<Instant>,
    wake: Arc<Notify>,
    lost: bool,
    resubscribe_full: bool,
    failures: u32,
    last_error: Option<String>,
    /// The write to storage that is due, and the task that sleeps until then.
    flush: Option<(tokio::time::Instant, tokio::task::AbortHandle)>,
    /// Someone asked for a new connection (an interview, the network's restart).
    asked: bool,
    removed: bool,
    /// Set by a commissioning that waits for the first subscription.
    interviewed: Option<oneshot::Sender<Result<()>>>,
    /// When an announcement last made the node be read to see whether it restarted.
    last_probe: Option<Instant>,
}

/// Codes to commission a node into another ecosystem (multi-admin).
#[derive(Clone, Debug)]
pub struct WindowCodes {
    pub passcode: u32,
    pub discriminator: u16,
    pub manual_code: String,
    pub qr_code: String,
    pub vendor_id: u16,
    pub product_id: u16,
    pub timeout_s: u16,
}

/// How to find a device to commission.
#[derive(Clone, Debug, Default)]
pub struct CommissionOptions {
    /// Only on the IP network (no Bluetooth).
    pub network_only: bool,
    /// A known address of the device in commissioning mode.
    pub address: Option<SocketAddr>,
    /// Credentials for this one commissioning (instead of the stored ones).
    pub network: Option<NetworkCredentials>,
    /// How long to look for the device.
    pub discovery_timeout: Option<Duration>,
    /// An operation id reported with progress events.
    pub op: u64,
    /// The network to commission into (its id); the primary network when left out.
    pub target: Option<u64>,
}

/// Which commissionable devices to look for on the network.
#[derive(Clone, Copy, Debug)]
pub enum DeviceFilter {
    Any,
    LongDiscriminator(u16),
    ShortDiscriminator(u8),
    Vendor(u16),
    DeviceType(u32),
}

struct Shared {
    stack: Stack,
    /// Sorted by creation: the first is the primary network.
    fabrics: std::sync::RwLock<Vec<Arc<Fabric>>>,
    config: ControllerConfig,
    nodes: Mutex<HashMap<u64, Entry>>,
    events: broadcast::Sender<ControllerEvent>,
    storage: Arc<dyn Storage>,
    mdns: Option<mtsm_discovery::mdns::Mdns>,
    paa: std::sync::RwLock<mtsm_crypto::attestation::PaaStore>,
    commissioning: tokio::sync::Mutex<()>,
    /// The places for nodes in a handshake ([`MAX_CONNECTING`]).
    connecting: Semaphore,
    next_node_id: Mutex<u64>,
    wifi: Mutex<Option<(Vec<u8>, Vec<u8>)>>,
    thread: Mutex<Option<Vec<u8>>>,
    /// The networks stopped on request, as stored ([`SETTING_STOPPED`]); only networks that
    /// exist, so at most [`MAX_NETWORKS`].
    stopped: Mutex<Vec<u64>>,
    started: Instant,
    ble: std::sync::RwLock<Option<Arc<mtsm_discovery::ble::Central>>>,
}

/// The controller. Cheap to clone.
#[derive(Clone)]
pub struct Controller {
    shared: Arc<Shared>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn jitter(base: Duration) -> Duration {
    let r = f64::from(crate::cr::random_u16()) / 65535.0;
    base.mul_f64(1.0 + 0.25 * r)
}

impl Controller {
    /// Opens or creates the fabric, restores the nodes, binds the stack and starts every node.
    ///
    /// Storage that lost a network does not start: a new network in its place could not reach the
    /// devices, and the lost one's key may still be in a backup.
    pub async fn start(
        config: ControllerConfig,
        storage: Arc<dyn Storage>,
        restored: Restored,
        mdns: Option<mtsm_discovery::mdns::Mdns>,
    ) -> Result<Controller> {
        let mut fabrics = Vec::new();
        for r in restored.fabrics {
            let f = Fabric::open(r).map_err(|e| {
                Error::Invalid(format!("a stored network is damaged ({e}); restore a backup"))
            })?;
            fabrics.push(Arc::new(f));
        }
        if fabrics.is_empty() {
            if !restored.nodes.is_empty() {
                return Err(Error::Invalid(
                    "devices are stored, but not their network; restore a backup".into(),
                ));
            }
            let f = Fabric::create(config.vendor_id, &config.fabric_label, "Matter")?;
            on_disk(storage.save_fabric(f.network_id(), &f.record))
                .await
                .map_err(|e| Error::Invalid(format!("the network could not be saved: {e}")))?;
            info!(
                "created network {:016X} (fabric {:016X})",
                f.network_id(),
                f.fabric_id()
            );
            fabrics.push(Arc::new(f));
        }
        fabrics.sort_by_key(|f| f.record.created_ms);
        let parts = Stack::start(config.udp_port).await?;
        let stack = parts.stack;
        let (events, _) = broadcast::channel(EVENTS_QUEUE);
        let mut nodes = HashMap::new();
        let mut max_id = FIRST_DEVICE_NODE_ID;
        for rec in restored.nodes {
            match Node::decode(&rec) {
                Ok(node) => {
                    if !fabrics.iter().any(|f| f.network_id() == node.network) {
                        warn!(
                            "node {}: its network {:016X} is not stored; it cannot be reached",
                            node.node_id, node.network
                        );
                    }
                    // Imported test nodes have numbers no device can get: they do not count.
                    if node.node_id < MAX_OPERATIONAL_NODE_ID {
                        max_id = max_id.max(node.node_id + 1);
                    }
                    nodes.insert(node.node_id, new_entry(node));
                }
                Err(e) => warn!("skipping a stored node: {e}"),
            }
        }
        let next = restored
            .settings
            .get(SETTING_NEXT_NODE_ID)
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map(u64::from_le_bytes)
            .filter(|n| *n <= MAX_OPERATIONAL_NODE_ID)
            .unwrap_or(max_id)
            .max(max_id);
        let wifi = restored.settings.get(SETTING_WIFI).and_then(|b| decode_wifi(b));
        let thread = restored.settings.get(SETTING_THREAD).cloned();
        let stopped: Vec<u64> = restored
            .settings
            .get(SETTING_STOPPED)
            .map(|b| decode_ids(b))
            .unwrap_or_default()
            .into_iter()
            .filter(|id| fabrics.iter().any(|f| f.network_id() == *id))
            .collect();
        for id in &stopped {
            info!("network {id:016X} stays stopped until it is started");
        }
        let shared = Arc::new(Shared {
            stack,
            fabrics: std::sync::RwLock::new(fabrics),
            config,
            nodes: Mutex::new(nodes),
            events,
            storage,
            mdns,
            paa: std::sync::RwLock::new(mtsm_crypto::attestation::PaaStore::bundled()),
            commissioning: tokio::sync::Mutex::new(()),
            connecting: Semaphore::new(MAX_CONNECTING),
            next_node_id: Mutex::new(next),
            wifi: Mutex::new(wifi),
            thread: Mutex::new(thread),
            stopped: Mutex::new(stopped),
            started: Instant::now(),
            ble: std::sync::RwLock::new(None),
        });
        let c = Controller { shared };
        c.spawn_incoming(parts.incoming);
        c.spawn_session_watch();
        c.spawn_mdns_watch();
        let ids: Vec<u64> = c.lock().keys().copied().collect();
        for id in ids {
            c.spawn_node(id, None);
        }
        Ok(c)
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<u64, Entry>> {
        self.shared.nodes.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn emit(&self, e: ControllerEvent) {
        let _ = self.shared.events.send(e);
    }

    pub fn events(&self) -> broadcast::Receiver<ControllerEvent> {
        self.shared.events.subscribe()
    }

    pub fn stack(&self) -> &Stack {
        &self.shared.stack
    }

    pub fn mdns(&self) -> Option<&mtsm_discovery::mdns::Mdns> {
        self.shared.mdns.as_ref()
    }

    pub fn uptime(&self) -> Duration {
        self.shared.started.elapsed()
    }

    // -----------------------------------------------------------------------------------------
    // Networks (fabrics)

    fn fabrics(&self) -> Vec<Arc<Fabric>> {
        self.shared
            .fabrics
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The fabric of a network.
    pub fn fabric(&self, network: u64) -> Option<Arc<Fabric>> {
        self.fabrics().into_iter().find(|f| f.network_id() == network)
    }

    /// The primary network's id (the first created).
    pub fn primary_network(&self) -> u64 {
        self.fabrics().first().map(|f| f.network_id()).unwrap_or(0)
    }

    fn fabric_or_primary(&self, network: Option<u64>) -> Result<Arc<Fabric>> {
        let all = self.fabrics();
        match network {
            Some(id) => all
                .into_iter()
                .find(|f| f.network_id() == id)
                .ok_or(Error::Invalid(format!("network {id:016X} does not exist"))),
            None => all.into_iter().next().ok_or(Error::Invalid("no network".into())),
        }
    }

    fn fabric_of_node(&self, node_id: u64) -> Result<Arc<Fabric>> {
        let network = self
            .lock()
            .get(&node_id)
            .map(|e| e.node.network)
            .ok_or(Error::Invalid(format!("node {node_id} does not exist")))?;
        self.fabric(network)
            .ok_or(Error::Invalid("the node's network is gone".into()))
    }

    pub fn networks(&self) -> Vec<NetworkInfo> {
        let fabrics = self.fabrics();
        let stopped = self.stopped_networks();
        let nodes = self.lock();
        fabrics
            .iter()
            .enumerate()
            .map(|(i, f)| {
                let id = f.network_id();
                let (count, online) = nodes
                    .values()
                    .filter(|e| !e.removed && e.node.network == id)
                    .fold((0, 0), |(c, o), e| (c + 1, o + usize::from(e.available)));
                NetworkInfo {
                    id,
                    fabric_id: f.fabric_id(),
                    name: f.record.name.clone(),
                    label: f.record.label.clone(),
                    vendor_id: f.record.vendor_id,
                    controller_node_id: f.node_id(),
                    nodes: count,
                    online,
                    created_ms: f.record.created_ms,
                    primary: i == 0,
                    stopped: stopped.contains(&id),
                }
            })
            .collect()
    }

    pub fn network(&self, id: u64) -> Option<NetworkInfo> {
        self.networks().into_iter().find(|n| n.id == id)
    }

    /// Creates a network: a new fabric with its own root of trust. It is there once its key is on
    /// disk.
    pub async fn create_network(&self, name: &str, label: &str) -> Result<NetworkInfo> {
        let f = {
            let mut all = self.shared.fabrics.write().unwrap_or_else(|e| e.into_inner());
            if all.len() >= MAX_NETWORKS {
                return Err(Error::Busy("networks"));
            }
            let label = if label.is_empty() {
                self.shared.config.fabric_label.as_str()
            } else {
                label
            };
            let f = Arc::new(Fabric::create(self.shared.config.vendor_id, label, name)?);
            all.push(f.clone());
            f
        };
        let saved = self.shared.storage.save_fabric(f.network_id(), &f.record);
        if let Err(e) = on_disk(saved).await {
            self.shared
                .fabrics
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|x| x.network_id() != f.network_id());
            return Err(Error::Invalid(format!("the network could not be saved: {e}")));
        }
        info!("created network {:016X} ({name})", f.network_id());
        self.emit(ControllerEvent::NetworksChanged);
        self.network(f.network_id())
            .ok_or(Error::Invalid("network".into()))
    }

    fn replace_fabric(&self, network: u64, change: impl FnOnce(&mut FabricRecord)) -> Result<Arc<Fabric>> {
        let f = {
            let mut all = self.shared.fabrics.write().unwrap_or_else(|e| e.into_inner());
            let i = all
                .iter()
                .position(|f| f.network_id() == network)
                .ok_or(Error::Invalid("unknown network".into()))?;
            let mut rec = all[i].record.clone();
            change(&mut rec);
            let f = Arc::new(Fabric::open(rec)?);
            all[i] = f.clone();
            f
        };
        self.shared.storage.save_fabric(network, &f.record);
        self.emit(ControllerEvent::NetworksChanged);
        Ok(f)
    }

    pub fn rename_network(&self, network: u64, name: &str) -> Result<()> {
        let name: String = name.chars().take(60).collect();
        self.replace_fabric(network, |r| r.name = name).map(|_| ())
    }

    /// Removes an empty network (never the last one).
    pub fn remove_network(&self, network: u64) -> Result<()> {
        if self
            .lock()
            .values()
            .any(|e| !e.removed && e.node.network == network)
        {
            return Err(Error::Invalid(
                "the network still has devices; remove them first".into(),
            ));
        }
        {
            let mut all = self.shared.fabrics.write().unwrap_or_else(|e| e.into_inner());
            if all.len() <= 1 {
                return Err(Error::Invalid("the last network cannot be removed".into()));
            }
            let before = all.len();
            all.retain(|f| f.network_id() != network);
            if all.len() == before {
                return Err(Error::Invalid("unknown network".into()));
            }
        }
        self.shared.storage.delete_fabric(network);
        self.change_stopped(|s| s.retain(|id| *id != network));
        self.emit(ControllerEvent::NetworksChanged);
        Ok(())
    }

    fn stopped_lock(&self) -> MutexGuard<'_, Vec<u64>> {
        self.shared.stopped.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn stopped_networks(&self) -> Vec<u64> {
        self.stopped_lock().clone()
    }

    /// Whether a network is stopped on request.
    pub fn network_stopped(&self, network: u64) -> bool {
        self.stopped_lock().contains(&network)
    }

    /// Whether a node's network is stopped.
    fn node_stopped(&self, node_id: u64) -> bool {
        let network = self.lock().get(&node_id).map(|e| e.node.network);
        network.is_some_and(|n| self.network_stopped(n))
    }

    /// Changes the stopped networks and stores them when they changed; whether they did.
    fn change_stopped(&self, change: impl FnOnce(&mut Vec<u64>)) -> bool {
        let mut st = self.stopped_lock();
        let before = st.clone();
        change(&mut st);
        if *st == before {
            return false;
        }
        let bytes: Vec<u8> = st.iter().flat_map(|id| id.to_le_bytes()).collect();
        self.shared
            .storage
            .save_setting(SETTING_STOPPED, (!bytes.is_empty()).then_some(bytes));
        true
    }

    /// The nodes of a network with their wake-ups; `lost` marks their subscriptions as gone.
    fn nodes_of_network(&self, network: u64, lost: bool) -> Vec<(u64, Arc<Notify>)> {
        self.lock()
            .iter_mut()
            .filter(|(_, e)| !e.removed && e.node.network == network)
            .map(|(id, e)| {
                if lost {
                    e.lost = true;
                    e.asked = true;
                }
                (*id, e.wake.clone())
            })
            .collect()
    }

    /// Ends every session with the nodes and wakes their tasks; the devices are told, so their
    /// subscriptions end with the sessions.
    fn drop_sessions(&self, nodes: &[(u64, Arc<Notify>)]) {
        for (id, wake) in nodes {
            for s in self.shared.stack.sessions_of(*id) {
                self.shared.stack.close(s, true);
            }
            wake.notify_one();
        }
    }

    /// Stops a network: its nodes' sessions end (the devices are told), they are unavailable
    /// and nothing connects to them until the network is started, also when the controller
    /// starts again (it is stored). The nodes, keys and caches stay. `false`: it was stopped.
    pub fn stop_network(&self, network: u64) -> Result<bool> {
        if self.fabric(network).is_none() {
            return Err(Error::Invalid("unknown network".into()));
        }
        if !self.change_stopped(|s| {
            if !s.contains(&network) {
                s.push(network);
            }
        }) {
            return Ok(false);
        }
        let nodes = self.nodes_of_network(network, true);
        self.drop_sessions(&nodes);
        for (id, _) in &nodes {
            self.set_available(*id, false);
        }
        info!("network {network:016X} stopped ({} nodes)", nodes.len());
        self.emit(ControllerEvent::NetworksChanged);
        Ok(true)
    }

    /// Starts a stopped network: its nodes are connected again. `false`: it was running.
    pub fn start_network(&self, network: u64) -> Result<bool> {
        if self.fabric(network).is_none() {
            return Err(Error::Invalid("unknown network".into()));
        }
        if !self.change_stopped(|s| s.retain(|id| *id != network)) {
            return Ok(false);
        }
        let nodes = self.nodes_of_network(network, false);
        for (_, wake) in &nodes {
            wake.notify_one();
        }
        info!("network {network:016X} started ({} nodes)", nodes.len());
        self.emit(ControllerEvent::NetworksChanged);
        Ok(true)
    }

    /// Restarts a network: a stopped one is started; on a running one every node's session
    /// ends (the device is told) and its task connects and subscribes again at once.
    pub fn restart_network(&self, network: u64) -> Result<()> {
        if self.start_network(network)? {
            return Ok(());
        }
        let nodes = self.nodes_of_network(network, true);
        self.drop_sessions(&nodes);
        info!("network {network:016X} restarted ({} nodes)", nodes.len());
        Ok(())
    }

    /// The fabric record of a network, for backups.
    pub fn fabric_record(&self, network: u64) -> Option<FabricRecord> {
        self.fabric(network).map(|f| f.record.clone())
    }

    /// Changes the label a network's fabric carries on its nodes (at most 32 characters).
    pub async fn set_fabric_label(&self, network: u64, label: &str) -> Result<()> {
        let label: String = label.chars().take(32).collect();
        let l = label.clone();
        self.replace_fabric(network, |r| r.label = l)?;
        for id in self.node_ids_of(network) {
            if let Some(s) = self.session_of(id) {
                let _ = im::invoke(
                    &self.shared.stack,
                    s,
                    CommandPath::new(0, oc::ID, oc::UPDATE_FABRIC_LABEL),
                    Value::structure([(0, Value::Str(label.clone()))]),
                    None,
                    5000,
                )
                .await;
            }
        }
        Ok(())
    }

    pub fn set_wifi_credentials(&self, ssid: &str, password: &str) {
        let v = (ssid.as_bytes().to_vec(), password.as_bytes().to_vec());
        self.shared
            .storage
            .save_setting(SETTING_WIFI, Some(encode_wifi(&v.0, &v.1)));
        *self.shared.wifi.lock().unwrap_or_else(|e| e.into_inner()) = Some(v);
        self.emit(ControllerEvent::CredentialsChanged);
    }

    pub fn clear_wifi_credentials(&self) {
        self.shared.storage.save_setting(SETTING_WIFI, None);
        *self.shared.wifi.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.emit(ControllerEvent::CredentialsChanged);
    }

    pub fn set_thread_dataset(&self, dataset: Vec<u8>) {
        self.shared
            .storage
            .save_setting(SETTING_THREAD, Some(dataset.clone()));
        *self.shared.thread.lock().unwrap_or_else(|e| e.into_inner()) = Some(dataset);
        self.emit(ControllerEvent::CredentialsChanged);
    }

    pub fn clear_thread_dataset(&self) {
        self.shared.storage.save_setting(SETTING_THREAD, None);
        *self.shared.thread.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.emit(ControllerEvent::CredentialsChanged);
    }

    /// The Wi-Fi network name set, if any (the password is never read back).
    pub fn wifi_ssid(&self) -> Option<String> {
        self.shared
            .wifi
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|(s, _)| String::from_utf8_lossy(s).into_owned())
    }

    /// The Thread dataset set, if any.
    pub fn thread_dataset(&self) -> Option<Vec<u8>> {
        self.shared
            .thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn thread_dataset_set(&self) -> bool {
        self.shared
            .thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    /// Adds PAA roots downloaded from the DCL.
    pub fn add_paa(&self, der: &[u8]) -> Result<()> {
        let mut p = self.shared.paa.write().unwrap_or_else(|e| e.into_inner());
        p.add_der(der, false).map_err(|e| Error::Invalid(e.to_string()))
    }

    // -----------------------------------------------------------------------------------------
    // Nodes as listeners see them

    pub fn node_ids(&self) -> Vec<u64> {
        let mut v: Vec<u64> = self
            .lock()
            .iter()
            .filter(|(_, e)| !e.removed)
            .map(|(k, _)| *k)
            .collect();
        v.sort_unstable();
        v
    }

    /// The nodes of one network.
    pub fn node_ids_of(&self, network: u64) -> Vec<u64> {
        let mut v: Vec<u64> = self
            .lock()
            .iter()
            .filter(|(_, e)| !e.removed && e.node.network == network)
            .map(|(k, _)| *k)
            .collect();
        v.sort_unstable();
        v
    }

    /// The network a node is on.
    pub fn network_of(&self, node_id: u64) -> Option<u64> {
        self.lock()
            .get(&node_id)
            .filter(|e| !e.removed)
            .map(|e| e.node.network)
    }

    /// Runs `f` on a node's cache without copying it.
    pub fn with_node<R>(&self, node_id: u64, f: impl FnOnce(&Node, &NodeStatus) -> R) -> Option<R> {
        let nodes = self.lock();
        let e = nodes.get(&node_id).filter(|e| !e.removed)?;
        let status = status_of(e);
        Some(f(&e.node, &status))
    }

    pub fn node_status(&self, node_id: u64) -> Option<NodeStatus> {
        self.lock().get(&node_id).filter(|e| !e.removed).map(status_of)
    }

    pub fn is_available(&self, node_id: u64) -> bool {
        self.lock()
            .get(&node_id)
            .is_some_and(|e| e.available && !e.removed)
    }

    fn session_of(&self, node_id: u64) -> Option<SessionKey> {
        self.lock()
            .get(&node_id)
            .and_then(|e| e.session)
            .filter(|s| self.shared.stack.is_open(*s))
    }

    /// The session to talk to a node now; `NodeNotReady` when there is none.
    fn ready_session(&self, node_id: u64) -> Result<SessionKey> {
        let exists = self.lock().get(&node_id).is_some_and(|e| !e.removed);
        if !exists {
            return Err(Error::Invalid(format!("node {node_id} does not exist")));
        }
        if self.node_stopped(node_id) {
            return Err(Error::Invalid("the node's network is stopped".into()));
        }
        self.session_of(node_id).ok_or(Error::SessionClosed)
    }

    /// A failed exchange may mean the device is gone: the node's task checks.
    fn suspect(&self, node_id: u64, e: &Error) {
        if matches!(e, Error::NoAck | Error::SessionClosed | Error::Timeout(_)) {
            let wake = self.lock().get_mut(&node_id).map(|en| {
                en.lost = true;
                en.wake.clone()
            });
            if let Some(w) = wake {
                w.notify_one();
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Interactions

    /// Invokes a command on a node's endpoint.
    #[allow(clippy::too_many_arguments)]
    pub async fn invoke(
        &self,
        node_id: u64,
        endpoint: u16,
        cluster: u32,
        command: u32,
        fields: Value,
        timed_ms: Option<u16>,
        processing_ms: Option<u64>,
    ) -> Result<InvokeOutcome> {
        let s = self.ready_session(node_id)?;
        let r = im::invoke(
            &self.shared.stack,
            s,
            CommandPath::new(endpoint, cluster, command),
            fields,
            timed_ms,
            processing_ms.unwrap_or(crate::exchange::mrp::PROCESSING_MS),
        )
        .await;
        if let Err(e) = &r {
            self.suspect(node_id, e);
        }
        r
    }

    /// Reads attributes; the values also update the cache (and so tell listeners).
    pub async fn read(
        &self,
        node_id: u64,
        paths: Vec<AttributePath>,
        fabric_filtered: bool,
    ) -> Result<Vec<(AttrKey, Value)>> {
        let s = self.ready_session(node_id)?;
        let interest = Interest {
            attributes: paths,
            fabric_filtered,
            ..Interest::default()
        };
        let mut batch = Batch::default();
        let mut out: BTreeMap<AttrKey, Value> = BTreeMap::new();
        let me = self.clone();
        let r = im::read_with(&self.shared.stack, s, &interest, |chunk| {
            let mut tmp = Node::default();
            let mut tb = Batch::default();
            tmp.apply(&mut tb, chunk.clone());
            for (k, v) in tmp.attributes {
                out.insert(k, v);
            }
            // Fabric-filtered reads match what the subscription keeps.
            if fabric_filtered {
                let mut nodes = me.lock();
                if let Some(e) = nodes.get_mut(&node_id) {
                    e.node.apply(&mut batch, chunk);
                }
            }
        })
        .await;
        if fabric_filtered {
            let changes = self
                .lock()
                .get_mut(&node_id)
                .map(|e| match &r {
                    Ok(()) => e.node.finish_read(batch),
                    Err(_) => e.node.finish_broken(batch),
                })
                .unwrap_or_default();
            self.publish(node_id, changes, false);
        }
        if let Err(e) = r {
            self.suspect(node_id, &e);
            return Err(e);
        }
        Ok(out.into_iter().collect())
    }

    pub async fn write(
        &self,
        node_id: u64,
        items: Vec<WriteItem>,
        timed_ms: Option<u16>,
    ) -> Result<Vec<(AttributePath, Status)>> {
        let s = self.ready_session(node_id)?;
        let r = im::write(&self.shared.stack, s, &items, timed_ms).await;
        if let Err(e) = &r {
            self.suspect(node_id, e);
        }
        r
    }

    /// Whether the node answers now (a read of one attribute).
    pub async fn ping(&self, node_id: u64) -> bool {
        let Ok(s) = self.ready_session(node_id) else {
            return false;
        };
        im::read_attribute(
            &self.shared.stack,
            s,
            0,
            crate::clusters::basic::ID,
            crate::clusters::basic::VENDOR_ID,
        )
        .await
        .is_ok()
    }

    /// The node's addresses: from mDNS when it answers, else the last known.
    pub async fn node_addresses(&self, node_id: u64, prefer_cache: bool) -> Vec<SocketAddr> {
        let cached = self
            .lock()
            .get(&node_id)
            .map(|e| e.node.addresses.clone())
            .unwrap_or_default();
        if prefer_cache && !cached.is_empty() {
            return cached;
        }
        let Ok(fabric) = self.fabric_of_node(node_id) else {
            return cached;
        };
        match &self.shared.mdns {
            Some(m) => match m
                .resolve_operational(fabric.compressed_fabric_id, node_id, Duration::from_secs(3))
                .await
            {
                Some(op) if !op.addresses.is_empty() => op.addresses,
                _ => cached,
            },
            None => cached,
        }
    }

    /// Reads every attribute again (an interview).
    pub async fn interview(&self, node_id: u64) -> Result<()> {
        if self.node_stopped(node_id) {
            return Err(Error::Invalid("the node's network is stopped".into()));
        }
        let (tx, rx) = oneshot::channel();
        let wake = {
            let mut nodes = self.lock();
            let e = nodes
                .get_mut(&node_id)
                .filter(|e| !e.removed)
                .ok_or(Error::Invalid("unknown node".into()))?;
            e.resubscribe_full = true;
            e.asked = true;
            e.lost = true;
            e.interviewed = Some(tx);
            e.wake.clone()
        };
        wake.notify_one();
        match tokio::time::timeout(INTERVIEW_TIMEOUT, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err(Error::Shutdown),
            Err(_) => Err(Error::Timeout("interview")),
        }
    }

    /// Opens a commissioning window on the node for another administrator (multi-admin).
    pub async fn open_commissioning_window(
        &self,
        node_id: u64,
        timeout_s: u16,
        iterations: u32,
        discriminator: Option<u16>,
    ) -> Result<WindowCodes> {
        let s = self.ready_session(node_id)?;
        let (vendor_id, product_id) = self
            .with_node(node_id, |n, _| {
                (n.vendor_id().unwrap_or(0), n.product_id().unwrap_or(0))
            })
            .unwrap_or((0, 0));
        let passcode =
            mtsm_discovery::setup_payload::random_passcode().map_err(|e| Error::Crypto(e.to_string()))?;
        let discriminator = discriminator.unwrap_or_else(|| crate::cr::random_u16() & 0x0fff);
        let iterations = iterations.clamp(1000, 100_000);
        let salt: [u8; 32] = crate::cr::random();
        let verifier =
            tokio::task::spawn_blocking(move || mtsm_crypto::spake2p::verifier(passcode, &salt, iterations))
                .await
                .map_err(|e| Error::Crypto(e.to_string()))?;
        let timeout_s = timeout_s.clamp(180, 900);
        let fields = Value::structure([
            (0, Value::UInt(u64::from(timeout_s))),
            (1, Value::Bytes(verifier.to_vec())),
            (2, Value::UInt(u64::from(discriminator))),
            (3, Value::UInt(u64::from(iterations))),
            (4, Value::Bytes(salt.to_vec())),
        ]);
        let r = im::invoke(
            &self.shared.stack,
            s,
            CommandPath::new(0, ac::ID, ac::OPEN_COMMISSIONING_WINDOW),
            fields,
            Some(im::DEFAULT_TIMED_MS),
            5000,
        )
        .await;
        if let Err(e) = &r {
            self.suspect(node_id, e);
        }
        r?;
        use mtsm_discovery::setup_payload as sp;
        let payload = sp::SetupPayload {
            version: 0,
            vendor_id,
            product_id,
            flow: sp::CommissioningFlow::Standard,
            capabilities: Some(sp::DiscoveryCapabilities(sp::DiscoveryCapabilities::ON_NETWORK)),
            discriminator: sp::Discriminator::Long(discriminator),
            passcode,
            extra: Vec::new(),
        };
        let codes = |e: sp::Error| Error::Invalid(format!("setup code: {e}"));
        Ok(WindowCodes {
            passcode,
            discriminator,
            manual_code: payload.to_manual().map_err(codes)?,
            qr_code: payload.to_qr().map_err(codes)?,
            vendor_id,
            product_id,
            timeout_s,
        })
    }

    /// Removes a node: tells it to leave mtsm's fabric (when it answers) and forgets it. Once
    /// begun it goes on to its end, also when the caller stops waiting.
    pub async fn remove_node(&self, node_id: u64) -> Result<()> {
        let (session, fabric_index) = {
            let mut nodes = self.lock();
            let e = nodes
                .get_mut(&node_id)
                .filter(|e| !e.removed)
                .ok_or(Error::Invalid("unknown node".into()))?;
            e.removed = true;
            e.wake.notify_one();
            (
                e.session,
                e.node.fabric_index.or_else(|| current_fabric_index(&e.node)),
            )
        };
        self.emit(ControllerEvent::NodeRemoved(node_id));
        let me = self.clone();
        tokio::spawn(async move { me.let_go(node_id, session, fabric_index).await })
            .await
            .map_err(|_| Error::Shutdown)
    }

    /// The rest of a removal: the device leaves the fabric, its record goes.
    async fn let_go(&self, node_id: u64, session: Option<SessionKey>, fabric_index: Option<u8>) {
        if let (Some(s), Some(fi)) = (session, fabric_index)
            && self.shared.stack.is_open(s)
        {
            let r = im::invoke(
                &self.shared.stack,
                s,
                CommandPath::new(0, oc::ID, oc::REMOVE_FABRIC),
                Value::structure([(0, Value::UInt(u64::from(fi)))]),
                None,
                5000,
            )
            .await;
            if let Err(e) = r {
                debug!("node {node_id}: RemoveFabric: {e}");
            }
        }
        if let Some(s) = session {
            self.shared.stack.close(s, false);
        }
        self.lock().remove(&node_id);
        self.shared.storage.delete_node(node_id);
        self.emit(ControllerEvent::NetworksChanged);
    }

    /// Adds a node from a stored record (a test node, or a restore).
    pub fn import_node(&self, mut node: Node) -> Result<()> {
        let id = node.node_id;
        if self.fabric(node.network).is_none() {
            node.network = self.primary_network();
        }
        {
            let mut nodes = self.lock();
            if nodes.contains_key(&id) {
                return Err(Error::Invalid(format!("node {id} exists")));
            }
            if nodes.len() >= MAX_NODES {
                return Err(Error::Busy("nodes"));
            }
            self.shared.storage.save_node(id, node.encode());
            nodes.insert(id, new_entry(node));
        }
        self.emit(ControllerEvent::NodeAdded(id));
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Commissioning

    /// Looks for devices in commissioning mode on the IP network.
    pub async fn discover(
        &self,
        filter: DeviceFilter,
        timeout: Duration,
    ) -> Vec<mtsm_discovery::mdns::CommissionableNode> {
        use mtsm_discovery::mdns::CommissionableFilter as F;
        let Some(m) = &self.shared.mdns else {
            return Vec::new();
        };
        let f = match filter {
            DeviceFilter::Any => F::Any,
            DeviceFilter::LongDiscriminator(d) => F::LongDiscriminator(d),
            DeviceFilter::ShortDiscriminator(d) => F::ShortDiscriminator(d),
            DeviceFilter::Vendor(v) => F::Vendor(v),
            DeviceFilter::DeviceType(t) => F::DeviceType(t),
        };
        m.browse_commissionable(f, timeout).await
    }

    fn allocate_node_id(&self) -> u64 {
        let mut next = self.shared.next_node_id.lock().unwrap_or_else(|e| e.into_inner());
        let nodes = self.lock();
        let mut id = (*next).max(FIRST_DEVICE_NODE_ID);
        while id == CONTROLLER_NODE_ID || nodes.contains_key(&id) {
            id += 1;
        }
        *next = id + 1;
        self.shared
            .storage
            .save_setting(SETTING_NEXT_NODE_ID, Some((id + 1).to_le_bytes().to_vec()));
        id
    }

    /// Commissions the device a setup code (QR or manual) belongs to.
    pub async fn commission_code(&self, code: &str, opts: CommissionOptions) -> Result<u64> {
        let payload = mtsm_discovery::setup_payload::parse(code).map_err(|e| Error::Commissioning {
            step: "setup code",
            reason: e.to_string(),
        })?;
        let filter = match payload.discriminator {
            mtsm_discovery::setup_payload::Discriminator::Long(d) => DeviceFilter::LongDiscriminator(d),
            mtsm_discovery::setup_payload::Discriminator::Short(d) => DeviceFilter::ShortDiscriminator(d),
        };
        self.commission(payload.passcode, filter, opts).await
    }

    /// Commissions a device in commissioning mode on the network by its passcode.
    pub async fn commission(
        &self,
        passcode: u32,
        filter: DeviceFilter,
        opts: CommissionOptions,
    ) -> Result<u64> {
        let target = opts.target.unwrap_or_else(|| self.primary_network());
        if self.network_stopped(target) {
            return Err(Error::Invalid("the network is stopped".into()));
        }
        let _one = self.shared.commissioning.lock().await;
        let op = opts.op;
        let progress = |step: Step| {
            let _ = self
                .shared
                .events
                .send(ControllerEvent::Commissioning { op, step });
        };
        progress(Step::Connecting);
        let timeout = opts
            .discovery_timeout
            .unwrap_or(DISCOVERY_TIMEOUT)
            .min(MAX_DISCOVERY_TIMEOUT);
        // Where the device is: a given address, the network (mDNS) or Bluetooth, whichever finds
        // it first.
        let found = match opts.address {
            Some(a) => Found::Ip(vec![vec![a]]),
            None => {
                let ble = if opts.network_only { None } else { self.bluetooth() };
                let scan = ble_filter(filter);
                match (ble, scan) {
                    (Some(central), Some(scan)) => {
                        tokio::select! {
                            n = self.discover_until_found(filter, timeout) => {
                                if n.is_empty() {
                                    // mDNS gave up first: Bluetooth may still find it.
                                    match central.scan(scan, timeout).await {
                                        Ok(d) => d.into_iter().next().map_or(Found::Nothing, |d| Found::Ble(central.clone(), d)),
                                        Err(e) => {
                                            debug!("Bluetooth scan: {e}");
                                            Found::Nothing
                                        }
                                    }
                                } else {
                                    Found::Ip(n)
                                }
                            }
                            d = central.scan(scan.clone(), timeout) => match d {
                                Ok(d) if !d.is_empty() => d.into_iter().next().map_or(Found::Nothing, |d| Found::Ble(central.clone(), d)),
                                Ok(_) => Found::Ip(self.discover_until_found(filter, Duration::from_secs(3)).await),
                                Err(e) => {
                                    debug!("Bluetooth scan: {e}");
                                    Found::Ip(self.discover_until_found(filter, timeout).await)
                                }
                            },
                        }
                    }
                    _ => Found::Ip(self.discover_until_found(filter, timeout).await),
                }
            }
        };
        let (pase, link) = match found {
            Found::Ip(candidates) if !candidates.is_empty() => {
                (self.pase_ip(&candidates, passcode).await?, None)
            }
            Found::Ble(central, device) => {
                info!("commissioning {} over Bluetooth", device.address);
                let link = BleLink::open(&self.shared.stack, &central, &device).await?;
                match crate::pase::establish(&self.shared.stack, Channel::Link(link.id), passcode).await {
                    Ok(k) => (k, Some(link)),
                    Err(e) => {
                        link.close().await;
                        return Err(e);
                    }
                }
            }
            _ => {
                return Err(Error::Commissioning {
                    step: "discovery",
                    reason: if opts.network_only || self.bluetooth().is_none() {
                        "no device in commissioning mode was found on the network".into()
                    } else {
                        "no device in commissioning mode was found on the network or over Bluetooth".into()
                    },
                });
            }
        };
        let fabric = match self.fabric_or_primary(opts.target) {
            Ok(f) => f,
            Err(e) => {
                self.shared.stack.close(pase, true);
                if let Some(l) = link {
                    l.close().await;
                }
                return Err(e);
            }
        };
        let r = self
            .commission_on(pase, link.is_some(), opts.network, fabric, op)
            .await;
        if let Some(l) = link {
            l.close().await;
        }
        r
    }

    /// Looks on the network until a matching device answers or `timeout` passes; the addresses of
    /// each device found.
    async fn discover_until_found(&self, filter: DeviceFilter, timeout: Duration) -> Vec<Vec<SocketAddr>> {
        let found = self.discover(filter, timeout).await;
        found
            .into_iter()
            .map(|n| n.addresses)
            .filter(|a| !a.is_empty())
            .collect()
    }

    /// PASE with the first of the devices that knows the passcode. A device that refuses ends
    /// nothing but its own turn: anybody can announce a device that matches a setup code.
    async fn pase_ip(&self, devices: &[Vec<SocketAddr>], passcode: u32) -> Result<SessionKey> {
        let mut last = Error::Timeout("PASE");
        for addresses in devices.iter().take(MAX_CANDIDATES) {
            match self.pase_device(addresses, passcode).await {
                Ok(k) => return Ok(k),
                // A refusal tells a person more than a silence after it.
                Err(e) if matches!(&last, Error::Commissioning { .. }) => debug!("PASE: {e}"),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    async fn pase_device(&self, addresses: &[SocketAddr], passcode: u32) -> Result<SessionKey> {
        let mut last = None;
        for a in addresses.iter().take(MAX_CONNECT_ADDRESSES) {
            match tokio::time::timeout(
                PASE_TIMEOUT,
                crate::pase::establish(&self.shared.stack, Channel::Udp(*a), passcode),
            )
            .await
            {
                Ok(Ok(k)) => return Ok(k),
                Ok(Err(e)) => {
                    debug!("PASE to {a}: {e}");
                    let wrong_code = matches!(&e, Error::Commissioning { .. });
                    last = Some(e);
                    if wrong_code {
                        break;
                    }
                }
                Err(_) => last = Some(Error::Timeout("PASE")),
            }
        }
        Err(last.unwrap_or(Error::Timeout("PASE")))
    }

    /// Lets the controller commission over Bluetooth (Linux with BlueZ).
    pub fn set_bluetooth(&self, central: mtsm_discovery::ble::Central) {
        *self.shared.ble.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(central));
    }

    pub fn bluetooth_available(&self) -> bool {
        self.bluetooth().is_some()
    }

    fn bluetooth(&self) -> Option<Arc<mtsm_discovery::ble::Central>> {
        self.shared.ble.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    async fn commission_on(
        &self,
        pase: SessionKey,
        over_ble: bool,
        network: Option<NetworkCredentials>,
        fabric: Arc<Fabric>,
        op: u64,
    ) -> Result<u64> {
        if self.lock().len() >= MAX_NODES {
            self.shared.stack.close(pase, true);
            return Err(Error::Busy("nodes"));
        }
        let node_id = self.allocate_node_id();
        // The ones given for this device first, then the stored Wi-Fi and Thread ones.
        let mut networks: Vec<NetworkCredentials> = network.into_iter().collect();
        if let Some((s, p)) = self.shared.wifi.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            networks.push(NetworkCredentials::WiFi { ssid: s, password: p });
        }
        if let Some(dataset) = self
            .shared
            .thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            networks.push(NetworkCredentials::Thread { dataset });
        }
        let me = self.clone();
        let cfid = fabric.compressed_fabric_id;
        let resolve = move |id: u64| -> commission::futures_lite::BoxResolve {
            let me = me.clone();
            Box::pin(async move {
                match &me.shared.mdns {
                    Some(m) => m
                        .resolve_operational(cfid, id, Duration::from_secs(10))
                        .await
                        .map(|o| o.addresses)
                        .unwrap_or_default(),
                    None => Vec::new(),
                }
            })
        };
        let progress = |step: Step| {
            let _ = self
                .shared
                .events
                .send(ControllerEvent::Commissioning { op, step });
        };
        let label = fabric.record.label.clone();
        let paa = self.shared.paa.read().unwrap_or_else(|e| e.into_inner()).clone();
        let req = commission::Request {
            stack: &self.shared.stack,
            fabric: &fabric,
            paa: &paa,
            pase,
            over_ble,
            node_id,
            networks,
            attestation: self.shared.config.attestation,
            country: self.shared.config.country,
            fabric_label: Some(label),
            resolve: &resolve,
            progress: &progress,
        };
        let done = commission::commission(&req).await?;
        let mut node = Node::new(node_id, now_ms());
        node.network = fabric.network_id();
        node.note_address(done.address);
        node.attestation_notes = done
            .attestation_failures
            .into_iter()
            .take(crate::node::MAX_ATTESTATION_NOTES)
            .collect();
        node.fabric_index = done.fabric_index;
        // The device is on the network from here on: this goes on to its end also when the caller
        // stops waiting.
        let me = self.clone();
        tokio::spawn(async move { me.take_in(node, done.case).await })
            .await
            .map_err(|_| Error::Shutdown)??;
        Ok(node_id)
    }

    /// Takes a device that has joined into the list: saves it, reads it, and tells listeners. One
    /// that cannot be saved would be lost at the next start, so it leaves the network again.
    async fn take_in(&self, node: Node, case: SessionKey) -> Result<()> {
        let node_id = node.node_id;
        let (tx, interviewed) = oneshot::channel();
        let saved = {
            let mut nodes = self.lock();
            let saved = self.shared.storage.save_node(node_id, node.encode());
            let mut entry = new_entry(node);
            entry.interviewed = Some(tx);
            entry.resubscribe_full = true;
            entry.session = Some(case);
            nodes.insert(node_id, entry);
            saved
        };
        if let Err(e) = on_disk(saved).await {
            let _ = self.remove_node(node_id).await;
            return Err(Error::Commissioning {
                step: "saving",
                reason: format!("the device could not be saved ({e}), so it was removed again"),
            });
        }
        self.spawn_node(node_id, Some(case));
        // Its first subscription, or the time it may take, comes before the news of it.
        match tokio::time::timeout(INTERVIEW_TIMEOUT, interviewed).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(e))) => warn!("node {node_id}: first subscription failed: {e}; it keeps trying"),
            _ => warn!("node {node_id}: the interview did not finish in time; it keeps trying"),
        }
        self.emit(ControllerEvent::NodeAdded(node_id));
        self.emit(ControllerEvent::NetworksChanged);
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Background tasks

    fn spawn_incoming(&self, mut incoming: mpsc::Receiver<Exchange>) {
        let me = self.clone();
        tokio::spawn(async move {
            while let Some(ex) = incoming.recv().await {
                let me = me.clone();
                tokio::spawn(async move { me.on_incoming(ex).await });
            }
        });
    }

    async fn on_incoming(&self, ex: Exchange) {
        let Some(info) = self.shared.stack.session_info(ex.session()) else {
            return;
        };
        let node_id = info.peer_node_id;
        let known = {
            let nodes = self.lock();
            nodes.get(&node_id).and_then(|e| e.subscription.map(|s| s.id))
        };
        let mut batch = Batch::default();
        let me = self.clone();
        let r = im::take_report(
            ex,
            |id| known == Some(id),
            |chunk| {
                let mut nodes = me.lock();
                if let Some(e) = nodes.get_mut(&node_id) {
                    e.node.apply(&mut batch, chunk);
                }
            },
        )
        .await;
        let changes = {
            let mut nodes = self.lock();
            match nodes.get_mut(&node_id) {
                Some(e) => {
                    if r.is_ok() {
                        e.last_report = Some(Instant::now());
                        // The session may have followed the device to a new address.
                        if let Channel::Udp(a) = info.channel
                            && e.node.addresses.first() != Some(&a)
                        {
                            e.node.note_address(a);
                        }
                        e.node.finish(batch)
                    } else {
                        e.node.finish_broken(batch)
                    }
                }
                None => Vec::new(),
            }
        };
        if let Err(e) = r {
            debug!("node {node_id}: report: {e}");
            // What was still to come is asked for with a new subscription.
            self.suspect(node_id, &e);
        }
        self.publish(node_id, changes, true);
    }

    /// Tells listeners what a report changed and schedules writing the node. `live`: a report
    /// the device sent by itself, where a StartUp or ShutDown event means it restarts now (a
    /// subscription's priming report also carries the ones from its log).
    fn publish(&self, node_id: u64, changes: Vec<Change>, live: bool) {
        if changes.is_empty() {
            return;
        }
        let mut delay = VALUE_FLUSH;
        let mut structural = false;
        let mut restart = false;
        for c in changes {
            match c {
                Change::Attribute { key, value } => {
                    if key.1 == crate::clusters::descriptor::ID || key.1 == crate::clusters::basic::ID {
                        structural = true;
                    }
                    self.emit(ControllerEvent::Attribute { node_id, key, value });
                }
                Change::Event(event) => {
                    delay = EVENT_FLUSH;
                    if live
                        && event.cluster == crate::clusters::basic::ID
                        && (event.event == crate::clusters::basic::EVENT_SHUT_DOWN
                            || event.event == crate::clusters::basic::EVENT_START_UP)
                    {
                        restart = true;
                    }
                    self.emit(ControllerEvent::Event { node_id, event });
                }
                Change::EndpointAdded(endpoint) => {
                    structural = true;
                    self.emit(ControllerEvent::EndpointAdded { node_id, endpoint });
                }
                Change::EndpointRemoved(endpoint) => {
                    structural = true;
                    self.emit(ControllerEvent::EndpointRemoved { node_id, endpoint });
                }
            }
        }
        if structural {
            delay = STRUCTURE_FLUSH;
            self.emit(ControllerEvent::NodeUpdated(node_id));
        }
        self.schedule_flush(node_id, delay);
        if restart {
            // A device that restarts drops its subscriptions: subscribe again shortly.
            let me = self.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let wake = me.lock().get_mut(&node_id).map(|e| {
                    e.lost = true;
                    e.wake.clone()
                });
                if let Some(w) = wake {
                    w.notify_one();
                }
            });
        }
    }

    /// Has the node written to storage within `delay`; a write already due sooner covers it.
    fn schedule_flush(&self, node_id: u64, delay: Duration) {
        let due = tokio::time::Instant::now() + delay;
        let mut nodes = self.lock();
        let Some(e) = nodes.get_mut(&node_id) else { return };
        if let Some((at, task)) = &e.flush {
            if *at <= due {
                return;
            }
            task.abort();
        }
        let me = self.clone();
        let task = tokio::spawn(async move {
            tokio::time::sleep_until(due).await;
            me.flush_now(node_id);
        });
        e.flush = Some((due, task.abort_handle()));
    }

    fn flush_now(&self, node_id: u64) {
        let rec = {
            let mut nodes = self.lock();
            let Some(e) = nodes.get_mut(&node_id).filter(|e| !e.removed) else {
                return;
            };
            if let Some((_, task)) = e.flush.take() {
                task.abort();
            }
            e.node.encode()
        };
        self.shared.storage.save_node(node_id, rec);
    }

    /// Writes every node now (before the program stops).
    pub fn flush_all(&self) {
        for id in self.node_ids() {
            self.flush_now(id);
        }
    }

    fn spawn_session_watch(&self) {
        let me = self.clone();
        let mut rx = self.shared.stack.session_events();
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(SessionEvent::Closed { key, peer_node_id }) => {
                        let wake = me.lock().get_mut(&peer_node_id).and_then(|e| {
                            if e.session == Some(key) {
                                e.lost = true;
                                Some(e.wake.clone())
                            } else {
                                None
                            }
                        });
                        if let Some(w) = wake {
                            w.notify_one();
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    fn spawn_mdns_watch(&self) {
        let Some(m) = self.shared.mdns.clone() else { return };
        let me = self.clone();
        tokio::spawn(async move {
            let mut rx = m.operational_events();
            loop {
                match rx.recv().await {
                    Ok(op) => me.on_announced(&op),
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    /// A device announced itself on the network.
    fn on_announced(&self, op: &mtsm_discovery::mdns::OperationalNode) {
        let (wake, probe) = {
            let mut nodes = self.lock();
            let Some(e) = nodes
                .get_mut(&op.node_id)
                .filter(|e| e.node.network == op.compressed_fabric_id)
            else {
                return;
            };
            for a in op.addresses.iter().rev() {
                e.node.note_announced(*a);
            }
            let current = e
                .session
                .and_then(|s| self.shared.stack.session_info(s))
                .map(|i| i.channel);
            if let (Some(Channel::Udp(cur)), Some(first)) = (&current, op.addresses.first())
                && !op.addresses.contains(cur)
                && let Some(s) = e.session
            {
                self.shared.stack.offer_channel(s, Channel::Udp(*first));
            }
            match e.state {
                ConnState::Waiting => (e.wake.clone(), false),
                // A device announces itself when it starts: an online node that announces may
                // have restarted and lost its session. One read tells, at most once a minute
                // per node.
                ConnState::Online if e.last_probe.is_none_or(|t| t.elapsed() >= PROBE_EVERY) => {
                    e.last_probe = Some(Instant::now());
                    (e.wake.clone(), true)
                }
                _ => return,
            }
        };
        if !probe {
            wake.notify_one();
            return;
        }
        let me = self.clone();
        let id = op.node_id;
        tokio::spawn(async move {
            if !me.ping(id).await {
                debug!("node {id}: announced itself and did not answer; reconnecting");
                me.suspect(id, &Error::NoAck);
            }
        });
    }

    fn set_state(&self, node_id: u64, state: ConnState) {
        if let Some(e) = self.lock().get_mut(&node_id) {
            e.state = state;
        }
    }

    fn set_available(&self, node_id: u64, available: bool) {
        let changed = {
            let mut nodes = self.lock();
            match nodes.get_mut(&node_id) {
                Some(e) if e.available != available && !e.removed => {
                    e.available = available;
                    true
                }
                _ => false,
            }
        };
        if changed {
            self.emit(ControllerEvent::Availability { node_id, available });
        }
    }

    fn spawn_node(&self, node_id: u64, session: Option<SessionKey>) {
        let me = self.clone();
        tokio::spawn(async move { me.node_task(node_id, session).await });
    }

    /// The next address to try: the one mDNS puts first, then the one the node last answered at,
    /// then the others, also those announced since the connecting began.
    fn next_address(&self, node_id: u64, found: &[SocketAddr], tried: &[SocketAddr]) -> Option<SocketAddr> {
        if tried.len() >= MAX_CONNECT_ADDRESSES {
            return None;
        }
        let nodes = self.lock();
        let known = nodes.get(&node_id).map_or(&[][..], |e| &e.node.addresses);
        let new = |a: &&SocketAddr| !tried.contains(a);
        found.iter().take(1).chain(known).chain(found).find(new).copied()
    }

    /// Connects (CASE) to a node.
    async fn connect(&self, node_id: u64) -> Result<SessionKey> {
        let fabric = self.fabric_of_node(node_id)?;
        let mut addresses = Vec::new();
        let mut params: Option<SessionParams> = None;
        if let Some(m) = &self.shared.mdns
            && let Some(op) = m
                .resolve_operational(fabric.compressed_fabric_id, node_id, Duration::from_secs(5))
                .await
        {
            params = Some(SessionParams {
                idle_interval_ms: op.sii,
                active_interval_ms: op.sai,
                active_threshold_ms: op.sat,
                ..SessionParams::default()
            });
            addresses = op.addresses;
        }
        let mut last = Error::Invalid("the node's address is unknown".into());
        let mut tried = Vec::new();
        while let Some(a) = self.next_address(node_id, &addresses, &tried) {
            tried.push(a);
            let _place = self
                .shared
                .connecting
                .acquire()
                .await
                .map_err(|_| Error::Shutdown)?;
            // The wait may have been long: a node removed or stopped meanwhile is let be.
            if self.lock().get(&node_id).is_none_or(|e| e.removed) || self.node_stopped(node_id) {
                return Err(Error::Invalid("the node is not wanted any more".into()));
            }
            match crate::case::establish(&self.shared.stack, &fabric, Channel::Udp(a), node_id, params).await
            {
                Ok(k) => {
                    if let Some(e) = self.lock().get_mut(&node_id) {
                        e.node.note_address(a);
                    }
                    return Ok(k);
                }
                Err(e) => {
                    debug!("node {node_id}: CASE to {a}: {e}");
                    last = e;
                }
            }
        }
        Err(last)
    }

    /// The ceiling a node's subscription asks for.
    fn ceiling_for(&self, node: &Node) -> u16 {
        let base = if let Some(idle) = node
            .attribute(0, icd_management::ID, icd_management::IDLE_MODE_DURATION)
            .and_then(Value::as_u64)
        {
            idle.clamp(60, 3600) as u16
        } else if node.endpoints().iter().any(|ep| {
            let f = node.feature_map(*ep, power_source::ID);
            f & power_source::FEATURE_BATTERY != 0
        }) && !node
            .endpoints()
            .iter()
            .any(|ep| node.feature_map(*ep, power_source::ID) & power_source::FEATURE_WIRED != 0)
        {
            600
        } else if node
            .attribute(0, thread_diagnostics::ID, thread_diagnostics::ROUTING_ROLE)
            .and_then(Value::as_u64)
            == Some(thread_diagnostics::SLEEPY_END_DEVICE)
        {
            180
        } else {
            self.shared.config.max_interval_ceiling_s
        };
        let extra = (u32::from(base) / 10).max(10);
        (u32::from(base) + extra).min(u32::from(u16::MAX)) as u16
    }

    async fn subscribe(&self, node_id: u64, session: SessionKey, full: bool) -> Result<im::Subscription> {
        let (interest, ceiling) = {
            let nodes = self.lock();
            let e = nodes.get(&node_id).ok_or(Error::Invalid("unknown node".into()))?;
            let interest = Interest {
                attributes: vec![AttributePath::wildcard()],
                events: vec![EventPath {
                    urgent: Some(true),
                    ..EventPath::wildcard()
                }],
                event_filters: e
                    .node
                    .event_max
                    .map(|m| {
                        vec![EventFilter {
                            node: None,
                            event_min: m + 1,
                        }]
                    })
                    .unwrap_or_default(),
                fabric_filtered: true,
                data_versions: if full {
                    Vec::new()
                } else {
                    e.node.version_filters()
                },
            };
            (interest, self.ceiling_for(&e.node))
        };
        let mut batch = Batch::default();
        let me = self.clone();
        let sub = im::subscribe(
            &self.shared.stack,
            session,
            &interest,
            false,
            self.shared.config.min_interval_floor_s,
            ceiling,
            |chunk| {
                let mut nodes = me.lock();
                if let Some(e) = nodes.get_mut(&node_id) {
                    e.node.apply(&mut batch, chunk);
                }
            },
        )
        .await;
        let sub = match sub {
            Ok(sub) => sub,
            Err(e) => {
                let changes = self
                    .lock()
                    .get_mut(&node_id)
                    .map(|e| e.node.finish_broken(batch))
                    .unwrap_or_default();
                self.publish(node_id, changes, false);
                return Err(e);
            }
        };
        let changes = {
            let mut nodes = self.lock();
            match nodes.get_mut(&node_id) {
                Some(e) => {
                    e.subscription = Some(sub);
                    e.last_report = Some(Instant::now());
                    if full {
                        e.node.last_interview_ms = now_ms();
                    }
                    e.node.finish(batch)
                }
                None => Vec::new(),
            }
        };
        self.publish(node_id, changes, false);
        if full {
            self.flush_now(node_id);
        }
        Ok(sub)
    }

    async fn node_task(&self, node_id: u64, mut session: Option<SessionKey>) {
        let wake = match self.lock().get(&node_id) {
            Some(e) => e.wake.clone(),
            None => return,
        };
        let mut wait = RECONNECT_FIRST;
        let mut losses = Losses::default();
        loop {
            if self.lock().get(&node_id).is_none_or(|e| e.removed) {
                return;
            }
            if self.node_stopped(node_id) {
                self.park(node_id, &wake).await;
                session = None;
                wait = RECONNECT_FIRST;
                continue;
            }
            // Connect.
            let s = match session.take().filter(|s| self.shared.stack.is_open(*s)) {
                Some(s) => Ok(s),
                None => {
                    self.set_state(node_id, ConnState::Connecting);
                    for old in self.shared.stack.sessions_of(node_id) {
                        self.shared.stack.close(old, false);
                    }
                    self.connect(node_id).await
                }
            };
            let result = match s {
                Ok(s) => {
                    {
                        let mut nodes = self.lock();
                        if let Some(e) = nodes.get_mut(&node_id) {
                            e.session = Some(s);
                            e.lost = false;
                            e.asked = false;
                            e.state = ConnState::Subscribing;
                        }
                    }
                    let full = self.lock().get(&node_id).is_some_and(|e| e.resubscribe_full);
                    let r = self.subscribe(node_id, s, full).await;
                    if r.is_ok() {
                        let waiter = {
                            let mut nodes = self.lock();
                            nodes.get_mut(&node_id).and_then(|e| {
                                e.resubscribe_full = false;
                                e.failures = 0;
                                e.last_error = None;
                                e.state = ConnState::Online;
                                e.interviewed.take()
                            })
                        };
                        if let Some(w) = waiter {
                            let _ = w.send(Ok(()));
                            self.emit(ControllerEvent::NodeUpdated(node_id));
                        }
                    }
                    r.map(|sub| (s, sub))
                }
                Err(e) => Err(e),
            };
            // The network was stopped meanwhile: what was reached is let go again.
            if self.node_stopped(node_id) {
                if let Ok((s, _)) = result {
                    self.shared.stack.close(s, true);
                }
                continue;
            }
            match result {
                Ok((s, sub)) => {
                    wait = RECONNECT_FIRST;
                    self.set_available(node_id, true);
                    info!(
                        "node {node_id}: subscribed (max interval {} s)",
                        sub.max_interval_s
                    );
                    let began = Instant::now();
                    self.watch(node_id, s, sub, &wake).await;
                    if self.lock().get(&node_id).is_none_or(|e| e.removed) {
                        self.shared.stack.close(s, true);
                        return;
                    }
                    debug!("node {node_id}: subscription lost; reconnecting");
                    self.shared.stack.close(s, false);
                    let asked = self.lock().get_mut(&node_id).is_some_and(|e| {
                        e.session = None;
                        e.subscription = None;
                        e.asked
                    });
                    // One immediate attempt; the node is unavailable only if that fails too, or
                    // if the device ends every subscription at once.
                    if let Some(d) = losses.after(began.elapsed(), asked) {
                        self.pause(node_id, d, &wake).await;
                    }
                }
                Err(e) => {
                    let (failures, waiter) = {
                        let mut nodes = self.lock();
                        match nodes.get_mut(&node_id) {
                            Some(en) => {
                                en.failures += 1;
                                en.last_error = Some(e.to_string());
                                en.session = None;
                                en.subscription = None;
                                en.state = ConnState::Waiting;
                                (en.failures, en.interviewed.take())
                            }
                            None => return,
                        }
                    };
                    if let Some(w) = waiter {
                        let _ = w.send(Err(e.clone()));
                    }
                    debug!("node {node_id}: {e} (attempt {failures})");
                    if failures >= FAILURES_BEFORE_UNAVAILABLE {
                        self.set_available(node_id, false);
                    }
                    let d = jitter(wait);
                    wait = (wait * 2).min(RECONNECT_MAX);
                    tokio::select! {
                        _ = tokio::time::sleep(d) => {}
                        _ = wake.notified() => {
                            // An mDNS announcement, an interview, or a removal.
                            wait = RECONNECT_FIRST;
                        }
                    }
                }
            }
        }
    }

    /// Waits before the next attempt with a device that keeps ending its subscriptions, unless
    /// someone asked for the new connection. An announcement or a request ends the wait.
    async fn pause(&self, node_id: u64, d: Duration, wake: &Notify) {
        {
            // The wake-up of the loss itself is over.
            let notified = wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
        }
        {
            let mut nodes = self.lock();
            match nodes.get_mut(&node_id) {
                Some(e) if !e.removed && !e.asked => e.state = ConnState::Waiting,
                _ => return,
            }
        }
        debug!("node {node_id}: it ends its subscriptions at once; the next attempt is in {d:?}");
        self.set_available(node_id, false);
        tokio::select! {
            _ = tokio::time::sleep(jitter(d)) => {}
            _ = wake.notified() => {}
        }
    }

    /// While the node's network is stopped: no session with it, unavailable, and its task waits
    /// for the network's start (or the node's removal).
    async fn park(&self, node_id: u64, wake: &Notify) {
        for s in self.shared.stack.sessions_of(node_id) {
            self.shared.stack.close(s, true);
        }
        let waiter = self.lock().get_mut(&node_id).and_then(|e| {
            e.session = None;
            e.subscription = None;
            e.state = ConnState::Stopped;
            e.lost = false;
            e.failures = 0;
            e.last_error = None;
            e.interviewed.take()
        });
        if let Some(w) = waiter {
            let _ = w.send(Err(Error::Invalid("the node's network is stopped".into())));
        }
        self.set_available(node_id, false);
        debug!("node {node_id}: its network is stopped");
        loop {
            let network = match self.lock().get(&node_id) {
                Some(e) if !e.removed => e.node.network,
                _ => return,
            };
            if !self.network_stopped(network) {
                return;
            }
            wake.notified().await;
        }
    }

    /// Sleeps until the subscription's liveness deadline passes without a report, the session
    /// closes, or someone asks for a new subscription.
    async fn watch(&self, node_id: u64, session: SessionKey, sub: im::Subscription, wake: &Notify) {
        let response = self
            .shared
            .stack
            .response_timeout(session, im::SUBSCRIPTION_PROCESSING_MS);
        let grace = Duration::from_secs(u64::from(sub.max_interval_s)) + response * 2;
        loop {
            let (last, lost, removed) = {
                let nodes = self.lock();
                match nodes.get(&node_id) {
                    Some(e) => (e.last_report, e.lost, e.removed),
                    None => return,
                }
            };
            if lost || removed || !self.shared.stack.is_open(session) {
                return;
            }
            let deadline = last.unwrap_or_else(Instant::now) + grace;
            if Instant::now() >= deadline {
                debug!("node {node_id}: no report within {grace:?}");
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep_until(deadline.into()) => {}
                _ = wake.notified() => {}
            }
        }
    }
}

/// Subscriptions of a node that ended within [`STEADY_AFTER`], one after the other.
#[derive(Default)]
struct Losses(u32);

impl Losses {
    /// The pause before the next attempt after a subscription that lived this long: none after a
    /// working one and after the first short one, then 15 s, doubling to 10 minutes. One that
    /// ended because someone `asked` for a new one does not count.
    fn after(&mut self, lived: Duration, asked: bool) -> Option<Duration> {
        if asked {
            return None;
        }
        if lived >= STEADY_AFTER {
            self.0 = 0;
            return None;
        }
        self.0 = self.0.saturating_add(1);
        let doublings = self.0.checked_sub(2)?.min(6);
        Some((RECONNECT_FIRST * (1 << doublings)).min(RECONNECT_MAX))
    }
}

fn new_entry(node: Node) -> Entry {
    Entry {
        node,
        available: false,
        state: ConnState::Connecting,
        session: None,
        subscription: None,
        last_report: None,
        wake: Arc::new(Notify::new()),
        lost: false,
        resubscribe_full: false,
        failures: 0,
        last_error: None,
        flush: None,
        asked: false,
        removed: false,
        interviewed: None,
        last_probe: None,
    }
}

fn status_of(e: &Entry) -> NodeStatus {
    NodeStatus {
        available: e.available,
        state: e.state,
        subscription_max_interval_s: e.subscription.map(|s| s.max_interval_s),
        last_report_ago: e.last_report.map(|t| t.elapsed()),
        failures: e.failures,
        last_error: e.last_error.clone(),
    }
}

/// mtsm's fabric index on the node, from the cache.
fn current_fabric_index(node: &Node) -> Option<u8> {
    node.attribute(0, oc::ID, oc::CURRENT_FABRIC_INDEX)
        .and_then(Value::as_u8)
}

/// Network ids stored 8 bytes each; at most [`MAX_NETWORKS`], a trailing part ignored.
fn decode_ids(b: &[u8]) -> Vec<u64> {
    let (ids, _) = b.as_chunks::<8>();
    ids.iter()
        .take(MAX_NETWORKS)
        .map(|c| u64::from_le_bytes(*c))
        .collect()
}

fn encode_wifi(ssid: &[u8], password: &[u8]) -> Vec<u8> {
    let mut w = mtsm_tlv::Writer::new();
    w.start_struct(mtsm_tlv::Tag::Anonymous)
        .bytes(mtsm_tlv::ctx(0), ssid)
        .bytes(mtsm_tlv::ctx(1), password)
        .end();
    w.into_bytes()
}

fn decode_wifi(b: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let v = mtsm_tlv::decode(b).ok()?.value;
    Some((v.opt_bytes(0)?.to_vec(), v.opt_bytes(1)?.to_vec()))
}

/// How long commissioning looks for a device when the caller gives no time, and the longest.
pub const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(300);
/// The time PASE may take with one address.
pub const PASE_TIMEOUT: Duration = Duration::from_secs(30);
/// Messages queued toward a Bluetooth link.
pub const BLE_QUEUE: usize = 8;

/// Where commissioning found the device.
enum Found {
    /// The addresses of each device found.
    Ip(Vec<Vec<SocketAddr>>),
    Ble(
        Arc<mtsm_discovery::ble::Central>,
        mtsm_discovery::ble::BleCommissionable,
    ),
    Nothing,
}

/// The Bluetooth scan for a commissioning filter; `None` when Bluetooth cannot find by it.
fn ble_filter(filter: DeviceFilter) -> Option<mtsm_discovery::ble::ScanFilter> {
    use mtsm_discovery::ble::ScanFilter;
    use mtsm_discovery::setup_payload::Discriminator;
    match filter {
        DeviceFilter::LongDiscriminator(d) => Some(ScanFilter::Discriminator(Discriminator::Long(d))),
        DeviceFilter::ShortDiscriminator(d) => Some(ScanFilter::Discriminator(Discriminator::Short(d))),
        DeviceFilter::Vendor(v) => Some(ScanFilter::Vendor(v)),
        _ => None,
    }
}

/// A BTP channel to a device in commissioning mode, as a link of the stack.
struct BleLink {
    stack: Stack,
    id: u32,
    chan: Arc<mtsm_discovery::btp::BtpChannel>,
    reader: tokio::task::JoinHandle<()>,
    writer: tokio::task::JoinHandle<()>,
}

impl BleLink {
    async fn open(
        stack: &Stack,
        central: &mtsm_discovery::ble::Central,
        device: &mtsm_discovery::ble::BleCommissionable,
    ) -> Result<BleLink> {
        let chan = Arc::new(central.connect(device).await.map_err(|e| Error::Commissioning {
            step: "Bluetooth",
            reason: format!("cannot connect to {}: {e}", device.address),
        })?);
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(BLE_QUEUE);
        let id = stack.add_link(tx);
        let c = chan.clone();
        let writer = tokio::spawn(async move {
            while let Some(m) = rx.recv().await {
                if let Err(e) = c.send(&m).await {
                    debug!("Bluetooth send: {e}");
                    break;
                }
            }
        });
        let c = chan.clone();
        let st = stack.clone();
        let reader = tokio::spawn(async move {
            loop {
                match c.recv().await {
                    Ok(m) => st.on_link_message(id, &m),
                    Err(e) => {
                        debug!("Bluetooth link ended: {e}");
                        break;
                    }
                }
            }
        });
        Ok(BleLink {
            stack: stack.clone(),
            id,
            chan,
            reader,
            writer,
        })
    }

    async fn close(self) {
        self.chan.close().await;
    }
}

/// A commissioning dropped half-way leaves no link and no tasks behind; the channel closes with
/// its last owner.
impl Drop for BleLink {
    fn drop(&mut self) {
        self.stack.remove_link(self.id);
        self.reader.abort();
        self.writer.abort();
    }
}

#[cfg(test)]
mod tests;
