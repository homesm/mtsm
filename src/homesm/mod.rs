//! The `module` role: mtsm as HomeSM's Matter module (feature `homesm-module`,
//! [docs/homesm-module.md](../../docs/homesm-module.md)).
//!
//! `mtsm module --endpoint <socket> --data <folder> [--memory-mib n] [--core-uid uid]` runs the
//! controller in this process and speaks only HomeSM's module protocol, through HomeSM's module
//! kit (the transport, `hello`, snapshots, cursors, subscriptions, gaps, batching). No HTTP API,
//! web UI, MQTT or WebSocket runs, and no names, rooms or rights are kept: the core owns them.
//! The data folder holds `mtsm.sqlite`: the networks' fabrics and keys, the nodes with their
//! attribute caches, and the Wi-Fi and Thread credentials for new devices.

mod commands;
mod setup;
#[cfg(test)]
mod tests;
mod thread;
mod translate;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use homesm_base::Data;
use homesm_modkit::{Notifier, Reply, Request};
use homesm_protocol::{
    Availability, BackupFile, BackupResult, CommandParams, Health, HealthState, ModuleInfo, Network,
    NetworkState, OpState, Operation, OperationKind, OperationStartParams, Radio, Reading, RpcError,
    SetupStartParams, SetupStep, SetupStepParams, code, connects, offer,
};
use mtsm_proto::im::AttributePath;
use mtsm_stack::node::{AttrKey, Node, NodeEvent};
use mtsm_stack::{Controller, ControllerConfig, ControllerEvent};
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use tracing::{error, info, warn};

use crate::storage::Db;
use translate::{Mapped, at, cl};

/// The module's id in HomeSM.
pub const MODULE_ID: &str = "matter";
/// The makers people look for when they add a Matter device, as HomeSM's module table lists them.
pub const BRANDS: [&str; 20] = [
    "Eve",
    "Nanoleaf",
    "Aqara",
    "IKEA",
    "Philips Hue",
    "TP-Link Tapo",
    "Meross",
    "SwitchBot",
    "Govee",
    "WiZ",
    "Yeelight",
    "Netatmo",
    "Ecobee",
    "Nuki",
    "Yale",
    "Shelly",
    "Onvis",
    "Leviton",
    "Sonoff",
    "Tuya",
];
/// The UDP port the controller uses when it is free (else any free port).
pub const UDP_PORT: u16 = 5541;
/// The label new networks carry on their devices (other apps show it).
pub const FABRIC_LABEL: &str = "HomeSM";
/// How long the module waits for its work to end when it stops.
const STOP_WAIT: Duration = Duration::from_secs(8);
/// A node's Wi-Fi signal is reported at most this often.
const SIGNAL_EVERY: Duration = Duration::from_secs(300);
/// Attribute paths in one read of `device.refresh` (every device takes 9).
const READ_PATHS: usize = 9;
/// Messages from the conversations and tasks to the module's loop at most.
const INTERNAL_QUEUE: usize = 64;
/// A button event older than this when it arrives (after a reconnect) is not passed on.
const EVENT_STALE_MS: i64 = 30_000;
/// How long the Bluetooth adapter may take to answer at start.
const BLUETOOTH_WAIT: Duration = Duration::from_secs(10);

fn usage() -> &'static str {
    "usage: mtsm module --endpoint <socket> --data <folder> [--memory-mib <n>] [--core-uid <uid>] [--udp-port <n>] [--no-bluetooth]"
}

/// What `mtsm module` takes beyond the kit's arguments.
#[derive(Clone, Debug, PartialEq)]
pub struct Options {
    pub udp_port: u16,
    pub bluetooth: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            udp_port: UDP_PORT,
            bluetooth: true,
        }
    }
}

impl Options {
    fn parse(rest: &[String]) -> Result<Options, String> {
        let mut o = Options::default();
        let mut it = rest.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--udp-port" => {
                    o.udp_port = it
                        .next()
                        .and_then(|v| v.parse().ok())
                        .ok_or("--udp-port needs a port number")?;
                }
                "--no-bluetooth" => o.bluetooth = false,
                other => warn!("ignoring the argument {other}"),
            }
        }
        Ok(o)
    }
}

/// Runs the role until the core asks it to stop, the core goes (its pipe on standard input
/// closes) or the process is stopped. Returns the exit code.
pub fn run(args: &[String]) -> i32 {
    let args = match homesm_modkit::Args::parse(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("mtsm module: {e}\n{}", usage());
            return 2;
        }
    };
    homesm_modkit::init_logging(MODULE_ID);
    let options = match Options::parse(&args.rest) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("mtsm module: {e}\n{}", usage());
            return 2;
        }
    };
    if let Some(mib) = args.memory_mib
        && !homesm_modkit::limit_memory(mib)
    {
        info!("this system holds the module to no memory cap");
    }
    if let Err(e) = std::fs::create_dir_all(&args.data_dir) {
        error!("cannot create the data folder {}: {e}", args.data_dir.display());
        return 1;
    }
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(4)
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            error!("cannot start the runtime: {e}");
            return 1;
        }
    };
    let (stop_tx, stop_rx) = watch::channel(false);
    watch_stdin(stop_tx);
    let code = rt.block_on(serve(args, options, stop_rx));
    rt.shutdown_timeout(Duration::from_secs(2));
    code
}

/// The core holds a pipe on standard input open while it runs the module: when it closes, the
/// core has gone and the module stops. A terminal or `/dev/null` is not watched.
fn watch_stdin(stop: watch::Sender<bool>) {
    if !stdin_is_pipe() {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("mtsm-stdin".into())
        .stack_size(64 * 1024)
        .spawn(move || {
            let mut buf = [0u8; 64];
            let mut stdin = std::io::stdin();
            loop {
                match std::io::Read::read(&mut stdin, &mut buf) {
                    Ok(0) | Err(_) => {
                        let _ = stop.send(true);
                        return;
                    }
                    Ok(_) => {}
                }
            }
        });
    if let Err(e) = spawned {
        warn!("cannot watch standard input: {e}");
    }
}

#[cfg(unix)]
fn stdin_is_pipe() -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata("/proc/self/fd/0")
        .or_else(|_| std::fs::metadata("/dev/stdin"))
        .map(|m| m.file_type().is_fifo() || m.file_type().is_socket())
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn stdin_is_pipe() -> bool {
    !std::io::IsTerminal::is_terminal(&std::io::stdin())
}

fn info() -> ModuleInfo {
    ModuleInfo::new(MODULE_ID, "Matter", crate::VERSION)
        .offers(&[offer::SETUP, offer::REMOVE, offer::INTERVIEW, offer::REFRESH])
        .setup(setup::flows())
        .connects(&[connects::MATTER])
        .brands(&BRANDS)
}

async fn stopped(stop: &mut watch::Receiver<bool>) {
    while !*stop.borrow() {
        if stop.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// Serves the core: the kit's runner on the endpoint, the module beside it.
pub(crate) async fn serve(
    args: homesm_modkit::Args,
    options: Options,
    mut stop: watch::Receiver<bool>,
) -> i32 {
    let (notifier, requests, runner) = homesm_modkit::start(info());
    let (done_tx, done_rx) = oneshot::channel();
    let (quit_tx, quit_rx) = oneshot::channel::<()>();
    let data = args.data_dir.clone();
    let thread = thread::Source::beside(&args.endpoint);
    tokio::spawn(async move {
        module_main(data, options, thread, notifier, requests, quit_rx).await;
        let _ = done_tx.send(());
    });
    let code = tokio::select! {
        r = runner.run(&args) => match r {
            Ok(()) => 0,
            Err(e) => {
                error!("the module's endpoint {} failed: {e}", args.endpoint);
                1
            }
        },
        _ = stopped(&mut stop) => {
            info!("the core has gone; stopping");
            let _ = quit_tx.send(());
            0
        }
        _ = shutdown_signal() => {
            info!("stopping");
            0
        }
    };
    // The module saves what it must first.
    let _ = tokio::time::timeout(STOP_WAIT, done_rx).await;
    code
}

/// Starts the controller and serves the core's requests until it stops.
async fn module_main(
    data: PathBuf,
    options: Options,
    thread: thread::Source,
    notifier: Notifier,
    requests: mpsc::Receiver<Request>,
    quit: oneshot::Receiver<()>,
) {
    notifier.health(Health::starting());
    match start(&data, &options).await {
        Ok((ctrl, db, mdns)) => {
            info!("Matter on UDP port {:?}", ctrl.stack().local_port());
            Module::new(ctrl, db, notifier, mdns, thread)
                .run(requests, quit, options.bluetooth)
                .await;
        }
        Err(e) => {
            error!("{e}");
            notifier.health(Health::new(HealthState::Failing).detail(e.clone()));
            refuse_all(requests, quit, &e).await;
        }
    }
}

/// The database, mDNS and the controller.
async fn start(data: &Path, options: &Options) -> Result<(Controller, Db, bool), String> {
    let (db, restored) = Db::open(data)?;
    let mdns = match mtsm_discovery::mdns::Mdns::start(mtsm_discovery::mdns::MdnsConfig::default()) {
        Ok(m) => Some(m),
        Err(e) => {
            warn!("mDNS is not available ({e}); devices are reached at their known addresses only");
            None
        }
    };
    let has_mdns = mdns.is_some();
    let config = ControllerConfig {
        // The stack takes another port when this one is not free.
        udp_port: options.udp_port,
        min_interval_floor_s: 0,
        max_interval_ceiling_s: 60,
        attestation: mtsm_stack::commission::AttestationPolicy::Warn,
        country: *b"XX",
        fabric_label: FABRIC_LABEL.into(),
        vendor_id: 0xfff1,
    };
    let ctrl = Controller::start(config, Arc::new(db.clone()), restored, mdns)
        .await
        .map_err(|e| format!("the controller cannot start: {e}"))?;
    Ok((ctrl, db, has_mdns))
}

/// Answers every request with 1006 (the controller did not start) until the core stops the
/// module.
async fn refuse_all(mut requests: mpsc::Receiver<Request>, mut quit: oneshot::Receiver<()>, why: &str) {
    loop {
        tokio::select! {
            _ = &mut quit => return,
            r = requests.recv() => match r {
                None | Some(Request::Shutdown { .. }) => return,
                Some(r) => refuse(r, RpcError::new(code::NOT_READY, why)),
            },
        }
    }
}

/// Answers a request with `e`.
fn refuse(r: Request, e: RpcError) {
    match r {
        Request::Command { reply, .. }
        | Request::OperationStart { reply, .. }
        | Request::OperationCancel { reply, .. }
        | Request::RemoveDevice { reply, .. }
        | Request::RefreshDevice { reply, .. }
        | Request::DeviceReplaced { reply, .. }
        | Request::FirmwareCheck { reply, .. } => {
            let _ = reply.send(Err(e));
        }
        Request::SetupStart { reply, .. } | Request::SetupStep { reply, .. } => {
            let _ = reply.send(Err(e));
        }
        Request::Backup { reply, .. } => {
            let _ = reply.send(Err(e));
        }
        Request::Shutdown { .. } => {}
        other => other.refuse(),
    }
}

/// Messages to the module's loop.
pub(crate) enum Internal {
    /// A conversation starts or ends adding a device to a network: new nodes wait for its name
    /// meanwhile, and the network is not stopped or restarted.
    Adding(u64, bool),
    /// A conversation added a node, with the name the person gave; the answer is its device id
    /// and model once it is reported.
    Added {
        node_id: u64,
        name: Option<String>,
        reply: oneshot::Sender<Option<(String, Option<String>)>>,
    },
    /// A node was read again (`device.refresh`).
    Refreshed(u64),
    /// Something `health` says changed.
    Health,
}

struct Module {
    ctrl: Controller,
    db: Db,
    notifier: Notifier,
    mdns: bool,
    /// The nodes as reported, by node id.
    nodes: HashMap<u64, Mapped>,
    /// Names given while adding, until the device is first reported.
    suggested: HashMap<u64, String>,
    /// Nodes added while a conversation adds one: reported once it tells their name.
    held: BTreeSet<u64>,
    /// The networks devices are being added to, one entry per conversation adding one (at most
    /// [`setup::MAX_OPEN`]).
    adding: Vec<u64>,
    signal_at: HashMap<u64, Instant>,
    conversations: Vec<setup::Handle>,
    internal_rx: mpsc::Receiver<Internal>,
    ctx: setup::Ctx,
}

/// The readings of a node's bindings (those `key` changes, or all), for its devices online.
fn readings(m: &Mapped, node: &Node, key: Option<AttrKey>, bridge: Availability) -> Vec<Reading> {
    let online: Vec<bool> = m
        .devices
        .iter()
        .map(|d| translate::child_availability(node, bridge, d.reachable) == Availability::Online)
        .collect();
    m.bindings
        .iter()
        .filter(|b| key.is_none_or(|k| b.uses(k)) && online.get(b.device).copied().unwrap_or(false))
        .filter_map(|b| {
            let data = b.read(node)?;
            let device = &m.devices.get(b.device)?.device.device;
            Some(Reading::new(
                device.clone(),
                b.part.clone(),
                b.capability,
                b.value,
                data,
            ))
        })
        .collect()
}

impl Module {
    fn new(ctrl: Controller, db: Db, notifier: Notifier, mdns: bool, thread: thread::Source) -> Module {
        let (internal, internal_rx) = mpsc::channel(INTERNAL_QUEUE);
        let ctx = setup::Ctx {
            ctrl: ctrl.clone(),
            notifier: notifier.clone(),
            internal,
            thread,
        };
        Module {
            ctrl,
            db,
            notifier,
            mdns,
            nodes: HashMap::new(),
            suggested: HashMap::new(),
            held: BTreeSet::new(),
            adding: Vec::new(),
            signal_at: HashMap::new(),
            conversations: Vec::new(),
            internal_rx,
            ctx,
        }
    }

    async fn run(
        mut self,
        mut requests: mpsc::Receiver<Request>,
        mut quit: oneshot::Receiver<()>,
        bluetooth: bool,
    ) {
        let mut events = self.ctrl.events();
        for id in self.ctrl.node_ids() {
            self.report(id);
        }
        self.health();
        if bluetooth {
            self.start_bluetooth();
        }
        loop {
            tokio::select! {
                biased;
                _ = &mut quit => break,
                r = requests.recv() => match r {
                    None | Some(Request::Shutdown { .. }) => break,
                    Some(r) => self.request(r),
                },
                ev = events.recv() => match ev {
                    Ok(e) => self.event(e),
                    Err(RecvError::Lagged(n)) => {
                        warn!("{n} controller events were missed; reporting every device again");
                        self.resync();
                    }
                    Err(RecvError::Closed) => break,
                },
                Some(m) = self.internal_rx.recv() => self.internal(m),
            }
        }
        for c in &self.conversations {
            c.abort();
        }
        self.ctrl.flush_all();
        self.db.flush();
        info!("stopped");
    }

    /// Looks for the Bluetooth adapter without holding up the start.
    fn start_bluetooth(&self) {
        let ctrl = self.ctrl.clone();
        let internal = self.ctx.internal.clone();
        tokio::spawn(async move {
            match tokio::time::timeout(BLUETOOTH_WAIT, mtsm_discovery::ble::Central::new()).await {
                Ok(Ok(central)) => {
                    info!("Bluetooth commissioning is available");
                    ctrl.set_bluetooth(central);
                    let _ = internal.send(Internal::Health).await;
                }
                Ok(Err(e)) => info!("Bluetooth commissioning is not available: {e}"),
                Err(_) => info!("Bluetooth commissioning is not available: the adapter did not answer"),
            }
        });
    }

    // -----------------------------------------------------------------------------------------
    // What the controller reports

    fn event(&mut self, e: ControllerEvent) {
        match e {
            ControllerEvent::NodeAdded(id) => {
                if !self.adding.is_empty() {
                    self.held.insert(id);
                } else {
                    self.report(id);
                    self.health();
                }
            }
            ControllerEvent::NodeUpdated(id)
            | ControllerEvent::EndpointAdded { node_id: id, .. }
            | ControllerEvent::EndpointRemoved { node_id: id, .. } => {
                if self.nodes.contains_key(&id) {
                    self.report(id);
                }
            }
            ControllerEvent::NodeRemoved(id) => {
                self.held.remove(&id);
                self.signal_at.remove(&id);
                if let Some(m) = self.nodes.remove(&id) {
                    for d in &m.devices {
                        self.notifier.removed(&d.device.device);
                    }
                }
                self.health();
            }
            ControllerEvent::Availability { node_id, available } => self.availability(node_id, available),
            ControllerEvent::Attribute { node_id, key, .. } => self.attribute(node_id, key),
            ControllerEvent::Event { node_id, event } => self.node_event(node_id, &event),
            ControllerEvent::NetworksChanged => self.health(),
            ControllerEvent::Commissioning { .. } | ControllerEvent::CredentialsChanged => {}
        }
    }

    /// Reports a node's devices and, while it answers, all their values.
    fn report(&mut self, node_id: u64) {
        let suggested = self.suggested.remove(&node_id);
        let described = self.ctrl.with_node(node_id, |n, s| {
            let m = translate::describe(n, n.network, s, suggested.as_deref());
            let r = if s.available {
                readings(&m, n, None, Availability::Online)
            } else {
                Vec::new()
            };
            (m, r)
        });
        let Some((mapped, values)) = described else { return };
        if let Some(old) = self.nodes.get(&node_id) {
            for d in &old.devices {
                if mapped.device(&d.device.device).is_none() {
                    self.notifier.removed(&d.device.device);
                }
            }
        }
        for d in &mapped.devices {
            self.notifier.device(d.device.clone());
        }
        for r in values {
            self.notifier.reading(r);
        }
        self.nodes.insert(node_id, mapped);
    }

    /// After missed events: every node again, and those gone removed.
    fn resync(&mut self) {
        let ids: BTreeSet<u64> = self.ctrl.node_ids().into_iter().collect();
        let gone: Vec<u64> = self
            .nodes
            .keys()
            .copied()
            .filter(|id| !ids.contains(id))
            .collect();
        for id in gone {
            self.event(ControllerEvent::NodeRemoved(id));
        }
        for id in ids {
            if !self.held.contains(&id) {
                self.report(id);
            }
        }
        self.health();
    }

    fn availability(&mut self, node_id: u64, available: bool) {
        let Some(m) = self.nodes.get(&node_id) else { return };
        let bridge = if available {
            Availability::Online
        } else {
            Availability::Offline
        };
        let found = self.ctrl.with_node(node_id, |n, _| {
            let each: Vec<(String, Availability)> = m
                .devices
                .iter()
                .map(|d| {
                    (
                        d.device.device.clone(),
                        translate::child_availability(n, bridge, d.reachable),
                    )
                })
                .collect();
            let values = if available {
                readings(m, n, None, bridge)
            } else {
                Vec::new()
            };
            (each, values)
        });
        let Some((each, values)) = found else { return };
        for (id, a) in each {
            self.notifier.availability(&id, a);
        }
        for r in values {
            self.notifier.reading(r);
        }
    }

    fn attribute(&mut self, node_id: u64, key: AttrKey) {
        let Some(m) = self.nodes.get(&node_id) else { return };
        if key.1 == cl::BRIDGED_BASIC {
            if key.2 == at::basic::REACHABLE {
                let available = self.ctrl.is_available(node_id);
                self.availability(node_id, available);
            } else {
                self.report(node_id);
            }
            return;
        }
        if key.1 == cl::WIFI_DIAGNOSTICS {
            let now = Instant::now();
            if self
                .signal_at
                .get(&node_id)
                .is_some_and(|t| now.duration_since(*t) < SIGNAL_EVERY)
            {
                return;
            }
            self.signal_at.insert(node_id, now);
        }
        let values = self
            .ctrl
            .with_node(node_id, |n, s| {
                if s.available {
                    readings(m, n, Some(key), Availability::Online)
                } else {
                    Vec::new()
                }
            })
            .unwrap_or_default();
        for r in values {
            self.notifier.reading(r);
        }
    }

    /// A Switch cluster event as a button event.
    fn node_event(&self, node_id: u64, ev: &NodeEvent) {
        let Some(m) = self.nodes.get(&node_id) else { return };
        let Some(b) = m.button(ev.endpoint) else { return };
        if ev.epoch && homesm_base::time::now_ms() - (ev.timestamp_ms as i64) > EVENT_STALE_MS {
            return;
        }
        let Some((name, count)) = translate::button_event(b, ev) else {
            return;
        };
        let Some(d) = m.devices.get(b.device) else { return };
        let data = count.map(|c| BTreeMap::from([("count".to_owned(), Data::Number(c as f64))]));
        self.notifier
            .event(&d.device.device, &b.part, "button", name, data);
    }

    fn health(&self) {
        let nets = self.ctrl.networks();
        let several = nets.len() > 1;
        let ble = self.ctrl.bluetooth_available();
        let mut networks = Vec::new();
        for n in nets.iter().take(homesm_protocol::MAX_NETWORKS) {
            let mut flows = vec![setup::NETWORK_SETTINGS, setup::WIFI, setup::THREAD];
            if !n.stopped {
                flows.push(setup::SHARE);
            }
            if several && n.nodes == 0 {
                flows.push(setup::REMOVE_NETWORK);
            }
            let devices: usize = self
                .nodes
                .values()
                .filter(|m| m.network == n.id)
                .map(|m| m.devices.len())
                .sum();
            let radio = Radio::new(
                "ip",
                "This hub's network connection (Wi-Fi or Ethernet)",
                NetworkState::Running,
            )
            .detail(if ble {
                "Bluetooth adds devices that are not on the network yet"
            } else {
                "No Bluetooth on this hub"
            });
            let (state, detail) = if n.stopped {
                (
                    NetworkState::Stopped,
                    Some("The network is stopped: its devices are not reached until it is started."),
                )
            } else {
                (
                    NetworkState::Running,
                    (!ble).then_some(
                        "No Bluetooth on this hub: only devices already on the network can be added.",
                    ),
                )
            };
            networks.push(
                Network::new(translate::network_id(n.id), state)
                    .kind(connects::MATTER, translate::clip(&n.name, 60))
                    .devices(u32::try_from(devices).unwrap_or(u32::MAX))
                    .pairing(false)
                    .backup(true)
                    .control(true)
                    .setup(&flows)
                    .radio(radio)
                    .detail(detail),
            );
        }
        let health = if self.mdns {
            Health::ok()
        } else {
            Health::new(HealthState::Degraded)
                .detail("mDNS is not available: devices are reached at their known addresses only")
        };
        self.notifier.health(health.networks(networks));
    }

    fn internal(&mut self, m: Internal) {
        match m {
            Internal::Adding(network, true) => self.adding.push(network),
            Internal::Adding(network, false) => {
                if let Some(i) = self.adding.iter().position(|n| *n == network) {
                    self.adding.swap_remove(i);
                }
                if self.adding.is_empty() {
                    for id in std::mem::take(&mut self.held) {
                        self.report(id);
                    }
                    self.health();
                }
            }
            Internal::Added { node_id, name, reply } => {
                if let Some(n) = name {
                    self.suggested.insert(node_id, n);
                }
                self.held.remove(&node_id);
                self.report(node_id);
                self.health();
                let answer = self
                    .nodes
                    .get(&node_id)
                    .and_then(|m| m.devices.first())
                    .map(|d| (d.device.device.clone(), d.device.model.clone()));
                let _ = reply.send(answer);
            }
            Internal::Refreshed(node_id) => {
                let Some(m) = self.nodes.get(&node_id) else { return };
                let values = self
                    .ctrl
                    .with_node(node_id, |n, s| {
                        if s.available {
                            readings(m, n, None, Availability::Online)
                        } else {
                            Vec::new()
                        }
                    })
                    .unwrap_or_default();
                for r in values {
                    self.notifier.reading(r);
                }
            }
            Internal::Health => self.health(),
        }
    }

    // -----------------------------------------------------------------------------------------
    // What the core asks

    fn request(&mut self, r: Request) {
        match r {
            Request::Command { params, reply } => self.command(params, reply),
            Request::OperationStart { params, reply } => self.operation(params, reply),
            Request::OperationCancel { reply, .. } => {
                // Interviews, the only operations, end by themselves.
                let _ = reply.send(Ok(()));
            }
            Request::SetupStart { params, reply } => self.setup_start(params, reply),
            Request::SetupStep { params, reply } => self.setup_step(params, reply),
            Request::RemoveDevice { device, reply } => self.remove(&device, reply),
            Request::RefreshDevice { device, reply } => self.refresh(&device, reply),
            Request::Backup { folder, reply } => self.backup(folder, reply),
            other => other.refuse(),
        }
    }

    /// The node a device id names, as reported.
    fn node_of(&self, device: &str) -> Result<(u64, &Mapped, Option<u16>), RpcError> {
        let unknown = || RpcError::new(code::UNKNOWN_DEVICE, format!("no device {device}"));
        let (_, node_id, ep) = translate::parse_device(device).ok_or_else(unknown)?;
        let m = self
            .nodes
            .get(&node_id)
            .filter(|m| m.device(device).is_some())
            .ok_or_else(unknown)?;
        if self.ctrl.network_stopped(m.network) {
            return Err(RpcError::new(
                code::NOT_READY,
                "the device's Matter network is stopped",
            ));
        }
        Ok((node_id, m, ep))
    }

    fn command(&mut self, p: CommandParams, reply: Reply<()>) {
        let planned = (|| {
            if p.deadline_ms == 0 {
                return Err(RpcError::new(code::DEADLINE_PASSED, "the deadline has passed"));
            }
            let (node_id, m, _) = self.node_of(&p.device)?;
            let part = m.part(&p.device, &p.part).ok_or_else(|| {
                RpcError::new(
                    code::INVALID_ARGUMENTS,
                    format!("{} has no part {}", p.device, p.part),
                )
            })?;
            let ep = translate::part_endpoint(&part.part)
                .ok_or_else(|| RpcError::new(code::INVALID_ARGUMENTS, format!("no part {}", p.part)))?;
            let plan = self
                .ctrl
                .with_node(node_id, |n, _| commands::plan(n, ep, part, &p))
                .ok_or_else(|| RpcError::new(code::UNKNOWN_DEVICE, format!("no device {}", p.device)))??;
            Ok((node_id, plan))
        })();
        match planned {
            Err(e) => {
                let _ = reply.send(Err(e));
            }
            Ok((node_id, plan)) => {
                let deadline = Instant::now() + Duration::from_millis(p.deadline_ms.clamp(100, 600_000));
                let _ = reply.send(Ok(()));
                tokio::spawn(commands::run(
                    self.ctrl.clone(),
                    self.notifier.clone(),
                    p.op,
                    node_id,
                    plan,
                    deadline,
                ));
            }
        }
    }

    fn operation(&mut self, p: OperationStartParams, reply: Reply<()>) {
        match p.kind {
            OperationKind::Interview => {
                let device = p.device.clone().unwrap_or_default();
                let node_id = match self.node_of(&device) {
                    Ok((n, _, _)) => n,
                    Err(e) => {
                        let _ = reply.send(Err(e));
                        return;
                    }
                };
                let _ = reply.send(Ok(()));
                let (ctrl, notifier, op) = (self.ctrl.clone(), self.notifier.clone(), p.op);
                tokio::spawn(async move {
                    notifier.operation(
                        Operation::new(&op, OpState::Running)
                            .evidence("reading everything the device has again"),
                    );
                    let done = match ctrl.interview(node_id).await {
                        Ok(()) => Operation::new(&op, OpState::Done).evidence("the device was read again"),
                        Err(e) => Operation::new(&op, OpState::Failed).error(commands::describe(&e)),
                    };
                    notifier.operation(done);
                });
            }
            OperationKind::NetworkStop | OperationKind::NetworkStart | OperationKind::NetworkRestart => {
                self.control(p, reply);
            }
            OperationKind::PairingWindow => {
                let _ = reply.send(Err(RpcError::new(
                    code::UNSUPPORTED_COMMAND,
                    "Matter devices are added with their setup code (Add a Matter device), not in a pairing window",
                )));
            }
            _ => {
                let _ = reply.send(Err(RpcError::new(
                    code::UNSUPPORTED_COMMAND,
                    "the Matter module does not offer it",
                )));
            }
        }
    }

    /// Stops, starts or restarts a network (`docs/homesm-module.md`, "Stopping and starting a
    /// network"): the controller does it at once, so the operation ends as it is accepted.
    fn control(&mut self, p: OperationStartParams, reply: Reply<()>) {
        let nets = self.ctrl.networks();
        let found = match p.network_id() {
            Some(id) => translate::parse_network(id)
                .and_then(|n| nets.iter().find(|x| x.id == n))
                .ok_or_else(|| RpcError::new(code::UNKNOWN_DEVICE, format!("no Matter network {id}"))),
            None => match nets.as_slice() {
                [only] => Ok(only),
                _ => Err(RpcError::new(
                    code::INVALID_ARGUMENTS,
                    "the module has several Matter networks: name one in options.network",
                )),
            },
        };
        let (network, was_stopped) = match found {
            Ok(n) => (n.id, n.stopped),
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };
        if p.kind != OperationKind::NetworkStart && self.adding.contains(&network) {
            let _ = reply.send(Err(RpcError::new(
                code::BUSY,
                "a device is being added to the network: try again once that has ended",
            )));
            return;
        }
        const RUNNING: &str = "The Matter network is running: its devices are being reached again.";
        let done = match p.kind {
            OperationKind::NetworkStop => self.ctrl.stop_network(network).map(|changed| {
                if changed {
                    "The Matter network is stopped and stays stopped until it is started; its devices are not \
                     reached meanwhile."
                } else {
                    "The Matter network was stopped already."
                }
            }),
            OperationKind::NetworkStart => self.ctrl.start_network(network).map(|changed| {
                if changed {
                    RUNNING
                } else {
                    "The Matter network runs already."
                }
            }),
            _ => self.ctrl.restart_network(network).map(|()| {
                if was_stopped {
                    RUNNING
                } else {
                    "The Matter network was restarted: its devices are being reached again."
                }
            }),
        };
        match done {
            Ok(text) => {
                let _ = reply.send(Ok(()));
                self.health();
                self.notifier
                    .operation(Operation::new(&p.op, OpState::Done).evidence(text));
            }
            // The network was removed meanwhile.
            Err(e) => {
                let _ = reply.send(Err(RpcError::new(code::UNKNOWN_DEVICE, e.to_string())));
            }
        }
    }

    fn setup_start(&mut self, p: SetupStartParams, reply: Reply<SetupStep>) {
        self.conversations.retain(|c| !c.finished());
        if self.conversations.len() >= setup::MAX_OPEN {
            let oldest = self.conversations.remove(0);
            oldest.abort();
        }
        if let Some(h) = setup::start(self.ctx.clone(), p, reply) {
            self.conversations.push(h);
        }
    }

    fn setup_step(&mut self, p: SetupStepParams, reply: Reply<SetupStep>) {
        match self.conversations.iter().find(|c| c.flow_id == p.flow_id) {
            Some(c) => c.step(p.input, reply),
            None => {
                let _ = reply.send(Err(RpcError::new(
                    code::INVALID_PARAMS,
                    "the set-up conversation has ended",
                )));
            }
        }
    }

    fn remove(&mut self, device: &str, reply: Reply<()>) {
        let node_id = match self.node_of(device) {
            Ok((_, _, Some(_))) => {
                let _ = reply.send(Err(RpcError::new(
                    code::UNSUPPORTED_COMMAND,
                    "a device behind a bridge is removed in the bridge's own app, or with the bridge",
                )));
                return;
            }
            Ok((n, _, None)) => n,
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };
        let _ = reply.send(Ok(()));
        let ctrl = self.ctrl.clone();
        tokio::spawn(async move {
            if let Err(e) = ctrl.remove_node(node_id).await {
                warn!("node {node_id}: removing: {e}");
            }
        });
    }

    fn refresh(&mut self, device: &str, reply: Reply<()>) {
        let (node_id, m) = match self.node_of(device) {
            Ok((n, m, _)) => (n, m),
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };
        let sleepy = self
            .ctrl
            .with_node(node_id, |n, _| {
                n.feature_map(0, cl::ICD_MANAGEMENT) & translate::ft::ICD_LONG_IDLE != 0
            })
            .unwrap_or(false);
        if sleepy {
            let _ = reply.send(Err(RpcError::new(
                code::UNSUPPORTED_COMMAND,
                "the device sleeps; it reports when it wakes",
            )));
            return;
        }
        let clusters: BTreeSet<(u16, u32)> = m.bindings.iter().map(|b| (b.endpoint, b.cluster)).collect();
        let paths: Vec<AttributePath> = clusters
            .into_iter()
            .map(|(ep, c)| AttributePath {
                endpoint: Some(ep),
                cluster: Some(c),
                ..AttributePath::default()
            })
            .collect();
        let _ = reply.send(Ok(()));
        let ctrl = self.ctrl.clone();
        let internal = self.ctx.internal.clone();
        tokio::spawn(async move {
            for chunk in paths.chunks(READ_PATHS) {
                if let Err(e) = ctrl.read(node_id, chunk.to_vec(), true).await {
                    info!("node {node_id}: reading again: {e}");
                    return;
                }
            }
            let _ = internal.send(Internal::Refreshed(node_id)).await;
        });
    }

    fn backup(&mut self, folder: PathBuf, reply: Reply<BackupResult>) {
        self.ctrl.flush_all();
        let db = self.db.clone();
        tokio::spawn(async move {
            let r = tokio::task::spawn_blocking(move || backup_into(&db, &folder))
                .await
                .unwrap_or_else(|e| Err(e.to_string()))
                .map_err(|e| RpcError::new(code::INTERNAL, format!("the backup failed: {e}")));
            let _ = reply.send(r);
        });
    }
}

/// A consistent copy of the database into `folder`, listed with its size and SHA-256.
fn backup_into(db: &Db, folder: &Path) -> Result<BackupResult, String> {
    use sha2::{Digest, Sha256};
    use std::io::Read as _;
    std::fs::create_dir_all(folder).map_err(|e| format!("{}: {e}", folder.display()))?;
    let name = "mtsm.sqlite";
    let to = folder.join(name);
    db.backup_to(&to)?;
    let mut file = std::fs::File::open(&to).map_err(|e| e.to_string())?;
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut bytes = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        bytes += n as u64;
        hash.update(&buf[..n]);
    }
    let hex: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    Ok(BackupResult::new(vec![BackupFile::new(name, bytes, hex)]))
}
