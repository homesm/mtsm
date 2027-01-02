//! MQTT with Home Assistant MQTT discovery.
//!
//! Each mtsm network (a fabric) has its own broker connection (client id
//! `<client_id>-<network id>`) and its own base topic `B`: `<base_topic>/<network id>` (16 hex
//! digits), or the one `[mqtt.base_topics]` gives the network. A device `D` is named by the name
//! people gave it, as a slug (`kitchen_lamp`), else `node_<id>`; `node_<id>` and the node id also
//! address it in requests and commands.
//!
//! | Topic | Retained | What |
//! |---|---|---|
//! | `B/bridge/state` | yes | `{"state":"online"}`; `{"state":"offline"}` is the connection's last will |
//! | `B/bridge/info` | yes | version, the network, device counts, supported requests, settings |
//! | `B/bridge/devices` | yes | every device: node id, topic name, name, maker, model, endpoints with their device types and functions |
//! | `B/bridge/event` | no | `device_joined`, `device_leave`, `device_interview`, `command_refused` |
//! | `B/bridge/logging` | no | log lines, with `[mqtt] logging` |
//! | `B/bridge/request/<op>` → `B/bridge/response/<op>` | no | requests: `{data, status: "ok"/"error", error?, transaction?}` |
//! | `B/bridge/ledger` | yes | the retained topics this network keeps on the broker, so a later start can remove those it no longer needs |
//! | `B/D` | with `retain_state` | the device's values; a value several endpoints have carries `_<endpoint>` |
//! | `B/D/<endpoint>` | with `retain_state` | the values of an endpoint whose values carry `_<endpoint>` in `B/D`, under their plain names |
//! | `B/D/availability` | yes | `{"state":"online"}` or `{"state":"offline"}` |
//! | `B/D/action` | no | Generic Switch events: `{"action", "event", "endpoint", "position"?, "presses"?}` |
//! | `B/D/set`, `B/D/set/<value>`, `B/D/<endpoint>/set[/<value>]` | | commands |
//! | `B/D/get`, `B/D/get/<value>`, `B/D/<endpoint>/get[/<value>]` | | reads the values from the device and publishes `B/D` |
//!
//! Home Assistant discovery records are retained under `<discovery_prefix>/<component>/
//! mtsm_<network>_<node>_<object>/config` ([`discovery`]); when Home Assistant announces itself
//! (`<discovery_prefix>/status` = `online`) the records and states are published again 2–7 s
//! later. The connection reconnects after 1 s, doubling to 60 s, with jitter; while it is down
//! nothing is queued, and the next connection publishes everything once.

mod bridge;
mod connector;
mod device;
mod discovery;
mod topics;

use std::collections::BTreeMap;
use std::time::Duration;

use tokio::sync::{broadcast, watch};
use tracing::{info, warn};

use crate::app::AppRef;
use crate::config::MqttConfig;
use mtsm_stack::ControllerEvent;

/// The first reconnect wait, and the longest.
pub const BACKOFF_FIRST: Duration = Duration::from_secs(1);
pub const BACKOFF_MAX: Duration = Duration::from_secs(60);
/// The keep-alive interval of the broker connection.
pub const KEEP_ALIVE: Duration = Duration::from_secs(30);
/// Bytes of one MQTT packet at most, in and out (a `bridge/devices` of many devices is the
/// largest).
pub const MAX_PACKET: usize = 1024 * 1024;
/// Bytes of a command or request payload at most; larger ones are dropped.
pub const MAX_COMMAND_BYTES: usize = 64 * 1024;
/// Publications queued for the broker connection at most (a full queue holds the publisher).
pub const REQUEST_QUEUE: usize = 64;
/// QoS 1 messages awaiting the broker's acknowledgement at most.
pub const INFLIGHT: u16 = 16;
/// Received messages waiting for their network at most; more are dropped (and counted).
pub const INBOUND_QUEUE: usize = 128;
/// Results of commands and requests waiting for their network at most.
pub const INTERNAL_QUEUE: usize = 64;
/// How long one publication may wait for room in the queue before the connection counts as
/// stalled; a stalled network publishes everything again after [`RESYNC_AFTER_STALL`].
pub const PUBLISH_WAIT: Duration = Duration::from_secs(5);
pub const RESYNC_AFTER_STALL: Duration = Duration::from_secs(5);
/// Attribute reports of one device within this time make one state message.
pub const DEBOUNCE: Duration = Duration::from_millis(100);
/// After a new discovery record, states are published again this long later, so Home
/// Assistant has subscribed to them (when states are not retained).
pub const STATE_REFRESH: Duration = Duration::from_secs(3);
/// Home Assistant's announcement is answered after 2 s plus up to this much.
pub const BIRTH_DELAY: Duration = Duration::from_secs(2);
pub const BIRTH_JITTER_MS: u64 = 5000;
/// The ledger of retained topics is published this long after it last changed.
pub const LEDGER_DELAY: Duration = Duration::from_secs(2);
/// Retained topics one ledger holds at most.
pub const MAX_LEDGER_TOPICS: usize = 16_384;
/// Commands waiting for one device at most.
pub const DEVICE_QUEUE: usize = 8;
/// Devices with commands running at the same time at most, per network.
pub const MAX_BUSY_DEVICES: usize = 32;
/// A device's command task ends after this long without commands.
pub const WORKER_IDLE: Duration = Duration::from_secs(30);
/// Requests (commission, interview, remove…) running at the same time at most, per network.
pub const MAX_REQUESTS: usize = 4;
/// How long a removed network waits for the broker to remove its retained topics.
pub const RETIRE_WAIT: Duration = Duration::from_secs(30);

/// The MQTT settings, checked.
#[derive(Clone, Debug)]
pub struct Settings {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub client_id: String,
    pub base_topic: String,
    pub base_topics: BTreeMap<String, String>,
    pub discovery: bool,
    pub prefix: String,
    pub retain_state: bool,
    pub destructive: bool,
    pub raw: bool,
    pub logging: bool,
}

impl Settings {
    pub fn from_config(c: &MqttConfig) -> Result<Settings, String> {
        let (host, port) = topics::broker(&c.broker)?;
        let client_id = if c.client_id.trim().is_empty() {
            "mtsm".to_owned()
        } else {
            c.client_id.trim().to_owned()
        };
        Ok(Settings {
            host,
            port,
            username: c.username.clone(),
            password: c.password.clone(),
            client_id,
            base_topic: c.base_topic.trim_end_matches('/').to_owned(),
            base_topics: c
                .base_topics
                .iter()
                .map(|(k, v)| (k.to_ascii_uppercase(), v.clone()))
                .collect(),
            discovery: c.discovery,
            prefix: c.discovery_prefix.clone(),
            retain_state: c.retain_state,
            destructive: c.destructive_requests,
            raw: c.raw_requests,
            logging: c.logging,
        })
    }

    /// A network's base topic.
    pub fn base(&self, network: u64) -> String {
        let hex = format!("{network:016X}");
        self.base_topics
            .get(&hex)
            .cloned()
            .unwrap_or_else(|| format!("{}/{hex}", self.base_topic))
    }
}

/// Starts MQTT: a connection for each network, started and retired as networks come and go.
pub fn spawn(app: AppRef) {
    let settings = match Settings::from_config(&app.config().mqtt) {
        Ok(s) => s,
        Err(e) => {
            warn!("MQTT is off: {e}");
            return;
        }
    };
    info!(
        "MQTT: broker {}:{}, base topic {}",
        settings.host, settings.port, settings.base_topic
    );
    tokio::spawn(supervise(app, settings));
}

struct Running {
    retire: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

async fn supervise(app: AppRef, settings: Settings) {
    let mut events = app.ctrl.events();
    let mut running: BTreeMap<u64, Running> = BTreeMap::new();
    reconcile(&app, &settings, &mut running);
    loop {
        match events.recv().await {
            Ok(ControllerEvent::NetworksChanged) | Err(broadcast::error::RecvError::Lagged(_)) => {
                reconcile(&app, &settings, &mut running);
            }
            Ok(_) => {}
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
}

/// Starts a connection for each new network and retires those of removed networks.
fn reconcile(app: &AppRef, settings: &Settings, running: &mut BTreeMap<u64, Running>) {
    let networks: Vec<u64> = app.ctrl.networks().into_iter().map(|n| n.id).collect();
    running.retain(|id, r| {
        if r.task.is_finished() {
            return false;
        }
        if networks.contains(id) {
            return true;
        }
        info!("MQTT: network {id:016X} was removed; removing its topics");
        let _ = r.retire.send(true);
        false
    });
    for id in networks {
        if let std::collections::btree_map::Entry::Vacant(v) = running.entry(id) {
            let (retire, rx) = watch::channel(false);
            let task = tokio::spawn(connector::run(app.clone(), id, settings.clone(), rx));
            v.insert(Running { retire, task });
        }
    }
}
