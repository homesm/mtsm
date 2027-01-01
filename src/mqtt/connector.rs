//! One network's broker connection: what it publishes, the commands and requests it takes, and
//! the ledger of the retained topics it keeps on the broker.
//!
//! Two tasks per network: the driver polls the MQTT event loop (connecting, reconnecting with
//! backoff, handing received messages over through a bounded queue), and the network task here
//! follows the controller's events and publishes. Commands to a device run in a task of that
//! device (one at a time, in order); requests run in tasks of their own. Nothing waits on the
//! controller: controller events arrive through its broadcast, and a network that falls behind
//! publishes everything again from the cache.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rumqttc::{AsyncClient, Event, EventLoop, LastWill, MqttOptions, Outgoing, Packet, QoS, SubscribeFilter};
use serde_json::{Map, Value as Json, json};
use tokio::sync::{Semaphore, broadcast, mpsc, watch};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use mtsm_stack::ControllerEvent;
use mtsm_stack::controller::CommissionOptions;
use mtsm_stack::node::{AttrKey, NodeEvent};

use super::bridge::{self, Request};
use super::device::Device;
use super::discovery::{self, Ctx};
use super::topics::{self, CommandTopic, Verb};
use super::*;
use crate::app::{ApiError, AppRef};
use crate::describe::{self, Op, OpKind};

/// The broker connection as the driver reports it.
#[derive(Clone, Copy, Debug, Default)]
struct Link {
    up: bool,
}

struct Inbound {
    topic: String,
    payload: Vec<u8>,
    retain: bool,
}

/// Work for a device's command task.
enum Work {
    Ops(Vec<Op>),
    Read(Vec<String>),
}

/// What command and request tasks hand back to the network task.
enum Internal {
    Refused {
        node: u64,
        error: String,
    },
    Read {
        node: u64,
    },
    Reply {
        op: String,
        data: Result<Json, String>,
        transaction: Option<Json>,
        node: Option<u64>,
    },
}

/// Aborts a task when dropped.
struct Abort(tokio::task::JoinHandle<()>);

impl Drop for Abort {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn jitter_ms(max: u64) -> u64 {
    u64::from(mtsm_crypto::rand::u16()) * max / 65535
}

/// Runs one network's MQTT until the network is removed (`retire`) or the program stops.
pub(super) async fn run(app: AppRef, network: u64, s: Settings, retire: watch::Receiver<bool>) {
    let hex = format!("{network:016X}");
    let base = s.base(network);
    let mut options = MqttOptions::new(format!("{}-{hex}", s.client_id), s.host.clone(), s.port);
    options.set_keep_alive(KEEP_ALIVE);
    options.set_clean_session(true);
    options.set_max_packet_size(MAX_PACKET, MAX_PACKET);
    options.set_inflight(INFLIGHT);
    options.set_last_will(LastWill::new(
        format!("{base}/bridge/state"),
        r#"{"state":"offline"}"#,
        QoS::AtLeastOnce,
        true,
    ));
    if !s.username.is_empty() {
        options.set_credentials(s.username.clone(), s.password.clone());
    }
    let (client, eventloop) = AsyncClient::new(options, REQUEST_QUEUE);
    let (link_tx, link) = watch::channel(Link::default());
    let (in_tx, inbound) = mpsc::channel(INBOUND_QUEUE);
    let _driver = Abort(tokio::spawn(drive(eventloop, in_tx, link_tx, hex.clone())));
    let (internal_tx, internal) = mpsc::channel(INTERNAL_QUEUE);
    let mut net = Net {
        status_topic: format!("{}/status", s.prefix),
        ledger_topic: format!("{base}/bridge/ledger"),
        prefix_slash: format!("{base}/"),
        app,
        network,
        hex,
        base,
        s,
        client,
        up: false,
        stalled: false,
        devices: BTreeMap::new(),
        given: BTreeMap::new(),
        ledger: BTreeSet::new(),
        pass: None,
        previous: None,
        ledger_seen: false,
        synced: false,
        dirty: BTreeMap::new(),
        info_dirty: false,
        inventory_dirty: false,
        flush_at: None,
        birth_at: None,
        refresh_at: None,
        resync_at: None,
        ledger_at: None,
        workers: BTreeMap::new(),
        internal_tx,
        requests: Arc::new(Semaphore::new(MAX_REQUESTS)),
    };
    net.run(retire, link, inbound, internal).await;
}

/// Polls the MQTT event loop: connects, reconnects with backoff, hands messages over.
async fn drive(mut ev: EventLoop, tx: mpsc::Sender<Inbound>, link: watch::Sender<Link>, network: String) {
    let mut backoff = BACKOFF_FIRST;
    let mut dropped: u64 = 0;
    let mut warned: Option<Instant> = None;
    let mut reported = false;
    loop {
        match ev.poll().await {
            // The network was retired: the connection closes for good.
            Ok(Event::Outgoing(Outgoing::Disconnect)) => {
                link.send_replace(Link { up: false });
                break;
            }
            Ok(Event::Incoming(Packet::ConnAck(_))) => {
                backoff = BACKOFF_FIRST;
                reported = false;
                info!("MQTT: network {network} connected to the broker");
                link.send_replace(Link { up: true });
            }
            Ok(Event::Incoming(Packet::Publish(p))) => {
                if p.payload.len() > MAX_COMMAND_BYTES && !p.topic.ends_with("/bridge/ledger") {
                    continue;
                }
                let m = Inbound {
                    topic: p.topic,
                    payload: p.payload.to_vec(),
                    retain: p.retain,
                };
                if tx.try_send(m).is_err() {
                    if tx.is_closed() {
                        break;
                    }
                    dropped += 1;
                    if warned.is_none_or(|w| w.elapsed() >= std::time::Duration::from_secs(5)) {
                        warn!("MQTT: network {network} is busy; {dropped} received messages dropped");
                        warned = Some(Instant::now());
                    }
                }
            }
            Ok(_) => {}
            Err(e) => {
                if tx.is_closed() {
                    break;
                }
                if link.borrow().up {
                    warn!("MQTT: network {network} lost the broker: {e}");
                    link.send_replace(Link { up: false });
                } else if !reported {
                    warn!("MQTT: network {network} cannot reach the broker: {e}; retrying");
                } else {
                    debug!("MQTT: network {network}: {e}");
                }
                reported = true;
                let wait = backoff
                    + std::time::Duration::from_millis(jitter_ms(250 + backoff.as_millis() as u64 / 4));
                tokio::time::sleep(wait).await;
                backoff = (backoff * 2).min(BACKOFF_MAX);
            }
        }
    }
}

struct Net {
    app: AppRef,
    network: u64,
    hex: String,
    base: String,
    s: Settings,
    client: AsyncClient,
    status_topic: String,
    ledger_topic: String,
    /// `B/`.
    prefix_slash: String,
    up: bool,
    /// A publication waited too long: nothing is published until the resynchronisation.
    stalled: bool,
    devices: BTreeMap<u64, Device>,
    /// The names people gave the nodes when their topics were assigned.
    given: BTreeMap<u64, Option<String>>,
    /// Retained topics this network has on the broker.
    ledger: BTreeSet<String>,
    /// The retained topics a complete publication published (while it runs).
    pass: Option<BTreeSet<String>>,
    /// The ledger the broker held when this connection started, until it is applied.
    previous: Option<BTreeSet<String>>,
    ledger_seen: bool,
    /// The last complete publication finished on this connection.
    synced: bool,
    /// Devices with new values; `true`: their structure may have changed too.
    dirty: BTreeMap<u64, bool>,
    info_dirty: bool,
    inventory_dirty: bool,
    flush_at: Option<Instant>,
    birth_at: Option<Instant>,
    refresh_at: Option<Instant>,
    resync_at: Option<Instant>,
    ledger_at: Option<Instant>,
    workers: BTreeMap<u64, mpsc::Sender<Work>>,
    internal_tx: mpsc::Sender<Internal>,
    requests: Arc<Semaphore>,
}

/// Attributes whose change can change what a device is (its entities), not only its values.
fn structural(k: AttrKey) -> bool {
    use describe::cluster as c;
    let (_, cl, at) = k;
    let concentration =
        (c::CARBON_MONOXIDE_CONCENTRATION..=c::RADON_CONCENTRATION).contains(&cl) && at == 0x0008;
    concentration
        || at >= 0xfff8
        || matches!(cl, 0x001d | 0x0028 | 0x0039)
        || matches!(
            (cl, at),
            (c::COLOR_CONTROL, 0x400a..=0x400c)
                | (c::LEVEL_CONTROL, 0x0002 | 0x0003)
                | (c::WINDOW_COVERING, 0x0000)
                | (c::THERMOSTAT, 0x0003..=0x0006 | 0x0015..=0x0018 | 0x001b)
                | (c::FAN_CONTROL, 0x0001)
                | (c::SWITCH, 0x0000 | 0x0002)
        )
}

impl Net {
    fn ctx(&self) -> Ctx<'_> {
        Ctx {
            network: &self.hex,
            base: &self.base,
            prefix: &self.s.prefix,
        }
    }

    async fn run(
        &mut self,
        mut retire: watch::Receiver<bool>,
        mut link: watch::Receiver<Link>,
        mut inbound: mpsc::Receiver<Inbound>,
        mut internal: mpsc::Receiver<Internal>,
    ) {
        let mut events = self.app.ctrl.events();
        let mut renamed = self.app.renamed.subscribe();
        let mut logs = if self.s.logging {
            crate::logging::logs().map(|l| l.follow())
        } else {
            None
        };
        self.reload();
        loop {
            let wake = [
                self.flush_at,
                self.birth_at,
                self.refresh_at,
                self.resync_at,
                self.ledger_at,
            ]
            .into_iter()
            .flatten()
            .min();
            let following_logs = logs.is_some();
            tokio::select! {
                r = retire.changed() => {
                    if *retire.borrow() {
                        self.retire(&mut link).await;
                        return;
                    }
                    if r.is_err() {
                        return;
                    }
                }
                r = link.changed() => {
                    if r.is_err() {
                        return;
                    }
                    let up = link.borrow_and_update().up;
                    self.up = up;
                    self.synced = false;
                    if up {
                        self.on_connect().await;
                    }
                }
                e = events.recv() => match e {
                    Ok(e) => self.on_event(e).await,
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        warn!("MQTT: network {} missed {n} controller events; publishing everything again", self.hex);
                        self.resync_at = Some(Instant::now());
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                },
                r = renamed.recv() => match r {
                    Ok(id) => self.on_renamed(Some(id)).await,
                    Err(broadcast::error::RecvError::Lagged(_)) => self.on_renamed(None).await,
                    Err(broadcast::error::RecvError::Closed) => return,
                },
                l = async { match logs.as_mut() { Some(r) => r.recv().await, None => std::future::pending().await } }, if following_logs => {
                    match l {
                        Ok(line) => self.publish_log(line).await,
                        Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => logs = None,
                    }
                }
                m = inbound.recv() => match m {
                    Some(m) => self.on_message(m).await,
                    None => return,
                },
                Some(m) = internal.recv() => self.on_internal(m).await,
                _ = sleep_until(wake), if wake.is_some() => self.on_timer().await,
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Publishing

    /// Hands a publication to the connection; false when it is down, stalled or the message is
    /// too large.
    async fn send(&mut self, topic: &str, payload: Vec<u8>, qos: QoS, retain: bool) -> bool {
        if !self.up || self.stalled {
            return false;
        }
        if topic.len() + payload.len() + 64 > MAX_PACKET {
            warn!(
                "MQTT: {topic} is {} bytes, more than the packet limit; not published",
                payload.len()
            );
            return false;
        }
        match tokio::time::timeout(PUBLISH_WAIT, self.client.publish(topic, qos, retain, payload)).await {
            Ok(Ok(())) => true,
            Ok(Err(e)) => {
                warn!("MQTT: cannot publish {topic}: {e}");
                false
            }
            Err(_) => {
                warn!(
                    "MQTT: network {}: the broker connection is stalled; publishing again in a moment",
                    self.hex
                );
                self.stalled = true;
                self.synced = false;
                self.resync_at = Some(Instant::now() + RESYNC_AFTER_STALL);
                false
            }
        }
    }

    /// Publishes a retained message and keeps it in the ledger.
    async fn retain(&mut self, topic: &str, payload: String) -> bool {
        if let Some(p) = self.pass.as_mut() {
            p.insert(topic.to_owned());
        }
        let ok = self
            .send(topic, payload.into_bytes(), QoS::AtLeastOnce, true)
            .await;
        if ok && self.ledger.insert(topic.to_owned()) {
            self.ledger_changed();
        }
        ok
    }

    /// Removes a retained message from the broker and the ledger.
    async fn clear(&mut self, topic: &str) -> bool {
        let ok = self.send(topic, Vec::new(), QoS::AtLeastOnce, true).await;
        if ok && self.ledger.remove(topic) {
            self.ledger_changed();
        }
        ok
    }

    fn ledger_changed(&mut self) {
        if self.ledger_at.is_none() {
            self.ledger_at = Some(Instant::now() + LEDGER_DELAY);
        }
    }

    async fn event(&mut self, kind: &str, data: Map<String, Json>) {
        let topic = format!("{}/bridge/event", self.base);
        let payload = bridge::event(kind, data).to_string().into_bytes();
        self.send(&topic, payload, QoS::AtLeastOnce, false).await;
    }

    fn device_data(&self, node: u64) -> Map<String, Json> {
        let mut m = Map::new();
        m.insert("node_id".into(), json!(node));
        if let Some(d) = self.devices.get(&node) {
            m.insert("friendly_name".into(), json!(d.topic));
        }
        m
    }

    async fn publish_info(&mut self) {
        self.info_dirty = false;
        let Some(n) = self.app.ctrl.network(self.network) else {
            return;
        };
        let online = self.devices.values().filter(|d| d.available).count();
        let info = bridge::info(&self.s, &n, &self.base, self.devices.len(), online).to_string();
        let topic = format!("{}/bridge/info", self.base);
        self.retain(&topic, info).await;
    }

    async fn publish_inventory(&mut self) {
        self.inventory_dirty = false;
        let list: Vec<Json> = self.devices.values().map(bridge::device).collect();
        let topic = format!("{}/bridge/devices", self.base);
        self.retain(&topic, Json::Array(list).to_string()).await;
    }

    async fn publish_bridge_discovery(&mut self) {
        if !self.s.discovery {
            return;
        }
        let name = self
            .app
            .ctrl
            .network(self.network)
            .map(|n| n.name)
            .unwrap_or_default();
        for (topic, payload) in discovery::bridge_records(&self.ctx(), &name) {
            self.retain(&topic, payload.to_string()).await;
        }
    }

    /// A device's discovery records; records of the device it no longer has are removed.
    async fn publish_discovery(&mut self, node: u64) {
        let Some(d) = self.devices.get(&node) else { return };
        let records = if self.s.discovery {
            discovery::device_records(&self.ctx(), d)
        } else {
            Vec::new()
        };
        let prefix = self.ctx().object_prefix(node);
        let keep: BTreeSet<&str> = records.iter().map(|(t, _)| t.as_str()).collect();
        let stale: Vec<String> = self
            .ledger
            .iter()
            .filter(|t| is_record_of(t, &prefix) && !keep.contains(t.as_str()))
            .cloned()
            .collect();
        drop(keep);
        for (topic, payload) in records {
            self.retain(&topic, payload.to_string()).await;
        }
        for t in stale {
            self.clear(&t).await;
        }
    }

    async fn publish_availability(&mut self, node: u64) {
        let Some(d) = self.devices.get(&node) else { return };
        let topic = format!("{}/{}/availability", self.base, d.topic);
        let payload = json!({"state": if d.available { "online" } else { "offline" }}).to_string();
        self.retain(&topic, payload).await;
    }

    /// The device's state messages, when they changed (or always with `force`).
    async fn publish_state(&mut self, node: u64, force: bool) {
        let Some(d) = self.devices.get(&node) else { return };
        let Some(state) = self.app.ctrl.with_node(node, |n, _| d.state(n)) else {
            return;
        };
        let topic = format!("{}/{}", self.base, d.topic);
        let mut messages: Vec<(Option<u16>, String, String)> = state
            .endpoints
            .into_iter()
            .map(|(ep, m)| (Some(ep), format!("{topic}/{ep}"), Json::Object(m).to_string()))
            .collect();
        messages.push((None, topic, Json::Object(state.device).to_string()));
        messages.retain(|(k, _, p)| force || d.published.get(k) != Some(&super::device::digest(p)));
        for (k, t, p) in messages {
            let hash = super::device::digest(&p);
            let ok = if self.s.retain_state {
                self.retain(&t, p).await
            } else {
                self.send(&t, p.into_bytes(), QoS::AtMostOnce, false).await
            };
            if let Some(d) = self.devices.get_mut(&node) {
                if ok {
                    d.published.insert(k, hash);
                } else {
                    d.published.remove(&k);
                }
            }
        }
    }

    /// A Generic Switch event on `B/D/action`.
    async fn publish_action(&mut self, node: u64, ev: &NodeEvent) {
        let Some(d) = self.devices.get(&node) else { return };
        let Some(mut m) = describe::switch_event_values(ev.event, ev.data.as_ref()) else {
            return;
        };
        let several = d.buttons().count() > 1;
        let name = m
            .get("event")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_owned();
        let action = if several {
            format!("{name}_{}", ev.endpoint)
        } else {
            name
        };
        m.insert("action".into(), json!(action));
        m.insert("endpoint".into(), json!(ev.endpoint));
        let topic = format!("{}/{}/action", self.base, d.topic);
        self.send(
            &topic,
            Json::Object(m).to_string().into_bytes(),
            QoS::AtLeastOnce,
            false,
        )
        .await;
    }

    async fn publish_log(&mut self, line: crate::logging::Line) {
        if line.target.starts_with("mtsm::mqtt") {
            return;
        }
        let level = match line.level {
            "warn" => "warning",
            other => other,
        };
        let payload = json!({"level": level, "message": line.message, "namespace": line.target}).to_string();
        let topic = format!("{}/bridge/logging", self.base);
        self.send(&topic, payload.into_bytes(), QoS::AtMostOnce, false)
            .await;
    }

    /// The device topics of a device: `B/D`, `B/D/availability`, `B/D/<endpoint>`.
    fn device_topics(&self, topic: &str) -> Vec<String> {
        let own = format!("{}/{topic}", self.base);
        let below = format!("{own}/");
        self.ledger
            .iter()
            .filter(|t| **t == own || t.starts_with(&below))
            .cloned()
            .collect()
    }

    // -----------------------------------------------------------------------------------------
    // The model

    /// Reads every device of the network from the cache.
    fn reload(&mut self) {
        let ids = self.app.ctrl.node_ids_of(self.network);
        let given: Vec<(u64, Option<String>)> = ids.iter().map(|id| (*id, self.app.db.name(*id))).collect();
        let names = topics::assign(&given);
        let mut devices = BTreeMap::new();
        for id in ids {
            let Some(topic) = names.get(&id).cloned() else {
                continue;
            };
            let name = self.app.display_name(id);
            let old = self
                .devices
                .get(&id)
                .map(|d| d.published.clone())
                .unwrap_or_default();
            if let Some(mut d) = self
                .app
                .ctrl
                .with_node(id, |n, s| Device::new(n, topic, name, s.available))
            {
                d.published = old;
                devices.insert(id, d);
            }
        }
        self.devices = devices;
        self.given = given.into_iter().collect();
    }

    /// The node a command or request names: its topic name, `node_<id>`, or its id.
    fn resolve(&self, name: &str) -> Option<u64> {
        if let Some((id, _)) = self.devices.iter().find(|(_, d)| d.topic == name) {
            return Some(*id);
        }
        let id = topics::node_alias(name).or_else(|| name.parse().ok())?;
        self.devices.contains_key(&id).then_some(id)
    }

    fn mark(&mut self, node: u64, structure: bool) {
        let e = self.dirty.entry(node).or_insert(false);
        *e |= structure;
        if self.flush_at.is_none() {
            self.flush_at = Some(Instant::now() + DEBOUNCE);
        }
    }

    /// Describes a device again; publishes its records when it changed. True when it did.
    async fn redescribe(&mut self, node: u64) -> bool {
        let Some(old) = self.devices.get(&node) else {
            return false;
        };
        let topic = old.topic.clone();
        let name = self.app.display_name(node);
        let Some(new) = self
            .app
            .ctrl
            .with_node(node, |n, s| Device::new(n, topic, name, s.available))
        else {
            return false;
        };
        if old.same_shape(&new) {
            return false;
        }
        self.devices.insert(node, new);
        self.publish_discovery(node).await;
        true
    }

    /// Names changed (one node's, or any when `None`): moves the devices whose topic changed.
    async fn on_renamed(&mut self, _node: Option<u64>) {
        let given: Vec<(u64, Option<String>)> = self
            .devices
            .keys()
            .map(|id| (*id, self.app.db.name(*id)))
            .collect();
        let names = topics::assign(&given);
        let mut changed = Vec::new();
        for (id, topic) in names {
            let Some(d) = self.devices.get(&id) else { continue };
            let display = self.app.display_name(id);
            if d.topic != topic || d.name != display {
                changed.push((id, topic, display));
            }
        }
        // First the old topics go (two devices may swap names), then the new ones come.
        for (id, topic, _) in &changed {
            let Some(old) = self.devices.get(id).map(|d| d.topic.clone()) else {
                continue;
            };
            if old != *topic {
                info!("MQTT: device {id} is now {}/{topic} (was {old})", self.base);
                for t in self.device_topics(&old) {
                    self.clear(&t).await;
                }
            }
        }
        for (id, topic, display) in changed {
            if let Some(d) = self.devices.get_mut(&id) {
                d.topic = topic;
                d.name = display;
                d.published.clear();
            }
            self.publish_discovery(id).await;
            self.publish_availability(id).await;
            self.publish_state(id, true).await;
            self.inventory_dirty = true;
        }
        self.given = given.into_iter().collect();
        if self.inventory_dirty {
            self.publish_inventory().await;
        }
    }

    async fn add(&mut self, node: u64) {
        let given: Vec<(u64, Option<String>)> = self
            .devices
            .keys()
            .chain(std::iter::once(&node))
            .map(|id| (*id, self.app.db.name(*id)))
            .collect();
        let names = topics::assign(&given);
        let Some(topic) = names.get(&node).cloned() else {
            return;
        };
        let name = self.app.display_name(node);
        let Some(d) = self
            .app
            .ctrl
            .with_node(node, |n, s| Device::new(n, topic, name, s.available))
        else {
            return;
        };
        self.devices.insert(node, d);
        self.given.insert(node, self.app.db.name(node));
        self.publish_discovery(node).await;
        self.publish_availability(node).await;
        self.publish_state(node, true).await;
        self.publish_inventory().await;
        self.publish_info().await;
        let data = self.device_data(node);
        self.event("device_joined", data).await;
        if self.s.discovery && !self.s.retain_state {
            self.refresh_at = Some(Instant::now() + STATE_REFRESH);
        }
    }

    async fn remove(&mut self, node: u64) {
        let Some(d) = self.devices.get(&node) else { return };
        let topic = d.topic.clone();
        let data = self.device_data(node);
        let prefix = self.ctx().object_prefix(node);
        let mut gone: Vec<String> = self
            .ledger
            .iter()
            .filter(|t| is_record_of(t, &prefix))
            .cloned()
            .collect();
        gone.extend(self.device_topics(&topic));
        for t in gone {
            self.clear(&t).await;
        }
        self.devices.remove(&node);
        self.given.remove(&node);
        self.dirty.remove(&node);
        self.workers.remove(&node);
        self.publish_inventory().await;
        self.publish_info().await;
        self.event("device_leave", data).await;
    }

    // -----------------------------------------------------------------------------------------
    // Events

    async fn on_connect(&mut self) {
        self.stalled = false;
        self.ledger_seen = false;
        let b = &self.base;
        let mut filters: Vec<SubscribeFilter> = [
            "+/set",
            "+/set/+",
            "+/+/set",
            "+/+/set/+",
            "+/get",
            "+/get/+",
            "+/+/get",
            "+/+/get/+",
            "bridge/request/#",
        ]
        .iter()
        .map(|f| SubscribeFilter::new(format!("{b}/{f}"), QoS::AtLeastOnce))
        .collect();
        filters.push(SubscribeFilter::new(self.ledger_topic.clone(), QoS::AtLeastOnce));
        if self.s.discovery {
            filters.push(SubscribeFilter::new(self.status_topic.clone(), QoS::AtLeastOnce));
        }
        if tokio::time::timeout(PUBLISH_WAIT, self.client.subscribe_many(filters))
            .await
            .is_err()
        {
            warn!("MQTT: network {}: cannot subscribe", self.hex);
        }
        self.full_sync().await;
    }

    /// Publishes everything from the cache, and removes the retained topics no longer needed.
    async fn full_sync(&mut self) {
        self.resync_at = None;
        self.reload();
        self.pass = Some(BTreeSet::new());
        let state_topic = format!("{}/bridge/state", self.base);
        self.retain(&state_topic, json!({"state": "online"}).to_string())
            .await;
        self.publish_info().await;
        self.publish_inventory().await;
        self.publish_bridge_discovery().await;
        let ids: Vec<u64> = self.devices.keys().copied().collect();
        for id in &ids {
            self.publish_discovery(*id).await;
        }
        for id in &ids {
            self.publish_availability(*id).await;
            self.publish_state(*id, true).await;
        }
        let desired = self.pass.take().unwrap_or_default();
        if !self.up || self.stalled {
            return;
        }
        let stale: Vec<String> = self.ledger.difference(&desired).cloned().collect();
        for t in stale {
            self.clear(&t).await;
        }
        self.synced = true;
        self.apply_previous().await;
        self.ledger_at = Some(Instant::now() + LEDGER_DELAY);
        if self.s.discovery && !self.s.retain_state {
            self.refresh_at = Some(Instant::now() + STATE_REFRESH);
        }
        debug!("MQTT: network {} published {} devices", self.hex, ids.len());
    }

    /// Removes what the ledger of an earlier start held and this one does not.
    async fn apply_previous(&mut self) {
        if !self.synced {
            return;
        }
        let Some(prev) = self.previous.take() else { return };
        let stale: Vec<String> = prev.difference(&self.ledger).cloned().collect();
        if !stale.is_empty() {
            info!(
                "MQTT: network {}: removing {} retained topics of an earlier start",
                self.hex,
                stale.len()
            );
        }
        for t in stale {
            self.clear(&t).await;
        }
    }

    async fn on_event(&mut self, e: ControllerEvent) {
        match e {
            ControllerEvent::Attribute { node_id, key, .. } => {
                if self.devices.contains_key(&node_id) {
                    self.mark(node_id, structural(key));
                }
            }
            ControllerEvent::Availability { node_id, available } => {
                if let Some(d) = self.devices.get_mut(&node_id) {
                    d.available = available;
                    self.publish_availability(node_id).await;
                    self.info_dirty = true;
                    self.inventory_dirty = true;
                    self.mark(node_id, false);
                }
            }
            ControllerEvent::NodeAdded(id) => {
                if self.app.ctrl.network_of(id) == Some(self.network) && !self.devices.contains_key(&id) {
                    self.add(id).await;
                }
            }
            ControllerEvent::NodeUpdated(id)
            | ControllerEvent::EndpointAdded { node_id: id, .. }
            | ControllerEvent::EndpointRemoved { node_id: id, .. } => {
                if self.devices.contains_key(&id) {
                    self.mark(id, true);
                } else if self.app.ctrl.network_of(id) == Some(self.network) {
                    self.add(id).await;
                }
            }
            ControllerEvent::NodeRemoved(id) => self.remove(id).await,
            ControllerEvent::Event { node_id, event }
                if event.cluster == describe::cluster::SWITCH && self.devices.contains_key(&node_id) =>
            {
                self.publish_action(node_id, &event).await;
            }
            ControllerEvent::NetworksChanged if self.app.ctrl.network(self.network).is_some() => {
                self.info_dirty = true;
                self.publish_bridge_discovery().await;
                if self.flush_at.is_none() {
                    self.flush_at = Some(Instant::now() + DEBOUNCE);
                }
            }
            _ => {}
        }
    }

    async fn on_timer(&mut self) {
        let now = Instant::now();
        let due = |t: Option<Instant>| t.is_some_and(|t| t <= now);
        if due(self.resync_at) {
            self.resync_at = None;
            self.stalled = false;
            if self.up {
                self.full_sync().await;
            }
        }
        if due(self.birth_at) {
            self.birth_at = None;
            if self.up {
                info!(
                    "MQTT: Home Assistant started; publishing network {} again",
                    self.hex
                );
                self.full_sync().await;
            }
        }
        if due(self.flush_at) {
            self.flush().await;
        }
        if due(self.refresh_at) {
            self.refresh_at = None;
            let ids: Vec<u64> = self.devices.keys().copied().collect();
            for id in ids {
                self.publish_state(id, true).await;
            }
        }
        if due(self.ledger_at) {
            self.ledger_at = None;
            self.publish_ledger().await;
        }
    }

    /// Publishes the values (and records) of the devices that changed since the last flush.
    async fn flush(&mut self) {
        self.flush_at = None;
        let dirty = std::mem::take(&mut self.dirty);
        let mut names_changed = false;
        for (id, structure) in dirty {
            if self.given.get(&id).is_some_and(|g| *g != self.app.db.name(id)) {
                names_changed = true;
            }
            if structure && self.redescribe(id).await {
                self.inventory_dirty = true;
            }
            self.publish_state(id, false).await;
        }
        if names_changed {
            self.on_renamed(None).await;
        }
        if self.inventory_dirty {
            self.publish_inventory().await;
        }
        if self.info_dirty {
            self.publish_info().await;
        }
    }

    async fn publish_ledger(&mut self) {
        if !self.synced || !self.up {
            return;
        }
        if self.ledger.len() > MAX_LEDGER_TOPICS {
            warn!(
                "MQTT: network {} keeps more than {MAX_LEDGER_TOPICS} retained topics; the ledger is not published",
                self.hex
            );
            return;
        }
        let payload = json!({"version": 1, "topics": self.ledger})
            .to_string()
            .into_bytes();
        let topic = self.ledger_topic.clone();
        self.send(&topic, payload, QoS::AtLeastOnce, true).await;
    }

    /// The first ledger message after connecting is what the broker kept from before.
    async fn on_ledger(&mut self, payload: &[u8]) {
        if self.ledger_seen {
            return;
        }
        self.ledger_seen = true;
        let _ = self.client.try_unsubscribe(self.ledger_topic.clone());
        let Ok(j) = serde_json::from_slice::<Json>(payload) else {
            return;
        };
        let ours = format!("mtsm_{}_", self.hex);
        let prev: BTreeSet<String> = j
            .get("topics")
            .and_then(Json::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Json::as_str)
                    .take(MAX_LEDGER_TOPICS)
                    // Only this network's topics: below its base, or its discovery records.
                    .filter(|t| *t != self.ledger_topic)
                    .filter(|t| t.starts_with(&self.prefix_slash) || is_record_of(t, &ours))
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        self.previous = Some(prev);
        self.apply_previous().await;
    }

    async fn on_message(&mut self, m: Inbound) {
        if m.topic == self.status_topic {
            if !m.retain && self.s.discovery && m.payload.trim_ascii() == b"online" {
                self.birth_at = Some(
                    Instant::now()
                        + BIRTH_DELAY
                        + std::time::Duration::from_millis(jitter_ms(BIRTH_JITTER_MS)),
                );
            }
            return;
        }
        if m.topic == self.ledger_topic {
            self.on_ledger(&m.payload).await;
            return;
        }
        let Some(tail) = m.topic.strip_prefix(&self.prefix_slash) else {
            return;
        };
        if m.retain {
            debug!("MQTT: ignoring the retained command on {}", m.topic);
            return;
        }
        if let Some(op) = tail.strip_prefix("bridge/request/") {
            let op = op.to_owned();
            self.on_request(&op, &m.payload).await;
        } else if let Some(t) = topics::command_topic(tail) {
            self.on_command(&t, &m.payload).await;
        }
    }

    async fn refuse(&mut self, device: &str, node: Option<u64>, error: &str) {
        warn!("MQTT: command to {device} refused: {error}");
        let mut data = Map::new();
        data.insert("friendly_name".into(), json!(device));
        if let Some(n) = node {
            data.insert("node_id".into(), json!(n));
        }
        data.insert("error".into(), json!(error));
        self.event("command_refused", data).await;
    }

    async fn on_command(&mut self, t: &CommandTopic<'_>, payload: &[u8]) {
        let Some(node) = self.resolve(t.device) else {
            self.refuse(t.device, None, "no such device").await;
            return;
        };
        let text = String::from_utf8_lossy(payload);
        let msg: Map<String, Json> = match t.property {
            Some(p) => {
                let v = if t.verb == Verb::Get {
                    Json::String(String::new())
                } else {
                    serde_json::from_str(&text).unwrap_or_else(|_| Json::String(text.trim().to_owned()))
                };
                Map::from_iter([(p.to_owned(), v)])
            }
            None if text.trim().is_empty() && t.verb == Verb::Get => Map::new(),
            None => match serde_json::from_str::<Json>(&text) {
                Ok(Json::Object(m)) => m,
                _ => {
                    self.refuse(t.device, Some(node), "the message must be a JSON object")
                        .await;
                    return;
                }
            },
        };
        let Some(d) = self.devices.get(&node) else { return };
        let work = match t.verb {
            Verb::Set => match self
                .app
                .ctrl
                .with_node(node, |n, _| d.ops(Some(n), t.endpoint, &msg))
            {
                Some(Ok(ops)) if ops.is_empty() => return,
                Some(Ok(ops)) => Work::Ops(ops),
                Some(Err(e)) => {
                    self.refuse(t.device, Some(node), &e).await;
                    return;
                }
                None => return,
            },
            Verb::Get => {
                let keys: Vec<String> = msg.keys().cloned().collect();
                match d.reads(t.endpoint, &keys) {
                    Ok(paths) if paths.is_empty() => return,
                    Ok(paths) => Work::Read(paths),
                    Err(e) => {
                        self.refuse(t.device, Some(node), &e).await;
                        return;
                    }
                }
            }
        };
        if let Err(e) = self.dispatch(node, work) {
            self.refuse(t.device, Some(node), e).await;
        }
    }

    /// Hands work to the device's command task (started when it has none).
    fn dispatch(&mut self, node: u64, work: Work) -> Result<(), &'static str> {
        self.workers.retain(|_, tx| !tx.is_closed());
        let work = match self.workers.get(&node) {
            Some(tx) => match tx.try_send(work) {
                Ok(()) => return Ok(()),
                Err(mpsc::error::TrySendError::Full(_)) => {
                    return Err("the device has too many commands waiting");
                }
                Err(mpsc::error::TrySendError::Closed(w)) => w,
            },
            None => work,
        };
        if self.workers.len() >= MAX_BUSY_DEVICES {
            return Err("too many devices are busy with commands");
        }
        let (tx, rx) = mpsc::channel(DEVICE_QUEUE);
        if tx.try_send(work).is_err() {
            return Err("the command could not be queued");
        }
        tokio::spawn(worker(self.app.clone(), node, rx, self.internal_tx.clone()));
        self.workers.insert(node, tx);
        Ok(())
    }

    async fn reply(&mut self, op: &str, data: Result<Json, String>, transaction: Option<&Json>) {
        let topic = format!("{}/bridge/response/{op}", self.base);
        let r = match data {
            Ok(d) => bridge::response(d, None, transaction),
            Err(e) => bridge::response(json!({}), Some(&e), transaction),
        };
        self.send(&topic, r.to_string().into_bytes(), QoS::AtLeastOnce, false)
            .await;
    }

    async fn on_request(&mut self, op: &str, payload: &[u8]) {
        let text = String::from_utf8_lossy(payload);
        let p: Json = if text.trim().is_empty() || text.trim() == "\"\"" {
            Json::Null
        } else {
            match serde_json::from_str(&text) {
                Ok(p) => p,
                Err(_) => {
                    self.reply(op, Err("the request is not JSON".into()), None).await;
                    return;
                }
            }
        };
        let transaction = match bridge::transaction(&p) {
            Ok(t) => t,
            Err(e) => {
                self.reply(op, Err(e), None).await;
                return;
            }
        };
        let req = match bridge::parse(op, &p, &self.s) {
            Ok(r) => r,
            Err(e) => {
                self.reply(op, Err(e), transaction.as_ref()).await;
                return;
            }
        };
        let node = match req.device() {
            Some(name) => match self.resolve(name) {
                Some(n) => Some(n),
                None => {
                    self.reply(
                        op,
                        Err(format!("device {name} does not exist")),
                        transaction.as_ref(),
                    )
                    .await;
                    return;
                }
            },
            None => None,
        };
        match req {
            Request::HealthCheck => {
                self.reply(op, Ok(json!({"healthy": true})), transaction.as_ref())
                    .await
            }
            Request::Info => {
                let n = self.app.ctrl.network(self.network);
                let online = self.devices.values().filter(|d| d.available).count();
                let data = n.map(|n| bridge::info(&self.s, &n, &self.base, self.devices.len(), online));
                self.reply(op, data.ok_or("the network is gone".into()), transaction.as_ref())
                    .await;
            }
            Request::Rename { from, to } => {
                let Some(id) = node else { return };
                let old = self.devices.get(&id).map(|d| d.topic.clone()).unwrap_or_default();
                self.app.db.set_name(id, to);
                let _ = self.app.ctrl_events_hint(id);
                self.on_renamed(Some(id)).await;
                let new = self.devices.get(&id).map(|d| d.topic.clone()).unwrap_or_default();
                let data = json!({"from": old, "to": new, "id": from, "homeassistant_rename": false});
                self.reply(op, Ok(data), transaction.as_ref()).await;
            }
            other => {
                let Ok(permit) = self.requests.clone().try_acquire_owned() else {
                    self.reply(
                        op,
                        Err("too many requests are running; try again later".into()),
                        transaction.as_ref(),
                    )
                    .await;
                    return;
                };
                if let (Request::Interview { .. }, Some(id)) = (&other, node) {
                    let mut data = self.device_data(id);
                    data.insert("status".into(), json!("started"));
                    self.event("device_interview", data).await;
                }
                let app = self.app.clone();
                let out = self.internal_tx.clone();
                let network = self.network;
                let op = op.to_owned();
                tokio::spawn(async move {
                    let _permit = permit;
                    let (data, about) = execute(&app, network, node, other).await;
                    let _ = out
                        .send(Internal::Reply {
                            op,
                            data,
                            transaction,
                            node: about,
                        })
                        .await;
                });
            }
        }
    }

    async fn on_internal(&mut self, m: Internal) {
        match m {
            Internal::Refused { node, error } => {
                let name = self
                    .devices
                    .get(&node)
                    .map(|d| d.topic.clone())
                    .unwrap_or_else(|| topics::default_name(node));
                self.refuse(&name, Some(node), &error).await;
            }
            Internal::Read { node } => self.publish_state(node, true).await,
            Internal::Reply {
                op,
                data,
                transaction,
                node,
            } => {
                let data = match (data, node) {
                    (Ok(mut d), Some(n)) => {
                        if op == "device/commission" {
                            // The new device under the name it was given.
                            if !self.devices.contains_key(&n)
                                && self.app.ctrl.network_of(n) == Some(self.network)
                            {
                                self.add(n).await;
                            }
                            self.on_renamed(Some(n)).await;
                        }
                        if let (Some(dev), Json::Object(m)) = (self.devices.get(&n), &mut d) {
                            m.entry("friendly_name").or_insert(json!(dev.topic));
                        }
                        if op == "device/interview" {
                            let mut e = self.device_data(n);
                            e.insert("status".into(), json!("successful"));
                            self.event("device_interview", e).await;
                        }
                        Ok(d)
                    }
                    (Err(e), Some(n)) if op == "device/interview" => {
                        let mut ev = self.device_data(n);
                        ev.insert("status".into(), json!("failed"));
                        self.event("device_interview", ev).await;
                        Err(e)
                    }
                    (d, _) => d,
                };
                self.reply(&op, data, transaction.as_ref()).await;
            }
        }
    }

    /// The network was removed: its retained topics go, and the connection closes cleanly.
    async fn retire(&mut self, link: &mut watch::Receiver<Link>) {
        if !self.up {
            let _ = tokio::time::timeout(RETIRE_WAIT, link.wait_for(|l| l.up)).await;
            self.up = link.borrow().up;
        }
        let mut all: BTreeSet<String> = self.ledger.clone();
        all.extend(self.previous.take().unwrap_or_default());
        all.insert(format!("{}/bridge/state", self.base));
        all.insert(self.ledger_topic.clone());
        for t in all {
            self.clear(&t).await;
        }
        let _ = self.client.disconnect().await;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), link.wait_for(|l| !l.up)).await;
        info!("MQTT: network {} retired", self.hex);
    }
}

/// Whether a topic is a discovery record (`<prefix>/<component>/<id>/config`) whose unique id
/// starts with `prefix`.
fn is_record_of(topic: &str, prefix: &str) -> bool {
    let parts: Vec<&str> = topic.split('/').collect();
    parts.len() == 4 && parts[3] == "config" && parts[2].starts_with(prefix)
}

async fn sleep_until(t: Option<Instant>) {
    match t {
        Some(t) => tokio::time::sleep_until(t).await,
        None => std::future::pending().await,
    }
}

/// Runs a device's commands one after another, in order.
async fn worker(app: AppRef, node: u64, mut rx: mpsc::Receiver<Work>, out: mpsc::Sender<Internal>) {
    while let Ok(Some(work)) = tokio::time::timeout(WORKER_IDLE, rx.recv()).await {
        match work {
            Work::Ops(ops) => {
                for op in ops {
                    if let Err(e) = run_op(&app, node, &op).await {
                        let _ = out
                            .send(Internal::Refused {
                                node,
                                error: format!("{}: {e}", op.describe()),
                            })
                            .await;
                        break;
                    }
                }
            }
            Work::Read(paths) => match app.read(node, &paths, true).await {
                Ok(_) => {
                    let _ = out.send(Internal::Read { node }).await;
                }
                Err(e) => {
                    let _ = out
                        .send(Internal::Refused {
                            node,
                            error: format!("read: {e}"),
                        })
                        .await;
                }
            },
        }
    }
}

async fn run_op(app: &AppRef, node: u64, op: &Op) -> Result<(), String> {
    match &op.kind {
        OpKind::Invoke {
            cluster,
            command,
            fields,
        } => app
            .invoke(
                node,
                op.endpoint,
                *cluster,
                &command.to_string(),
                fields,
                None,
                None,
            )
            .await
            .map(|_| ())
            .map_err(|e| e.to_string()),
        OpKind::Write {
            cluster,
            attribute,
            value,
        } => {
            let r = app
                .write(
                    node,
                    &format!("{}/{cluster}/{attribute}", op.endpoint),
                    value,
                    None,
                )
                .await;
            let r = r.map_err(|e| e.to_string())?;
            let failed = r
                .as_array()
                .into_iter()
                .flatten()
                .find_map(|s| s.get("Status").and_then(Json::as_u64).filter(|s| *s != 0));
            match failed {
                Some(status) => Err(format!("the device answered status {status:#04x}")),
                None => Ok(()),
            }
        }
    }
}

fn api_error(e: ApiError) -> String {
    e.to_string()
}

/// Runs a request that takes time; answers its data, and the node it is about.
async fn execute(
    app: &AppRef,
    network: u64,
    node: Option<u64>,
    req: Request,
) -> (Result<Json, String>, Option<u64>) {
    match req {
        Request::Commission {
            code,
            network_only,
            name,
            address,
        } => {
            let opts = CommissionOptions {
                network_only,
                address,
                op: crate::cr_op(),
                target: Some(network),
                ..CommissionOptions::default()
            };
            match app.ctrl.commission_code(&code, opts).await {
                Ok(id) => {
                    if let Some(n) = name {
                        app.db.set_name(id, Some(n));
                        let _ = app.ctrl_events_hint(id);
                    }
                    (Ok(json!({"node_id": id})), Some(id))
                }
                Err(e) => (Err(api_error(e.into())), None),
            }
        }
        Request::Share { id, timeout_s } => {
            let Some(n) = node else {
                return (Err("no such device".into()), None);
            };
            match app.ctrl.open_commissioning_window(n, timeout_s, 1000, None).await {
                Ok(w) => (
                    Ok(
                        json!({"id": id, "manual_code": w.manual_code, "qr_code": w.qr_code, "timeout": w.timeout_s}),
                    ),
                    Some(n),
                ),
                Err(e) => (Err(api_error(e.into())), Some(n)),
            }
        }
        Request::Interview { id } => {
            let Some(n) = node else {
                return (Err("no such device".into()), None);
            };
            match app.ctrl.interview(n).await {
                Ok(()) => (Ok(json!({"id": id})), Some(n)),
                Err(e) => (Err(api_error(e.into())), Some(n)),
            }
        }
        Request::Remove { id, force } => {
            let Some(n) = node else {
                return (Err("no such device".into()), None);
            };
            match app.ctrl.remove_node(n).await {
                Ok(()) => (Ok(json!({"id": id, "force": force, "block": false})), None),
                Err(e) => (Err(api_error(e.into())), None),
            }
        }
        Request::Read { id, paths } => {
            let Some(n) = node else {
                return (Err("no such device".into()), None);
            };
            match app.read(n, &paths, false).await {
                Ok(v) => (Ok(json!({"id": id, "values": v})), Some(n)),
                Err(e) => (Err(api_error(e)), Some(n)),
            }
        }
        Request::Command {
            id,
            endpoint,
            cluster,
            command,
            payload,
            timed_ms,
        } => {
            let Some(n) = node else {
                return (Err("no such device".into()), None);
            };
            match app
                .invoke(n, endpoint, cluster, &command, &payload, timed_ms, None)
                .await
            {
                Ok(r) => (Ok(json!({"id": id, "response": r})), Some(n)),
                Err(e) => (Err(api_error(e)), Some(n)),
            }
        }
        Request::Write {
            id,
            path,
            value,
            timed_ms,
        } => {
            let Some(n) = node else {
                return (Err("no such device".into()), None);
            };
            match app.write(n, &path, &value, timed_ms).await {
                Ok(r) => (Ok(json!({"id": id, "result": r})), Some(n)),
                Err(e) => (Err(api_error(e)), Some(n)),
            }
        }
        Request::HealthCheck | Request::Info | Request::Rename { .. } => {
            (Err("not a long request".into()), None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_of_a_node() {
        assert!(is_record_of(
            "homeassistant/light/mtsm_AB_5_light_1/config",
            "mtsm_AB_5_"
        ));
        assert!(!is_record_of(
            "homeassistant/light/mtsm_AB_55_light_1/config",
            "mtsm_AB_5_"
        ));
        assert!(!is_record_of(
            "homeassistant/light/mtsm_AB_5_light_1/state",
            "mtsm_AB_5_"
        ));
        assert!(is_record_of(
            "ha/sensor/mtsm_AB_bridge_version/config",
            "mtsm_AB_"
        ));
    }

    #[test]
    fn structural_attributes() {
        assert!(structural((0, 0x1d, 0)));
        assert!(structural((1, 6, 0xfffc)));
        assert!(structural((1, 0x300, 0x400b)));
        assert!(!structural((1, 6, 0)));
        assert!(!structural((2, 0x402, 0)));
        assert!(structural((1, 0x42a, 8)));
        assert!(!structural((1, 0x42a, 0)));
    }
}
