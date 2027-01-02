//! The running program: the controller, the database and the configuration, and the operations
//! every interface (UI and API, the Matter server WebSocket, MQTT, HomeSM) shares.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use serde_json::{Map, Value as Json, json};

use mtsm_proto::im::{AttributePath, WriteItem};
use mtsm_stack::im::InvokeOutcome;
use mtsm_stack::{Controller, ControllerEvent, Error as StackError};

use crate::config::Config;
use crate::storage::Db;
use crate::view;

/// Node events kept for diagnostics.
pub const EVENT_HISTORY: usize = 25;

/// Errors with the Matter server's error codes and an HTTP status.
#[derive(Debug, Clone)]
pub struct ApiError {
    /// The Matter server error code (0 unknown, 1 commissioning failed, 3 not ready, 5 no
    /// node, 8 invalid arguments, 9 unknown command, …).
    pub code: u32,
    pub http: u16,
    pub message: String,
    /// The interaction model status the device answered, when it did.
    pub status: Option<u8>,
    pub cluster_status: Option<u8>,
}

impl ApiError {
    pub fn new(code: u32, http: u16, message: impl Into<String>) -> ApiError {
        ApiError {
            code,
            http,
            message: message.into(),
            status: None,
            cluster_status: None,
        }
    }

    pub fn invalid(message: impl Into<String>) -> ApiError {
        ApiError::new(8, 400, message)
    }

    pub fn no_node(node_id: u64) -> ApiError {
        ApiError::new(5, 404, format!("node {node_id} does not exist"))
    }

    pub fn unknown_command(name: &str) -> ApiError {
        ApiError::new(9, 404, format!("unknown command {name}"))
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<StackError> for ApiError {
    fn from(e: StackError) -> ApiError {
        let message = e.to_string();
        match e {
            StackError::SessionClosed | StackError::NoAck | StackError::Timeout(_) => {
                ApiError::new(3, 503, format!("the node is not reachable: {message}"))
            }
            StackError::Im(s) => ApiError {
                code: 7,
                http: 502,
                message,
                status: Some(s.status),
                cluster_status: s.cluster_status,
            },
            StackError::Commissioning { .. } => ApiError::new(1, 502, message),
            StackError::Invalid(_) => ApiError::new(8, 400, message),
            StackError::Busy(_) => ApiError::new(0, 503, message),
            _ => ApiError::new(7, 502, message),
        }
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

/// A network in mtsm's own form; ids are 16 upper-case hex digits.
pub fn network_json(n: &mtsm_stack::controller::NetworkInfo) -> Json {
    json!({
        "id": format!("{:016X}", n.id),
        "fabric_id": format!("{:016X}", n.fabric_id),
        "name": n.name,
        "label": n.label,
        "vendor_id": n.vendor_id,
        "controller_node_id": n.controller_node_id,
        "nodes": n.nodes,
        "online": n.online,
        "primary": n.primary,
        "created_at": crate::view::rfc3339(n.created_ms),
    })
}

/// A network id from its hex form (or decimal).
pub fn parse_network(s: &str) -> Option<u64> {
    u64::from_str_radix(s, 16)
        .ok()
        .filter(|_| s.len() == 16)
        .or_else(|| s.parse().ok())
}

pub struct App {
    pub ctrl: Controller,
    pub db: Db,
    pub config: RwLock<Config>,
    pub config_path: Option<PathBuf>,
    pub started: Instant,
    pub version: &'static str,
    pub node_events: Mutex<VecDeque<Json>>,
    pub auth: crate::auth::Auth,
    /// Set to ask the program to restart in-process (settings, restore).
    pub restart: tokio::sync::watch::Sender<bool>,
    /// A person renamed a node (names live in mtsm, not in the controller).
    pub renamed: tokio::sync::broadcast::Sender<u64>,
}

pub type AppRef = Arc<App>;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl App {
    /// Tells listeners a node's name changed.
    pub fn ctrl_events_hint(&self, node_id: u64) -> bool {
        self.renamed.send(node_id).is_ok()
    }

    /// The name people see: the one given in mtsm, else the device's label, else its product.
    #[cfg_attr(not(feature = "mqtt"), allow(dead_code))]
    pub fn display_name(&self, node_id: u64) -> String {
        if let Some(n) = self.db.name(node_id) {
            return n;
        }
        self.ctrl
            .with_node(node_id, |n, _| {
                n.text(
                    0,
                    mtsm_stack::clusters::basic::ID,
                    mtsm_stack::clusters::basic::NODE_LABEL,
                )
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    n.text(
                        0,
                        mtsm_stack::clusters::basic::ID,
                        mtsm_stack::clusters::basic::PRODUCT_NAME,
                    )
                })
                .map(str::to_owned)
            })
            .flatten()
            .unwrap_or_else(|| format!("Matter node {node_id}"))
    }

    pub fn config(&self) -> Config {
        self.config.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Keeps the last node events for diagnostics (fed by one listener task).
    pub fn spawn_history(self: &Arc<Self>) {
        let me = self.clone();
        let mut rx = self.ctrl.events();
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(ControllerEvent::Event { node_id, event }) => {
                        let j = view::node_event_json(node_id, &event);
                        let mut h = me.node_events.lock().unwrap_or_else(|e| e.into_inner());
                        if h.len() >= EVENT_HISTORY {
                            h.pop_front();
                        }
                        h.push_back(j);
                    }
                    Ok(_) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    /// The Matter server's `ServerInfoMessage` for one network.
    pub fn server_info(&self, network: u64) -> Json {
        let n = self.ctrl.network(network);
        json!({
            "fabric_id": n.as_ref().map(|n| n.fabric_id),
            "compressed_fabric_id": network,
            "schema_version": crate::compat::SCHEMA_VERSION,
            "min_supported_schema_version": crate::compat::MIN_SCHEMA_VERSION,
            "sdk_version": format!("mtsm/{}", self.version),
            "wifi_credentials_set": self.ctrl.wifi_ssid().is_some(),
            "thread_credentials_set": self.ctrl.thread_dataset_set(),
            "bluetooth_enabled": self.ctrl.bluetooth_available(),
            "controller_node_id": n.as_ref().map(|n| n.controller_node_id),
            "fabric_label": n.as_ref().map(|n| n.label.clone()),
        })
    }

    /// Every network in mtsm's own form.
    pub fn networks_json(&self) -> Json {
        Json::Array(
            self.ctrl
                .networks()
                .into_iter()
                .map(|n| network_json(&n))
                .collect(),
        )
    }

    pub fn node_data(&self, node_id: u64) -> ApiResult<Json> {
        self.ctrl
            .with_node(node_id, view::matter_node_data)
            .ok_or_else(|| ApiError::no_node(node_id))
    }

    /// The nodes of a network in the Matter server form.
    pub fn nodes_data(&self, network: u64, only_available: bool) -> Vec<Json> {
        self.ctrl
            .node_ids_of(network)
            .into_iter()
            .filter_map(|id| {
                self.ctrl.with_node(id, |n, s| {
                    if only_available && !s.available {
                        None
                    } else {
                        Some(view::matter_node_data(n, s))
                    }
                })
            })
            .flatten()
            .collect()
    }

    pub fn summary(&self, node_id: u64) -> ApiResult<Json> {
        let name = self.db.name(node_id);
        self.ctrl
            .with_node(node_id, |n, s| view::node_summary(n, s, name))
            .ok_or_else(|| ApiError::no_node(node_id))
    }

    fn exists(&self, node_id: u64) -> ApiResult<()> {
        if self.ctrl.node_status(node_id).is_some() {
            Ok(())
        } else {
            Err(ApiError::no_node(node_id))
        }
    }

    /// Invokes a command by its name (or number) with fields given as JSON by name or tag.
    /// Returns the response's fields by name, or `null` for a status-only command.
    #[allow(clippy::too_many_arguments)]
    pub async fn invoke(
        &self,
        node_id: u64,
        endpoint: u16,
        cluster_id: u32,
        command: &str,
        payload: &Json,
        timed_ms: Option<u16>,
        processing_ms: Option<u64>,
    ) -> ApiResult<Json> {
        self.exists(node_id)?;
        let cluster = mtsm_model::cluster(cluster_id)
            .ok_or_else(|| ApiError::invalid(format!("unknown cluster {cluster_id}")))?;
        let cmd = match command.parse::<u32>() {
            Ok(id) => cluster.command(id),
            Err(_) => cluster.command_by_name(command),
        }
        .ok_or_else(|| ApiError::unknown_command(command))?;
        let payload = if payload.is_null() {
            Json::Object(Map::new())
        } else {
            payload.clone()
        };
        let fields =
            mtsm_model::json::command_fields(cmd, &payload).map_err(|e| ApiError::invalid(e.to_string()))?;
        let timed = timed_ms.or(if cmd.timed {
            Some(mtsm_stack::im::DEFAULT_TIMED_MS)
        } else {
            None
        });
        let out = self
            .ctrl
            .invoke(
                node_id,
                endpoint,
                cluster_id,
                cmd.id,
                fields,
                timed,
                processing_ms,
            )
            .await?;
        Ok(match out {
            InvokeOutcome::Response { command, fields } => match cluster.response_command(command) {
                Some(def) => mtsm_model::json::command_to_named(def, &fields),
                None => mtsm_model::json::tlv_to_json(&fields),
            },
            InvokeOutcome::Status(_) => Json::Null,
        })
    }

    /// Reads attributes by `"E/C/A"` paths (wildcards allowed); returns them in the Matter
    /// server form.
    pub async fn read(
        &self,
        node_id: u64,
        paths: &[String],
        fabric_filtered: bool,
    ) -> ApiResult<Map<String, Json>> {
        self.exists(node_id)?;
        let mut ps = Vec::new();
        for p in paths {
            let (ep, cl, at) =
                view::parse_path(p).ok_or_else(|| ApiError::invalid(format!("bad path {p}")))?;
            ps.push(AttributePath {
                endpoint: ep,
                cluster: cl,
                attribute: at,
                ..AttributePath::default()
            });
        }
        let values = self.ctrl.read(node_id, ps, fabric_filtered).await?;
        let mut out = Map::new();
        for (k, v) in values {
            out.insert(view::path_key(k), mtsm_model::json::tlv_to_json(&v));
        }
        Ok(out)
    }

    /// Writes one attribute by its `"E/C/A"` path.
    pub async fn write(
        &self,
        node_id: u64,
        path: &str,
        value: &Json,
        timed_ms: Option<u16>,
    ) -> ApiResult<Json> {
        self.exists(node_id)?;
        let (ep, cl, at) =
            view::parse_path(path).ok_or_else(|| ApiError::invalid(format!("bad path {path}")))?;
        let (Some(cl), Some(at)) = (cl, at) else {
            return Err(ApiError::invalid(
                "the cluster and attribute of a write must be given",
            ));
        };
        let attr = mtsm_model::cluster(cl)
            .and_then(|c| c.attribute(at))
            .ok_or_else(|| ApiError::invalid(format!("unknown attribute {path}")))?;
        let data =
            mtsm_model::json::attribute_value(attr, value).map_err(|e| ApiError::invalid(e.to_string()))?;
        let timed = timed_ms.or(if attr.timed_write {
            Some(mtsm_stack::im::DEFAULT_TIMED_MS)
        } else {
            None
        });
        let item = WriteItem {
            path: AttributePath {
                endpoint: ep,
                cluster: Some(cl),
                attribute: Some(at),
                ..AttributePath::default()
            },
            data_version: None,
            data,
        };
        let statuses = self.ctrl.write(node_id, vec![item], timed).await?;
        Ok(Json::Array(
            statuses
                .into_iter()
                .map(|(p, s)| {
                    json!({
                        "Path": {"EndpointId": p.endpoint, "ClusterId": p.cluster, "AttributeId": p.attribute},
                        "Status": s.status,
                        "StatusName": mtsm_proto::im::status::name(s.status),
                    })
                })
                .collect(),
        ))
    }

    /// Imports a node from a Matter server diagnostics dump (for tests and support).
    pub fn import_test_node(&self, dump: &str) -> ApiResult<Vec<u64>> {
        let j: Json = serde_json::from_str(dump).map_err(|e| ApiError::invalid(format!("dump: {e}")))?;
        let nodes: Vec<&Json> = if let Some(n) = j.pointer("/data/node") {
            vec![n]
        } else if let Some(Json::Array(a)) = j.pointer("/data/server/nodes") {
            a.iter().collect()
        } else if let Some(Json::Object(m)) = j.pointer("/data/server/nodes") {
            m.values().collect()
        } else {
            return Err(ApiError::invalid("the dump has no node"));
        };
        let mut ids = Vec::new();
        for n in nodes {
            let given = n.get("node_id").and_then(Json::as_u64).unwrap_or(0);
            let id = 0xffff_fffe_0000_0000u64 | (given & 0xffff_ffff);
            let mut node = mtsm_stack::node::Node::new(id, now_ms());
            if let Some(Json::Object(attrs)) = n.get("attributes") {
                for (k, v) in attrs {
                    if let Some((Some(ep), Some(cl), Some(at))) = view::parse_path(k) {
                        let ty = mtsm_model::cluster(cl).and_then(|c| c.attribute(at));
                        let value = match ty {
                            Some(a) => mtsm_model::json::attribute_value(a, v).ok(),
                            None => None,
                        }
                        .unwrap_or_else(|| crate::compat::json_to_tlv_untyped(v));
                        node.attributes.insert((ep, cl, at), value);
                    }
                }
            }
            self.ctrl.import_node(node)?;
            ids.push(id);
        }
        Ok(ids)
    }

    /// Runs the Thread border router's REST API for its active dataset, when one is set.
    pub async fn fetch_thread_dataset(&self) -> Option<Vec<u8>> {
        let url = self.config().thread.border_router;
        if url.is_empty() {
            return None;
        }
        crate::http_client::get_text(
            &format!("{}/node/dataset/active", url.trim_end_matches('/')),
            "text/plain",
        )
        .await
        .ok()
        .and_then(|t| crate::compat::hex_decode(t.trim()))
    }
}
