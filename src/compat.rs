//! The WebSocket API of the Matter server (`ws://<host>:5580/ws`), which Home Assistant's Matter
//! integration and its `matter-python-client` speak: the same commands, events, error codes and
//! JSON forms, at schema version 11.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use serde_json::{Map, Value as Json, json};
use tokio::sync::{Semaphore, SemaphorePermit, broadcast, mpsc};
use tracing::{debug, info};

use mtsm_stack::controller::{CommissionOptions, DeviceFilter};
use mtsm_stack::{ControllerEvent, commission::NetworkCredentials};
use mtsm_tlv::{Element, Tag, Value};

use crate::app::{ApiError, ApiResult, AppRef};
use crate::view;

/// The schema version mtsm speaks, and the oldest a client may speak.
pub const SCHEMA_VERSION: u32 = 11;
pub const MIN_SCHEMA_VERSION: u32 = 9;
/// Messages queued for one client; a client that falls this far behind is disconnected.
pub const OUTBOUND_QUEUE: usize = 512;
/// The largest message accepted from a client.
pub const MAX_INBOUND: usize = 4 * 1024 * 1024;
/// Commands one client may have running at once.
pub const MAX_RUNNING: usize = 32;
/// Clients connected at once.
pub const MAX_CLIENTS: usize = 16;
/// How long a connection that ends may take to send what is queued.
pub const CLOSE_WAIT: Duration = Duration::from_secs(2);

static CLIENTS: Semaphore = Semaphore::const_new(MAX_CLIENTS);

/// Whether a request may open the socket, which has no sign-in. Programs send no `Origin`; a
/// browser always names the page that asks. A page may only come from this address itself, under
/// a name no public DNS hands out: any page can have its own name point at this machine.
fn may_connect(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN) else {
        return true;
    };
    let origin = origin.to_str().ok().and_then(|o| o.split_once("://"));
    let host = headers.get(header::HOST).and_then(|h| h.to_str().ok());
    let (Some((_, origin)), Some(host)) = (origin, host) else {
        return false;
    };
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    let local = name.starts_with('[')
        || name.parse::<std::net::Ipv4Addr>().is_ok()
        || !name.contains('.')
        || name.to_ascii_lowercase().ends_with(".local");
    local && origin.eq_ignore_ascii_case(host)
}

/// A place for one more client, or the answer that refuses it.
#[allow(clippy::result_large_err)]
fn admit(headers: &HeaderMap) -> Result<SemaphorePermit<'static>, Response> {
    if !may_connect(headers) {
        return Err((StatusCode::FORBIDDEN, "web pages cannot use this socket").into_response());
    }
    CLIENTS
        .try_acquire()
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "too many clients").into_response())
}

/// `/ws`: the primary network. The protocol knows one fabric, so one Home Assistant connects
/// per network; `/ws/<network id>` serves the others.
pub async fn upgrade(State(app): State<AppRef>, headers: HeaderMap, ws: WebSocketUpgrade) -> Response {
    let network = app.ctrl.primary_network();
    connect(app, network, &headers, ws)
}

fn connect(app: AppRef, network: u64, headers: &HeaderMap, ws: WebSocketUpgrade) -> Response {
    match admit(headers) {
        Ok(place) => ws
            .max_message_size(MAX_INBOUND)
            .on_upgrade(move |socket| async move {
                client(socket, app, network).await;
                drop(place);
            }),
        Err(refused) => refused,
    }
}

pub async fn upgrade_network(
    State(app): State<AppRef>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    match crate::app::parse_network(&id).filter(|n| app.ctrl.network(*n).is_some()) {
        Some(network) => connect(app, network, &headers, ws),
        None => (StatusCode::NOT_FOUND, "no such network").into_response(),
    }
}

fn result(message_id: &Json, r: ApiResult<Json>) -> String {
    match r {
        Ok(v) => json!({"message_id": message_id, "result": v}).to_string(),
        Err(e) => {
            let mut m = json!({"message_id": message_id, "error_code": e.code, "details": e.message});
            if let Some(s) = e.status {
                m["status"] = json!(s);
            }
            if let Some(c) = e.cluster_status {
                m["cluster_status"] = json!(c);
            }
            m.to_string()
        }
    }
}

fn event(name: &str, data: Json) -> String {
    json!({"event": name, "data": data}).to_string()
}

async fn client(socket: WebSocket, app: AppRef, network: u64) {
    let (sink, stream) = socket.split();
    serve(sink, stream, app, network).await;
}

async fn serve<K, S>(mut sink: K, mut stream: S, app: AppRef, network: u64)
where
    K: Sink<Message> + Unpin + Send + 'static,
    S: Stream<Item = Result<Message, axum::Error>> + Unpin,
{
    let (tx, mut rx) = mpsc::channel::<String>(OUTBOUND_QUEUE);
    let mut writer = tokio::spawn(async move {
        while let Some(text) = rx.recv().await {
            if sink.send(Message::Text(text.into())).await.is_err() {
                break;
            }
        }
        let _ = sink.close().await;
    });
    let _ = tx.send(app.server_info(network).to_string()).await;
    let running = Arc::new(tokio::sync::Semaphore::new(MAX_RUNNING));
    let mut forwarder: Option<tokio::task::JoinHandle<()>> = None;
    // Told when no more events come: the client fell behind, or the controller stopped.
    let events_over = Arc::new(tokio::sync::Notify::new());
    debug!("Matter server client connected");
    loop {
        let msg = tokio::select! {
            m = stream.next() => match m {
                Some(Ok(m)) => m,
                _ => break,
            },
            _ = events_over.notified() => break,
        };
        let text = match msg {
            Message::Text(t) => t.to_string(),
            Message::Close(_) => break,
            _ => continue,
        };
        let req: Json = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => {
                let _ = tx.try_send(result(
                    &Json::Null,
                    Err(ApiError::invalid(format!("not JSON: {e}"))),
                ));
                continue;
            }
        };
        let message_id = req.get("message_id").cloned().unwrap_or(Json::Null);
        let command = req.get("command").and_then(Json::as_str).unwrap_or("").to_owned();
        let args = match req.get("args") {
            None | Some(Json::Null) => Json::Object(Map::new()),
            Some(a @ Json::Object(_)) => a.clone(),
            Some(_) => {
                let _ = tx.try_send(result(
                    &message_id,
                    Err(ApiError::invalid("args must be an object")),
                ));
                continue;
            }
        };
        if command == "start_listening" {
            // Events start after the result, and nothing comes between the two.
            let rx_events = app.ctrl.events();
            let nodes = Json::Array(app.nodes_data(network, false));
            if tx.send(result(&message_id, Ok(nodes))).await.is_err() {
                break;
            }
            if forwarder.is_none() {
                let (app, tx, over) = (app.clone(), tx.clone(), events_over.clone());
                forwarder = Some(tokio::spawn(async move {
                    forward(app, network, rx_events, tx).await;
                    over.notify_one();
                }));
            }
            continue;
        }
        let Ok(permit) = running.clone().try_acquire_owned() else {
            let _ = tx.try_send(result(
                &message_id,
                Err(ApiError::new(0, 503, "too many commands at once")),
            ));
            continue;
        };
        let app = app.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            let r = run(&app, network, &command, &args).await;
            let _ = tx.send(result(&message_id, r)).await;
            drop(permit);
        });
    }
    if let Some(f) = forwarder {
        f.abort();
    }
    drop(tx);
    if tokio::time::timeout(CLOSE_WAIT, &mut writer).await.is_err() {
        writer.abort();
    }
    debug!("Matter server client disconnected");
}

async fn forward(
    app: AppRef,
    network: u64,
    mut rx: broadcast::Receiver<ControllerEvent>,
    tx: mpsc::Sender<String>,
) {
    // The nodes of this network, to tell which events are for it (a removed node is no longer
    // known to the controller when its removal arrives).
    let mut mine: std::collections::HashSet<u64> = app.ctrl.node_ids_of(network).into_iter().collect();
    loop {
        let e = match rx.recv().await {
            Ok(e) => e,
            Err(broadcast::error::RecvError::Lagged(n)) => {
                debug!("Matter server client lagged {n} events; resending nodes");
                for n in app.nodes_data(network, false) {
                    if tx.try_send(event("node_updated", n)).is_err() {
                        return;
                    }
                }
                continue;
            }
            Err(broadcast::error::RecvError::Closed) => {
                let _ = tx.try_send(event("server_shutdown", Json::Null));
                return;
            }
        };
        let node = match &e {
            ControllerEvent::NodeAdded(id)
            | ControllerEvent::NodeUpdated(id)
            | ControllerEvent::NodeRemoved(id)
            | ControllerEvent::Availability { node_id: id, .. }
            | ControllerEvent::Attribute { node_id: id, .. }
            | ControllerEvent::Event { node_id: id, .. }
            | ControllerEvent::EndpointAdded { node_id: id, .. }
            | ControllerEvent::EndpointRemoved { node_id: id, .. } => Some(*id),
            _ => None,
        };
        if let Some(id) = node {
            if app.ctrl.network_of(id) == Some(network) {
                mine.insert(id);
            } else if !mine.contains(&id) {
                continue;
            }
        }
        let msg = match e {
            ControllerEvent::NodeAdded(id) => app.node_data(id).ok().map(|d| event("node_added", d)),
            ControllerEvent::NodeUpdated(id) | ControllerEvent::Availability { node_id: id, .. } => {
                app.node_data(id).ok().map(|d| event("node_updated", d))
            }
            ControllerEvent::NodeRemoved(id) => {
                mine.remove(&id);
                Some(event("node_removed", json!(id)))
            }
            ControllerEvent::Attribute { node_id, key, value } => Some(event(
                "attribute_updated",
                json!([
                    node_id,
                    view::path_key(key),
                    value.map_or(Json::Null, |v| mtsm_model::json::tlv_to_json(&v))
                ]),
            )),
            ControllerEvent::Event { node_id, event: ev } => {
                Some(event("node_event", view::node_event_json(node_id, &ev)))
            }
            ControllerEvent::EndpointAdded { node_id, endpoint } => Some(event(
                "endpoint_added",
                json!({"node_id": node_id, "endpoint_id": endpoint}),
            )),
            ControllerEvent::EndpointRemoved { node_id, endpoint } => Some(event(
                "endpoint_removed",
                json!({"node_id": node_id, "endpoint_id": endpoint}),
            )),
            ControllerEvent::CredentialsChanged | ControllerEvent::NetworksChanged => {
                Some(event("server_info_updated", app.server_info(network)))
            }
            ControllerEvent::Commissioning { .. } => None,
        };
        if let Some(m) = msg
            && tx.try_send(m).is_err()
        {
            // The client cannot keep up (or is gone): end the connection; it reconnects and
            // starts from a full list.
            info!("Matter server client is too slow; disconnecting it");
            return;
        }
    }
}

fn arg_u64(args: &Json, name: &str) -> ApiResult<u64> {
    args.get(name)
        .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
        .ok_or_else(|| ApiError::invalid(format!("missing or invalid {name}")))
}

fn arg_str<'a>(args: &'a Json, name: &str) -> ApiResult<&'a str> {
    args.get(name)
        .and_then(Json::as_str)
        .ok_or_else(|| ApiError::invalid(format!("missing {name}")))
}

fn opt_u64(args: &Json, name: &str) -> Option<u64> {
    args.get(name).and_then(Json::as_u64)
}

fn paths_of(v: Option<&Json>) -> ApiResult<Vec<String>> {
    match v {
        Some(Json::String(s)) => Ok(vec![s.clone()]),
        Some(Json::Array(a)) => Ok(a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect()),
        _ => Err(ApiError::invalid("missing attribute_path")),
    }
}

/// Runs one command for the network the connection is on.
pub async fn run(app: &AppRef, network: u64, command: &str, args: &Json) -> ApiResult<Json> {
    // A node of another network does not exist for this connection.
    if let Some(id) = args.get("node_id").and_then(Json::as_u64)
        && app.ctrl.network_of(id).is_some_and(|n| n != network)
    {
        return Err(ApiError::no_node(id));
    }
    match command {
        "server_info" => Ok(app.server_info(network)),
        "get_nodes" => {
            let only = args
                .get("only_available")
                .and_then(Json::as_bool)
                .unwrap_or(false);
            Ok(Json::Array(app.nodes_data(network, only)))
        }
        "get_node" => app.node_data(arg_u64(args, "node_id")?),
        "diagnostics" => Ok(json!({
            "info": app.server_info(network),
            "nodes": app.nodes_data(network, false),
            "events": app.node_events.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned().collect::<Vec<_>>(),
        })),
        "commission_with_code" => {
            let code = arg_str(args, "code")?;
            let opts = CommissionOptions {
                network_only: args.get("network_only").and_then(Json::as_bool).unwrap_or(false),
                discovery_timeout: opt_u64(args, "discovery_timeout_s").map(Duration::from_secs),
                op: crate::cr_op(),
                target: Some(network),
                network: network_from_args(args),
                ..CommissionOptions::default()
            };
            let id = app.ctrl.commission_code(code, opts).await?;
            app.node_data(id)
        }
        "commission_on_network" => {
            let passcode = u32::try_from(arg_u64(args, "setup_pin_code")?)
                .map_err(|_| ApiError::invalid("setup_pin_code"))?;
            let filter_type = opt_u64(args, "filter_type").unwrap_or(0);
            let filter = opt_u64(args, "filter");
            let filter = match (filter_type, filter) {
                (1, Some(f)) => DeviceFilter::ShortDiscriminator(f as u8),
                (2, Some(f)) => DeviceFilter::LongDiscriminator(f as u16),
                (3, Some(f)) => DeviceFilter::Vendor(f as u16),
                (4, Some(f)) => DeviceFilter::DeviceType(f as u32),
                _ => DeviceFilter::Any,
            };
            let address = args
                .get("ip_addr")
                .and_then(Json::as_str)
                .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                .map(|ip| std::net::SocketAddr::new(ip, 5540));
            let opts = CommissionOptions {
                network_only: true,
                address,
                op: crate::cr_op(),
                target: Some(network),
                ..CommissionOptions::default()
            };
            let id = app.ctrl.commission(passcode, filter, opts).await?;
            app.node_data(id)
        }
        "set_wifi_credentials" => {
            let ssid = arg_str(args, "ssid")?;
            let pass = arg_str(args, "credentials")?;
            app.ctrl.set_wifi_credentials(ssid, pass);
            Ok(Json::Null)
        }
        "set_thread_dataset" => {
            let ds = hex_decode(arg_str(args, "dataset")?)
                .ok_or_else(|| ApiError::invalid("dataset must be hex"))?;
            app.ctrl.set_thread_dataset(ds);
            Ok(Json::Null)
        }
        "open_commissioning_window" => {
            let node_id = arg_u64(args, "node_id")?;
            let timeout = opt_u64(args, "timeout").unwrap_or(300) as u16;
            let iterations = opt_u64(args, "iteration").unwrap_or(1000) as u32;
            let discriminator = opt_u64(args, "discriminator").map(|d| (d & 0x0fff) as u16);
            let w = app
                .ctrl
                .open_commissioning_window(node_id, timeout, iterations, discriminator)
                .await?;
            Ok(json!({
                "setup_pin_code": w.passcode,
                "setup_manual_code": w.manual_code,
                "setup_qr_code": w.qr_code,
                "discriminator": w.discriminator,
                "vendor_id": w.vendor_id,
                "product_id": w.product_id,
                "commissioning_timeout": w.timeout_s,
            }))
        }
        "discover" | "discover_commissionable_nodes" => {
            let found = app.ctrl.discover(DeviceFilter::Any, Duration::from_secs(5)).await;
            Ok(Json::Array(
                found
                    .into_iter()
                    .map(|n| {
                        json!({
                            "instance_name": n.instance,
                            "host_name": n.host,
                            "port": n.port,
                            "long_discriminator": n.discriminator,
                            "vendor_id": n.vendor_id,
                            "product_id": n.product_id,
                            "commissioning_mode": n.commissioning_mode,
                            "device_type": n.device_type,
                            "device_name": n.device_name,
                            "pairing_instruction": n.pairing_instruction,
                            "pairing_hint": n.pairing_hint,
                            "mrp_retry_interval_idle": n.sii,
                            "mrp_retry_interval_active": n.sai,
                            "supports_tcp": n.tcp,
                            "addresses": n.addresses.iter().map(|a| a.ip().to_string()).collect::<Vec<_>>(),
                            "rotating_id": n.rotating_id,
                        })
                    })
                    .collect(),
            ))
        }
        "interview_node" => {
            app.ctrl.interview(arg_u64(args, "node_id")?).await?;
            Ok(Json::Null)
        }
        "device_command" => {
            let node_id = arg_u64(args, "node_id")?;
            let endpoint = arg_u64(args, "endpoint_id")? as u16;
            let cluster = arg_u64(args, "cluster_id")? as u32;
            let name = arg_str(args, "command_name")?;
            let payload = args.get("payload").cloned().unwrap_or(Json::Null);
            let timed = opt_u64(args, "timed_request_timeout_ms")
                .filter(|t| *t > 0)
                .map(|t| t.min(65535) as u16);
            let processing = opt_u64(args, "interaction_timeout_ms");
            app.invoke(node_id, endpoint, cluster, name, &payload, timed, processing)
                .await
        }
        "read_attribute" => {
            let node_id = arg_u64(args, "node_id")?;
            let paths = paths_of(args.get("attribute_path"))?;
            let ff = args
                .get("fabric_filtered")
                .and_then(Json::as_bool)
                .unwrap_or(false);
            Ok(Json::Object(app.read(node_id, &paths, ff).await?))
        }
        "write_attribute" => {
            let node_id = arg_u64(args, "node_id")?;
            let path = arg_str(args, "attribute_path")?;
            let value = args.get("value").cloned().unwrap_or(Json::Null);
            let timed = opt_u64(args, "timed_request_timeout_ms").map(|t| t.min(65535) as u16);
            app.write(node_id, path, &value, timed).await
        }
        "remove_node" => {
            app.ctrl.remove_node(arg_u64(args, "node_id")?).await?;
            Ok(Json::Null)
        }
        "get_vendor_names" => {
            let filter: Option<Vec<u64>> = args
                .get("filter_vendors")
                .and_then(Json::as_array)
                .map(|a| a.iter().filter_map(Json::as_u64).collect());
            let mut out = Map::new();
            match filter {
                Some(ids) => {
                    for id in ids {
                        if let Some(n) = u16::try_from(id).ok().and_then(mtsm_model::vendor_name) {
                            out.insert(id.to_string(), json!(n));
                        }
                    }
                }
                None => {
                    for (id, n) in mtsm_model::vendors() {
                        out.insert(id.to_string(), json!(n));
                    }
                }
            }
            Ok(Json::Object(out))
        }
        "ping_node" => {
            let node_id = arg_u64(args, "node_id")?;
            let attempts = opt_u64(args, "attempts").unwrap_or(1).clamp(1, 5);
            let addresses = app.ctrl.node_addresses(node_id, true).await;
            let mut ok = false;
            for _ in 0..attempts {
                if app.ctrl.ping(node_id).await {
                    ok = true;
                    break;
                }
            }
            let mut out = Map::new();
            for a in addresses {
                out.insert(a.ip().to_string(), json!(ok));
            }
            Ok(Json::Object(out))
        }
        "get_node_ip_addresses" => {
            let node_id = arg_u64(args, "node_id")?;
            let prefer_cache = args.get("prefer_cache").and_then(Json::as_bool).unwrap_or(false);
            let scoped = args.get("scoped").and_then(Json::as_bool).unwrap_or(false);
            let addrs = app.ctrl.node_addresses(node_id, prefer_cache).await;
            Ok(Json::Array(
                addrs
                    .into_iter()
                    .map(|a| match a {
                        std::net::SocketAddr::V6(v6) if scoped && v6.scope_id() != 0 => {
                            json!(format!("{}%{}", v6.ip(), v6.scope_id()))
                        }
                        other => json!(other.ip().to_string()),
                    })
                    .collect(),
            ))
        }
        "import_test_node" => {
            app.import_test_node(arg_str(args, "dump")?)?;
            Ok(Json::Null)
        }
        "check_node_update" => Ok(Json::Null),
        "update_node" => Err(ApiError::new(11, 501, "firmware updates are not available yet")),
        "set_default_fabric_label" => {
            let label = args.get("label").and_then(Json::as_str).unwrap_or("");
            app.ctrl.set_fabric_label(network, label).await?;
            Ok(Json::Null)
        }
        "set_acl_entry" => {
            let node_id = arg_u64(args, "node_id")?;
            let entry = args.get("entry").cloned().unwrap_or(Json::Null);
            let value = acl_from_compat(&entry)?;
            app.write(node_id, "0/31/0", &value, None).await
        }
        "set_node_binding" => {
            let node_id = arg_u64(args, "node_id")?;
            let endpoint = arg_u64(args, "endpoint")?;
            let bindings = args.get("bindings").cloned().unwrap_or(Json::Array(vec![]));
            let value = bindings_from_compat(&bindings)?;
            app.write(node_id, &format!("{endpoint}/30/0"), &value, None)
                .await
        }
        other => Err(ApiError::unknown_command(other)),
    }
}

/// `[{privilege, auth_mode, subjects, targets:[{cluster, endpoint, device_type}]}]` to the
/// AccessControl ACL attribute's JSON (by tag), keeping mtsm's own administrator entry.
fn acl_from_compat(entry: &Json) -> ApiResult<Json> {
    let list = entry
        .as_array()
        .ok_or_else(|| ApiError::invalid("entry must be a list"))?;
    let mut out = Vec::new();
    for e in list {
        let targets = e.get("targets").and_then(Json::as_array).map(|t| {
            t.iter()
                .map(|x| json!({"0": x.get("cluster"), "1": x.get("endpoint"), "2": x.get("device_type")}))
                .collect::<Vec<_>>()
        });
        out.push(json!({
            "1": e.get("privilege"),
            "2": e.get("auth_mode").or_else(|| e.get("authMode")),
            "3": e.get("subjects"),
            "4": targets,
        }));
    }
    Ok(Json::Array(out))
}

fn bindings_from_compat(b: &Json) -> ApiResult<Json> {
    let list = b
        .as_array()
        .ok_or_else(|| ApiError::invalid("bindings must be a list"))?;
    Ok(Json::Array(
        list.iter()
            .map(|x| json!({"1": x.get("node"), "2": x.get("group"), "3": x.get("endpoint"), "4": x.get("cluster")}))
            .collect(),
    ))
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// A Matter server JSON value to TLV without knowing its type (for imported test nodes):
/// objects with numeric keys are structures, strings that are base64 stay strings.
pub fn json_to_tlv_untyped(v: &Json) -> Value {
    match v {
        Json::Null => Value::Null,
        Json::Bool(b) => Value::Bool(*b),
        Json::Number(n) => {
            if let Some(u) = n.as_u64() {
                Value::UInt(u)
            } else if let Some(i) = n.as_i64() {
                Value::Int(i)
            } else {
                Value::F64(n.as_f64().unwrap_or(0.0))
            }
        }
        Json::String(s) => Value::Str(s.clone()),
        Json::Array(a) => Value::Array(a.iter().map(|x| Element::anon(json_to_tlv_untyped(x))).collect()),
        Json::Object(m) => Value::Struct(
            m.iter()
                .filter_map(|(k, x)| {
                    Some(Element::new(
                        Tag::Context(k.parse().ok()?),
                        json_to_tlv_untyped(x),
                    ))
                })
                .collect(),
        ),
    }
}

/// Thread or Wi-Fi credentials given with one commissioning.
pub fn network_from_args(args: &Json) -> Option<NetworkCredentials> {
    if let (Some(s), Some(p)) = (
        args.get("wifi_ssid").and_then(Json::as_str),
        args.get("wifi_password").and_then(Json::as_str),
    ) {
        return Some(NetworkCredentials::WiFi {
            ssid: s.as_bytes().to_vec(),
            password: p.as_bytes().to_vec(),
        });
    }
    args.get("thread_dataset")
        .and_then(Json::as_str)
        .and_then(hex_decode)
        .map(|dataset| NetworkCredentials::Thread { dataset })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Mutex, RwLock};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    async fn app(dir: &std::path::Path) -> AppRef {
        let (db, restored) = crate::storage::Db::open(dir).unwrap();
        let config = mtsm_stack::ControllerConfig::default();
        let ctrl = mtsm_stack::Controller::start(config, Arc::new(db.clone()), restored, None)
            .await
            .unwrap();
        Arc::new(crate::app::App {
            ctrl,
            auth: crate::auth::Auth::new(false, db.clone(), dir, &HashMap::new()),
            db,
            config: RwLock::default(),
            config_path: None,
            started: std::time::Instant::now(),
            version: "test",
            node_events: Mutex::default(),
            restart: tokio::sync::watch::channel(false).0,
            renamed: broadcast::channel(4).0,
        })
    }

    /// The status `/ws` answers a WebSocket request with, and the connection.
    async fn ask(at: std::net::SocketAddr, host: &str, origin: Option<&str>) -> (u16, tokio::net::TcpStream) {
        let mut c = tokio::net::TcpStream::connect(at).await.unwrap();
        let origin = origin.map_or(String::new(), |o| format!("Origin: {o}\r\n"));
        let request = format!(
            "GET /ws HTTP/1.1\r\nHost: {host}\r\n{origin}Connection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        c.write_all(request.as_bytes()).await.unwrap();
        let mut head = [0u8; 12];
        c.read_exact(&mut head).await.unwrap();
        let status = std::str::from_utf8(&head[9..]).unwrap().parse().unwrap();
        (status, c)
    }

    #[tokio::test]
    async fn web_pages_do_not_get_the_socket() {
        let dir = tempfile::tempdir().unwrap();
        let router = crate::api::router(app(dir.path()).await, true, false);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await });
        let status = async |host: &str, origin: Option<&str>| ask(at, host, origin).await.0;
        // Home Assistant sends no Origin.
        assert_eq!(status("hub.example.com:5580", None).await, 101);
        assert_eq!(
            status("192.168.1.2:5580", Some("http://192.168.1.2:5580")).await,
            101
        );
        assert_eq!(status("hub.local:5580", Some("http://hub.local:5580")).await, 101);
        assert_eq!(
            status("192.168.1.2:5580", Some("https://evil.example")).await,
            403
        );
        assert_eq!(status("192.168.1.2:5580", Some("null")).await, 403);
        // A page whose own name points at this machine.
        assert_eq!(
            status("evil.example:5580", Some("http://evil.example:5580")).await,
            403
        );
        let mut open = Vec::new();
        while open.len() < MAX_CLIENTS {
            let (status, c) = ask(at, "hub:5580", None).await;
            if status == 101 {
                open.push(c);
            } else {
                // The places of the connections above are not free yet.
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        assert_eq!(status("hub:5580", None).await, 503);
    }

    #[tokio::test]
    async fn a_client_that_is_too_slow_loses_its_connection() {
        let dir = tempfile::tempdir().unwrap();
        let app = app(dir.path()).await;
        let network = app.ctrl.primary_network();
        // It asks for the events and never takes anything.
        let sink = Box::pin(futures_util::sink::unfold((), |(), _: Message| {
            std::future::pending::<Result<(), axum::Error>>()
        }));
        let ask = Message::Text(r#"{"message_id":"1","command":"start_listening"}"#.into());
        let stream = Box::pin(futures_util::stream::iter([Ok(ask)]).chain(futures_util::stream::pending()));
        let served = tokio::spawn(serve(sink, stream, app.clone(), network));
        tokio::time::sleep(Duration::from_millis(200)).await;
        for _ in 0..OUTBOUND_QUEUE + 10 {
            app.ctrl.clear_thread_dataset();
        }
        let ended = tokio::time::timeout(Duration::from_secs(5), served).await;
        assert!(ended.is_ok());
    }
}
