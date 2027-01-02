//! The HTTP API (`/api/v1`), its events WebSocket, the Matter server WebSocket (`/ws`) and the
//! web UI, on one port.

use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{Value as Json, json};
use tokio::sync::broadcast;

use mtsm_stack::controller::{CommissionOptions, DeviceFilter};
use mtsm_stack::{ControllerEvent, commission::NetworkCredentials};

use crate::app::{ApiError, ApiResult, AppRef};
use crate::auth::{COOKIE, Caller};
use crate::view;

/// The largest request body accepted.
pub const MAX_BODY: usize = 4 * 1024 * 1024;
/// The largest backup accepted for a restore.
pub const MAX_BACKUP: usize = 256 * 1024 * 1024;

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let code = StatusCode::from_u16(self.http).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut body = json!({"error": self.message, "code": self.code});
        if let Some(s) = self.status {
            body["status"] = json!(s);
            body["status_name"] = json!(mtsm_proto::im::status::name(s));
        }
        (code, axum::Json(body)).into_response()
    }
}

type Out = ApiResult<axum::Json<Json>>;

fn ok(v: Json) -> Out {
    Ok(axum::Json(v))
}

pub fn router(app: AppRef, matter_server: bool, ui: bool) -> Router {
    let api = Router::new()
        .route("/info", get(info))
        .route("/health", get(health))
        .route(
            "/session",
            get(session_get).post(session_post).delete(session_delete),
        )
        .route("/session/setup", post(session_setup))
        .route("/password", post(password_change))
        .route("/tokens", get(tokens_list).post(token_create))
        .route("/tokens/{name}", axum::routing::delete(token_delete))
        .route("/nodes", get(nodes))
        .route("/nodes/{id}", get(node).delete(node_remove).patch(node_rename))
        .route("/nodes/{id}/attributes", get(node_attributes))
        .route("/nodes/{id}/matter", get(node_matter))
        .route("/nodes/{id}/command", post(node_command))
        .route("/nodes/{id}/read", post(node_read))
        .route("/nodes/{id}/write", post(node_write))
        .route("/nodes/{id}/interview", post(node_interview))
        .route("/nodes/{id}/ping", post(node_ping))
        .route("/nodes/{id}/share", post(node_share))
        .route("/nodes/{id}/fabrics", get(node_fabrics))
        .route(
            "/nodes/{id}/fabrics/{index}",
            axum::routing::delete(node_fabric_remove),
        )
        .route("/networks", get(networks).post(network_create))
        .route(
            "/networks/{id}",
            get(network_get).patch(network_patch).delete(network_delete),
        )
        .route("/commission", post(commission))
        .route("/discover", get(discover))
        .route(
            "/credentials",
            get(credentials).put(credentials_set).delete(credentials_clear),
        )
        .route("/thread/fetch", post(thread_fetch))
        .route("/model/clusters", get(model_clusters))
        .route("/model/clusters/{id}", get(model_cluster))
        .route("/logs", get(logs))
        .route("/settings", get(settings).put(settings_put))
        .route("/restart", post(restart))
        .route(
            "/backup",
            get(backup)
                .post(restore)
                .layer(axum::extract::DefaultBodyLimit::max(MAX_BACKUP)),
        )
        .route("/ws", get(events_ws))
        .route("/qr", post(qr))
        .layer(middleware::from_fn_with_state(app.clone(), guard));
    let mut r = Router::new().nest("/api/v1", api);
    if matter_server {
        r = r
            .route("/ws", get(crate::compat::upgrade))
            .route("/ws/{network}", get(crate::compat::upgrade_network));
    }
    if ui {
        r = r.fallback(crate::ui::serve);
    }
    r.layer(axum::extract::DefaultBodyLimit::max(MAX_BODY))
        .with_state(app)
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|c| {
            c.split(';').find_map(|kv| {
                let (k, v) = kv.trim().split_once('=')?;
                (k == name).then(|| v.to_owned())
            })
        })
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    v.strip_prefix("Bearer ").map(str::to_owned)
}

/// Requires a signed-in caller, a CSRF token on a session's changes, and the same origin.
async fn guard(State(app): State<AppRef>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_owned();
    let public = matches!(path.as_str(), "/session" | "/session/setup" | "/health")
        || (path == "/info" && req.method() == Method::GET);
    if let Some(origin) = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let o = origin
            .trim_start_matches("http://")
            .trim_start_matches("https://");
        if o != host {
            return ApiError::new(0, 403, "cross-origin requests are refused").into_response();
        }
    }
    if public {
        return next.run(req).await;
    }
    let caller = app.auth.caller(
        cookie(req.headers(), COOKIE).as_deref(),
        bearer(req.headers()).as_deref(),
    );
    match caller {
        None => ApiError::new(0, 401, "sign in first").into_response(),
        Some(Caller::Session { csrf }) if req.method() != Method::GET => {
            let given = req
                .headers()
                .get("x-csrf-token")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if crate::auth::same(given, &csrf) {
                next.run(req).await
            } else {
                ApiError::new(0, 403, "missing or wrong X-CSRF-Token").into_response()
            }
        }
        Some(_) => next.run(req).await,
    }
}

fn node_id(s: &str) -> ApiResult<u64> {
    s.parse().map_err(|_| ApiError::invalid("bad node id"))
}

// ---------------------------------------------------------------------------------------------
// Info, health, session

async fn info(State(app): State<AppRef>) -> Out {
    let mut i = app.server_info(app.ctrl.primary_network());
    i["networks"] = app.networks_json();
    i["version"] = json!(app.version);
    i["uptime_s"] = json!(app.started.elapsed().as_secs());
    i["udp_port"] = json!(app.ctrl.stack().local_port());
    i["nodes"] = json!(app.ctrl.node_ids().len());
    i["open_access"] = json!(app.auth.open());
    i["password_set"] = json!(app.auth.has_password());
    i["matter_server_ws"] = json!(app.config().api.matter_server);
    ok(i)
}

async fn health(State(app): State<AppRef>) -> Out {
    let ids = app.ctrl.node_ids();
    let online = ids.iter().filter(|id| app.ctrl.is_available(**id)).count();
    ok(json!({
        "state": "ok",
        "nodes": ids.len(),
        "online": online,
        "uptime_s": app.started.elapsed().as_secs(),
        "memory": crate::memory::usage(),
    }))
}

async fn session_get(State(app): State<AppRef>, headers: HeaderMap) -> Out {
    let caller = app
        .auth
        .caller(cookie(&headers, COOKIE).as_deref(), bearer(&headers).as_deref());
    ok(json!({
        "signed_in": caller.is_some(),
        "csrf": match &caller { Some(Caller::Session { csrf }) => Some(csrf.clone()), _ => None },
        "open_access": app.auth.open(),
        "password_set": app.auth.has_password(),
    }))
}

#[derive(Deserialize)]
struct PasswordBody {
    password: String,
    #[serde(default)]
    code: String,
}

fn session_cookie(token: &str, max_age: u64) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static(""))
}

async fn session_post(State(app): State<AppRef>, axum::Json(b): axum::Json<PasswordBody>) -> Response {
    match app.auth.sign_in(&b.password) {
        Ok((token, csrf)) => {
            let mut r = axum::Json(json!({"signed_in": true, "csrf": csrf})).into_response();
            r.headers_mut().insert(
                header::SET_COOKIE,
                session_cookie(&token, crate::auth::SESSION_IDLE.as_secs()),
            );
            r
        }
        Err(e) => ApiError::new(0, 401, e).into_response(),
    }
}

async fn session_delete(State(app): State<AppRef>, headers: HeaderMap) -> Response {
    if let Some(c) = cookie(&headers, COOKIE) {
        app.auth.sign_out(&c);
    }
    let mut r = axum::Json(json!({"signed_in": false})).into_response();
    r.headers_mut().insert(header::SET_COOKIE, session_cookie("", 0));
    r
}

async fn session_setup(State(app): State<AppRef>, axum::Json(b): axum::Json<PasswordBody>) -> Response {
    if let Err(e) = app.auth.setup(&b.code, &b.password) {
        return ApiError::new(0, 400, e).into_response();
    }
    session_post(State(app), axum::Json(b)).await
}

async fn password_change(State(app): State<AppRef>, axum::Json(b): axum::Json<PasswordBody>) -> Out {
    app.auth.set_password(&b.password).map_err(ApiError::invalid)?;
    ok(json!({"changed": true}))
}

async fn tokens_list(State(app): State<AppRef>) -> Out {
    ok(json!(
        app.auth
            .tokens()
            .into_iter()
            .map(|t| json!({"name": t.name, "created_ms": t.created_ms}))
            .collect::<Vec<_>>()
    ))
}

#[derive(Deserialize)]
struct NameBody {
    name: Option<String>,
}

async fn token_create(State(app): State<AppRef>, axum::Json(b): axum::Json<NameBody>) -> Out {
    let name = b.name.unwrap_or_default();
    if name.trim().is_empty() {
        return Err(ApiError::invalid("a token needs a name"));
    }
    let secret = app.auth.create_token(name.trim()).map_err(ApiError::invalid)?;
    ok(json!({"name": name.trim(), "token": secret}))
}

async fn token_delete(State(app): State<AppRef>, Path(name): Path<String>) -> Out {
    app.auth.delete_token(&name);
    ok(json!({"deleted": true}))
}

// ---------------------------------------------------------------------------------------------
// Nodes

async fn nodes(State(app): State<AppRef>) -> Out {
    let list: Vec<Json> = app
        .ctrl
        .node_ids()
        .into_iter()
        .filter_map(|id| app.summary(id).ok())
        .collect();
    ok(Json::Array(list))
}

async fn node(State(app): State<AppRef>, Path(id): Path<String>) -> Out {
    ok(app.summary(node_id(&id)?)?)
}

async fn node_attributes(State(app): State<AppRef>, Path(id): Path<String>) -> Out {
    let id = node_id(&id)?;
    app.ctrl
        .with_node(id, |n, _| view::node_detail(n))
        .map(axum::Json)
        .ok_or_else(|| ApiError::no_node(id))
}

async fn node_matter(State(app): State<AppRef>, Path(id): Path<String>) -> Out {
    ok(app.node_data(node_id(&id)?)?)
}

async fn node_remove(State(app): State<AppRef>, Path(id): Path<String>) -> Out {
    app.ctrl.remove_node(node_id(&id)?).await?;
    ok(json!({"removed": true}))
}

async fn node_rename(
    State(app): State<AppRef>,
    Path(id): Path<String>,
    axum::Json(b): axum::Json<NameBody>,
) -> Out {
    let id = node_id(&id)?;
    if app.ctrl.node_status(id).is_none() {
        return Err(ApiError::no_node(id));
    }
    let name = b
        .name
        .map(|n| n.trim().chars().take(60).collect::<String>())
        .filter(|n| !n.is_empty());
    app.db.set_name(id, name);
    let _ = app.ctrl_events_hint(id);
    ok(app.summary(id)?)
}

#[derive(Deserialize)]
struct CommandBody {
    endpoint: u16,
    cluster: u32,
    /// The command's name or number.
    command: String,
    #[serde(default)]
    payload: Json,
    timed_ms: Option<u16>,
    timeout_ms: Option<u64>,
}

async fn node_command(
    State(app): State<AppRef>,
    Path(id): Path<String>,
    axum::Json(b): axum::Json<CommandBody>,
) -> Out {
    let id = node_id(&id)?;
    let r = app
        .invoke(
            id,
            b.endpoint,
            b.cluster,
            &b.command,
            &b.payload,
            b.timed_ms,
            b.timeout_ms,
        )
        .await?;
    ok(json!({"response": r}))
}

#[derive(Deserialize)]
struct ReadBody {
    paths: Vec<String>,
    #[serde(default)]
    fabric_filtered: bool,
}

async fn node_read(
    State(app): State<AppRef>,
    Path(id): Path<String>,
    axum::Json(b): axum::Json<ReadBody>,
) -> Out {
    ok(Json::Object(
        app.read(node_id(&id)?, &b.paths, b.fabric_filtered).await?,
    ))
}

#[derive(Deserialize)]
struct WriteBody {
    path: String,
    value: Json,
    timed_ms: Option<u16>,
}

async fn node_write(
    State(app): State<AppRef>,
    Path(id): Path<String>,
    axum::Json(b): axum::Json<WriteBody>,
) -> Out {
    ok(app.write(node_id(&id)?, &b.path, &b.value, b.timed_ms).await?)
}

async fn node_interview(State(app): State<AppRef>, Path(id): Path<String>) -> Out {
    let id = node_id(&id)?;
    app.ctrl.interview(id).await?;
    ok(app.summary(id)?)
}

async fn node_ping(State(app): State<AppRef>, Path(id): Path<String>) -> Out {
    let id = node_id(&id)?;
    let started = std::time::Instant::now();
    let answered = app.ctrl.ping(id).await;
    ok(json!({"answered": answered, "ms": started.elapsed().as_millis() as u64}))
}

#[derive(Deserialize, Default)]
struct ShareBody {
    timeout_s: Option<u16>,
}

async fn node_share(
    State(app): State<AppRef>,
    Path(id): Path<String>,
    body: Option<axum::Json<ShareBody>>,
) -> Out {
    let id = node_id(&id)?;
    let b = body.map(|b| b.0).unwrap_or_default();
    let w = app
        .ctrl
        .open_commissioning_window(id, b.timeout_s.unwrap_or(300), 1000, None)
        .await?;
    ok(json!({
        "manual_code": w.manual_code,
        "qr_code": w.qr_code,
        "passcode": w.passcode,
        "discriminator": w.discriminator,
        "timeout_s": w.timeout_s,
    }))
}

async fn node_fabrics(State(app): State<AppRef>, Path(id): Path<String>) -> Out {
    let id = node_id(&id)?;
    let values = app
        .read(id, &["0/62/1".to_owned(), "0/62/5".to_owned()], false)
        .await?;
    let current = values.get("0/62/5").and_then(Json::as_u64);
    let fabrics: Vec<Json> = values
        .get("0/62/1")
        .and_then(Json::as_array)
        .map(|a| {
            a.iter()
                .map(|f| {
                    let vendor = f.get("2").and_then(Json::as_u64);
                    json!({
                        "fabric_index": f.get("254"),
                        "vendor_id": vendor,
                        "vendor_name": vendor.and_then(|v| u16::try_from(v).ok()).and_then(mtsm_model::vendor_name),
                        // 64-bit ids as text: browsers keep numbers to 53 bits.
                        "fabric_id": f.get("3").and_then(Json::as_u64).map(|v| format!("{v:016X}")),
                        "node_id": f.get("4").and_then(Json::as_u64).map(|v| format!("{v:016X}")),
                        "label": f.get("5"),
                        "ours": f.get("254").and_then(Json::as_u64) == current,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    ok(Json::Array(fabrics))
}

async fn node_fabric_remove(State(app): State<AppRef>, Path((id, index)): Path<(String, u8)>) -> Out {
    let id = node_id(&id)?;
    let r = app
        .invoke(
            id,
            0,
            0x3e,
            "RemoveFabric",
            &json!({"fabricIndex": index}),
            None,
            None,
        )
        .await?;
    ok(json!({"response": r}))
}

#[derive(Deserialize)]
struct CommissionBody {
    /// A QR code payload (`MT:…`) or a manual pairing code.
    code: Option<String>,
    /// Or: the setup passcode of a device in commissioning mode on the network.
    passcode: Option<u32>,
    #[serde(default)]
    network_only: bool,
    /// A known address of the device.
    address: Option<String>,
    wifi_ssid: Option<String>,
    wifi_password: Option<String>,
    thread_dataset: Option<String>,
    name: Option<String>,
    /// The network (its id) to commission into; the primary one when left out.
    network: Option<String>,
    /// An operation id the caller chose: progress events carry it (`commissioning`, `op`).
    op: Option<u64>,
}

async fn commission(State(app): State<AppRef>, axum::Json(b): axum::Json<CommissionBody>) -> Out {
    let address = match &b.address {
        Some(a) => Some(
            a.parse::<std::net::SocketAddr>()
                .or_else(|_| {
                    a.parse::<std::net::IpAddr>()
                        .map(|ip| std::net::SocketAddr::new(ip, 5540))
                })
                .map_err(|_| ApiError::invalid("bad address"))?,
        ),
        None => None,
    };
    let network = match (&b.wifi_ssid, &b.wifi_password, &b.thread_dataset) {
        (Some(s), Some(p), _) => Some(NetworkCredentials::WiFi {
            ssid: s.as_bytes().to_vec(),
            password: p.as_bytes().to_vec(),
        }),
        (_, _, Some(d)) => Some(NetworkCredentials::Thread {
            dataset: crate::compat::hex_decode(d)
                .ok_or_else(|| ApiError::invalid("the dataset must be hex"))?,
        }),
        _ => None,
    };
    let target = match &b.network {
        Some(n) => Some(crate::app::parse_network(n).ok_or_else(|| ApiError::invalid("bad network id"))?),
        None => None,
    };
    let opts = CommissionOptions {
        network_only: b.network_only,
        address,
        network,
        op: b.op.unwrap_or_else(crate::cr_op),
        target,
        ..CommissionOptions::default()
    };
    let id = match (&b.code, b.passcode) {
        (Some(code), _) => app.ctrl.commission_code(code, opts).await?,
        (None, Some(p)) => app.ctrl.commission(p, DeviceFilter::Any, opts).await?,
        _ => return Err(ApiError::invalid("give a code or a passcode")),
    };
    if let Some(n) = b
        .name
        .map(|n| n.trim().chars().take(60).collect::<String>())
        .filter(|n| !n.is_empty())
    {
        app.db.set_name(id, Some(n));
        let _ = app.ctrl_events_hint(id);
    }
    ok(app.summary(id)?)
}

async fn discover(State(app): State<AppRef>) -> Out {
    crate::compat::run(&app, app.ctrl.primary_network(), "discover", &json!({}))
        .await
        .map(axum::Json)
}

async fn networks(State(app): State<AppRef>) -> Out {
    ok(app.networks_json())
}

fn network_param(app: &AppRef, id: &str) -> ApiResult<u64> {
    crate::app::parse_network(id)
        .filter(|n| app.ctrl.network(*n).is_some())
        .ok_or_else(|| ApiError::new(5, 404, "no such network"))
}

async fn network_get(State(app): State<AppRef>, Path(id): Path<String>) -> Out {
    let n = network_param(&app, &id)?;
    let info = app
        .ctrl
        .network(n)
        .ok_or_else(|| ApiError::new(5, 404, "no such network"))?;
    ok(crate::app::network_json(&info))
}

#[derive(Deserialize)]
struct NetworkBody {
    name: Option<String>,
    label: Option<String>,
}

async fn network_create(State(app): State<AppRef>, axum::Json(b): axum::Json<NetworkBody>) -> Out {
    let name = b.name.unwrap_or_default();
    if name.trim().is_empty() {
        return Err(ApiError::invalid("a network needs a name"));
    }
    let n = app
        .ctrl
        .create_network(name.trim(), b.label.as_deref().unwrap_or("").trim())
        .await?;
    ok(crate::app::network_json(&n))
}

async fn network_patch(
    State(app): State<AppRef>,
    Path(id): Path<String>,
    axum::Json(b): axum::Json<NetworkBody>,
) -> Out {
    let n = network_param(&app, &id)?;
    if let Some(name) = b.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        app.ctrl.rename_network(n, name)?;
    }
    if let Some(label) = b.label.as_deref() {
        app.ctrl.set_fabric_label(n, label.trim()).await?;
    }
    network_get(State(app), Path(id)).await
}

async fn network_delete(State(app): State<AppRef>, Path(id): Path<String>) -> Out {
    let n = network_param(&app, &id)?;
    app.ctrl.remove_network(n)?;
    ok(json!({"removed": true}))
}

async fn credentials(State(app): State<AppRef>) -> Out {
    ok(json!({
        "wifi_ssid": app.ctrl.wifi_ssid(),
        "thread_dataset_set": app.ctrl.thread_dataset_set(),
        "thread_border_router": app.config().thread.border_router,
    }))
}

#[derive(Deserialize)]
struct CredentialsBody {
    wifi_ssid: Option<String>,
    wifi_password: Option<String>,
    thread_dataset: Option<String>,
}

async fn credentials_set(State(app): State<AppRef>, axum::Json(b): axum::Json<CredentialsBody>) -> Out {
    if let (Some(s), Some(p)) = (&b.wifi_ssid, &b.wifi_password) {
        if s.is_empty() || s.len() > 32 {
            return Err(ApiError::invalid("the Wi-Fi name must be 1 to 32 bytes"));
        }
        if p.len() > 64 {
            return Err(ApiError::invalid("the Wi-Fi password is at most 64 characters"));
        }
        app.ctrl.set_wifi_credentials(s, p);
    }
    if let Some(d) = &b.thread_dataset {
        let ds = crate::compat::hex_decode(d).ok_or_else(|| ApiError::invalid("the dataset must be hex"))?;
        if mtsm_stack::commission::thread_extended_pan_id(&ds).is_none() {
            return Err(ApiError::invalid("the dataset has no extended PAN id"));
        }
        app.ctrl.set_thread_dataset(ds);
    }
    credentials(State(app)).await
}

#[derive(Deserialize)]
struct WhichBody {
    #[serde(default)]
    wifi: bool,
    #[serde(default)]
    thread: bool,
}

async fn credentials_clear(State(app): State<AppRef>, Query(q): Query<WhichBodyQuery>) -> Out {
    let w = WhichBody {
        wifi: q.wifi.unwrap_or(false),
        thread: q.thread.unwrap_or(false),
    };
    if w.wifi {
        app.ctrl.clear_wifi_credentials();
    }
    if w.thread {
        app.ctrl.clear_thread_dataset();
    }
    credentials(State(app)).await
}

#[derive(Deserialize)]
struct WhichBodyQuery {
    wifi: Option<bool>,
    thread: Option<bool>,
}

async fn thread_fetch(State(app): State<AppRef>) -> Out {
    match app.fetch_thread_dataset().await {
        Some(ds) => {
            app.ctrl.set_thread_dataset(ds);
            credentials(State(app)).await
        }
        None => Err(ApiError::new(
            0,
            502,
            "the Thread border router gave no active dataset",
        )),
    }
}

// ---------------------------------------------------------------------------------------------
// Model, logs, settings, backup

async fn model_clusters() -> Out {
    ok(Json::Array(
        mtsm_model::clusters()
            .iter()
            .map(|c| json!({"id": c.id, "name": c.name, "revision": c.revision}))
            .collect(),
    ))
}

async fn model_cluster(Path(id): Path<String>) -> Out {
    let id: u32 = id
        .strip_prefix("0x")
        .map(|h| u32::from_str_radix(h, 16).ok())
        .unwrap_or_else(|| id.parse().ok())
        .ok_or_else(|| ApiError::invalid("bad cluster id"))?;
    let c = mtsm_model::cluster(id).ok_or_else(|| ApiError::new(0, 404, "unknown cluster"))?;
    let field = |f: &mtsm_model::Field| {
        let mut j = json!({"tag": f.tag, "name": f.wire_name(), "type": f.ty.to_string(), "list": f.list,
               "nullable": f.nullable, "optional": f.optional});
        type_details(&mut j, &f.ty, 0);
        j
    };
    ok(json!({
        "id": c.id,
        "name": c.name,
        "revision": c.revision,
        "features": c.features.iter().map(|f| json!({"bit": f.bit, "code": f.code, "name": f.name})).collect::<Vec<_>>(),
        "attributes": c.all_attributes().map(|a| {
            let mut j = json!({
                "id": a.id, "name": a.name, "type": a.ty.to_string(), "list": a.list, "nullable": a.nullable,
                "writable": a.writable, "timed_write": a.timed_write, "fabric_scoped": a.fabric_scoped,
            });
            type_details(&mut j, &a.ty, 0);
            j
        }).collect::<Vec<_>>(),
        "commands": c.requests().map(|cmd| json!({
            "id": cmd.id, "name": cmd.name, "timed": cmd.timed,
            "fields": cmd.fields.iter().map(field).collect::<Vec<_>>(),
            "response": cmd.response.and_then(|r| c.response_command(r)).map(|r| r.name),
        })).collect::<Vec<_>>(),
        "events": c.events.iter().map(|e| json!({
            "id": e.id, "name": e.name, "fields": e.fields.iter().map(field).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    }))
}

/// What a form needs of a type: an enum's values, a bitmap's bits, a structure's fields (two
/// levels deep).
fn type_details(j: &mut Json, ty: &mtsm_model::Type, depth: u8) {
    if let Some(e) = ty.enum_def() {
        j["kind"] = json!("enum");
        j["values"] = json!(
            e.items
                .iter()
                .map(|(v, n)| json!({"value": v, "name": n}))
                .collect::<Vec<_>>()
        );
    } else if let Some(b) = ty.bitmap_def() {
        j["kind"] = json!("bitmap");
        j["bits"] = json!(
            b.bits
                .iter()
                .map(|(m, n)| json!({"mask": m, "name": n}))
                .collect::<Vec<_>>()
        );
    } else if let Some(st) = ty.struct_def() {
        j["kind"] = json!("struct");
        if depth < 2 {
            j["fields"] = json!(
                st.fields
                    .iter()
                    .map(|f| {
                        let mut x = json!({"tag": f.tag, "name": f.wire_name(), "type": f.ty.to_string(),
                                       "list": f.list, "nullable": f.nullable, "optional": f.optional});
                        type_details(&mut x, &f.ty, depth + 1);
                        x
                    })
                    .collect::<Vec<_>>()
            );
        }
    }
}

#[derive(Deserialize)]
struct LogsQuery {
    after: Option<u64>,
    limit: Option<usize>,
}

async fn logs(Query(q): Query<LogsQuery>) -> Out {
    let lines = crate::logging::logs()
        .map(|l| {
            l.recent(
                q.after.unwrap_or(0),
                q.limit.unwrap_or(500).min(crate::logging::RING_LINES),
            )
        })
        .unwrap_or_default();
    ok(json!(lines))
}

async fn settings(State(app): State<AppRef>) -> Out {
    let mut c = serde_json::to_value(app.config()).map_err(|e| ApiError::new(0, 500, e.to_string()))?;
    if let Some(p) = c.pointer_mut("/mqtt/password")
        && p.as_str().is_some_and(|s| !s.is_empty())
    {
        *p = json!("********");
    }
    ok(c)
}

async fn settings_put(State(app): State<AppRef>, axum::Json(patch): axum::Json<Json>) -> Out {
    let current = app.config();
    let mut merged = serde_json::to_value(&current).map_err(|e| ApiError::new(0, 500, e.to_string()))?;
    merge(&mut merged, &patch);
    // A masked password means "unchanged".
    if merged.pointer("/mqtt/password").and_then(Json::as_str) == Some("********") {
        merged["mqtt"]["password"] = json!(current.mqtt.password);
    }
    let next: crate::config::Config =
        serde_json::from_value(merged).map_err(|e| ApiError::invalid(e.to_string()))?;
    next.check().map_err(ApiError::invalid)?;
    if next.data_dir != current.data_dir {
        return Err(ApiError::invalid("data_dir cannot be changed here"));
    }
    if let Some(path) = &app.config_path {
        next.save(path).map_err(|e| ApiError::new(0, 500, e))?;
    }
    let restart = next.api != current.api
        || next.matter != current.matter
        || next.mqtt != current.mqtt
        || next.log != current.log
        || next.thread != current.thread;
    *app.config.write().unwrap_or_else(|e| e.into_inner()) = next;
    ok(json!({"saved": true, "restart_required": restart}))
}

fn merge(a: &mut Json, b: &Json) {
    match (a, b) {
        (Json::Object(x), Json::Object(y)) => {
            for (k, v) in y {
                merge(x.entry(k.clone()).or_insert(Json::Null), v);
            }
        }
        (a, b) => *a = b.clone(),
    }
}

async fn restart(State(app): State<AppRef>) -> Out {
    let _ = app.restart.send(true);
    ok(json!({"restarting": true}))
}

async fn backup(State(app): State<AppRef>) -> Response {
    let tmp = app.config().data_dir.join("backup.tmp.sqlite");
    let db = app.db.clone();
    let path = tmp.clone();
    let r = tokio::task::spawn_blocking(move || db.backup_to(&path)).await;
    match r {
        Ok(Ok(())) => match tokio::fs::read(&tmp).await {
            Ok(bytes) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                let name = format!(
                    "mtsm-backup-{}.sqlite",
                    view::iso_naive(now_ms()).replace([':', '.'], "-")
                );
                (
                    [
                        (header::CONTENT_TYPE, "application/vnd.sqlite3".to_owned()),
                        (
                            header::CONTENT_DISPOSITION,
                            format!("attachment; filename=\"{name}\""),
                        ),
                    ],
                    Body::from(bytes),
                )
                    .into_response()
            }
            Err(e) => ApiError::new(0, 500, e.to_string()).into_response(),
        },
        Ok(Err(e)) => ApiError::new(0, 500, e).into_response(),
        Err(e) => ApiError::new(0, 500, e.to_string()).into_response(),
    }
}

async fn restore(State(app): State<AppRef>, body: axum::body::Bytes) -> Out {
    let dir = app.config().data_dir;
    let target = dir.join(crate::RESTORE_FILE);
    let check = crate::check_backup(&body);
    check.map_err(ApiError::invalid)?;
    crate::storage::keep_private(&target);
    tokio::fs::write(&target, &body)
        .await
        .map_err(|e| ApiError::new(0, 500, e.to_string()))?;
    let _ = app.restart.send(true);
    ok(json!({"restored": true, "restarting": true}))
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------------------------
// The events WebSocket

async fn events_ws(State(app): State<AppRef>, ws: WebSocketUpgrade) -> Response {
    ws.max_message_size(64 * 1024)
        .on_upgrade(move |s| events_client(s, app))
}

fn event_json(app: &AppRef, e: &ControllerEvent) -> Option<Json> {
    Some(match e {
        ControllerEvent::NodeAdded(id) => json!({"type": "node_added", "node": app.summary(*id).ok()?}),
        ControllerEvent::NodeUpdated(id) => json!({"type": "node_updated", "node": app.summary(*id).ok()?}),
        ControllerEvent::NodeRemoved(id) => json!({"type": "node_removed", "node_id": id}),
        ControllerEvent::Availability { node_id, available } => {
            json!({"type": "availability", "node_id": node_id, "available": available, "node": app.summary(*node_id).ok()})
        }
        ControllerEvent::Attribute { node_id, key, value } => {
            let attr = mtsm_model::cluster(key.1).and_then(|c| c.attribute(key.2));
            let named = match (value, attr) {
                (Some(v), Some(a)) => mtsm_model::json::tlv_to_named(a, v),
                (Some(v), None) => mtsm_model::json::tlv_to_json(v),
                (None, _) => Json::Null,
            };
            json!({"type": "attribute", "node_id": node_id, "path": view::path_key(*key),
                   "endpoint": key.0, "cluster": key.1, "attribute": key.2, "value": named})
        }
        ControllerEvent::Event { node_id, event } => {
            let mut j = view::node_event_json(*node_id, event);
            j["type"] = json!("event");
            j["name"] = json!(
                mtsm_model::cluster(event.cluster)
                    .and_then(|c| c.event(event.event))
                    .map(|e| e.name)
            );
            j
        }
        ControllerEvent::EndpointAdded { node_id, endpoint } => {
            json!({"type": "endpoint_added", "node_id": node_id, "endpoint": endpoint})
        }
        ControllerEvent::EndpointRemoved { node_id, endpoint } => {
            json!({"type": "endpoint_removed", "node_id": node_id, "endpoint": endpoint})
        }
        ControllerEvent::Commissioning { op, step } => {
            json!({"type": "commissioning", "op": op, "step": step.name()})
        }
        ControllerEvent::CredentialsChanged => json!({"type": "credentials"}),
        ControllerEvent::NetworksChanged => json!({"type": "networks", "networks": app.networks_json()}),
    })
}

async fn events_client(socket: WebSocket, app: AppRef) {
    let (mut sink, mut stream) = socket.split();
    let mut rx = app.ctrl.events();
    let mut renamed = app.renamed.subscribe();
    let mut logs: Option<broadcast::Receiver<crate::logging::Line>> = None;
    let hello = json!({"type": "hello", "networks": app.networks_json(), "version": app.version});
    if sink.send(Message::Text(hello.to_string().into())).await.is_err() {
        return;
    }
    let mut ping = tokio::time::interval(Duration::from_secs(30));
    ping.tick().await;
    loop {
        tokio::select! {
            e = rx.recv() => {
                let msg = match e {
                    Ok(e) => event_json(&app, &e),
                    Err(broadcast::error::RecvError::Lagged(_)) => Some(json!({"type": "resync"})),
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                if let Some(m) = msg
                    && sink.send(Message::Text(m.to_string().into())).await.is_err()
                {
                    break;
                }
            }
            n = renamed.recv() => {
                if let Ok(id) = n
                    && let Ok(node) = app.summary(id)
                {
                    let m = json!({"type": "node_updated", "node": node});
                    if sink.send(Message::Text(m.to_string().into())).await.is_err() {
                        break;
                    }
                }
            }
            line = async {
                match &mut logs {
                    Some(l) => l.recv().await.ok(),
                    None => std::future::pending().await,
                }
            } => {
                if let Some(l) = line {
                    let m = json!({"type": "log", "line": l});
                    if sink.send(Message::Text(m.to_string().into())).await.is_err() {
                        break;
                    }
                }
            }
            m = stream.next() => {
                match m {
                    Some(Ok(Message::Text(t))) => {
                        let v: Json = serde_json::from_str(&t).unwrap_or(Json::Null);
                        match v.get("follow_logs").and_then(Json::as_bool) {
                            Some(true) => logs = crate::logging::logs().map(|l| l.follow()),
                            Some(false) => logs = None,
                            None => {}
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
            _ = ping.tick() => {
                if sink.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
        }
    }
}

#[derive(Deserialize)]
struct QrBody {
    text: String,
}

async fn qr(axum::Json(b): axum::Json<QrBody>) -> Response {
    match crate::qr::svg(&b.text) {
        Ok(svg) => (
            [
                (header::CONTENT_TYPE, "image/svg+xml"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            svg,
        )
            .into_response(),
        Err(e) => ApiError::invalid(e).into_response(),
    }
}
