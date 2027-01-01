//! A network's `bridge/*` topics: `info`, `devices`, `event`, and the requests on
//! `bridge/request/<operation>` answered on `bridge/response/<operation>`.

use std::net::SocketAddr;

use serde_json::{Map, Value as Json, json};

use super::Settings;
use super::device::Device;

/// Bytes of a request's `transaction` at most.
pub const MAX_TRANSACTION_BYTES: usize = 128;

/// The requests served (and `permit_join`, answered with what to do instead).
pub const SUPPORTED: [&str; 11] = [
    "health_check",
    "info",
    "permit_join",
    "device/commission",
    "device/share",
    "device/rename",
    "device/interview",
    "device/remove",
    "device/read",
    "device/command",
    "device/write",
];

/// `bridge/info`.
pub fn info(
    s: &Settings,
    network: &mtsm_stack::controller::NetworkInfo,
    base: &str,
    devices: usize,
    online: usize,
) -> Json {
    json!({
        "version": crate::VERSION,
        "implementation": "mtsm",
        "network": {
            "id": format!("{:016X}", network.id),
            "fabric_id": format!("{:016X}", network.fabric_id),
            "name": network.name,
            "label": network.label,
            "controller_node_id": network.controller_node_id,
            "primary": network.primary,
        },
        "devices": devices,
        "devices_online": online,
        "permit_join": false,
        "supported_operations": SUPPORTED,
        "mqtt": {"version": 4},
        "restart_required": false,
        "config": {
            "mqtt": {"base_topic": base, "client_id": s.client_id},
            "homeassistant": {
                "enabled": s.discovery,
                "discovery_topic": s.prefix,
                "status_topic": format!("{}/status", s.prefix),
            },
            "advanced": {"retain_state": s.retain_state, "logging": s.logging},
            "destructive_requests": s.destructive,
            "raw_requests": s.raw,
        },
    })
}

/// One device in `bridge/devices`.
pub fn device(d: &Device) -> Json {
    let id = &d.identity;
    let endpoints: Vec<Json> = d
        .endpoints
        .iter()
        .map(|e| {
            json!({
                "id": e.id,
                "device_types": e.device_types.iter().map(|t| json!({
                    "id": t,
                    "name": mtsm_model::device_type(*t).map(|x| x.name),
                })).collect::<Vec<_>>(),
                "label": e.label,
                "functions": e.functions.iter().map(|f| f.kind()).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({
        "node_id": d.node,
        "friendly_name": d.topic,
        "name": d.name,
        "type": "Matter",
        "available": d.available,
        "manufacturer": id.vendor_name,
        "model": id.product_name,
        "vendor_id": id.vendor_id,
        "product_id": id.product_id,
        "model_id": id.part_number,
        "serial_number": id.serial_number,
        "software_version": id.software_version,
        "hardware_version": id.hardware_version,
        "supported": d.supported(),
        "disabled": false,
        "interview_state": "SUCCESSFUL",
        "endpoints": endpoints,
    })
}

/// A reply: `{data, status, error?, transaction?}`.
pub fn response(data: Json, error: Option<&str>, transaction: Option<&Json>) -> Json {
    let mut r = json!({"data": data, "status": if error.is_some() { "error" } else { "ok" }});
    if let Some(e) = error {
        r["error"] = json!(e);
    }
    if let Some(t) = transaction {
        r["transaction"] = t.clone();
    }
    r
}

/// The request's `transaction`: text of at most [`MAX_TRANSACTION_BYTES`] or an integer.
pub fn transaction(payload: &Json) -> Result<Option<Json>, String> {
    match payload.get("transaction") {
        None | Some(Json::Null) => Ok(None),
        Some(Json::String(s)) if s.len() <= MAX_TRANSACTION_BYTES => Ok(Some(json!(s))),
        Some(Json::Number(n)) if n.is_i64() || n.is_u64() => Ok(Some(json!(n))),
        Some(_) => Err("transaction must be text of at most 128 bytes or an integer".into()),
    }
}

/// A parsed request; devices still by the name the request gave.
#[derive(Clone, Debug, PartialEq)]
pub enum Request {
    HealthCheck,
    Info,
    Commission {
        code: String,
        network_only: bool,
        name: Option<String>,
        address: Option<SocketAddr>,
    },
    Share {
        id: String,
        timeout_s: u16,
    },
    Rename {
        from: String,
        to: Option<String>,
    },
    Interview {
        id: String,
    },
    Remove {
        id: String,
        force: bool,
    },
    Read {
        id: String,
        paths: Vec<String>,
    },
    Command {
        id: String,
        endpoint: u16,
        cluster: u32,
        command: String,
        payload: Json,
        timed_ms: Option<u16>,
    },
    Write {
        id: String,
        path: String,
        value: Json,
        timed_ms: Option<u16>,
    },
}

impl Request {
    /// The device the request is about.
    pub fn device(&self) -> Option<&str> {
        match self {
            Request::Share { id, .. }
            | Request::Interview { id }
            | Request::Remove { id, .. }
            | Request::Read { id, .. }
            | Request::Command { id, .. }
            | Request::Write { id, .. } => Some(id),
            Request::Rename { from, .. } => Some(from),
            _ => None,
        }
    }
}

/// A device named by a request: text, or a node id as a number.
fn id_of(v: Option<&Json>) -> Option<String> {
    match v? {
        Json::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Json::Number(n) => n.as_u64().map(|n| n.to_string()),
        _ => None,
    }
}

fn get_bool(p: &Json, key: &str, default: bool) -> Result<bool, String> {
    match p.get(key) {
        None | Some(Json::Null) => Ok(default),
        Some(Json::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("{key} must be true or false")),
    }
}

fn get_u16(p: &Json, key: &str) -> Result<Option<u16>, String> {
    match p.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .map(Some)
            .ok_or(format!("{key} must be 0 to 65535")),
    }
}

/// Only these keys (and `transaction`) may be in the request.
fn only(p: &Json, keys: &[&str]) -> Result<(), String> {
    if let Json::Object(m) = p {
        for k in m.keys() {
            if k != "transaction" && !keys.contains(&k.as_str()) {
                return Err(format!("unknown field {k}"));
            }
        }
    }
    Ok(())
}

/// Parses a request. A bare text payload names the device of requests about one device.
pub fn parse(op: &str, payload: &Json, s: &Settings) -> Result<Request, String> {
    let bare = match payload {
        Json::String(t) => Some(json!({"id": t})),
        _ => None,
    };
    let p = bare.as_ref().unwrap_or(payload);
    if !matches!(p, Json::Object(_) | Json::Null) {
        return Err("the request must be a JSON object".into());
    }
    let need_id = |key: &str| id_of(p.get(key)).ok_or(format!("{key} must name a device"));
    let r = match op {
        "health_check" => Request::HealthCheck,
        "info" => Request::Info,
        "permit_join" => {
            return Err("Matter devices join with their setup code: send {\"code\": \"MT:…\"} to bridge/request/device/commission".into());
        }
        "device/commission" => {
            only(p, &["code", "network_only", "name", "address"])?;
            let code = p
                .get("code")
                .and_then(Json::as_str)
                .map(str::trim)
                .filter(|c| !c.is_empty());
            let code = code
                .ok_or("code must be the device's QR code (MT:…) or manual pairing code")?
                .to_owned();
            let address = match p.get("address").and_then(Json::as_str) {
                Some(a) => Some(
                    a.parse::<SocketAddr>()
                        .or_else(|_| a.parse::<std::net::IpAddr>().map(|ip| SocketAddr::new(ip, 5540)))
                        .map_err(|_| "address must be an IP address or address:port".to_owned())?,
                ),
                None => None,
            };
            let name = p
                .get("name")
                .and_then(Json::as_str)
                .map(clean_name)
                .filter(|n| !n.is_empty());
            Request::Commission {
                code,
                network_only: get_bool(p, "network_only", true)?,
                name,
                address,
            }
        }
        "device/share" => {
            only(p, &["id", "timeout"])?;
            let timeout_s = get_u16(p, "timeout")?.unwrap_or(300);
            if !(180..=900).contains(&timeout_s) {
                return Err("timeout must be 180 to 900 seconds".into());
            }
            Request::Share {
                id: need_id("id")?,
                timeout_s,
            }
        }
        "device/rename" => {
            only(p, &["from", "to", "homeassistant_rename", "last"])?;
            if get_bool(p, "last", false)? {
                return Err("last is not supported: name the device in from".into());
            }
            let to = match p.get("to") {
                None => return Err("to must be the new name (null or \"\" clears it)".into()),
                Some(Json::Null) => None,
                Some(Json::String(t)) => Some(clean_name(t)).filter(|n| !n.is_empty()),
                Some(_) => return Err("to must be text".into()),
            };
            Request::Rename {
                from: need_id("from")?,
                to,
            }
        }
        "device/interview" => {
            only(p, &["id"])?;
            Request::Interview { id: need_id("id")? }
        }
        "device/remove" => {
            only(p, &["id", "force", "block"])?;
            if !s.destructive {
                return Err(DESTRUCTIVE_OFF.into());
            }
            if get_bool(p, "block", false)? {
                return Err(
                    "block is not supported: a removed Matter device joins again only with a setup code"
                        .into(),
                );
            }
            Request::Remove {
                id: need_id("id")?,
                force: get_bool(p, "force", false)?,
            }
        }
        "device/read" => {
            only(p, &["id", "paths"])?;
            let paths: Vec<String> = p
                .get("paths")
                .and_then(Json::as_array)
                .map(|a| a.iter().filter_map(Json::as_str).map(str::to_owned).collect())
                .unwrap_or_default();
            if paths.is_empty() || paths.len() > 32 {
                return Err("paths must be 1 to 32 attribute paths such as \"1/6/0\"".into());
            }
            Request::Read {
                id: need_id("id")?,
                paths,
            }
        }
        "device/command" => {
            only(
                p,
                &["id", "endpoint", "cluster", "command", "payload", "timed_ms"],
            )?;
            if !s.raw {
                return Err(RAW_OFF.into());
            }
            let endpoint = get_u16(p, "endpoint")?.ok_or("endpoint must be a number")?;
            let cluster = cluster_of(p.get("cluster"))?;
            let command = match p.get("command") {
                Some(Json::String(c)) => c.clone(),
                Some(Json::Number(n)) => n.to_string(),
                _ => return Err("command must be a command name or number".into()),
            };
            let payload = p.get("payload").cloned().unwrap_or(Json::Null);
            Request::Command {
                id: need_id("id")?,
                endpoint,
                cluster,
                command,
                payload,
                timed_ms: get_u16(p, "timed_ms")?,
            }
        }
        "device/write" => {
            only(p, &["id", "path", "value", "timed_ms"])?;
            if !s.raw {
                return Err(RAW_OFF.into());
            }
            let path = p
                .get("path")
                .and_then(Json::as_str)
                .ok_or("path must be an attribute path such as \"1/8/17\"")?;
            let value = p.get("value").cloned().ok_or("value is missing")?;
            Request::Write {
                id: need_id("id")?,
                path: path.to_owned(),
                value,
                timed_ms: get_u16(p, "timed_ms")?,
            }
        }
        other => return Err(format!("unknown request {other}")),
    };
    Ok(r)
}

pub const DESTRUCTIVE_OFF: &str = "Destructive requests over MQTT are disabled ([mqtt] destructive_requests); use the web interface or the HTTP API";
pub const RAW_OFF: &str = "Raw Matter commands and writes over MQTT are disabled ([mqtt] raw_requests)";

fn cluster_of(v: Option<&Json>) -> Result<u32, String> {
    match v {
        Some(Json::Number(n)) => n
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or("cluster must be a number".into()),
        Some(Json::String(s)) => s
            .parse::<u32>()
            .ok()
            .or_else(|| s.strip_prefix("0x").and_then(|h| u32::from_str_radix(h, 16).ok()))
            .or_else(|| mtsm_model::cluster_by_name(s).map(|c| c.id))
            .ok_or(format!("unknown cluster {s}")),
        _ => Err("cluster must be a cluster name or number".into()),
    }
}

/// A name as people give it: trimmed, at most 60 characters.
pub fn clean_name(s: &str) -> String {
    s.trim().chars().take(60).collect()
}

/// `{"type", "data"}` for `bridge/event`.
pub fn event(kind: &str, data: Map<String, Json>) -> Json {
    json!({"type": kind, "data": data})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings::from_config(&crate::config::MqttConfig::default()).unwrap()
    }

    #[test]
    fn requests() {
        let s = settings();
        assert_eq!(
            parse("health_check", &Json::Null, &s).unwrap(),
            Request::HealthCheck
        );
        assert_eq!(
            parse("device/remove", &json!("lamp"), &s).unwrap(),
            Request::Remove {
                id: "lamp".into(),
                force: false
            }
        );
        assert_eq!(
            parse(
                "device/rename",
                &json!({"from": "node_5", "to": " Kitchen lamp "}),
                &s
            )
            .unwrap(),
            Request::Rename {
                from: "node_5".into(),
                to: Some("Kitchen lamp".into())
            }
        );
        assert_eq!(
            parse("device/rename", &json!({"from": 5, "to": null}), &s).unwrap(),
            Request::Rename {
                from: "5".into(),
                to: None
            }
        );
        assert!(parse("device/rename", &json!({"from": "x"}), &s).is_err());
        let c = parse(
            "device/commission",
            &json!({"code": "MT:Y.K90AFN00KA0648G00", "name": "Lamp"}),
            &s,
        )
        .unwrap();
        assert!(matches!(
            c,
            Request::Commission {
                network_only: true,
                ..
            }
        ));
        assert!(parse("device/commission", &json!({}), &s).is_err());
        assert!(
            parse("device/commission", &json!({"code": "x", "nope": 1}), &s)
                .unwrap_err()
                .contains("nope")
        );
        assert!(
            parse("permit_join", &json!({"time": 254}), &s)
                .unwrap_err()
                .contains("commission")
        );
        assert!(
            parse(
                "device/command",
                &json!({"id": "x", "endpoint": 1, "cluster": 6, "command": "On"}),
                &s
            )
            .unwrap_err()
            .contains("raw_requests")
        );
        let mut raw = s.clone();
        raw.raw = true;
        assert_eq!(
            parse(
                "device/command",
                &json!({"id": "x", "endpoint": 1, "cluster": "OnOff", "command": "On"}),
                &raw
            )
            .unwrap(),
            Request::Command {
                id: "x".into(),
                endpoint: 1,
                cluster: 6,
                command: "On".into(),
                payload: Json::Null,
                timed_ms: None
            }
        );
        let mut safe = s.clone();
        safe.destructive = false;
        assert!(
            parse("device/remove", &json!({"id": "x"}), &safe)
                .unwrap_err()
                .contains("destructive")
        );
        assert!(parse("nothing", &Json::Null, &s).is_err());
        assert!(parse("device/share", &json!({"id": "x", "timeout": 10}), &s).is_err());
    }

    #[test]
    fn replies() {
        assert_eq!(
            transaction(&json!({"transaction": "a"})).unwrap(),
            Some(json!("a"))
        );
        assert_eq!(transaction(&json!({"transaction": 7})).unwrap(), Some(json!(7)));
        assert!(transaction(&json!({"transaction": [1]})).is_err());
        assert!(transaction(&json!({"transaction": "x".repeat(200)})).is_err());
        assert_eq!(
            response(json!({}), Some("no"), Some(&json!("t"))),
            json!({"data": {}, "status": "error", "error": "no", "transaction": "t"})
        );
        assert_eq!(
            response(json!({"healthy": true}), None, None),
            json!({"data": {"healthy": true}, "status": "ok"})
        );
    }
}
