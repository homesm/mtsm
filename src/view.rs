//! How nodes look in JSON: the Matter server form Home Assistant reads, and mtsm's own.

use serde_json::{Map, Value as Json, json};

use mtsm_stack::clusters::{basic, descriptor};
use mtsm_stack::controller::NodeStatus;
use mtsm_stack::node::{AttrKey, Node, NodeEvent};

/// `"endpoint/cluster/attribute"` in decimal.
pub fn path_key(k: AttrKey) -> String {
    format!("{}/{}/{}", k.0, k.1, k.2)
}

/// Parses `"1/6/0"`, with `*` for a wildcard.
pub fn parse_path(s: &str) -> Option<(Option<u16>, Option<u32>, Option<u32>)> {
    let mut it = s.trim().split('/');
    let ep = it.next()?;
    let cl = it.next()?;
    let at = it.next()?;
    if it.next().is_some() {
        return None;
    }
    let ep = if ep == "*" {
        None
    } else {
        Some(ep.parse::<u16>().ok()?)
    };
    let cl = if cl == "*" {
        None
    } else {
        Some(cl.parse::<u32>().ok()?)
    };
    let at = if at == "*" {
        None
    } else {
        Some(at.parse::<u32>().ok()?)
    };
    Some((ep, cl, at))
}

/// A time in milliseconds as the Matter server writes dates: naive ISO 8601 in UTC with
/// microseconds (`2024-01-13T20:12:42.853000`).
pub fn iso_naive(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let micros = (ms % 1000) * 1000;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{micros:06}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// RFC 3339 in UTC with milliseconds.
pub fn rfc3339(ms: u64) -> String {
    let s = iso_naive(ms);
    format!("{}Z", &s[..s.len().saturating_sub(3)])
}

/// Howard Hinnant's days-to-civil.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Every cached attribute in the Matter server form.
pub fn attributes_json(node: &Node) -> Map<String, Json> {
    let mut m = Map::with_capacity(node.attributes.len());
    for (k, v) in &node.attributes {
        m.insert(path_key(*k), mtsm_model::json::tlv_to_json(v));
    }
    m
}

/// The node as the Matter server's `MatterNodeData`.
pub fn matter_node_data(node: &Node, status: &NodeStatus) -> Json {
    json!({
        "node_id": node.node_id,
        "date_commissioned": iso_naive(node.commissioned_at_ms),
        "last_interview": iso_naive(node.last_interview_ms),
        "interview_version": 6,
        "available": status.available,
        "is_bridge": node.is_bridge(),
        "attributes": attributes_json(node),
        "attribute_subscriptions": [],
    })
}

/// A node event as the Matter server sends it (`node_event`); the data is keyed by field name.
pub fn node_event_json(node_id: u64, ev: &NodeEvent) -> Json {
    let data = match (
        &ev.data,
        mtsm_model::cluster(ev.cluster).and_then(|c| c.event(ev.event)),
    ) {
        (Some(d), Some(def)) => mtsm_model::json::event_to_named(def, d),
        (Some(d), None) => mtsm_model::json::tlv_to_json(d),
        (None, _) => Json::Null,
    };
    json!({
        "node_id": node_id,
        "endpoint_id": ev.endpoint,
        "cluster_id": ev.cluster,
        "event_id": ev.event,
        "event_number": ev.number,
        "priority": ev.priority,
        "timestamp": ev.timestamp_ms,
        "timestamp_type": if ev.epoch { 1 } else { 0 },
        "data": data,
    })
}

/// mtsm's own summary of a node.
pub fn node_summary(node: &Node, status: &NodeStatus, name: Option<String>) -> Json {
    let vendor_id = node.vendor_id();
    let vendor_name = node
        .text(0, basic::ID, basic::VENDOR_NAME)
        .map(str::to_owned)
        .or_else(|| vendor_id.and_then(mtsm_model::vendor_name).map(str::to_owned));
    let product_name = node.text(0, basic::ID, basic::PRODUCT_NAME).map(str::to_owned);
    let label = node
        .text(0, basic::ID, basic::NODE_LABEL)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let endpoints: Vec<Json> = node
        .endpoints()
        .into_iter()
        .map(|ep| {
            let types: Vec<Json> = node
                .device_types(ep)
                .into_iter()
                .map(|(t, rev)| {
                    json!({
                        "id": t,
                        "revision": rev,
                        "name": u32::try_from(t).ok().and_then(mtsm_model::device_type).map(|d| d.name),
                    })
                })
                .collect();
            let clusters: Vec<Json> = node
                .server_clusters(ep)
                .into_iter()
                .map(|c| json!({"id": c, "name": mtsm_model::cluster(c).map(|x| x.name)}))
                .collect();
            json!({"id": ep, "device_types": types, "clusters": clusters})
        })
        .collect();
    let parts = node
        .attribute(0, descriptor::ID, descriptor::PARTS_LIST)
        .map(|v| v.members().len())
        .unwrap_or(0);
    json!({
        "node_id": node.node_id,
        "network": format!("{:016X}", node.network),
        "name": name.clone().or(label.clone()).or(product_name.clone()),
        "custom_name": name,
        "node_label": label,
        "available": status.available,
        "state": status.state.name(),
        "vendor_id": vendor_id,
        "vendor_name": vendor_name,
        "product_id": node.product_id(),
        "product_name": product_name,
        "serial_number": node.text(0, basic::ID, basic::SERIAL_NUMBER),
        "unique_id": node.text(0, basic::ID, basic::UNIQUE_ID),
        "software_version": node.text(0, basic::ID, basic::SOFTWARE_VERSION_STRING),
        "hardware_version": node.text(0, basic::ID, basic::HARDWARE_VERSION_STRING),
        "is_bridge": node.is_bridge(),
        "parts": parts,
        "endpoints": endpoints,
        "addresses": node.addresses.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "commissioned_at": rfc3339(node.commissioned_at_ms),
        "last_interview": rfc3339(node.last_interview_ms),
        "attestation_notes": node.attestation_notes,
        "subscription_max_interval_s": status.subscription_max_interval_s,
        "last_report_s": status.last_report_ago.map(|d| d.as_secs()),
        "failures": status.failures,
        "last_error": status.last_error,
        "attributes_cached": node.attributes.len(),
    })
}

/// The node's attributes in mtsm's own form: by endpoint and cluster, with names and decoded
/// values.
pub fn node_detail(node: &Node) -> Json {
    let mut endpoints = Map::new();
    for ((ep, cl, at), v) in &node.attributes {
        let cluster = mtsm_model::cluster(*cl);
        let attr = cluster.and_then(|c| c.attribute(*at));
        let named = match attr {
            Some(a) => mtsm_model::json::tlv_to_named(a, v),
            None => mtsm_model::json::tlv_to_json(v),
        };
        let e = endpoints
            .entry(ep.to_string())
            .or_insert_with(|| Json::Object(Map::new()));
        if let Json::Object(clusters) = e {
            let c = clusters
                .entry(cl.to_string())
                .or_insert_with(|| json!({"id": cl, "name": cluster.map(|c| c.name), "attributes": {}}));
            if let Some(Json::Object(attrs)) = c.get_mut("attributes") {
                attrs.insert(
                    at.to_string(),
                    json!({
                        "id": at,
                        "name": attr.map(|a| a.name),
                        "value": named,
                        "writable": attr.map(|a| a.writable),
                    }),
                );
            }
        }
    }
    Json::Object(endpoints)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(iso_naive(0), "1970-01-01T00:00:00.000000");
        assert_eq!(iso_naive(1_705_176_762_853), "2024-01-13T20:12:42.853000");
        assert_eq!(rfc3339(1_705_176_762_853), "2024-01-13T20:12:42.853Z");
    }

    #[test]
    fn paths() {
        assert_eq!(parse_path("1/6/0"), Some((Some(1), Some(6), Some(0))));
        assert_eq!(parse_path("*/6/*"), Some((None, Some(6), None)));
        assert_eq!(parse_path("1/6"), None);
        assert_eq!(parse_path("x/6/0"), None);
    }
}
