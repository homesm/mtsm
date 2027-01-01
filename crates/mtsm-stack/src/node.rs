//! A commissioned node as mtsm keeps it: its identity, its last known addresses, and a cache of
//! every attribute it reported, with the cluster data versions that make resubscribing cheap.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use mtsm_proto::im::{AttributeReport, DataVersionFilter, EventReport, ReportData};
use mtsm_tlv::{Element, Tag, Value, Writer, ctx, decode};
use tracing::warn;

use crate::clusters::{basic, descriptor, device_type};
use crate::error::{Error, Result};

/// `(endpoint, cluster, attribute)`.
pub type AttrKey = (u16, u32, u32);

/// Data version filters sent with one subscription at most (the request must fit one message).
pub const MAX_VERSION_FILTERS: usize = 40;
/// Addresses remembered per node.
pub const MAX_ADDRESSES: usize = 8;
/// Attestation findings remembered per node.
pub const MAX_ATTESTATION_NOTES: usize = 8;
/// Approximate bytes of attributes kept per node; what a device reports beyond is not kept. A
/// bridge with 150 lights needs about half.
pub const MAX_NODE_BYTES: usize = 2 * 1024 * 1024;
/// Format of the stored node record.
pub const RECORD_FORMAT: u64 = 1;

/// A node's event, decoded from a report.
#[derive(Clone, Debug, PartialEq)]
pub struct NodeEvent {
    pub endpoint: u16,
    pub cluster: u32,
    pub event: u32,
    pub number: u64,
    pub priority: u8,
    /// Milliseconds: since 1970 for `epoch`, since the device started otherwise.
    pub timestamp_ms: u64,
    pub epoch: bool,
    pub data: Option<Value>,
}

/// One change a report made.
#[derive(Clone, Debug, PartialEq)]
pub enum Change {
    /// The attribute's new value; `None` when it went away.
    Attribute {
        key: AttrKey,
        value: Option<Value>,
    },
    Event(NodeEvent),
    EndpointAdded(u16),
    EndpointRemoved(u16),
}

/// What a report changed while its chunks are applied.
#[derive(Default)]
pub struct Batch {
    /// Values as they were before the first chunk touched them.
    before: BTreeMap<AttrKey, Option<Value>>,
    /// The versions of the clusters it reported: the node's once the report is whole.
    versions: BTreeMap<(u16, u32), u32>,
    events: Vec<NodeEvent>,
    last_epoch_ms: Option<u64>,
    last_system_ms: Option<u64>,
    /// The node's size, counted once a report makes it grow.
    size: Option<usize>,
    /// Values not kept because the node is full ([`MAX_NODE_BYTES`]).
    refused: usize,
}

/// Approximate bytes an attribute with this value takes.
fn attribute_size(v: &Value) -> usize {
    v.heap_size() + std::mem::size_of::<Value>() + 24
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Node {
    pub node_id: u64,
    pub commissioned_at_ms: u64,
    pub last_interview_ms: u64,
    /// The address it last answered at first, then the announced ones, newest first.
    pub addresses: Vec<SocketAddr>,
    pub attributes: BTreeMap<AttrKey, Value>,
    pub data_versions: BTreeMap<(u16, u32), u32>,
    pub event_max: Option<u64>,
    pub attestation_notes: Vec<String>,
    /// The fabric index mtsm has on the device.
    pub fabric_index: Option<u8>,
    /// The mtsm network (the compressed fabric id) the node is on.
    pub network: u64,
}

impl Node {
    pub fn new(node_id: u64, now_ms: u64) -> Node {
        Node {
            node_id,
            commissioned_at_ms: now_ms,
            last_interview_ms: now_ms,
            ..Node::default()
        }
    }

    pub fn attribute(&self, endpoint: u16, cluster: u32, attribute: u32) -> Option<&Value> {
        self.attributes.get(&(endpoint, cluster, attribute))
    }

    pub fn vendor_id(&self) -> Option<u16> {
        self.attribute(0, basic::ID, basic::VENDOR_ID)
            .and_then(Value::as_u16)
    }

    pub fn product_id(&self) -> Option<u16> {
        self.attribute(0, basic::ID, basic::PRODUCT_ID)
            .and_then(Value::as_u16)
    }

    pub fn text(&self, endpoint: u16, cluster: u32, attribute: u32) -> Option<&str> {
        self.attribute(endpoint, cluster, attribute)
            .and_then(Value::as_str)
    }

    /// The endpoints the node has: those with attributes.
    pub fn endpoints(&self) -> BTreeSet<u16> {
        self.attributes.keys().map(|k| k.0).collect()
    }

    /// The device types of an endpoint `(type, revision)`.
    pub fn device_types(&self, endpoint: u16) -> Vec<(u64, u64)> {
        self.attribute(endpoint, descriptor::ID, descriptor::DEVICE_TYPE_LIST)
            .map(|v| {
                v.members()
                    .iter()
                    .filter_map(|e| Some((e.value.opt_u64(0)?, e.value.opt_u64(1).unwrap_or(1))))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The cluster ids an endpoint serves.
    pub fn server_clusters(&self, endpoint: u16) -> Vec<u32> {
        self.attribute(endpoint, descriptor::ID, descriptor::SERVER_LIST)
            .map(|v| v.members().iter().filter_map(|e| e.value.as_u32()).collect())
            .unwrap_or_default()
    }

    /// An aggregator (bridge) on any endpoint.
    pub fn is_bridge(&self) -> bool {
        self.endpoints().iter().any(|ep| {
            self.device_types(*ep)
                .iter()
                .any(|(t, _)| *t == device_type::AGGREGATOR)
        })
    }

    pub fn feature_map(&self, endpoint: u16, cluster: u32) -> u64 {
        self.attribute(endpoint, cluster, 0xfffc)
            .and_then(Value::as_u64)
            .unwrap_or(0)
    }

    /// The filters that let a device skip clusters mtsm has at their current version.
    pub fn version_filters(&self) -> Vec<DataVersionFilter> {
        self.data_versions
            .iter()
            .take(MAX_VERSION_FILTERS)
            .map(|((endpoint, cluster), version)| DataVersionFilter {
                endpoint: *endpoint,
                cluster: *cluster,
                version: *version,
            })
            .collect()
    }

    fn touch(&self, batch: &mut Batch, key: AttrKey) {
        batch
            .before
            .entry(key)
            .or_insert_with(|| self.attributes.get(&key).cloned());
    }

    /// Whether an attribute may go from `old` to `new` bytes.
    fn fits(&self, batch: &mut Batch, old: usize, new: usize) -> bool {
        if new <= old {
            batch.size = batch.size.map(|s| s.saturating_sub(old - new));
            return true;
        }
        let size = batch.size.unwrap_or_else(|| self.heap_size()) + (new - old);
        if size > MAX_NODE_BYTES {
            batch.refused += 1;
            return false;
        }
        batch.size = Some(size);
        true
    }

    /// Applies one report chunk.
    pub fn apply(&mut self, batch: &mut Batch, report: ReportData) {
        for a in report.attributes {
            match a {
                AttributeReport::Data {
                    path,
                    data_version,
                    data,
                } => {
                    let (Some(ep), Some(cl), Some(at)) = (path.endpoint, path.cluster, path.attribute) else {
                        continue;
                    };
                    let key = (ep, cl, at);
                    let old = self.attributes.get(&key).map_or(0, attribute_size);
                    let new = attribute_size(&data);
                    let new = match path.list_index {
                        None => new,
                        Some(_) => old + new,
                    };
                    if !self.fits(batch, old, new) {
                        continue;
                    }
                    self.touch(batch, key);
                    match path.list_index {
                        None => {
                            self.attributes.insert(key, data);
                        }
                        Some(None) => {
                            // Append to a list sent in chunks.
                            match self.attributes.get_mut(&key) {
                                Some(Value::Array(items)) => items.push(Element::anon(data)),
                                _ => {
                                    self.attributes
                                        .insert(key, Value::Array(vec![Element::anon(data)]));
                                }
                            }
                        }
                        Some(Some(i)) => {
                            if let Some(Value::Array(items)) = self.attributes.get_mut(&key)
                                && let Some(slot) = items.get_mut(usize::from(i))
                            {
                                slot.value = data;
                            }
                        }
                    }
                    if let Some(v) = data_version {
                        batch.versions.insert((ep, cl), v);
                    }
                }
                AttributeReport::Status { path, status } => {
                    // An attribute the device no longer has.
                    if let (Some(ep), Some(cl), Some(at)) = (path.endpoint, path.cluster, path.attribute)
                        && matches!(status.status, 0x86 | 0x7f | 0xc3)
                    {
                        let key = (ep, cl, at);
                        self.touch(batch, key);
                        self.attributes.remove(&key);
                    }
                }
            }
        }
        for e in report.events {
            if let EventReport::Data(d) = e {
                let (Some(endpoint), Some(cluster), Some(event)) =
                    (d.path.endpoint, d.path.cluster, d.path.event)
                else {
                    continue;
                };
                if self.event_max.is_some_and(|m| d.number <= m) {
                    continue;
                }
                self.event_max = Some(d.number);
                let (timestamp_ms, epoch) = if let Some(us) = d.epoch_us {
                    let ms = us / 1000;
                    batch.last_epoch_ms = Some(ms);
                    (ms, true)
                } else if let Some(us) = d.system_us {
                    let ms = us / 1000;
                    batch.last_system_ms = Some(ms);
                    (ms, false)
                } else if let (Some(delta), Some(last)) = (d.delta_epoch_us, batch.last_epoch_ms) {
                    let ms = last + delta / 1000;
                    batch.last_epoch_ms = Some(ms);
                    (ms, true)
                } else if let (Some(delta), Some(last)) = (d.delta_system_us, batch.last_system_ms) {
                    let ms = last + delta / 1000;
                    batch.last_system_ms = Some(ms);
                    (ms, false)
                } else {
                    (0, false)
                };
                batch.events.push(NodeEvent {
                    endpoint,
                    cluster,
                    event,
                    number: d.number,
                    priority: d.priority,
                    timestamp_ms,
                    epoch,
                    data: d.data,
                });
            }
        }
    }

    /// Ends a read of single attributes: as [`Node::finish`], but the clusters keep the versions
    /// they had, because their other attributes were not read.
    pub fn finish_read(&mut self, mut batch: Batch) -> Vec<Change> {
        batch.versions.clear();
        self.finish(batch)
    }

    /// Ends a report that broke before its last chunk; returns what changed. New values of
    /// attributes the node had stay. A list may be cut short and a new endpoint may be missing
    /// attributes, so those are as before the report. The clusters lose their versions: the next
    /// subscription brings them whole.
    pub fn finish_broken(&mut self, batch: Batch) -> Vec<Change> {
        for key in batch.before.keys() {
            self.data_versions.remove(&(key.0, key.1));
        }
        let mut changes = Vec::new();
        for (key, old) in batch.before {
            match (self.attributes.get(&key), old) {
                (Some(new), Some(old)) if !matches!(new, Value::Array(_)) => {
                    if *new != old {
                        changes.push(Change::Attribute {
                            key,
                            value: Some(new.clone()),
                        });
                    }
                }
                (_, Some(old)) => {
                    self.attributes.insert(key, old);
                }
                (_, None) => {
                    self.attributes.remove(&key);
                }
            }
        }
        changes.extend(batch.events.into_iter().map(Change::Event));
        changes
    }

    /// Ends a report: prunes what the device's descriptors no longer list and returns what
    /// changed.
    pub fn finish(&mut self, mut batch: Batch) -> Vec<Change> {
        if batch.refused > 0 {
            warn!(
                "node {}: {} values were not kept: the device reports more than {MAX_NODE_BYTES} bytes",
                self.node_id, batch.refused
            );
        }
        self.data_versions.append(&mut batch.versions);
        let mut changes = Vec::new();
        let structure_touched = batch.before.keys().any(|k| k.1 == descriptor::ID);
        let endpoints_before: BTreeSet<u16> = if structure_touched {
            let mut eps = self.endpoints();
            for (k, old) in &batch.before {
                if old.is_some() {
                    eps.insert(k.0);
                }
            }
            eps
        } else {
            BTreeSet::new()
        };
        let mut removed = Vec::new();
        if structure_touched {
            removed = self.prune();
        }
        for (key, old) in batch.before {
            let new = self.attributes.get(&key);
            if new != old.as_ref() {
                changes.push(Change::Attribute {
                    key,
                    value: new.cloned(),
                });
            }
        }
        for key in removed {
            if !changes
                .iter()
                .any(|c| matches!(c, Change::Attribute { key: k, .. } if *k == key))
            {
                changes.push(Change::Attribute { key, value: None });
            }
        }
        if structure_touched {
            let after = self.endpoints();
            for ep in after.difference(&endpoints_before) {
                changes.push(Change::EndpointAdded(*ep));
            }
            for ep in endpoints_before.difference(&after) {
                changes.push(Change::EndpointRemoved(*ep));
            }
        }
        changes.extend(batch.events.into_iter().map(Change::Event));
        changes
    }

    /// Removes attributes of endpoints and clusters the descriptors do not list; returns them.
    fn prune(&mut self) -> Vec<AttrKey> {
        // Endpoint 0 always exists; the others are in its PartsList (all endpoints of the node).
        let Some(parts) = self.attribute(0, descriptor::ID, descriptor::PARTS_LIST) else {
            return Vec::new();
        };
        let mut endpoints: BTreeSet<u16> = parts.members().iter().filter_map(|e| e.value.as_u16()).collect();
        endpoints.insert(0);
        let mut servers: BTreeMap<u16, BTreeSet<u32>> = BTreeMap::new();
        for ep in &endpoints {
            if self
                .attribute(*ep, descriptor::ID, descriptor::SERVER_LIST)
                .is_some()
            {
                let mut s: BTreeSet<u32> = self.server_clusters(*ep).into_iter().collect();
                s.insert(descriptor::ID);
                servers.insert(*ep, s);
            }
        }
        let gone: Vec<AttrKey> = self
            .attributes
            .keys()
            .filter(|(ep, cl, _)| !endpoints.contains(ep) || servers.get(ep).is_some_and(|s| !s.contains(cl)))
            .copied()
            .collect();
        for k in &gone {
            self.attributes.remove(k);
            self.data_versions.remove(&(k.0, k.1));
        }
        gone
    }

    /// Drops the whole cache (before a full interview).
    pub fn clear_cache(&mut self) {
        self.attributes.clear();
        self.data_versions.clear();
    }

    /// The stored form: TLV, compact and quick to write.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(4096);
        w.start_struct(Tag::Anonymous)
            .uint(ctx(0), RECORD_FORMAT)
            .uint(ctx(1), self.node_id)
            .uint(ctx(2), self.commissioned_at_ms)
            .uint(ctx(3), self.last_interview_ms);
        w.start_array(ctx(4));
        for a in &self.addresses {
            w.str(Tag::Anonymous, &a.to_string());
        }
        w.end();
        if let Some(m) = self.event_max {
            w.uint(ctx(5), m);
        }
        w.start_array(ctx(6));
        for n in &self.attestation_notes {
            w.str(Tag::Anonymous, n);
        }
        w.end();
        if let Some(f) = self.fabric_index {
            w.uint(ctx(7), u64::from(f));
        }
        w.uint(ctx(10), self.network);
        w.start_array(ctx(8));
        for ((ep, cl), v) in &self.data_versions {
            w.start_list(Tag::Anonymous)
                .uint(ctx(0), u64::from(*ep))
                .uint(ctx(1), u64::from(*cl))
                .uint(ctx(2), u64::from(*v))
                .end();
        }
        w.end();
        w.start_array(ctx(9));
        for ((ep, cl, at), v) in &self.attributes {
            w.start_list(Tag::Anonymous)
                .uint(ctx(0), u64::from(*ep))
                .uint(ctx(1), u64::from(*cl))
                .uint(ctx(2), u64::from(*at))
                .value(ctx(3), v)
                .end();
        }
        w.end().end();
        w.into_bytes()
    }

    pub fn decode(data: &[u8]) -> Result<Node> {
        let root = decode(data)?.value;
        if root.opt_u64(0) != Some(RECORD_FORMAT) {
            return Err(Error::Invalid("unknown node record format".into()));
        }
        let mut node = Node {
            node_id: root.req_u64(1, "node_id")?,
            commissioned_at_ms: root.opt_u64(2).unwrap_or(0),
            last_interview_ms: root.opt_u64(3).unwrap_or(0),
            event_max: root.opt_u64(5),
            fabric_index: root.field(7).and_then(Value::as_u8),
            network: root.opt_u64(10).unwrap_or(0),
            ..Node::default()
        };
        if let Some(a) = root.field(4) {
            node.addresses = a
                .members()
                .iter()
                .filter_map(|e| e.value.as_str()?.parse().ok())
                .collect();
        }
        if let Some(a) = root.field(6) {
            node.attestation_notes = a
                .members()
                .iter()
                .filter_map(|e| e.value.as_str().map(str::to_owned))
                .collect();
        }
        if let Some(a) = root.field(8) {
            for e in a.members() {
                if let (Some(ep), Some(cl), Some(v)) =
                    (e.value.opt_u16(0), e.value.opt_u32(1), e.value.opt_u32(2))
                {
                    node.data_versions.insert((ep, cl), v);
                }
            }
        }
        let mut members = match root {
            Value::Struct(m) => m,
            _ => Vec::new(),
        };
        if let Some(i) = members.iter().position(|e| e.tag == ctx(9)) {
            let list = members.swap_remove(i).value;
            if let Value::Array(items) = list {
                for e in items {
                    let ep = e.value.opt_u16(0);
                    let cl = e.value.opt_u32(1);
                    let at = e.value.opt_u32(2);
                    if let (Some(ep), Some(cl), Some(at)) = (ep, cl, at)
                        && let Value::List(mut parts) = e.value
                        && let Some(p) = parts.iter().position(|x| x.tag == ctx(3))
                    {
                        node.attributes.insert((ep, cl, at), parts.swap_remove(p).value);
                    }
                }
            }
        }
        Ok(node)
    }

    /// Remembers an address the node announced: behind the one it last answered at, because an
    /// announcement proves nothing.
    pub fn note_announced(&mut self, a: SocketAddr) {
        if self.addresses.first() == Some(&a) {
            return;
        }
        self.addresses.retain(|x| *x != a);
        self.addresses.insert(self.addresses.len().min(1), a);
        self.addresses.truncate(MAX_ADDRESSES);
    }

    /// Remembers an address the node answered at, most recent first.
    pub fn note_address(&mut self, a: SocketAddr) {
        self.addresses.retain(|x| *x != a);
        self.addresses.insert(0, a);
        self.addresses.truncate(MAX_ADDRESSES);
    }

    /// Approximate heap bytes of the cache.
    pub fn heap_size(&self) -> usize {
        self.attributes.values().map(attribute_size).sum::<usize>() + self.data_versions.len() * 24
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mtsm_proto::im::AttributePath;

    fn data(ep: u16, cl: u32, at: u32, v: Value) -> AttributeReport {
        AttributeReport::Data {
            path: AttributePath::new(ep, cl, at),
            data_version: Some(1),
            data: v,
        }
    }

    #[test]
    fn chunked_list_and_changes() {
        let mut n = Node::new(5, 0);
        let mut b = Batch::default();
        let mut append = AttributePath::new(1, 6, 0x10);
        append.list_index = Some(None);
        n.apply(
            &mut b,
            ReportData {
                attributes: vec![
                    data(1, 6, 0, Value::Bool(true)),
                    data(1, 6, 0x10, Value::Array(vec![])),
                    AttributeReport::Data {
                        path: append,
                        data_version: None,
                        data: Value::UInt(7),
                    },
                ],
                ..ReportData::default()
            },
        );
        n.apply(
            &mut b,
            ReportData {
                attributes: vec![AttributeReport::Data {
                    path: append,
                    data_version: None,
                    data: Value::UInt(8),
                }],
                ..ReportData::default()
            },
        );
        let changes = n.finish(b);
        assert_eq!(changes.len(), 2);
        assert_eq!(
            n.attribute(1, 6, 0x10),
            Some(&Value::array([Value::UInt(7), Value::UInt(8)]))
        );
        // The same value again changes nothing.
        let mut b = Batch::default();
        n.apply(
            &mut b,
            ReportData {
                attributes: vec![data(1, 6, 0, Value::Bool(true))],
                ..ReportData::default()
            },
        );
        assert!(n.finish(b).is_empty());
    }

    #[test]
    fn a_broken_report_keeps_whole_values_only() {
        let mut n = Node::new(5, 0);
        n.attributes.insert((0, 0x1d, 3), Value::array([Value::UInt(1)]));
        n.attributes.insert((1, 6, 0), Value::Bool(false));
        n.attributes.insert((1, 6, 1), Value::Bool(false));
        let before = n.clone();
        n.data_versions.insert((1, 6), 0);
        n.data_versions.insert((1, 8), 4);
        let mut b = Batch::default();
        n.apply(
            &mut b,
            ReportData {
                attributes: vec![
                    data(1, 6, 0, Value::Bool(true)),
                    data(2, 6, 0, Value::Bool(true)),
                    // The first part of a list: endpoint 1 would come in the next one.
                    data(0, 0x1d, 3, Value::Array(vec![])),
                ],
                ..ReportData::default()
            },
        );
        let changes = n.finish_broken(b);
        assert_eq!(
            changes,
            vec![Change::Attribute {
                key: (1, 6, 0),
                value: Some(Value::Bool(true))
            }]
        );
        assert_eq!(n.attribute(0, 0x1d, 3), before.attribute(0, 0x1d, 3));
        assert_eq!(n.endpoints(), before.endpoints());
        assert_eq!(n.data_versions, BTreeMap::from([((1, 8), 4)]));
    }

    #[test]
    fn a_read_of_one_attribute_leaves_the_cluster_its_version() {
        let mut n = Node::new(5, 0);
        n.data_versions.insert((1, 6), 0);
        let mut b = Batch::default();
        n.apply(
            &mut b,
            ReportData {
                attributes: vec![data(1, 6, 0, Value::Bool(true))],
                ..ReportData::default()
            },
        );
        assert_eq!(n.finish_read(b).len(), 1);
        assert_eq!(n.data_versions, BTreeMap::from([((1, 6), 0)]));
    }

    #[test]
    fn a_node_grows_to_its_limit_only() {
        let mut n = Node::new(5, 0);
        let kilobyte = || Value::from("x".repeat(1000).as_str());
        let mut item = AttributePath::new(1, 6, 0);
        item.list_index = Some(None);
        for round in 0..4u32 {
            let mut b = Batch::default();
            for i in 0..1000 {
                let append = AttributeReport::Data {
                    path: item,
                    data_version: None,
                    data: kilobyte(),
                };
                let attributes = vec![data(1, 100 + round, i, kilobyte()), append];
                n.apply(
                    &mut b,
                    ReportData {
                        attributes,
                        ..ReportData::default()
                    },
                );
            }
            n.finish(b);
        }
        assert!(n.heap_size() <= MAX_NODE_BYTES, "{}", n.heap_size());
        // What is there still changes.
        let mut b = Batch::default();
        n.apply(
            &mut b,
            ReportData {
                attributes: vec![data(1, 100, 0, Value::Bool(true))],
                ..ReportData::default()
            },
        );
        assert_eq!(n.finish(b).len(), 1);
    }

    #[test]
    fn prune_removed_endpoint() {
        let mut n = Node::new(5, 0);
        let mut b = Batch::default();
        n.apply(
            &mut b,
            ReportData {
                attributes: vec![
                    data(0, 0x1d, 3, Value::array([Value::UInt(1), Value::UInt(2)])),
                    data(1, 6, 0, Value::Bool(true)),
                    data(2, 6, 0, Value::Bool(false)),
                ],
                ..ReportData::default()
            },
        );
        n.finish(b);
        let mut b = Batch::default();
        n.apply(
            &mut b,
            ReportData {
                attributes: vec![data(0, 0x1d, 3, Value::array([Value::UInt(1)]))],
                ..ReportData::default()
            },
        );
        let changes = n.finish(b);
        assert!(changes.contains(&Change::EndpointRemoved(2)));
        assert!(n.attribute(2, 6, 0).is_none());
    }

    #[test]
    fn record_round_trip() {
        let mut n = Node::new(0x1234, 99);
        n.note_address(
            "[fe80::1%2]:5540"
                .parse()
                .unwrap_or_else(|_| "[fe80::1]:5540".parse().unwrap()),
        );
        n.attributes.insert((0, 0x28, 1), Value::from("Maker"));
        n.attributes.insert((1, 6, 0), Value::Bool(true));
        n.data_versions.insert((1, 6), 42);
        n.event_max = Some(7);
        n.fabric_index = Some(2);
        n.network = 0x87e1_b004_e235_a130;
        let back = Node::decode(&n.encode()).unwrap();
        assert_eq!(back, n);
    }
}
