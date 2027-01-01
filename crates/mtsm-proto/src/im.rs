//! The interaction model's messages (Matter Core spec 8 and 10.6): paths, read, subscribe,
//! report, write, invoke, timed requests and status responses.

use mtsm_tlv::{Element, Tag, Value, Writer, ctx, decode};

use crate::Error;

pub const PROTOCOL_ID: u16 = 0x0001;
/// The interaction model revision mtsm sends (Matter 1.4 and later).
pub const REVISION: u64 = 12;

pub mod opcode {
    pub const STATUS_RESPONSE: u8 = 0x01;
    pub const READ_REQUEST: u8 = 0x02;
    pub const SUBSCRIBE_REQUEST: u8 = 0x03;
    pub const SUBSCRIBE_RESPONSE: u8 = 0x04;
    pub const REPORT_DATA: u8 = 0x05;
    pub const WRITE_REQUEST: u8 = 0x06;
    pub const WRITE_RESPONSE: u8 = 0x07;
    pub const INVOKE_REQUEST: u8 = 0x08;
    pub const INVOKE_RESPONSE: u8 = 0x09;
    pub const TIMED_REQUEST: u8 = 0x0a;
}

/// Interaction model status codes (spec 8.10).
pub mod status {
    pub const SUCCESS: u8 = 0x00;
    pub const FAILURE: u8 = 0x01;
    pub const INVALID_SUBSCRIPTION: u8 = 0x7d;
    pub const UNSUPPORTED_ACCESS: u8 = 0x7e;
    pub const UNSUPPORTED_ENDPOINT: u8 = 0x7f;
    pub const INVALID_ACTION: u8 = 0x80;
    pub const UNSUPPORTED_COMMAND: u8 = 0x81;
    pub const INVALID_COMMAND: u8 = 0x85;
    pub const UNSUPPORTED_ATTRIBUTE: u8 = 0x86;
    pub const CONSTRAINT_ERROR: u8 = 0x87;
    pub const UNSUPPORTED_WRITE: u8 = 0x88;
    pub const RESOURCE_EXHAUSTED: u8 = 0x89;
    pub const NOT_FOUND: u8 = 0x8b;
    pub const UNREPORTABLE_ATTRIBUTE: u8 = 0x8c;
    pub const INVALID_DATA_TYPE: u8 = 0x8d;
    pub const UNSUPPORTED_READ: u8 = 0x8f;
    pub const DATA_VERSION_MISMATCH: u8 = 0x92;
    pub const TIMEOUT: u8 = 0x94;
    pub const UNSUPPORTED_NODE: u8 = 0x9b;
    pub const BUSY: u8 = 0x9c;
    pub const ACCESS_RESTRICTED: u8 = 0x9d;
    pub const UNSUPPORTED_CLUSTER: u8 = 0xc3;
    pub const NO_UPSTREAM_SUBSCRIPTION: u8 = 0xc5;
    pub const NEEDS_TIMED_INTERACTION: u8 = 0xc6;
    pub const UNSUPPORTED_EVENT: u8 = 0xc7;
    pub const PATHS_EXHAUSTED: u8 = 0xc8;
    pub const TIMED_REQUEST_MISMATCH: u8 = 0xc9;
    pub const FAILSAFE_REQUIRED: u8 = 0xca;
    pub const INVALID_IN_STATE: u8 = 0xcb;
    pub const NO_COMMAND_RESPONSE: u8 = 0xcc;
    pub const TERMS_AND_CONDITIONS_CHANGED: u8 = 0xcd;
    pub const MAINTENANCE_REQUIRED: u8 = 0xce;
    pub const DYNAMIC_CONSTRAINT_ERROR: u8 = 0xcf;
    pub const ALREADY_EXISTS: u8 = 0xd0;
    pub const INVALID_TRANSPORT_TYPE: u8 = 0xd1;

    /// The status code's name as the specification writes it.
    pub fn name(code: u8) -> &'static str {
        match code {
            SUCCESS => "SUCCESS",
            FAILURE => "FAILURE",
            INVALID_SUBSCRIPTION => "INVALID_SUBSCRIPTION",
            UNSUPPORTED_ACCESS => "UNSUPPORTED_ACCESS",
            UNSUPPORTED_ENDPOINT => "UNSUPPORTED_ENDPOINT",
            INVALID_ACTION => "INVALID_ACTION",
            UNSUPPORTED_COMMAND => "UNSUPPORTED_COMMAND",
            INVALID_COMMAND => "INVALID_COMMAND",
            UNSUPPORTED_ATTRIBUTE => "UNSUPPORTED_ATTRIBUTE",
            CONSTRAINT_ERROR => "CONSTRAINT_ERROR",
            UNSUPPORTED_WRITE => "UNSUPPORTED_WRITE",
            RESOURCE_EXHAUSTED => "RESOURCE_EXHAUSTED",
            NOT_FOUND => "NOT_FOUND",
            UNREPORTABLE_ATTRIBUTE => "UNREPORTABLE_ATTRIBUTE",
            INVALID_DATA_TYPE => "INVALID_DATA_TYPE",
            UNSUPPORTED_READ => "UNSUPPORTED_READ",
            DATA_VERSION_MISMATCH => "DATA_VERSION_MISMATCH",
            TIMEOUT => "TIMEOUT",
            UNSUPPORTED_NODE => "UNSUPPORTED_NODE",
            BUSY => "BUSY",
            ACCESS_RESTRICTED => "ACCESS_RESTRICTED",
            UNSUPPORTED_CLUSTER => "UNSUPPORTED_CLUSTER",
            NO_UPSTREAM_SUBSCRIPTION => "NO_UPSTREAM_SUBSCRIPTION",
            NEEDS_TIMED_INTERACTION => "NEEDS_TIMED_INTERACTION",
            UNSUPPORTED_EVENT => "UNSUPPORTED_EVENT",
            PATHS_EXHAUSTED => "PATHS_EXHAUSTED",
            TIMED_REQUEST_MISMATCH => "TIMED_REQUEST_MISMATCH",
            FAILSAFE_REQUIRED => "FAILSAFE_REQUIRED",
            INVALID_IN_STATE => "INVALID_IN_STATE",
            NO_COMMAND_RESPONSE => "NO_COMMAND_RESPONSE",
            TERMS_AND_CONDITIONS_CHANGED => "TERMS_AND_CONDITIONS_CHANGED",
            MAINTENANCE_REQUIRED => "MAINTENANCE_REQUIRED",
            DYNAMIC_CONSTRAINT_ERROR => "DYNAMIC_CONSTRAINT_ERROR",
            ALREADY_EXISTS => "ALREADY_EXISTS",
            INVALID_TRANSPORT_TYPE => "INVALID_TRANSPORT_TYPE",
            _ => "UNKNOWN",
        }
    }
}

/// A status with an optional cluster-specific code (StatusIB).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub status: u8,
    pub cluster_status: Option<u8>,
}

impl Status {
    pub const SUCCESS: Status = Status {
        status: status::SUCCESS,
        cluster_status: None,
    };

    pub fn is_success(&self) -> bool {
        self.status == status::SUCCESS
    }

    fn read(v: &Value) -> Result<Status, Error> {
        Ok(Status {
            status: v.req_u8(0, "status")?,
            cluster_status: v.field(1).and_then(Value::as_u8),
        })
    }
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({:#04x})", status::name(self.status), self.status)?;
        if let Some(c) = self.cluster_status {
            write!(f, ", cluster status {c}")?;
        }
        Ok(())
    }
}

/// An attribute path; a field left out is a wildcard (AttributePathIB, a TLV list).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AttributePath {
    pub node: Option<u64>,
    pub endpoint: Option<u16>,
    pub cluster: Option<u32>,
    pub attribute: Option<u32>,
    /// `Some(None)`: the list index is null, "append to the list".
    pub list_index: Option<Option<u16>>,
}

impl AttributePath {
    pub fn new(endpoint: u16, cluster: u32, attribute: u32) -> AttributePath {
        AttributePath {
            endpoint: Some(endpoint),
            cluster: Some(cluster),
            attribute: Some(attribute),
            ..AttributePath::default()
        }
    }

    /// Every attribute of every cluster on every endpoint.
    pub fn wildcard() -> AttributePath {
        AttributePath::default()
    }

    fn write(&self, w: &mut Writer, tag: Tag) {
        w.start_list(tag);
        if let Some(n) = self.node {
            w.uint(ctx(1), n);
        }
        if let Some(e) = self.endpoint {
            w.uint(ctx(2), u64::from(e));
        }
        if let Some(c) = self.cluster {
            w.uint(ctx(3), u64::from(c));
        }
        if let Some(a) = self.attribute {
            w.uint(ctx(4), u64::from(a));
        }
        match self.list_index {
            None => {}
            Some(None) => {
                w.null(ctx(5));
            }
            Some(Some(i)) => {
                w.uint(ctx(5), u64::from(i));
            }
        }
        w.end();
    }

    fn read(v: &Value) -> AttributePath {
        AttributePath {
            node: v.opt_u64(1),
            endpoint: v.opt_u16(2),
            cluster: v.opt_u32(3),
            attribute: v.opt_u32(4),
            list_index: v.field(5).map(|x| if x.is_null() { None } else { x.as_u16() }),
        }
    }
}

impl std::fmt::Display for AttributePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let opt = |v: Option<u64>| v.map_or("*".to_owned(), |x| x.to_string());
        write!(
            f,
            "{}/{}/{}",
            opt(self.endpoint.map(u64::from)),
            self.cluster.map_or("*".to_owned(), |c| format!("{c:#06x}")),
            self.attribute.map_or("*".to_owned(), |a| format!("{a:#06x}"))
        )?;
        if let Some(i) = self.list_index {
            write!(f, "[{}]", opt(i.map(u64::from)))?;
        }
        Ok(())
    }
}

/// An event path; a field left out is a wildcard (EventPathIB, a TLV list).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EventPath {
    pub node: Option<u64>,
    pub endpoint: Option<u16>,
    pub cluster: Option<u32>,
    pub event: Option<u32>,
    pub urgent: Option<bool>,
}

impl EventPath {
    pub fn wildcard() -> EventPath {
        EventPath::default()
    }

    fn write(&self, w: &mut Writer, tag: Tag) {
        w.start_list(tag);
        if let Some(n) = self.node {
            w.uint(ctx(0), n);
        }
        if let Some(e) = self.endpoint {
            w.uint(ctx(1), u64::from(e));
        }
        if let Some(c) = self.cluster {
            w.uint(ctx(2), u64::from(c));
        }
        if let Some(e) = self.event {
            w.uint(ctx(3), u64::from(e));
        }
        if let Some(u) = self.urgent {
            w.bool(ctx(4), u);
        }
        w.end();
    }

    fn read(v: &Value) -> EventPath {
        EventPath {
            node: v.opt_u64(0),
            endpoint: v.opt_u16(1),
            cluster: v.opt_u32(2),
            event: v.opt_u32(3),
            urgent: v.opt_bool(4),
        }
    }
}

/// A command path (CommandPathIB): always concrete when mtsm sends it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CommandPath {
    pub endpoint: u16,
    pub cluster: u32,
    pub command: u32,
}

impl CommandPath {
    pub fn new(endpoint: u16, cluster: u32, command: u32) -> CommandPath {
        CommandPath {
            endpoint,
            cluster,
            command,
        }
    }

    fn write(&self, w: &mut Writer, tag: Tag) {
        w.start_list(tag)
            .uint(ctx(0), u64::from(self.endpoint))
            .uint(ctx(1), u64::from(self.cluster))
            .uint(ctx(2), u64::from(self.command))
            .end();
    }

    fn read(v: &Value) -> Result<CommandPath, Error> {
        Ok(CommandPath {
            endpoint: v.req_u16(0, "endpoint")?,
            cluster: v.req_u32(1, "cluster")?,
            command: v.req_u32(2, "command")?,
        })
    }
}

/// A cluster's data version the client already has (DataVersionFilterIB).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataVersionFilter {
    pub endpoint: u16,
    pub cluster: u32,
    pub version: u32,
}

/// Events from this number on (EventFilterIB).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventFilter {
    pub node: Option<u64>,
    pub event_min: u64,
}

/// What a read or subscription asks for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Interest {
    pub attributes: Vec<AttributePath>,
    pub events: Vec<EventPath>,
    pub event_filters: Vec<EventFilter>,
    pub fabric_filtered: bool,
    pub data_versions: Vec<DataVersionFilter>,
}

impl Interest {
    /// Every attribute and every event of the node.
    pub fn everything() -> Interest {
        Interest {
            attributes: vec![AttributePath::wildcard()],
            events: vec![EventPath::wildcard()],
            event_filters: Vec::new(),
            fabric_filtered: false,
            data_versions: Vec::new(),
        }
    }

    fn write_parts(&self, w: &mut Writer, attrs: u8, events: u8, filters: u8, fabric: u8, versions: u8) {
        if !self.attributes.is_empty() {
            w.start_array(ctx(attrs));
            for p in &self.attributes {
                p.write(w, Tag::Anonymous);
            }
            w.end();
        }
        if !self.events.is_empty() {
            w.start_array(ctx(events));
            for p in &self.events {
                p.write(w, Tag::Anonymous);
            }
            w.end();
        }
        if !self.event_filters.is_empty() {
            w.start_array(ctx(filters));
            for f in &self.event_filters {
                w.start_struct(Tag::Anonymous);
                if let Some(n) = f.node {
                    w.uint(ctx(0), n);
                }
                w.uint(ctx(1), f.event_min).end();
            }
            w.end();
        }
        w.bool(ctx(fabric), self.fabric_filtered);
        if !self.data_versions.is_empty() {
            w.start_array(ctx(versions));
            for d in &self.data_versions {
                w.start_struct(Tag::Anonymous)
                    .start_list(ctx(0))
                    .uint(ctx(1), u64::from(d.endpoint))
                    .uint(ctx(2), u64::from(d.cluster))
                    .end()
                    .uint(ctx(1), u64::from(d.version))
                    .end();
            }
            w.end();
        }
    }
}

pub fn read_request(i: &Interest) -> Vec<u8> {
    let mut w = Writer::with_capacity(64);
    w.start_struct(Tag::Anonymous);
    i.write_parts(&mut w, 0, 1, 2, 3, 4);
    w.uint(ctx(0xff), REVISION).end();
    w.into_bytes()
}

pub fn subscribe_request(
    i: &Interest,
    keep_subscriptions: bool,
    min_floor_s: u16,
    max_ceiling_s: u16,
) -> Vec<u8> {
    let mut w = Writer::with_capacity(64);
    w.start_struct(Tag::Anonymous)
        .bool(ctx(0), keep_subscriptions)
        .uint(ctx(1), u64::from(min_floor_s))
        .uint(ctx(2), u64::from(max_ceiling_s));
    i.write_parts(&mut w, 3, 4, 5, 7, 8);
    w.uint(ctx(0xff), REVISION).end();
    w.into_bytes()
}

/// One attribute to write.
#[derive(Clone, Debug, PartialEq)]
pub struct WriteItem {
    pub path: AttributePath,
    pub data_version: Option<u32>,
    pub data: Value,
}

pub fn write_request(
    items: &[WriteItem],
    timed: bool,
    suppress_response: bool,
    more_chunks: bool,
) -> Vec<u8> {
    let mut w = Writer::with_capacity(64);
    w.start_struct(Tag::Anonymous)
        .bool(ctx(0), suppress_response)
        .bool(ctx(1), timed)
        .start_array(ctx(2));
    for it in items {
        w.start_struct(Tag::Anonymous);
        if let Some(v) = it.data_version {
            w.uint(ctx(0), u64::from(v));
        }
        it.path.write(&mut w, ctx(1));
        w.value(ctx(2), &it.data).end();
    }
    w.end();
    if more_chunks {
        w.bool(ctx(3), true);
    }
    w.uint(ctx(0xff), REVISION).end();
    w.into_bytes()
}

/// One command to invoke: its path, its fields (a structure) and an optional reference.
#[derive(Clone, Debug, PartialEq)]
pub struct InvokeItem {
    pub path: CommandPath,
    pub fields: Value,
    pub command_ref: Option<u16>,
}

pub fn invoke_request(items: &[InvokeItem], timed: bool, suppress_response: bool) -> Vec<u8> {
    let mut w = Writer::with_capacity(64);
    w.start_struct(Tag::Anonymous)
        .bool(ctx(0), suppress_response)
        .bool(ctx(1), timed)
        .start_array(ctx(2));
    for it in items {
        w.start_struct(Tag::Anonymous);
        it.path.write(&mut w, ctx(0));
        match &it.fields {
            Value::Struct(_) => {
                w.value(ctx(1), &it.fields);
            }
            Value::Null => {
                w.start_struct(ctx(1)).end();
            }
            other => {
                // A command with fields is always a structure; anything else is wrapped.
                w.start_struct(ctx(1)).value(ctx(0), other).end();
            }
        }
        if let Some(r) = it.command_ref {
            w.uint(ctx(2), u64::from(r));
        }
        w.end();
    }
    w.end().uint(ctx(0xff), REVISION).end();
    w.into_bytes()
}

pub fn timed_request(timeout_ms: u16) -> Vec<u8> {
    let mut w = Writer::new();
    w.start_struct(Tag::Anonymous)
        .uint(ctx(0), u64::from(timeout_ms))
        .uint(ctx(0xff), REVISION)
        .end();
    w.into_bytes()
}

pub fn status_response(code: u8) -> Vec<u8> {
    let mut w = Writer::new();
    w.start_struct(Tag::Anonymous)
        .uint(ctx(0), u64::from(code))
        .uint(ctx(0xff), REVISION)
        .end();
    w.into_bytes()
}

fn root(payload: &[u8]) -> Result<Value, Error> {
    let e = decode(payload).map_err(Error::Tlv)?;
    match e.value {
        Value::Struct(_) => Ok(e.value),
        _ => Err(Error::Malformed("expected a structure")),
    }
}

pub fn parse_status_response(p: &[u8]) -> Result<u8, Error> {
    Ok(root(p)?.req_u8(0, "status")?)
}

/// One attribute in a report.
#[derive(Clone, Debug, PartialEq)]
pub enum AttributeReport {
    Data {
        path: AttributePath,
        data_version: Option<u32>,
        data: Value,
    },
    Status {
        path: AttributePath,
        status: Status,
    },
}

/// One event in a report.
#[derive(Clone, Debug, PartialEq)]
pub enum EventReport {
    Data(EventData),
    Status { path: EventPath, status: Status },
}

#[derive(Clone, Debug, PartialEq)]
pub struct EventData {
    pub path: EventPath,
    pub number: u64,
    pub priority: u8,
    pub epoch_us: Option<u64>,
    pub system_us: Option<u64>,
    pub delta_epoch_us: Option<u64>,
    pub delta_system_us: Option<u64>,
    pub data: Option<Value>,
}

/// A ReportData message.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReportData {
    pub subscription_id: Option<u32>,
    pub attributes: Vec<AttributeReport>,
    pub events: Vec<EventReport>,
    pub more_chunks: bool,
    pub suppress_response: bool,
}

fn take_members(v: Value) -> Vec<Element> {
    match v {
        Value::Struct(m) | Value::Array(m) | Value::List(m) => m,
        _ => Vec::new(),
    }
}

/// Moves a field out of a structure's members.
fn take_field(members: &mut Vec<Element>, n: u8) -> Option<Value> {
    let i = members.iter().position(|e| e.tag == Tag::Context(n))?;
    Some(members.swap_remove(i).value)
}

impl ReportData {
    /// Decodes a report, moving values out of the tree instead of copying them.
    pub fn decode(p: &[u8]) -> Result<ReportData, Error> {
        let v = root(p)?;
        let subscription_id = v.opt_u32(0);
        let more_chunks = v.opt_bool(3).unwrap_or(false);
        let suppress_response = v.opt_bool(4).unwrap_or(false);
        let mut members = take_members(v);
        let mut out = ReportData {
            subscription_id,
            more_chunks,
            suppress_response,
            ..ReportData::default()
        };
        if let Some(list) = take_field(&mut members, 1) {
            for e in take_members(list) {
                let mut ib = take_members(e.value);
                if let Some(data) = take_field(&mut ib, 1) {
                    let data_version = data.opt_u32(0);
                    let path = data
                        .field(1)
                        .map(AttributePath::read)
                        .ok_or(Error::Field("AttributeDataIB.path"))?;
                    let mut dm = take_members(data);
                    let value = take_field(&mut dm, 2).ok_or(Error::Field("AttributeDataIB.data"))?;
                    out.attributes.push(AttributeReport::Data {
                        path,
                        data_version,
                        data: value,
                    });
                } else if let Some(st) = take_field(&mut ib, 0) {
                    let path = st
                        .field(0)
                        .map(AttributePath::read)
                        .ok_or(Error::Field("AttributeStatusIB.path"))?;
                    let status = Status::read(st.req(1, "AttributeStatusIB.status")?)?;
                    out.attributes.push(AttributeReport::Status { path, status });
                }
            }
        }
        if let Some(list) = take_field(&mut members, 2) {
            for e in take_members(list) {
                let mut ib = take_members(e.value);
                if let Some(data) = take_field(&mut ib, 1) {
                    let path = data
                        .field(0)
                        .map(EventPath::read)
                        .ok_or(Error::Field("EventDataIB.path"))?;
                    let number = data.req_u64(1, "EventDataIB.eventNumber")?;
                    let priority = data.req_u8(2, "EventDataIB.priority")?;
                    let epoch_us = data.opt_u64(3);
                    let system_us = data.opt_u64(4);
                    let delta_epoch_us = data.opt_u64(5);
                    let delta_system_us = data.opt_u64(6);
                    let mut dm = take_members(data);
                    let value = take_field(&mut dm, 7);
                    out.events.push(EventReport::Data(EventData {
                        path,
                        number,
                        priority,
                        epoch_us,
                        system_us,
                        delta_epoch_us,
                        delta_system_us,
                        data: value,
                    }));
                } else if let Some(st) = take_field(&mut ib, 0) {
                    let path = st
                        .field(0)
                        .map(EventPath::read)
                        .ok_or(Error::Field("EventStatusIB.path"))?;
                    let status = Status::read(st.req(1, "EventStatusIB.status")?)?;
                    out.events.push(EventReport::Status { path, status });
                }
            }
        }
        Ok(out)
    }

    /// Encodes a report (for tests and the loopback device).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(128);
        w.start_struct(Tag::Anonymous);
        if let Some(s) = self.subscription_id {
            w.uint(ctx(0), u64::from(s));
        }
        if !self.attributes.is_empty() {
            w.start_array(ctx(1));
            for a in &self.attributes {
                w.start_struct(Tag::Anonymous);
                match a {
                    AttributeReport::Data {
                        path,
                        data_version,
                        data,
                    } => {
                        w.start_struct(ctx(1));
                        if let Some(v) = data_version {
                            w.uint(ctx(0), u64::from(*v));
                        }
                        path.write(&mut w, ctx(1));
                        w.value(ctx(2), data).end();
                    }
                    AttributeReport::Status { path, status } => {
                        w.start_struct(ctx(0));
                        path.write(&mut w, ctx(0));
                        write_status(&mut w, ctx(1), status);
                        w.end();
                    }
                }
                w.end();
            }
            w.end();
        }
        if !self.events.is_empty() {
            w.start_array(ctx(2));
            for e in &self.events {
                w.start_struct(Tag::Anonymous);
                match e {
                    EventReport::Data(d) => {
                        w.start_struct(ctx(1));
                        d.path.write(&mut w, ctx(0));
                        w.uint(ctx(1), d.number).uint(ctx(2), u64::from(d.priority));
                        if let Some(t) = d.epoch_us {
                            w.uint(ctx(3), t);
                        }
                        if let Some(t) = d.system_us {
                            w.uint(ctx(4), t);
                        }
                        if let Some(t) = d.delta_epoch_us {
                            w.uint(ctx(5), t);
                        }
                        if let Some(t) = d.delta_system_us {
                            w.uint(ctx(6), t);
                        }
                        if let Some(v) = &d.data {
                            w.value(ctx(7), v);
                        }
                        w.end();
                    }
                    EventReport::Status { path, status } => {
                        w.start_struct(ctx(0));
                        path.write(&mut w, ctx(0));
                        write_status(&mut w, ctx(1), status);
                        w.end();
                    }
                }
                w.end();
            }
            w.end();
        }
        if self.more_chunks {
            w.bool(ctx(3), true);
        }
        if self.suppress_response {
            w.bool(ctx(4), true);
        }
        w.uint(ctx(0xff), REVISION).end();
        w.into_bytes()
    }
}

fn write_status(w: &mut Writer, tag: Tag, s: &Status) {
    w.start_struct(tag).uint(ctx(0), u64::from(s.status));
    if let Some(c) = s.cluster_status {
        w.uint(ctx(1), u64::from(c));
    }
    w.end();
}

/// `(subscription id, max interval in seconds)`.
pub fn parse_subscribe_response(p: &[u8]) -> Result<(u32, u16), Error> {
    let v = root(p)?;
    Ok((v.req_u32(0, "subscriptionId")?, v.req_u16(2, "maxInterval")?))
}

pub fn subscribe_response(subscription_id: u32, max_interval_s: u16) -> Vec<u8> {
    let mut w = Writer::new();
    w.start_struct(Tag::Anonymous)
        .uint(ctx(0), u64::from(subscription_id))
        .uint(ctx(2), u64::from(max_interval_s))
        .uint(ctx(0xff), REVISION)
        .end();
    w.into_bytes()
}

/// The statuses of a write, one per path written.
pub fn parse_write_response(p: &[u8]) -> Result<Vec<(AttributePath, Status)>, Error> {
    let v = root(p)?;
    let mut out = Vec::new();
    if let Some(list) = v.field(0) {
        for e in list.members() {
            let path = e
                .value
                .field(0)
                .map(AttributePath::read)
                .ok_or(Error::Field("AttributeStatusIB.path"))?;
            let status = Status::read(e.value.req(1, "AttributeStatusIB.status")?)?;
            out.push((path, status));
        }
    }
    Ok(out)
}

/// One answer in an InvokeResponse.
#[derive(Clone, Debug, PartialEq)]
pub enum InvokeResponseItem {
    Command {
        path: CommandPath,
        fields: Value,
        command_ref: Option<u16>,
    },
    Status {
        path: CommandPath,
        status: Status,
        command_ref: Option<u16>,
    },
}

impl InvokeResponseItem {
    pub fn command_ref(&self) -> Option<u16> {
        match self {
            InvokeResponseItem::Command { command_ref, .. }
            | InvokeResponseItem::Status { command_ref, .. } => *command_ref,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct InvokeResponse {
    pub suppress_response: bool,
    pub items: Vec<InvokeResponseItem>,
    pub more_chunks: bool,
}

impl InvokeResponse {
    pub fn decode(p: &[u8]) -> Result<InvokeResponse, Error> {
        let v = root(p)?;
        let suppress_response = v.opt_bool(0).unwrap_or(false);
        let more_chunks = v.opt_bool(2).unwrap_or(false);
        let mut members = take_members(v);
        let mut items = Vec::new();
        if let Some(list) = take_field(&mut members, 1) {
            for e in take_members(list) {
                let mut ib = take_members(e.value);
                if let Some(cmd) = take_field(&mut ib, 0) {
                    let path = CommandPath::read(cmd.req(0, "CommandDataIB.path")?)?;
                    let command_ref = cmd.opt_u16(2);
                    let mut cm = take_members(cmd);
                    let fields = take_field(&mut cm, 1).unwrap_or(Value::Struct(Vec::new()));
                    items.push(InvokeResponseItem::Command {
                        path,
                        fields,
                        command_ref,
                    });
                } else if let Some(st) = take_field(&mut ib, 1) {
                    let path = CommandPath::read(st.req(0, "CommandStatusIB.path")?)?;
                    let status = Status::read(st.req(1, "CommandStatusIB.status")?)?;
                    items.push(InvokeResponseItem::Status {
                        path,
                        status,
                        command_ref: st.opt_u16(2),
                    });
                }
            }
        }
        Ok(InvokeResponse {
            suppress_response,
            items,
            more_chunks,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(64);
        w.start_struct(Tag::Anonymous)
            .bool(ctx(0), self.suppress_response)
            .start_array(ctx(1));
        for it in &self.items {
            w.start_struct(Tag::Anonymous);
            match it {
                InvokeResponseItem::Command {
                    path,
                    fields,
                    command_ref,
                } => {
                    w.start_struct(ctx(0));
                    path.write(&mut w, ctx(0));
                    w.value(ctx(1), fields);
                    if let Some(r) = command_ref {
                        w.uint(ctx(2), u64::from(*r));
                    }
                    w.end();
                }
                InvokeResponseItem::Status {
                    path,
                    status,
                    command_ref,
                } => {
                    w.start_struct(ctx(1));
                    path.write(&mut w, ctx(0));
                    write_status(&mut w, ctx(1), status);
                    if let Some(r) = command_ref {
                        w.uint(ctx(2), u64::from(*r));
                    }
                    w.end();
                }
            }
            w.end();
        }
        w.end();
        if self.more_chunks {
            w.bool(ctx(2), true);
        }
        w.uint(ctx(0xff), REVISION).end();
        w.into_bytes()
    }
}

/// Parsed client requests (for the loopback device used in tests).
pub mod server {
    use super::*;

    pub fn parse_read_request(p: &[u8]) -> Result<Interest, Error> {
        let v = root(p)?;
        Ok(parse_interest(&v, 0, 1, 2, 3, 4))
    }

    /// `(interest, keep, min floor, max ceiling)`.
    pub fn parse_subscribe_request(p: &[u8]) -> Result<(Interest, bool, u16, u16), Error> {
        let v = root(p)?;
        Ok((
            parse_interest(&v, 3, 4, 5, 7, 8),
            v.opt_bool(0).unwrap_or(false),
            v.req_u16(1, "minIntervalFloor")?,
            v.req_u16(2, "maxIntervalCeiling")?,
        ))
    }

    fn parse_interest(v: &Value, attrs: u8, events: u8, filters: u8, fabric: u8, versions: u8) -> Interest {
        Interest {
            attributes: v.field(attrs).map_or(Vec::new(), |l| {
                l.members()
                    .iter()
                    .map(|e| AttributePath::read(&e.value))
                    .collect()
            }),
            events: v.field(events).map_or(Vec::new(), |l| {
                l.members().iter().map(|e| EventPath::read(&e.value)).collect()
            }),
            event_filters: v.field(filters).map_or(Vec::new(), |l| {
                l.members()
                    .iter()
                    .filter_map(|e| {
                        Some(EventFilter {
                            node: e.value.opt_u64(0),
                            event_min: e.value.opt_u64(1)?,
                        })
                    })
                    .collect()
            }),
            fabric_filtered: v.opt_bool(fabric).unwrap_or(false),
            data_versions: v.field(versions).map_or(Vec::new(), |l| {
                l.members()
                    .iter()
                    .filter_map(|e| {
                        let p = e.value.field(0)?;
                        Some(DataVersionFilter {
                            endpoint: p.opt_u16(1)?,
                            cluster: p.opt_u32(2)?,
                            version: e.value.opt_u32(1)?,
                        })
                    })
                    .collect()
            }),
        }
    }

    /// `(timed, items)`.
    pub fn parse_invoke_request(p: &[u8]) -> Result<(bool, Vec<InvokeItem>), Error> {
        let v = root(p)?;
        let timed = v.opt_bool(1).unwrap_or(false);
        let mut items = Vec::new();
        if let Some(list) = v.field(2) {
            for e in list.members() {
                let path = CommandPath::read(e.value.req(0, "CommandDataIB.path")?)?;
                let fields = e.value.field(1).cloned().unwrap_or(Value::Struct(Vec::new()));
                items.push(InvokeItem {
                    path,
                    fields,
                    command_ref: e.value.opt_u16(2),
                });
            }
        }
        Ok((timed, items))
    }

    /// `(timed, items)`.
    pub fn parse_write_request(p: &[u8]) -> Result<(bool, Vec<WriteItem>), Error> {
        let v = root(p)?;
        let timed = v.opt_bool(1).unwrap_or(false);
        let mut items = Vec::new();
        if let Some(list) = v.field(2) {
            for e in list.members() {
                let path = e
                    .value
                    .field(1)
                    .map(AttributePath::read)
                    .ok_or(Error::Field("path"))?;
                let data = e.value.field(2).cloned().ok_or(Error::Field("data"))?;
                items.push(WriteItem {
                    path,
                    data_version: e.value.opt_u32(0),
                    data,
                });
            }
        }
        Ok((timed, items))
    }

    pub fn write_response(statuses: &[(AttributePath, Status)]) -> Vec<u8> {
        let mut w = Writer::new();
        w.start_struct(Tag::Anonymous).start_array(ctx(0));
        for (p, s) in statuses {
            w.start_struct(Tag::Anonymous);
            p.write(&mut w, ctx(0));
            write_status(&mut w, ctx(1), s);
            w.end();
        }
        w.end().uint(ctx(0xff), REVISION).end();
        w.into_bytes()
    }

    pub fn parse_timed_request(p: &[u8]) -> Result<u16, Error> {
        Ok(root(p)?.req_u16(0, "timeout")?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_request_encoding() {
        let i = Interest {
            attributes: vec![AttributePath::new(1, 6, 0)],
            events: vec![],
            event_filters: vec![],
            fabric_filtered: true,
            data_versions: vec![],
        };
        let enc = read_request(&i);
        // { 0: [ [[2: 1, 3: 6, 4: 0]] ], 3: true, 255: 12 }
        assert_eq!(
            enc,
            [
                0x15, 0x36, 0x00, 0x17, 0x24, 0x02, 0x01, 0x24, 0x03, 0x06, 0x24, 0x04, 0x00, 0x18, 0x18,
                0x29, 0x03, 0x24, 0xff, 0x0c, 0x18
            ]
        );
        let back = server::parse_read_request(&enc).unwrap();
        assert_eq!(back, i);
    }

    #[test]
    fn report_round_trip() {
        let r = ReportData {
            subscription_id: Some(77),
            attributes: vec![
                AttributeReport::Data {
                    path: AttributePath::new(1, 6, 0),
                    data_version: Some(3),
                    data: Value::Bool(true),
                },
                AttributeReport::Status {
                    path: AttributePath::new(1, 6, 0x4000),
                    status: Status {
                        status: status::UNSUPPORTED_ATTRIBUTE,
                        cluster_status: None,
                    },
                },
            ],
            events: vec![EventReport::Data(EventData {
                path: EventPath {
                    endpoint: Some(1),
                    cluster: Some(0x3b),
                    event: Some(1),
                    ..EventPath::default()
                },
                number: 5,
                priority: 1,
                epoch_us: Some(1_700_000_000_000_000),
                system_us: None,
                delta_epoch_us: None,
                delta_system_us: None,
                data: Some(Value::structure([(0, Value::UInt(1))])),
            })],
            more_chunks: true,
            suppress_response: false,
        };
        let back = ReportData::decode(&r.encode()).unwrap();
        assert_eq!(back.subscription_id, Some(77));
        assert_eq!(back.attributes.len(), 2);
        assert_eq!(back.attributes[0], r.attributes[0]);
        assert_eq!(back.attributes[1], r.attributes[1]);
        assert_eq!(back.events, r.events);
        assert!(back.more_chunks);
    }

    #[test]
    fn invoke_round_trip() {
        let req = invoke_request(
            &[InvokeItem {
                path: CommandPath::new(1, 6, 2),
                fields: Value::Struct(vec![]),
                command_ref: None,
            }],
            false,
            false,
        );
        let (timed, items) = server::parse_invoke_request(&req).unwrap();
        assert!(!timed);
        assert_eq!(items[0].path, CommandPath::new(1, 6, 2));
        let rsp = InvokeResponse {
            suppress_response: false,
            items: vec![
                InvokeResponseItem::Status {
                    path: CommandPath::new(1, 6, 2),
                    status: Status::SUCCESS,
                    command_ref: None,
                },
                InvokeResponseItem::Command {
                    path: CommandPath::new(0, 0x30, 1),
                    fields: Value::structure([(0, Value::UInt(0)), (1, Value::from(""))]),
                    command_ref: Some(1),
                },
            ],
            more_chunks: false,
        };
        assert_eq!(InvokeResponse::decode(&rsp.encode()).unwrap(), rsp);
    }

    #[test]
    fn list_index_null_means_append() {
        let mut p = AttributePath::new(0, 0x1f, 0);
        p.list_index = Some(None);
        let r = ReportData {
            subscription_id: None,
            attributes: vec![AttributeReport::Data {
                path: p,
                data_version: None,
                data: Value::UInt(1),
            }],
            ..ReportData::default()
        };
        let back = ReportData::decode(&r.encode()).unwrap();
        match &back.attributes[0] {
            AttributeReport::Data { path, .. } => assert_eq!(path.list_index, Some(None)),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn write_response_parse() {
        let enc = server::write_response(&[(AttributePath::new(1, 8, 0x11), Status::SUCCESS)]);
        let st = parse_write_response(&enc).unwrap();
        assert_eq!(st, vec![(AttributePath::new(1, 8, 0x11), Status::SUCCESS)]);
    }
}
