//! The interaction model client (spec 8): read, subscribe, write, invoke and timed interactions,
//! and the answer to reports a device sends on its own.

use std::time::Duration;

use mtsm_proto::im::{
    self, AttributePath, AttributeReport, CommandPath, EventReport, Interest, InvokeItem, InvokeResponse,
    InvokeResponseItem, ReportData, Status, WriteItem, opcode, status,
};
use mtsm_tlv::Value;

use crate::error::{Error, Result};
use crate::exchange::{Exchange, Message, Stack, mrp};
use crate::session::SessionKey;

/// Chunks of one report accepted at most (a node's full wildcard read is ~10–40 chunks).
pub const MAX_CHUNKS: usize = 512;
/// The timeout of a timed request when the caller gives none (spec suggests seconds).
pub const DEFAULT_TIMED_MS: u16 = 10_000;
/// Time a device may take for a subscription's priming reports, per chunk.
pub const SUBSCRIPTION_PROCESSING_MS: u64 = 10_000;

/// The result of a read: every attribute and event report, in order.
#[derive(Debug, Default)]
pub struct ReadResult {
    pub attributes: Vec<AttributeReport>,
    pub events: Vec<EventReport>,
}

fn expect_report(m: &Message) -> Result<()> {
    if m.is(im::PROTOCOL_ID, opcode::REPORT_DATA) {
        return Ok(());
    }
    if m.is(im::PROTOCOL_ID, opcode::STATUS_RESPONSE) {
        let code = im::parse_status_response(&m.payload)?;
        return Err(Error::Im(Status {
            status: code,
            cluster_status: None,
        }));
    }
    Err(Error::Protocol(format!(
        "expected a report, got {:#x}/{:#x}",
        m.protocol_id, m.opcode
    )))
}

/// Reads attributes and events once.
pub async fn read(stack: &Stack, session: SessionKey, interest: &Interest) -> Result<ReadResult> {
    let mut out = ReadResult::default();
    read_with(stack, session, interest, |r| {
        out.attributes.extend(r.attributes);
        out.events.extend(r.events);
    })
    .await?;
    Ok(out)
}

/// Reads, handing each report chunk to `each` as it arrives (no copy of the whole read is kept).
pub async fn read_with(
    stack: &Stack,
    session: SessionKey,
    interest: &Interest,
    mut each: impl FnMut(ReportData),
) -> Result<()> {
    let mut ex = stack.exchange(session)?;
    let mut m = ex
        .request_with(
            im::PROTOCOL_ID,
            opcode::READ_REQUEST,
            &im::read_request(interest),
            5000,
        )
        .await?;
    for _ in 0..MAX_CHUNKS {
        expect_report(&m)?;
        let report = ReportData::decode(&m.payload)?;
        let more = report.more_chunks;
        let suppress = report.suppress_response;
        each(report);
        if !more {
            if !suppress {
                ex.send(
                    im::PROTOCOL_ID,
                    opcode::STATUS_RESPONSE,
                    &im::status_response(status::SUCCESS),
                )?;
            }
            return Ok(());
        }
        let timeout = ex.response_timeout(5000);
        ex.send(
            im::PROTOCOL_ID,
            opcode::STATUS_RESPONSE,
            &im::status_response(status::SUCCESS),
        )?;
        m = ex.recv(timeout).await?;
    }
    Err(Error::Busy("report chunks"))
}

/// A subscription the device accepted.
#[derive(Clone, Copy, Debug)]
pub struct Subscription {
    pub id: u32,
    pub max_interval_s: u16,
}

/// Subscribes; the priming reports go to `each`. Returns once the device confirmed.
pub async fn subscribe(
    stack: &Stack,
    session: SessionKey,
    interest: &Interest,
    keep_subscriptions: bool,
    min_floor_s: u16,
    max_ceiling_s: u16,
    mut each: impl FnMut(ReportData),
) -> Result<Subscription> {
    let mut ex = stack.exchange(session)?;
    let req = im::subscribe_request(interest, keep_subscriptions, min_floor_s, max_ceiling_s);
    let mut m = ex
        .request_with(
            im::PROTOCOL_ID,
            opcode::SUBSCRIBE_REQUEST,
            &req,
            SUBSCRIPTION_PROCESSING_MS,
        )
        .await?;
    for _ in 0..MAX_CHUNKS {
        if m.is(im::PROTOCOL_ID, opcode::SUBSCRIBE_RESPONSE) {
            let (id, max_interval_s) = im::parse_subscribe_response(&m.payload)?;
            return Ok(Subscription { id, max_interval_s });
        }
        expect_report(&m)?;
        let report = ReportData::decode(&m.payload)?;
        each(report);
        let timeout = ex.response_timeout(SUBSCRIPTION_PROCESSING_MS);
        ex.send(
            im::PROTOCOL_ID,
            opcode::STATUS_RESPONSE,
            &im::status_response(status::SUCCESS),
        )?;
        m = ex.recv(timeout).await?;
    }
    Err(Error::Busy("report chunks"))
}

/// Answers a report exchange the device opened (a subscription's data or keep-alive); returns
/// every chunk of it. Unknown subscriptions are refused so the device drops them.
pub async fn take_report(
    mut ex: Exchange,
    known: impl Fn(u32) -> bool,
    mut each: impl FnMut(ReportData),
) -> Result<()> {
    let first = ex
        .take_first()
        .ok_or(Error::Protocol("empty report exchange".into()))?;
    let mut m = first;
    for _ in 0..MAX_CHUNKS {
        expect_report(&m)?;
        let report = ReportData::decode(&m.payload)?;
        if let Some(id) = report.subscription_id
            && !known(id)
        {
            ex.send(
                im::PROTOCOL_ID,
                opcode::STATUS_RESPONSE,
                &im::status_response(status::INVALID_SUBSCRIPTION),
            )?;
            return Err(Error::Im(Status {
                status: status::INVALID_SUBSCRIPTION,
                cluster_status: None,
            }));
        }
        let more = report.more_chunks;
        let suppress = report.suppress_response;
        each(report);
        if !more {
            if !suppress {
                ex.send(
                    im::PROTOCOL_ID,
                    opcode::STATUS_RESPONSE,
                    &im::status_response(status::SUCCESS),
                )?;
            }
            return Ok(());
        }
        let timeout = ex.response_timeout(mrp::PROCESSING_MS);
        ex.send(
            im::PROTOCOL_ID,
            opcode::STATUS_RESPONSE,
            &im::status_response(status::SUCCESS),
        )?;
        m = ex.recv(timeout).await?;
    }
    Err(Error::Busy("report chunks"))
}

async fn timed(ex: &mut Exchange, timeout_ms: u16) -> Result<()> {
    let m = ex
        .request(
            im::PROTOCOL_ID,
            opcode::TIMED_REQUEST,
            &im::timed_request(timeout_ms),
        )
        .await?;
    if !m.is(im::PROTOCOL_ID, opcode::STATUS_RESPONSE) {
        return Err(Error::Protocol(
            "expected a status response to the timed request".into(),
        ));
    }
    let code = im::parse_status_response(&m.payload)?;
    if code != status::SUCCESS {
        return Err(Error::Im(Status {
            status: code,
            cluster_status: None,
        }));
    }
    Ok(())
}

/// Writes attributes; returns the status of each path. `timed_ms` makes it a timed write.
pub async fn write(
    stack: &Stack,
    session: SessionKey,
    items: &[WriteItem],
    timed_ms: Option<u16>,
) -> Result<Vec<(AttributePath, Status)>> {
    let mut ex = stack.exchange(session)?;
    if let Some(t) = timed_ms {
        timed(&mut ex, t).await?;
    }
    let req = im::write_request(items, timed_ms.is_some(), false, false);
    let m = ex.request(im::PROTOCOL_ID, opcode::WRITE_REQUEST, &req).await?;
    if m.is(im::PROTOCOL_ID, opcode::STATUS_RESPONSE) {
        let code = im::parse_status_response(&m.payload)?;
        return Err(Error::Im(Status {
            status: code,
            cluster_status: None,
        }));
    }
    if !m.is(im::PROTOCOL_ID, opcode::WRITE_RESPONSE) {
        return Err(Error::Protocol("expected a write response".into()));
    }
    Ok(im::parse_write_response(&m.payload)?)
}

/// What a command answered.
#[derive(Clone, Debug, PartialEq)]
pub enum InvokeOutcome {
    /// A response command with its fields (and the response command's id).
    Response { command: u32, fields: Value },
    /// A status; success for commands without a response.
    Status(Status),
}

/// Invokes one command. `timed_ms` makes it a timed invoke; `processing_ms` is how long the device
/// may work on it (ConnectNetwork may take a minute).
pub async fn invoke(
    stack: &Stack,
    session: SessionKey,
    path: CommandPath,
    fields: Value,
    timed_ms: Option<u16>,
    processing_ms: u64,
) -> Result<InvokeOutcome> {
    let mut ex = stack.exchange(session)?;
    if let Some(t) = timed_ms {
        timed(&mut ex, t).await?;
    }
    let req = im::invoke_request(
        &[InvokeItem {
            path,
            fields,
            command_ref: None,
        }],
        timed_ms.is_some(),
        false,
    );
    let mut m = ex
        .request_with(im::PROTOCOL_ID, opcode::INVOKE_REQUEST, &req, processing_ms)
        .await?;
    let mut found = None;
    for _ in 0..MAX_CHUNKS {
        if m.is(im::PROTOCOL_ID, opcode::STATUS_RESPONSE) {
            let code = im::parse_status_response(&m.payload)?;
            return Err(Error::Im(Status {
                status: code,
                cluster_status: None,
            }));
        }
        if !m.is(im::PROTOCOL_ID, opcode::INVOKE_RESPONSE) {
            return Err(Error::Protocol("expected an invoke response".into()));
        }
        let rsp = InvokeResponse::decode(&m.payload)?;
        for item in rsp.items {
            if found.is_none() {
                found = Some(match item {
                    InvokeResponseItem::Command { path, fields, .. } => InvokeOutcome::Response {
                        command: path.command,
                        fields,
                    },
                    InvokeResponseItem::Status { status, .. } => InvokeOutcome::Status(status),
                });
            }
        }
        if !rsp.more_chunks {
            break;
        }
        let timeout = ex.response_timeout(processing_ms);
        ex.send(
            im::PROTOCOL_ID,
            opcode::STATUS_RESPONSE,
            &im::status_response(status::SUCCESS),
        )?;
        m = ex.recv(timeout).await?;
    }
    match found {
        Some(InvokeOutcome::Status(s)) if !s.is_success() => Err(Error::Im(s)),
        Some(o) => Ok(o),
        None => Err(Error::Protocol("the invoke response carried nothing".into())),
    }
}

/// Invokes a command that must answer with a response command; returns its fields.
pub async fn invoke_expect(
    stack: &Stack,
    session: SessionKey,
    path: CommandPath,
    fields: Value,
    timed_ms: Option<u16>,
    processing_ms: u64,
) -> Result<Value> {
    match invoke(stack, session, path, fields, timed_ms, processing_ms).await? {
        InvokeOutcome::Response { fields, .. } => Ok(fields),
        InvokeOutcome::Status(s) => Err(Error::Protocol(format!(
            "expected a response command, got status {s}"
        ))),
    }
}

/// The value of one concrete attribute from a read result.
pub fn find_attribute(r: &ReadResult, endpoint: u16, cluster: u32, attribute: u32) -> Option<&Value> {
    r.attributes.iter().find_map(|a| match a {
        AttributeReport::Data { path, data, .. }
            if path.endpoint == Some(endpoint)
                && path.cluster == Some(cluster)
                && path.attribute == Some(attribute)
                && path.list_index.is_none() =>
        {
            Some(data)
        }
        _ => None,
    })
}

/// Reads one attribute.
pub async fn read_attribute(
    stack: &Stack,
    session: SessionKey,
    endpoint: u16,
    cluster: u32,
    attribute: u32,
) -> Result<Value> {
    let interest = Interest {
        attributes: vec![AttributePath::new(endpoint, cluster, attribute)],
        ..Interest::default()
    };
    let r = read(stack, session, &interest).await?;
    for a in &r.attributes {
        if let AttributeReport::Status { status, .. } = a {
            return Err(Error::Im(*status));
        }
    }
    let mut value: Option<Value> = None;
    // A list may arrive as a whole and then as appended items (list index null).
    for a in r.attributes {
        if let AttributeReport::Data { path, data, .. } = a {
            match (path.list_index, &mut value) {
                (Some(None), Some(Value::Array(items))) => items.push(mtsm_tlv::Element::anon(data)),
                (None, _) => value = Some(data),
                _ => {}
            }
        }
    }
    value.ok_or(Error::Protocol("the read returned no data".into()))
}

/// How long to give a command run under a fail-safe (commissioning): at least 30 s.
pub fn failsafe_processing_ms() -> u64 {
    30_000
}

/// The timeout of an exchange with a device that sleeps for `idle`.
pub fn sleepy_timeout(idle: Duration) -> Duration {
    idle * 5 + Duration::from_secs(10)
}
