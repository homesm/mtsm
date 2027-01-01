//! Commissioning a device into mtsm's fabric (spec 5.5), in the order matter.js's controller uses:
//! PASE, initial reads, fail-safe, regulatory configuration, device attestation, the operational
//! certificate, the network (over Bluetooth), the operational connection (CASE) and
//! CommissioningComplete. A failure after the fail-safe was armed disarms it, so the device
//! drops everything it was given.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use mtsm_proto::im::{AttributePath, CommandPath, Interest};
use mtsm_tlv::Value;
use tracing::{debug, info, warn};

use crate::clusters::{
    basic, general_commissioning as gc, network_commissioning as nc, operational_credentials as oc,
};
use crate::cr;
use crate::error::{Error, Result};
use crate::exchange::Stack;
use crate::fabric::Fabric;
use crate::im::{self, ReadResult, find_attribute};
use crate::session::{Channel, SessionKey};

/// What a device needs to join the home's network when it is commissioned over Bluetooth.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkCredentials {
    WiFi {
        ssid: Vec<u8>,
        password: Vec<u8>,
    },
    /// The Thread active operational dataset (TLVs).
    Thread {
        dataset: Vec<u8>,
    },
}

/// What to do when device attestation fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttestationPolicy {
    /// Stop commissioning.
    Strict,
    /// Commission, and record that the device is not certified.
    Warn,
}

/// The steps a person can follow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Connecting,
    ReadingDevice,
    ArmingFailSafe,
    Regulatory,
    Attestation,
    Certificates,
    Network,
    FindingOnNetwork,
    Operational,
    Completing,
    Done,
}

impl Step {
    pub fn name(self) -> &'static str {
        match self {
            Step::Connecting => "connecting",
            Step::ReadingDevice => "reading_device",
            Step::ArmingFailSafe => "arming_fail_safe",
            Step::Regulatory => "regulatory",
            Step::Attestation => "attestation",
            Step::Certificates => "certificates",
            Step::Network => "network",
            Step::FindingOnNetwork => "finding_on_network",
            Step::Operational => "operational",
            Step::Completing => "completing",
            Step::Done => "done",
        }
    }
}

/// A commissioning request.
pub struct Request<'a> {
    pub stack: &'a Stack,
    pub fabric: &'a Fabric,
    pub paa: &'a mtsm_crypto::attestation::PaaStore,
    /// An established PASE session with the device.
    pub pase: SessionKey,
    /// The device came over Bluetooth and needs network credentials.
    pub over_ble: bool,
    pub node_id: u64,
    /// The credentials a device commissioned over Bluetooth may be given, in order of
    /// preference: the first of the kind its network interface takes is used.
    pub networks: Vec<NetworkCredentials>,
    pub attestation: AttestationPolicy,
    /// Two letters, "XX" when unknown.
    pub country: [u8; 2],
    pub fabric_label: Option<String>,
    /// Finds the device on the operational network once it has its certificate.
    pub resolve: &'a (dyn Fn(u64) -> futures_lite::BoxResolve + Send + Sync),
    pub progress: &'a (dyn Fn(Step) + Send + Sync),
}

/// What commissioning produced.
#[derive(Clone, Debug)]
pub struct Commissioned {
    pub node_id: u64,
    pub vendor_id: u16,
    pub product_id: u16,
    pub case: SessionKey,
    pub address: SocketAddr,
    /// Empty when the device passed attestation.
    pub attestation_failures: Vec<String>,
    pub fabric_index: Option<u8>,
}

/// A small boxed-future type for the resolver, without pulling a futures crate.
pub mod futures_lite {
    use std::future::Future;
    use std::net::SocketAddr;
    use std::pin::Pin;

    pub type BoxResolve = Pin<Box<dyn Future<Output = Vec<SocketAddr>> + Send>>;
}

fn fail(step: &'static str, reason: impl Into<String>) -> Error {
    Error::Commissioning {
        step,
        reason: reason.into(),
    }
}

async fn cmd(
    r: &Request<'_>,
    session: SessionKey,
    cluster: u32,
    command: u32,
    fields: Value,
    timed: Option<u16>,
) -> Result<Value> {
    im::invoke_expect(
        r.stack,
        session,
        CommandPath::new(0, cluster, command),
        fields,
        timed,
        im::failsafe_processing_ms(),
    )
    .await
}

async fn arm_fail_safe(r: &Request<'_>, session: SessionKey, seconds: u16, breadcrumb: u64) -> Result<()> {
    let rsp = cmd(
        r,
        session,
        gc::ID,
        gc::ARM_FAIL_SAFE,
        Value::structure([(0, Value::UInt(u64::from(seconds))), (1, Value::UInt(breadcrumb))]),
        None,
    )
    .await?;
    match rsp.opt_u64(0) {
        Some(0) => Ok(()),
        Some(4) => Err(fail(
            "fail-safe",
            "another administrator is commissioning this device",
        )),
        Some(code) => Err(fail("fail-safe", format!("the device refused (error {code})"))),
        None => Err(fail("fail-safe", "malformed answer")),
    }
}

/// Runs commissioning on an established PASE session, which is closed however it ends; a device
/// whose PASE session closes drops what it was given.
pub async fn commission(r: &Request<'_>) -> Result<Commissioned> {
    let started = Instant::now();
    let _pase = r.stack.guard(r.pase, true);
    let result = run(r).await;
    if let Err(e) = &result {
        warn!(
            "commissioning node {:#x} failed after {:?}: {e}",
            r.node_id,
            started.elapsed()
        );
        if r.stack.is_open(r.pase) {
            // Disarm the fail-safe: the device forgets the certificates and network it was given.
            let _ = arm_fail_safe(r, r.pase, 0, 0).await;
        }
    }
    result
}

/// Tells the device on its operational session that commissioning is complete. The session
/// stays open only when the device agreed.
async fn complete(stack: &Stack, case: SessionKey) -> Result<()> {
    let guard = stack.guard(case, true);
    let done = im::invoke_expect(
        stack,
        case,
        CommandPath::new(0, gc::ID, gc::COMMISSIONING_COMPLETE),
        Value::Struct(Vec::new()),
        None,
        im::failsafe_processing_ms(),
    )
    .await?;
    if done.opt_u64(0) != Some(0) {
        return Err(fail(
            "completing",
            format!("the device refused (error {:?})", done.opt_u64(0)),
        ));
    }
    guard.keep();
    Ok(())
}

async fn run(r: &Request<'_>) -> Result<Commissioned> {
    let pase = r.pase;
    (r.progress)(Step::ReadingDevice);
    let interest = Interest {
        attributes: vec![
            AttributePath::new(0, oc::ID, oc::SUPPORTED_FABRICS),
            AttributePath::new(0, oc::ID, oc::COMMISSIONED_FABRICS),
            AttributePath::new(0, basic::ID, basic::VENDOR_ID),
            AttributePath::new(0, basic::ID, basic::PRODUCT_ID),
            AttributePath::new(0, gc::ID, gc::BASIC_COMMISSIONING_INFO),
            AttributePath::new(0, gc::ID, gc::LOCATION_CAPABILITY),
            AttributePath::new(0, gc::ID, gc::SUPPORTS_CONCURRENT_CONNECTION),
            AttributePath {
                cluster: Some(nc::ID),
                attribute: Some(0xfffc),
                ..AttributePath::default()
            },
            AttributePath {
                cluster: Some(nc::ID),
                attribute: Some(nc::CONNECT_MAX_TIME),
                ..AttributePath::default()
            },
        ],
        ..Interest::default()
    };
    let initial: ReadResult = im::read(r.stack, pase, &interest)
        .await
        .map_err(|e| fail("reading the device", e.to_string()))?;
    let supported = find_attribute(&initial, 0, oc::ID, oc::SUPPORTED_FABRICS).and_then(Value::as_u64);
    let commissioned = find_attribute(&initial, 0, oc::ID, oc::COMMISSIONED_FABRICS).and_then(Value::as_u64);
    if let (Some(s), Some(c)) = (supported, commissioned)
        && c >= s
    {
        return Err(fail(
            "reading the device",
            format!("the device is in {c} fabrics already, its limit"),
        ));
    }
    let vendor_id = find_attribute(&initial, 0, basic::ID, basic::VENDOR_ID)
        .and_then(Value::as_u16)
        .unwrap_or(0);
    let product_id = find_attribute(&initial, 0, basic::ID, basic::PRODUCT_ID)
        .and_then(Value::as_u16)
        .unwrap_or(0);
    let info = find_attribute(&initial, 0, gc::ID, gc::BASIC_COMMISSIONING_INFO);
    let expiry = info.and_then(|v| v.opt_u16(0)).unwrap_or(60).max(60);
    let max_cumulative = info.and_then(|v| v.opt_u16(1)).unwrap_or(900).max(expiry);
    let location = find_attribute(&initial, 0, gc::ID, gc::LOCATION_CAPABILITY)
        .and_then(Value::as_u8)
        .unwrap_or(2);
    let mut net_features = 0u64;
    let mut net_endpoint = None;
    let mut connect_max = 60u64;
    for a in &initial.attributes {
        if let mtsm_proto::im::AttributeReport::Data { path, data, .. } = a
            && path.cluster == Some(nc::ID)
        {
            if path.attribute == Some(0xfffc)
                && let Some(f) = data.as_u64()
            {
                net_features |= f;
                if net_endpoint.is_none() && f & (nc::FEATURE_WIFI | nc::FEATURE_THREAD) != 0 {
                    net_endpoint = path.endpoint;
                }
            }
            if path.attribute == Some(nc::CONNECT_MAX_TIME)
                && let Some(t) = data.as_u64()
            {
                connect_max = t.clamp(10, 255);
            }
        }
    }
    debug!("device {vendor_id:#06x}:{product_id:#06x}, network features {net_features:#x}");

    (r.progress)(Step::ArmingFailSafe);
    arm_fail_safe(r, pase, expiry, 1).await?;

    if net_features & (nc::FEATURE_WIFI | nc::FEATURE_THREAD) != 0 {
        (r.progress)(Step::Regulatory);
        // Indoor/outdoor when the device allows both; otherwise what it says it is.
        let config = if location == 2 { 2 } else { location };
        let country = String::from_utf8_lossy(&r.country).into_owned();
        let rsp = cmd(
            r,
            pase,
            gc::ID,
            gc::SET_REGULATORY_CONFIG,
            Value::structure([
                (0, Value::UInt(u64::from(config))),
                (1, Value::Str(country)),
                (2, Value::UInt(2)),
            ]),
            None,
        )
        .await?;
        if rsp.opt_u64(0) == Some(1) {
            // ValueOutsideRange: retry with the country unknown.
            let rsp = cmd(
                r,
                pase,
                gc::ID,
                gc::SET_REGULATORY_CONFIG,
                Value::structure([
                    (0, Value::UInt(u64::from(location))),
                    (1, Value::from("XX")),
                    (2, Value::UInt(2)),
                ]),
                None,
            )
            .await?;
            if rsp.opt_u64(0) != Some(0) {
                return Err(fail(
                    "regulatory configuration",
                    "the device refused the location",
                ));
            }
        } else if rsp.opt_u64(0) != Some(0) {
            return Err(fail(
                "regulatory configuration",
                format!("error {:?}", rsp.opt_u64(0)),
            ));
        }
    }

    (r.progress)(Step::Attestation);
    let dac = cmd(
        r,
        pase,
        oc::ID,
        oc::CERTIFICATE_CHAIN_REQUEST,
        Value::structure([(0, Value::UInt(1))]),
        None,
    )
    .await?
    .req_bytes(0, "certificate")?
    .to_vec();
    let pai = cmd(
        r,
        pase,
        oc::ID,
        oc::CERTIFICATE_CHAIN_REQUEST,
        Value::structure([(0, Value::UInt(2))]),
        None,
    )
    .await?
    .req_bytes(0, "certificate")?
    .to_vec();
    let nonce: [u8; 32] = cr::random();
    let att = cmd(
        r,
        pase,
        oc::ID,
        oc::ATTESTATION_REQUEST,
        Value::structure([(0, Value::Bytes(nonce.to_vec()))]),
        None,
    )
    .await?;
    let elements = att.req_bytes(0, "attestationElements")?.to_vec();
    let signature: [u8; 64] = att
        .req_bytes(1, "attestationSignature")?
        .try_into()
        .map_err(|_| fail("attestation", "bad signature"))?;
    let challenge = r
        .stack
        .session_info(pase)
        .ok_or(Error::SessionClosed)?
        .attestation_challenge;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let report = mtsm_crypto::attestation::verify(
        &mtsm_crypto::attestation::AttestationInput {
            dac: &dac,
            pai: &pai,
            elements: &elements,
            signature: &signature,
            challenge: &challenge,
            nonce: &nonce,
            vendor_id,
            product_id,
        },
        r.paa,
        Some(now as i64),
    );
    let mut attestation_failures: Vec<String> = report.failures.iter().map(ToString::to_string).collect();
    if !attestation_failures.is_empty() {
        match r.attestation {
            AttestationPolicy::Strict => {
                return Err(fail("attestation", attestation_failures.join("; ")));
            }
            AttestationPolicy::Warn => {
                warn!(
                    "device {vendor_id:#06x}:{product_id:#06x} attestation: {}",
                    attestation_failures.join("; ")
                )
            }
        }
    }
    if attestation_failures.is_empty() && (report.paa_is_test || report.cd_signed_by_test_key) {
        // Not a failure: a development device, certified by the CSA's test keys.
        attestation_failures.push("a development device: its certificates are the CSA's test ones".into());
    }
    let dac_public = mtsm_crypto::x509::Certificate::parse(&dac)
        .map_err(|e| fail("attestation", format!("device certificate: {e}")))?
        .public_key;

    (r.progress)(Step::Certificates);
    let csr_nonce: [u8; 32] = cr::random();
    let csr = cmd(
        r,
        pase,
        oc::ID,
        oc::CSR_REQUEST,
        Value::structure([(0, Value::Bytes(csr_nonce.to_vec()))]),
        None,
    )
    .await?;
    let nocsr = csr.req_bytes(0, "NOCSRElements")?;
    let csr_sig: [u8; 64] = csr
        .req_bytes(1, "attestationSignature")?
        .try_into()
        .map_err(|_| fail("certificates", "bad CSR signature"))?;
    let node_public =
        mtsm_crypto::attestation::verify_nocsr(nocsr, &csr_sig, &challenge, &dac_public, &csr_nonce)
            .map_err(|e| {
                fail(
                    "certificates",
                    format!("the device's key request does not verify: {e}"),
                )
            })?;
    let root = Value::structure([(0, Value::Bytes(r.fabric.record.root_cert.clone()))]);
    im::invoke(
        r.stack,
        pase,
        CommandPath::new(0, oc::ID, oc::ADD_TRUSTED_ROOT_CERTIFICATE),
        root,
        None,
        im::failsafe_processing_ms(),
    )
    .await?;
    let noc = r.fabric.issue_noc(&node_public, r.node_id)?;
    let add = cmd(
        r,
        pase,
        oc::ID,
        oc::ADD_NOC,
        Value::structure([
            (0, Value::Bytes(noc)),
            (2, Value::Bytes(r.fabric.record.ipk_epoch.to_vec())),
            (3, Value::UInt(r.fabric.node_id())),
            (4, Value::UInt(u64::from(r.fabric.record.vendor_id))),
        ]),
        None,
    )
    .await?;
    let status = add.opt_u64(0).unwrap_or(1);
    if status != 0 {
        let why = match status {
            1 => "invalid public key",
            2 => "invalid node id",
            3 => "invalid certificate",
            4 => "no key request",
            5 => "the device's fabric table is full",
            6 => "invalid administrator",
            9 => "the fabric is on the device already",
            _ => "refused",
        };
        return Err(fail("certificates", format!("{why} (status {status})")));
    }
    let fabric_index = add.field(1).and_then(Value::as_u8);
    if let Some(label) = &r.fabric_label
        && !label.is_empty()
    {
        let _ = im::invoke(
            r.stack,
            pase,
            CommandPath::new(0, oc::ID, oc::UPDATE_FABRIC_LABEL),
            Value::structure([(0, Value::Str(label.chars().take(32).collect()))]),
            None,
            im::failsafe_processing_ms(),
        )
        .await;
    }

    if r.over_ble {
        (r.progress)(Step::Network);
        let ep =
            net_endpoint.ok_or_else(|| fail("network", "the device has no Wi-Fi or Thread interface"))?;
        // Give the device the time to join and be found, within what it allows.
        let window = (connect_max + 120).min(u64::from(max_cumulative)) as u16;
        arm_fail_safe(r, pase, window, 3).await?;
        // The device's interface decides which credentials it gets.
        let wifi = r
            .networks
            .iter()
            .find(|n| matches!(n, NetworkCredentials::WiFi { .. }));
        let thread = r
            .networks
            .iter()
            .find(|n| matches!(n, NetworkCredentials::Thread { .. }));
        let chosen = if net_features & nc::FEATURE_WIFI != 0 && wifi.is_some() {
            wifi
        } else if net_features & nc::FEATURE_THREAD != 0 && thread.is_some() {
            thread
        } else {
            None
        };
        let (add_cmd, fields, network_id) = match chosen {
            Some(NetworkCredentials::WiFi { ssid, password }) => (
                nc::ADD_OR_UPDATE_WIFI,
                Value::structure([
                    (0, Value::Bytes(ssid.clone())),
                    (1, Value::Bytes(password.clone())),
                    (2, Value::UInt(3)),
                ]),
                ssid.clone(),
            ),
            Some(NetworkCredentials::Thread { dataset }) => {
                let xpan = thread_extended_pan_id(dataset)
                    .ok_or_else(|| fail("network", "the Thread dataset has no extended PAN id"))?;
                (
                    nc::ADD_OR_UPDATE_THREAD,
                    Value::structure([(0, Value::Bytes(dataset.clone())), (1, Value::UInt(3))]),
                    xpan.to_vec(),
                )
            }
            None if net_features & nc::FEATURE_WIFI != 0 => {
                return Err(fail("network", "no Wi-Fi credentials are set"));
            }
            None => return Err(fail("network", "no Thread dataset is set")),
        };
        let rsp = im::invoke_expect(
            r.stack,
            pase,
            CommandPath::new(ep, nc::ID, add_cmd),
            fields,
            None,
            im::failsafe_processing_ms(),
        )
        .await?;
        if rsp.opt_u64(0) != Some(0) {
            return Err(fail(
                "network",
                format!(
                    "the device refused the network ({})",
                    network_status(rsp.opt_u64(0))
                ),
            ));
        }
        let rsp = im::invoke_expect(
            r.stack,
            pase,
            CommandPath::new(ep, nc::ID, nc::CONNECT_NETWORK),
            Value::structure([(0, Value::Bytes(network_id)), (1, Value::UInt(4))]),
            None,
            (connect_max + 30) * 1000,
        )
        .await;
        match rsp {
            Ok(v) if v.opt_u64(0) == Some(0) => {}
            Ok(v) => {
                return Err(fail(
                    "network",
                    format!("the device could not join ({})", network_status(v.opt_u64(0))),
                ));
            }
            // A device that cannot keep Bluetooth while it joins drops the link here.
            Err(Error::SessionClosed | Error::Timeout(_) | Error::NoAck) => {
                debug!("the Bluetooth link ended while the device joined the network");
            }
            Err(e) => return Err(e),
        }
    }

    (r.progress)(Step::FindingOnNetwork);
    let mut addresses = Vec::new();
    let find_until = Instant::now() + Duration::from_secs(if r.over_ble { 120 } else { 60 });
    while addresses.is_empty() && Instant::now() < find_until {
        let asked = Instant::now();
        addresses = (r.resolve)(r.node_id).await;
        if addresses.is_empty() && asked.elapsed() < Duration::from_secs(2) {
            // A resolver that answers at once (nothing cached) is asked again a little later.
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    // Over IP, the device is where PASE reached it.
    if addresses.is_empty()
        && let Some(Channel::Udp(a)) = r.stack.session_info(pase).map(|s| s.channel)
    {
        addresses.push(a);
    }
    if addresses.is_empty() {
        return Err(fail(
            "finding the device",
            "the device did not appear on the network",
        ));
    }

    (r.progress)(Step::Operational);
    let mut last = None;
    let mut case = None;
    let mut address = addresses[0];
    for a in &addresses {
        match crate::case::establish(r.stack, r.fabric, Channel::Udp(*a), r.node_id, None).await {
            Ok(k) => {
                case = Some(k);
                address = *a;
                break;
            }
            Err(e) => {
                debug!("CASE to {a}: {e}");
                last = Some(e);
            }
        }
    }
    let case = case.ok_or_else(|| {
        fail(
            "operational connection",
            last.map_or_else(String::new, |e| e.to_string()),
        )
    })?;

    (r.progress)(Step::Completing);
    complete(r.stack, case).await?;
    (r.progress)(Step::Done);
    info!(
        "commissioned node {:#x} ({vendor_id:#06x}:{product_id:#06x}) at {address}",
        r.node_id
    );
    Ok(Commissioned {
        node_id: r.node_id,
        vendor_id,
        product_id,
        case,
        address,
        attestation_failures,
        fabric_index,
    })
}

fn network_status(code: Option<u64>) -> &'static str {
    match code {
        Some(1) => "out of range",
        Some(2) => "bounds exceeded",
        Some(3) => "network id not found",
        Some(4) => "duplicate network",
        Some(5) => "network not found",
        Some(6) => "regulatory error",
        Some(7) => "wrong password",
        Some(8) => "unsupported security",
        Some(9) => "connection failed",
        Some(10) => "IPv6 failed",
        Some(11) => "IP bind failed",
        _ => "unknown error",
    }
}

/// The extended PAN id (TLV type 2) of a Thread operational dataset.
pub fn thread_extended_pan_id(dataset: &[u8]) -> Option<[u8; 8]> {
    let mut i = 0;
    while i + 2 <= dataset.len() {
        let ty = dataset[i];
        let len = dataset[i + 1] as usize;
        let v = dataset.get(i + 2..i + 2 + len)?;
        if ty == 2 && len == 8 {
            let mut x = [0u8; 8];
            x.copy_from_slice(v);
            return Some(x);
        }
        i += 2 + len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange::NewSecureSession;
    use crate::session::SessionKind;

    #[tokio::test(start_paused = true)]
    async fn a_failed_completion_closes_the_operational_session() {
        let stack = Stack::start(0).await.unwrap().stack;
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let case = stack
            .add_secure(NewSecureSession {
                kind: SessionKind::Case,
                local_session_id: 1,
                peer_session_id: 2,
                i2r: [1; 16],
                r2i: [2; 16],
                attestation_challenge: [3; 16],
                local_node_id: 1,
                peer_node_id: 2,
                fabric_index: None,
                channel: Channel::Udp(silent.local_addr().unwrap()),
                peer_params: mtsm_proto::sc::SessionParams::default(),
                initiator: true,
                resumption: None,
            })
            .unwrap();
        assert!(complete(&stack, case).await.is_err());
        assert!(!stack.is_open(case));
    }

    #[test]
    fn extended_pan_id() {
        let ds = [
            0x0e, 0x08, 0, 0, 0, 0, 0, 1, 0, 0, 0x02, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0x01, 0x02, 0xab, 0xcd,
        ];
        assert_eq!(thread_extended_pan_id(&ds), Some([1, 2, 3, 4, 5, 6, 7, 8]));
        assert_eq!(thread_extended_pan_id(&[0x02, 0x08, 1]), None);
    }
}
