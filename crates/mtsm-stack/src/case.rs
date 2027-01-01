//! CASE, the certificate-authenticated session with a device on mtsm's fabric (spec 4.14.2), as
//! the initiator. Every connection runs the full Sigma exchange; resumption is not offered.

use std::time::Duration;

use mtsm_proto::sc::{self, Sigma1, Sigma2, TbeData, labels, opcode};
use tracing::debug;

use crate::cr;
use crate::error::{Error, Result};
use crate::exchange::{NewSecureSession, Stack};
use crate::fabric::Fabric;
use crate::session::{Channel, SessionKey, SessionKind, split_keys};

/// The time a handshake with one address may take, whatever waiting times were announced for the
/// device: an announcement needs no proof. A sleepy device polls its parent within 15 s.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);
/// The longest retransmission interval a handshake takes from an announcement, in milliseconds.
pub const MAX_HANDSHAKE_INTERVAL_MS: u32 = 5000;

/// Establishes a CASE session with `peer_node_id` at `channel`; `peer_params` are the waiting
/// times the device announced.
pub async fn establish(
    stack: &Stack,
    fabric: &Fabric,
    channel: Channel,
    peer_node_id: u64,
    peer_params: Option<sc::SessionParams>,
) -> Result<SessionKey> {
    let mut params = peer_params.unwrap_or_default();
    for ms in [&mut params.idle_interval_ms, &mut params.active_interval_ms] {
        *ms = ms.map(|v| v.min(MAX_HANDSHAKE_INTERVAL_MS));
    }
    let unsecured = stack.new_unsecured(channel.clone(), params)?;
    let _place = stack.guard(unsecured, false);
    tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        run(stack, fabric, unsecured, channel, peer_node_id),
    )
    .await
    .map_err(|_| Error::Timeout("CASE"))?
}

async fn run(
    stack: &Stack,
    fabric: &Fabric,
    unsecured: SessionKey,
    channel: Channel,
    peer_node_id: u64,
) -> Result<SessionKey> {
    let mut ex = stack.exchange(unsecured)?;
    let local_session_id = stack.allocate_session_id();
    let eph = mtsm_crypto::KeyPair::generate();
    let eph_public = eph.public();
    let initiator_random: [u8; 32] = cr::random();
    let destination_id = mtsm_crypto::fabric::destination_id(
        &fabric.ipk,
        &initiator_random,
        &fabric.root_public,
        fabric.record.fabric_id,
        peer_node_id,
    );
    let sigma1 = Sigma1 {
        initiator_random,
        initiator_session_id: local_session_id,
        destination_id,
        initiator_eph_public: eph_public,
        session_params: Some(stack.local_params()),
        resumption_id: None,
        resume_mic: None,
    };
    let s1 = sigma1.encode();
    let m = ex.request(sc::PROTOCOL_ID, opcode::CASE_SIGMA1, &s1).await?;
    if let Some(r) = m.status_report() {
        return Err(Error::Status(r));
    }
    if !m.is(sc::PROTOCOL_ID, opcode::CASE_SIGMA2) {
        return Err(Error::Protocol(format!(
            "expected Sigma2, got opcode {:#x}",
            m.opcode
        )));
    }
    let s2 = m.payload;
    let sigma2 = Sigma2::decode(&s2)?;
    let shared = eph
        .ecdh(&sigma2.responder_eph_public)
        .map_err(|e| Error::Crypto(format!("ECDH: {e}")))?;

    let s1_hash = cr::sha256(&s1);
    let salt2 = [
        &fabric.ipk[..],
        &sigma2.responder_random,
        &sigma2.responder_eph_public,
        &s1_hash,
    ]
    .concat();
    let s2k: [u8; 16] = cr::hkdf(&shared, &salt2, labels::SIGMA2);
    let tbe2 = cr::decrypt(&s2k, labels::TBE2_NONCE, &[], &sigma2.encrypted)?;
    let tbe2 = TbeData::decode(&tbe2)?;
    let peer_public = fabric.verify_peer(&tbe2.noc, tbe2.icac.as_deref(), peer_node_id)?;
    let tbs2 = sc::tbs_data(
        &tbe2.noc,
        tbe2.icac.as_deref(),
        &sigma2.responder_eph_public,
        &eph_public,
    );
    mtsm_crypto::verify(&peer_public, &tbs2, &tbe2.signature)
        .map_err(|_| Error::Crypto("the device's Sigma2 signature does not verify".into()))?;

    let s12_hash = cr::sha256_parts(&[&s1, &s2]);
    let salt3 = [&fabric.ipk[..], &s12_hash].concat();
    let s3k: [u8; 16] = cr::hkdf(&shared, &salt3, labels::SIGMA3);
    let tbs3 = sc::tbs_data(
        &fabric.record.controller_noc,
        None,
        &eph_public,
        &sigma2.responder_eph_public,
    );
    let signature = fabric
        .controller_key
        .sign(&tbs3)
        .map_err(|e| Error::Crypto(e.to_string()))?;
    let tbe3 = TbeData {
        noc: fabric.record.controller_noc.clone(),
        icac: None,
        signature,
        resumption_id: None,
    }
    .encode();
    let encrypted3 = cr::encrypt(&s3k, labels::TBE3_NONCE, &[], &tbe3)?;
    let s3 = sc::sigma3(&encrypted3);
    let m = ex.request(sc::PROTOCOL_ID, opcode::CASE_SIGMA3, &s3).await?;
    match m.status_report() {
        Some(r) if r.is_success() => {}
        Some(r) => return Err(Error::Status(r)),
        None => return Err(Error::Protocol("expected a status report after Sigma3".into())),
    }
    let transcript = cr::sha256_parts(&[&s1, &s2, &s3]);
    let salt = [&fabric.ipk[..], &transcript].concat();
    let okm: [u8; 48] = cr::hkdf(&shared, &salt, labels::SESSION_KEYS);
    let (i2r, r2i, attestation_challenge) = split_keys(&okm);
    drop(ex);
    let key = stack.add_secure(NewSecureSession {
        kind: SessionKind::Case,
        local_session_id,
        peer_session_id: sigma2.responder_session_id,
        i2r,
        r2i,
        attestation_challenge,
        local_node_id: fabric.node_id(),
        peer_node_id,
        fabric_index: None,
        channel,
        peer_params: sigma2.session_params.unwrap_or_default(),
        initiator: true,
        resumption: tbe2.resumption_id.map(|id| (id, shared)),
    })?;
    debug!("CASE session {local_session_id} with node {peer_node_id:#x} established");
    Ok(key)
}
