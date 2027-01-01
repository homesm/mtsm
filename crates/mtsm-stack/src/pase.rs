//! PASE, the passcode-authenticated session a commissioner opens to a device in commissioning
//! mode (spec 4.14.1), as the initiator.

use mtsm_proto::sc::{self, PbkdfParamRequest, PbkdfParamResponse, SessionParams, labels, opcode};
use tracing::debug;

use crate::cr;
use crate::error::{Error, Result};
use crate::exchange::{Message, NewSecureSession, Stack};
use crate::session::{Channel, SessionKey, SessionKind, split_keys};

/// Why PASE stopped, in terms a person can act on.
fn check_status(m: &Message, step: &'static str) -> Result<()> {
    if let Some(r) = m.status_report() {
        if r.is_success() {
            return Ok(());
        }
        return Err(Error::Commissioning {
            step,
            reason: format!("the device refused: {r}"),
        });
    }
    Ok(())
}

/// Establishes a PASE session with the device on `channel` using its setup passcode.
pub async fn establish(stack: &Stack, channel: Channel, passcode: u32) -> Result<SessionKey> {
    let unsecured = stack.new_unsecured(channel.clone(), SessionParams::default())?;
    let _place = stack.guard(unsecured, false);
    run(stack, unsecured, channel, passcode).await
}

async fn run(stack: &Stack, unsecured: SessionKey, channel: Channel, passcode: u32) -> Result<SessionKey> {
    let mut ex = stack.exchange(unsecured)?;
    let local_session_id = stack.allocate_session_id();
    let request = PbkdfParamRequest {
        initiator_random: cr::random(),
        initiator_session_id: local_session_id,
        passcode_id: 0,
        has_pbkdf_parameters: false,
        session_params: Some(stack.local_params()),
    };
    let request_bytes = request.encode();
    let m = ex
        .request(sc::PROTOCOL_ID, opcode::PBKDF_PARAM_REQUEST, &request_bytes)
        .await?;
    check_status(&m, "PASE parameters")?;
    if !m.is(sc::PROTOCOL_ID, opcode::PBKDF_PARAM_RESPONSE) {
        return Err(Error::Protocol(format!(
            "expected PBKDFParamResponse, got opcode {:#x}",
            m.opcode
        )));
    }
    let response = PbkdfParamResponse::decode(&m.payload)?;
    if response.initiator_random != request.initiator_random {
        return Err(Error::Protocol(
            "PBKDFParamResponse answers another request".into(),
        ));
    }
    let pbkdf = response
        .pbkdf
        .clone()
        .ok_or_else(|| Error::Protocol("no PBKDF parameters".into()))?;
    let peer_params = response.session_params.unwrap_or_default();
    stack.set_unsecured_peer_params(unsecured, peer_params);

    // PBKDF2 with up to 100,000 iterations: off the runtime's thread.
    let salt = pbkdf.salt.clone();
    let iterations = pbkdf.iterations;
    let (w0, w1) =
        tokio::task::spawn_blocking(move || mtsm_crypto::spake2p::w0_w1(passcode, &salt, iterations))
            .await
            .map_err(|e| Error::Crypto(format!("PBKDF task: {e}")))?;
    let context = cr::sha256_parts(&[labels::PAKE_CONTEXT, &request_bytes, &m.payload]);
    let prover =
        mtsm_crypto::spake2p::Prover::new(&context, &w0, &w1).map_err(|e| Error::Crypto(e.to_string()))?;

    let m = ex
        .request(sc::PROTOCOL_ID, opcode::PASE_PAKE1, &sc::pake1(&prover.pa()))
        .await?;
    check_status(&m, "PASE")?;
    if !m.is(sc::PROTOCOL_ID, opcode::PASE_PAKE2) {
        return Err(Error::Protocol(format!(
            "expected Pake2, got opcode {:#x}",
            m.opcode
        )));
    }
    let (pb, cb) = sc::parse_pake2(&m.payload)?;
    let confirmed = prover.finish(&pb, &cb).map_err(|_| Error::Commissioning {
        step: "PASE",
        reason: "the setup code does not match the device".into(),
    })?;
    let m = ex
        .request(sc::PROTOCOL_ID, opcode::PASE_PAKE3, &sc::pake3(&confirmed.ca))
        .await?;
    match m.status_report() {
        Some(r) if r.is_success() => {}
        Some(r) => {
            return Err(Error::Commissioning {
                step: "PASE",
                reason: format!("the device refused the setup code: {r}"),
            });
        }
        None => return Err(Error::Protocol("expected a status report after Pake3".into())),
    }
    let okm: [u8; 48] = cr::hkdf(&confirmed.ke, &[], labels::SESSION_KEYS);
    let (i2r, r2i, attestation_challenge) = split_keys(&okm);
    drop(ex);
    let key = stack.add_secure(NewSecureSession {
        kind: SessionKind::Pase,
        local_session_id,
        peer_session_id: response.responder_session_id,
        i2r,
        r2i,
        attestation_challenge,
        local_node_id: 0,
        peer_node_id: 0,
        fabric_index: None,
        channel,
        peer_params,
        initiator: true,
        resumption: None,
    })?;
    debug!("PASE session {local_session_id} established");
    Ok(key)
}
