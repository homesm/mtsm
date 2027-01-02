//! The secure channel protocol (Matter Core spec 4.11–4.14): status reports, message
//! reliability acknowledgements, PASE (PBKDF parameters, PAKE1–3) and CASE (Sigma1–3, resumption).

use mtsm_tlv::{Tag, Value, Writer, ctx, decode};

use crate::Error;

pub const PROTOCOL_ID: u16 = 0x0000;

pub mod opcode {
    pub const MSG_COUNTER_SYNC_REQ: u8 = 0x00;
    pub const MSG_COUNTER_SYNC_RSP: u8 = 0x01;
    pub const STANDALONE_ACK: u8 = 0x10;
    pub const PBKDF_PARAM_REQUEST: u8 = 0x20;
    pub const PBKDF_PARAM_RESPONSE: u8 = 0x21;
    pub const PASE_PAKE1: u8 = 0x22;
    pub const PASE_PAKE2: u8 = 0x23;
    pub const PASE_PAKE3: u8 = 0x24;
    pub const CASE_SIGMA1: u8 = 0x30;
    pub const CASE_SIGMA2: u8 = 0x31;
    pub const CASE_SIGMA3: u8 = 0x32;
    pub const CASE_SIGMA2_RESUME: u8 = 0x33;
    pub const STATUS_REPORT: u8 = 0x40;
    pub const ICD_CHECK_IN: u8 = 0x50;
}

/// Key-derivation labels and nonces (spec 4.14).
pub mod labels {
    pub const PAKE_CONTEXT: &[u8] = b"CHIP PAKE V1 Commissioning";
    pub const SESSION_KEYS: &[u8] = b"SessionKeys";
    pub const SESSION_RESUMPTION_KEYS: &[u8] = b"SessionResumptionKeys";
    pub const SIGMA2: &[u8] = b"Sigma2";
    pub const SIGMA3: &[u8] = b"Sigma3";
    pub const SIGMA1_RESUME: &[u8] = b"Sigma1_Resume";
    pub const SIGMA2_RESUME: &[u8] = b"Sigma2_Resume";
    pub const TBE2_NONCE: &[u8; 13] = b"NCASE_Sigma2N";
    pub const TBE3_NONCE: &[u8; 13] = b"NCASE_Sigma3N";
    pub const RESUME1_NONCE: &[u8; 13] = b"NCASE_SigmaS1";
    pub const RESUME2_NONCE: &[u8; 13] = b"NCASE_SigmaS2";
}

/// General status codes of a status report (spec Appendix D).
pub mod general {
    pub const SUCCESS: u16 = 0;
    pub const FAILURE: u16 = 1;
    pub const BAD_PRECONDITION: u16 = 2;
    pub const OUT_OF_RANGE: u16 = 3;
    pub const BAD_REQUEST: u16 = 4;
    pub const UNSUPPORTED: u16 = 5;
    pub const UNEXPECTED: u16 = 6;
    pub const RESOURCE_EXHAUSTED: u16 = 7;
    pub const BUSY: u16 = 8;
    pub const TIMEOUT: u16 = 9;
    pub const CONTINUE: u16 = 10;
    pub const ABORTED: u16 = 11;
    pub const INVALID_ARGUMENT: u16 = 12;
    pub const NOT_FOUND: u16 = 13;
    pub const ALREADY_EXISTS: u16 = 14;
    pub const PERMISSION_DENIED: u16 = 15;
    pub const DATA_LOSS: u16 = 16;
}

/// Secure-channel protocol codes of a status report.
pub mod code {
    pub const SESSION_ESTABLISHMENT_SUCCESS: u16 = 0;
    pub const NO_SHARED_TRUST_ROOTS: u16 = 1;
    pub const INVALID_PARAMETER: u16 = 2;
    pub const CLOSE_SESSION: u16 = 3;
    pub const BUSY: u16 = 4;
}

/// A status report (spec Appendix D).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusReport {
    pub general: u16,
    pub protocol_id: u32,
    pub protocol_code: u16,
    pub data: Vec<u8>,
}

impl StatusReport {
    pub fn new(general: u16, protocol_id: u32, protocol_code: u16) -> StatusReport {
        StatusReport {
            general,
            protocol_id,
            protocol_code,
            data: Vec::new(),
        }
    }

    pub fn success() -> StatusReport {
        StatusReport::new(
            general::SUCCESS,
            u32::from(PROTOCOL_ID),
            code::SESSION_ESTABLISHMENT_SUCCESS,
        )
    }

    pub fn close_session() -> StatusReport {
        StatusReport::new(general::SUCCESS, u32::from(PROTOCOL_ID), code::CLOSE_SESSION)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.data.len());
        out.extend_from_slice(&self.general.to_le_bytes());
        out.extend_from_slice(&self.protocol_id.to_le_bytes());
        out.extend_from_slice(&self.protocol_code.to_le_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    pub fn decode(p: &[u8]) -> Result<StatusReport, Error> {
        if p.len() < 8 {
            return Err(Error::Truncated);
        }
        Ok(StatusReport {
            general: u16::from_le_bytes([p[0], p[1]]),
            protocol_id: u32::from_le_bytes([p[2], p[3], p[4], p[5]]),
            protocol_code: u16::from_le_bytes([p[6], p[7]]),
            data: p[8..].to_vec(),
        })
    }

    pub fn is_success(&self) -> bool {
        self.general == general::SUCCESS && self.protocol_code == code::SESSION_ESTABLISHMENT_SUCCESS
    }

    /// The minimum wait a busy responder asks for, in milliseconds.
    pub fn busy_wait_ms(&self) -> Option<u16> {
        if self.protocol_code == code::BUSY && self.data.len() >= 2 {
            Some(u16::from_le_bytes([self.data[0], self.data[1]]))
        } else {
            None
        }
    }
}

impl std::fmt::Display for StatusReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let what = match (self.protocol_id, self.protocol_code) {
            (0, code::SESSION_ESTABLISHMENT_SUCCESS) => "success",
            (0, code::NO_SHARED_TRUST_ROOTS) => "no shared trust roots",
            (0, code::INVALID_PARAMETER) => "invalid parameter",
            (0, code::CLOSE_SESSION) => "close session",
            (0, code::BUSY) => "busy",
            _ => "status",
        };
        write!(
            f,
            "{what} (general {}, protocol {:#x}, code {})",
            self.general, self.protocol_id, self.protocol_code
        )
    }
}

/// Session parameters (spec 4.12.8): the sender's MRP intervals and revisions. Every field is
/// optional on the wire.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionParams {
    /// SESSION_IDLE_INTERVAL in ms (default 500).
    pub idle_interval_ms: Option<u32>,
    /// SESSION_ACTIVE_INTERVAL in ms (default 300).
    pub active_interval_ms: Option<u32>,
    /// SESSION_ACTIVE_THRESHOLD in ms (default 4000).
    pub active_threshold_ms: Option<u16>,
    pub data_model_revision: Option<u16>,
    pub interaction_model_revision: Option<u16>,
    pub specification_version: Option<u32>,
    pub max_paths_per_invoke: Option<u16>,
    pub supported_transports: Option<u16>,
    pub max_tcp_message_size: Option<u32>,
}

/// The defaults when a peer leaves a field out.
pub const DEFAULT_IDLE_INTERVAL_MS: u32 = 500;
pub const DEFAULT_ACTIVE_INTERVAL_MS: u32 = 300;
pub const DEFAULT_ACTIVE_THRESHOLD_MS: u16 = 4000;

impl SessionParams {
    /// What mtsm announces: the spec defaults, revisions of Matter 1.4.
    pub fn ours() -> SessionParams {
        SessionParams {
            idle_interval_ms: Some(DEFAULT_IDLE_INTERVAL_MS),
            active_interval_ms: Some(DEFAULT_ACTIVE_INTERVAL_MS),
            active_threshold_ms: Some(DEFAULT_ACTIVE_THRESHOLD_MS),
            data_model_revision: Some(18),
            interaction_model_revision: Some(12),
            specification_version: Some(0x0104_0000),
            max_paths_per_invoke: Some(1),
            supported_transports: None,
            max_tcp_message_size: None,
        }
    }

    pub fn idle(&self) -> u32 {
        self.idle_interval_ms
            .unwrap_or(DEFAULT_IDLE_INTERVAL_MS)
            .clamp(1, 3_600_000)
    }

    pub fn active(&self) -> u32 {
        self.active_interval_ms
            .unwrap_or(DEFAULT_ACTIVE_INTERVAL_MS)
            .clamp(1, 3_600_000)
    }

    pub fn threshold(&self) -> u16 {
        self.active_threshold_ms.unwrap_or(DEFAULT_ACTIVE_THRESHOLD_MS)
    }

    pub fn write(&self, w: &mut Writer, tag: Tag) {
        w.start_struct(tag);
        if let Some(v) = self.idle_interval_ms {
            w.uint(ctx(1), u64::from(v));
        }
        if let Some(v) = self.active_interval_ms {
            w.uint(ctx(2), u64::from(v));
        }
        if let Some(v) = self.active_threshold_ms {
            w.uint(ctx(3), u64::from(v));
        }
        if let Some(v) = self.data_model_revision {
            w.uint(ctx(4), u64::from(v));
        }
        if let Some(v) = self.interaction_model_revision {
            w.uint(ctx(5), u64::from(v));
        }
        if let Some(v) = self.specification_version {
            w.uint(ctx(6), u64::from(v));
        }
        if let Some(v) = self.max_paths_per_invoke {
            w.uint(ctx(7), u64::from(v));
        }
        if let Some(v) = self.supported_transports {
            w.uint(ctx(8), u64::from(v));
        }
        if let Some(v) = self.max_tcp_message_size {
            w.uint(ctx(9), u64::from(v));
        }
        w.end();
    }

    pub fn read(v: &Value) -> SessionParams {
        SessionParams {
            idle_interval_ms: v.opt_u32(1),
            active_interval_ms: v.opt_u32(2),
            active_threshold_ms: v.opt_u16(3),
            data_model_revision: v.opt_u16(4),
            interaction_model_revision: v.opt_u16(5),
            specification_version: v.opt_u32(6),
            max_paths_per_invoke: v.opt_u16(7),
            supported_transports: v.opt_u16(8),
            max_tcp_message_size: v.opt_u32(9),
        }
    }
}

fn fixed<const N: usize>(b: &[u8], name: &'static str) -> Result<[u8; N], Error> {
    <[u8; N]>::try_from(b).map_err(|_| Error::Field(name))
}

fn root(payload: &[u8]) -> Result<Value, Error> {
    let e = decode(payload).map_err(Error::Tlv)?;
    match e.value {
        Value::Struct(_) => Ok(e.value),
        _ => Err(Error::Malformed("expected a structure")),
    }
}

// ---------------------------------------------------------------------------------------------
// PASE

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PbkdfParamRequest {
    pub initiator_random: [u8; 32],
    pub initiator_session_id: u16,
    pub passcode_id: u16,
    pub has_pbkdf_parameters: bool,
    pub session_params: Option<SessionParams>,
}

impl PbkdfParamRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.start_struct(Tag::Anonymous)
            .bytes(ctx(1), &self.initiator_random)
            .uint(ctx(2), u64::from(self.initiator_session_id))
            .uint(ctx(3), u64::from(self.passcode_id))
            .bool(ctx(4), self.has_pbkdf_parameters);
        if let Some(p) = &self.session_params {
            p.write(&mut w, ctx(5));
        }
        w.end();
        w.into_bytes()
    }

    pub fn decode(p: &[u8]) -> Result<PbkdfParamRequest, Error> {
        let v = root(p)?;
        Ok(PbkdfParamRequest {
            initiator_random: fixed(v.req_bytes(1, "initiatorRandom")?, "initiatorRandom")?,
            initiator_session_id: v.req_u16(2, "initiatorSessionId")?,
            passcode_id: v.req_u16(3, "passcodeId")?,
            has_pbkdf_parameters: v.req_bool(4, "hasPbkdfParameters")?,
            session_params: v.field(5).map(SessionParams::read),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PbkdfParams {
    pub iterations: u32,
    pub salt: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PbkdfParamResponse {
    pub initiator_random: [u8; 32],
    pub responder_random: [u8; 32],
    pub responder_session_id: u16,
    pub pbkdf: Option<PbkdfParams>,
    pub session_params: Option<SessionParams>,
}

/// PBKDF iteration bounds (spec 3.9: 1,000 to 100,000) and salt length (16 to 32 bytes).
pub const PBKDF_ITERATIONS_MIN: u32 = 1000;
pub const PBKDF_ITERATIONS_MAX: u32 = 100_000;

impl PbkdfParamResponse {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.start_struct(Tag::Anonymous)
            .bytes(ctx(1), &self.initiator_random)
            .bytes(ctx(2), &self.responder_random)
            .uint(ctx(3), u64::from(self.responder_session_id));
        if let Some(p) = &self.pbkdf {
            w.start_struct(ctx(4))
                .uint(ctx(1), u64::from(p.iterations))
                .bytes(ctx(2), &p.salt)
                .end();
        }
        if let Some(p) = &self.session_params {
            p.write(&mut w, ctx(5));
        }
        w.end();
        w.into_bytes()
    }

    pub fn decode(p: &[u8]) -> Result<PbkdfParamResponse, Error> {
        let v = root(p)?;
        let pbkdf = match v.field(4) {
            Some(s) => {
                let iterations = s.req_u32(1, "iterations")?;
                let salt = s.req_bytes(2, "salt")?.to_vec();
                if !(PBKDF_ITERATIONS_MIN..=PBKDF_ITERATIONS_MAX).contains(&iterations) {
                    return Err(Error::Field("iterations"));
                }
                if !(16..=32).contains(&salt.len()) {
                    return Err(Error::Field("salt"));
                }
                Some(PbkdfParams { iterations, salt })
            }
            None => None,
        };
        Ok(PbkdfParamResponse {
            initiator_random: fixed(v.req_bytes(1, "initiatorRandom")?, "initiatorRandom")?,
            responder_random: fixed(v.req_bytes(2, "responderRandom")?, "responderRandom")?,
            responder_session_id: v.req_u16(3, "responderSessionId")?,
            pbkdf,
            session_params: v.field(5).map(SessionParams::read),
        })
    }
}

pub fn pake1(pa: &[u8; 65]) -> Vec<u8> {
    let mut w = Writer::new();
    w.start_struct(Tag::Anonymous).bytes(ctx(1), pa).end();
    w.into_bytes()
}

pub fn parse_pake1(p: &[u8]) -> Result<[u8; 65], Error> {
    let v = root(p)?;
    fixed(v.req_bytes(1, "pA")?, "pA")
}

pub fn pake2(pb: &[u8; 65], cb: &[u8; 32]) -> Vec<u8> {
    let mut w = Writer::new();
    w.start_struct(Tag::Anonymous)
        .bytes(ctx(1), pb)
        .bytes(ctx(2), cb)
        .end();
    w.into_bytes()
}

/// `(pB, cB)`.
pub fn parse_pake2(p: &[u8]) -> Result<([u8; 65], [u8; 32]), Error> {
    let v = root(p)?;
    Ok((
        fixed(v.req_bytes(1, "pB")?, "pB")?,
        fixed(v.req_bytes(2, "cB")?, "cB")?,
    ))
}

pub fn pake3(ca: &[u8; 32]) -> Vec<u8> {
    let mut w = Writer::new();
    w.start_struct(Tag::Anonymous).bytes(ctx(1), ca).end();
    w.into_bytes()
}

pub fn parse_pake3(p: &[u8]) -> Result<[u8; 32], Error> {
    let v = root(p)?;
    fixed(v.req_bytes(1, "cA")?, "cA")
}

// ---------------------------------------------------------------------------------------------
// CASE

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sigma1 {
    pub initiator_random: [u8; 32],
    pub initiator_session_id: u16,
    pub destination_id: [u8; 32],
    pub initiator_eph_public: [u8; 65],
    pub session_params: Option<SessionParams>,
    pub resumption_id: Option<[u8; 16]>,
    pub resume_mic: Option<[u8; 16]>,
}

impl Sigma1 {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(200);
        w.start_struct(Tag::Anonymous)
            .bytes(ctx(1), &self.initiator_random)
            .uint(ctx(2), u64::from(self.initiator_session_id))
            .bytes(ctx(3), &self.destination_id)
            .bytes(ctx(4), &self.initiator_eph_public);
        if let Some(p) = &self.session_params {
            p.write(&mut w, ctx(5));
        }
        if let (Some(id), Some(mic)) = (&self.resumption_id, &self.resume_mic) {
            w.bytes(ctx(6), id).bytes(ctx(7), mic);
        }
        w.end();
        w.into_bytes()
    }

    pub fn decode(p: &[u8]) -> Result<Sigma1, Error> {
        let v = root(p)?;
        Ok(Sigma1 {
            initiator_random: fixed(v.req_bytes(1, "initiatorRandom")?, "initiatorRandom")?,
            initiator_session_id: v.req_u16(2, "initiatorSessionId")?,
            destination_id: fixed(v.req_bytes(3, "destinationId")?, "destinationId")?,
            initiator_eph_public: fixed(v.req_bytes(4, "initiatorEphPubKey")?, "initiatorEphPubKey")?,
            session_params: v.field(5).map(SessionParams::read),
            resumption_id: v.opt_bytes(6).map(|b| fixed(b, "resumptionId")).transpose()?,
            resume_mic: v
                .opt_bytes(7)
                .map(|b| fixed(b, "initiatorResumeMic"))
                .transpose()?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sigma2 {
    pub responder_random: [u8; 32],
    pub responder_session_id: u16,
    pub responder_eph_public: [u8; 65],
    pub encrypted: Vec<u8>,
    pub session_params: Option<SessionParams>,
}

impl Sigma2 {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(self.encrypted.len() + 140);
        w.start_struct(Tag::Anonymous)
            .bytes(ctx(1), &self.responder_random)
            .uint(ctx(2), u64::from(self.responder_session_id))
            .bytes(ctx(3), &self.responder_eph_public)
            .bytes(ctx(4), &self.encrypted);
        if let Some(p) = &self.session_params {
            p.write(&mut w, ctx(5));
        }
        w.end();
        w.into_bytes()
    }

    pub fn decode(p: &[u8]) -> Result<Sigma2, Error> {
        let v = root(p)?;
        Ok(Sigma2 {
            responder_random: fixed(v.req_bytes(1, "responderRandom")?, "responderRandom")?,
            responder_session_id: v.req_u16(2, "responderSessionId")?,
            responder_eph_public: fixed(v.req_bytes(3, "responderEphPubKey")?, "responderEphPubKey")?,
            encrypted: v.req_bytes(4, "encrypted2")?.to_vec(),
            session_params: v.field(5).map(SessionParams::read),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sigma2Resume {
    pub resumption_id: [u8; 16],
    pub resume_mic: [u8; 16],
    pub responder_session_id: u16,
    pub session_params: Option<SessionParams>,
}

impl Sigma2Resume {
    pub fn decode(p: &[u8]) -> Result<Sigma2Resume, Error> {
        let v = root(p)?;
        Ok(Sigma2Resume {
            resumption_id: fixed(v.req_bytes(1, "resumptionId")?, "resumptionId")?,
            resume_mic: fixed(v.req_bytes(2, "sigma2ResumeMic")?, "sigma2ResumeMic")?,
            responder_session_id: v.req_u16(3, "responderSessionId")?,
            session_params: v.field(4).map(SessionParams::read),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.start_struct(Tag::Anonymous)
            .bytes(ctx(1), &self.resumption_id)
            .bytes(ctx(2), &self.resume_mic)
            .uint(ctx(3), u64::from(self.responder_session_id));
        if let Some(p) = &self.session_params {
            p.write(&mut w, ctx(4));
        }
        w.end();
        w.into_bytes()
    }
}

pub fn sigma3(encrypted: &[u8]) -> Vec<u8> {
    let mut w = Writer::with_capacity(encrypted.len() + 8);
    w.start_struct(Tag::Anonymous).bytes(ctx(1), encrypted).end();
    w.into_bytes()
}

pub fn parse_sigma3(p: &[u8]) -> Result<Vec<u8>, Error> {
    let v = root(p)?;
    Ok(v.req_bytes(1, "encrypted3")?.to_vec())
}

/// The data signed in Sigma2 and Sigma3 (TBSData2/3): the sender's NOC, ICAC, its ephemeral key,
/// then the other side's.
pub fn tbs_data(noc: &[u8], icac: Option<&[u8]>, own_eph: &[u8; 65], peer_eph: &[u8; 65]) -> Vec<u8> {
    let mut w = Writer::with_capacity(noc.len() + icac.map_or(0, <[u8]>::len) + 150);
    w.start_struct(Tag::Anonymous).bytes(ctx(1), noc);
    if let Some(i) = icac {
        w.bytes(ctx(2), i);
    }
    w.bytes(ctx(3), own_eph).bytes(ctx(4), peer_eph).end();
    w.into_bytes()
}

/// The decrypted TBEData2 or TBEData3.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TbeData {
    pub noc: Vec<u8>,
    pub icac: Option<Vec<u8>>,
    pub signature: [u8; 64],
    /// Only in TBEData2.
    pub resumption_id: Option<[u8; 16]>,
}

impl TbeData {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(self.noc.len() + 400);
        w.start_struct(Tag::Anonymous).bytes(ctx(1), &self.noc);
        if let Some(i) = &self.icac {
            w.bytes(ctx(2), i);
        }
        w.bytes(ctx(3), &self.signature);
        if let Some(r) = &self.resumption_id {
            w.bytes(ctx(4), r);
        }
        w.end();
        w.into_bytes()
    }

    pub fn decode(p: &[u8]) -> Result<TbeData, Error> {
        let v = root(p)?;
        Ok(TbeData {
            noc: v.req_bytes(1, "noc")?.to_vec(),
            icac: v.opt_bytes(2).map(<[u8]>::to_vec),
            signature: fixed(v.req_bytes(3, "signature")?, "signature")?,
            resumption_id: v.opt_bytes(4).map(|b| fixed(b, "resumptionId")).transpose()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_report_round_trip() {
        let mut s = StatusReport::new(general::BUSY, 0, code::BUSY);
        s.data = 500u16.to_le_bytes().to_vec();
        let d = StatusReport::decode(&s.encode()).unwrap();
        assert_eq!(d, s);
        assert_eq!(d.busy_wait_ms(), Some(500));
        assert!(StatusReport::success().is_success());
        assert!(StatusReport::decode(&[0; 7]).is_err());
    }

    #[test]
    fn pbkdf_round_trip() {
        let req = PbkdfParamRequest {
            initiator_random: [1; 32],
            initiator_session_id: 0x1234,
            passcode_id: 0,
            has_pbkdf_parameters: false,
            session_params: Some(SessionParams::ours()),
        };
        assert_eq!(PbkdfParamRequest::decode(&req.encode()).unwrap(), req);
        let rsp = PbkdfParamResponse {
            initiator_random: [1; 32],
            responder_random: [2; 32],
            responder_session_id: 7,
            pbkdf: Some(PbkdfParams {
                iterations: 1000,
                salt: vec![9; 16],
            }),
            session_params: None,
        };
        assert_eq!(PbkdfParamResponse::decode(&rsp.encode()).unwrap(), rsp);
        let mut bad = rsp.clone();
        bad.pbkdf = Some(PbkdfParams {
            iterations: 10,
            salt: vec![9; 16],
        });
        assert!(PbkdfParamResponse::decode(&bad.encode()).is_err());
    }

    #[test]
    fn sigma_round_trip() {
        let s1 = Sigma1 {
            initiator_random: [3; 32],
            initiator_session_id: 9,
            destination_id: [4; 32],
            initiator_eph_public: [5; 65],
            session_params: None,
            resumption_id: Some([6; 16]),
            resume_mic: Some([7; 16]),
        };
        assert_eq!(Sigma1::decode(&s1.encode()).unwrap(), s1);
        let s2 = Sigma2 {
            responder_random: [1; 32],
            responder_session_id: 2,
            responder_eph_public: [3; 65],
            encrypted: vec![4; 300],
            session_params: Some(SessionParams::default()),
        };
        assert_eq!(Sigma2::decode(&s2.encode()).unwrap(), s2);
        let tbe = TbeData {
            noc: vec![1; 250],
            icac: None,
            signature: [2; 64],
            resumption_id: Some([3; 16]),
        };
        assert_eq!(TbeData::decode(&tbe.encode()).unwrap(), tbe);
        assert_eq!(parse_sigma3(&sigma3(&[1, 2, 3])).unwrap(), vec![1, 2, 3]);
        assert_eq!(
            parse_pake2(&pake2(&[1; 65], &[2; 32])).unwrap(),
            ([1; 65], [2; 32])
        );
    }
}
