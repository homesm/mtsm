//! Matter wire formats without I/O.
//!
//! - [`message`]: the message header and the protocol (exchange) header.
//! - [`sc`]: the secure channel protocol: status reports, PASE and CASE messages.
//! - [`im`]: the interaction model: read, subscribe, report, write, invoke.

pub mod im;
pub mod message;
pub mod sc;

use std::fmt;

/// Why a message could not be decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Truncated,
    Malformed(&'static str),
    Field(&'static str),
    Tlv(mtsm_tlv::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated => write!(f, "message is truncated"),
            Error::Malformed(what) => write!(f, "malformed message: {what}"),
            Error::Field(name) => write!(f, "field {name} missing or invalid"),
            Error::Tlv(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<mtsm_tlv::Error> for Error {
    fn from(e: mtsm_tlv::Error) -> Error {
        match e {
            mtsm_tlv::Error::Field(n) => Error::Field(n),
            other => Error::Tlv(other),
        }
    }
}

/// Protocol ids (spec 4.4.3.5).
pub mod protocol {
    pub const SECURE_CHANNEL: u16 = 0x0000;
    pub const INTERACTION_MODEL: u16 = 0x0001;
    pub const BDX: u16 = 0x0002;
    pub const USER_DIRECTED_COMMISSIONING: u16 = 0x0003;
}
