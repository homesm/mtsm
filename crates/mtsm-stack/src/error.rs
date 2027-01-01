//! The stack's error type.

use std::fmt;

use mtsm_proto::im::Status;
use mtsm_proto::sc::StatusReport;

#[derive(Debug, Clone)]
pub enum Error {
    /// No answer within the time the exchange allowed.
    Timeout(&'static str),
    /// Every MRP retransmission went unacknowledged.
    NoAck,
    /// The session is gone (closed by the peer, evicted, or never established).
    SessionClosed,
    /// The peer sent something the protocol does not allow at this point.
    Protocol(String),
    /// A secure-channel status report other than success.
    Status(StatusReport),
    /// An interaction-model status other than success.
    Im(Status),
    /// A cryptographic check failed (a confirmation, a signature, a certificate).
    Crypto(String),
    /// The socket or the Bluetooth link failed.
    Io(String),
    /// A limit was reached (sessions, exchanges, queue).
    Busy(&'static str),
    /// Invalid input from the caller.
    Invalid(String),
    /// Commissioning stopped at a step.
    Commissioning { step: &'static str, reason: String },
    /// The stack is shutting down.
    Shutdown,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Timeout(what) => write!(f, "no answer in time ({what})"),
            Error::NoAck => write!(f, "the device did not acknowledge"),
            Error::SessionClosed => write!(f, "the session is closed"),
            Error::Protocol(s) => write!(f, "protocol error: {s}"),
            Error::Status(s) => write!(f, "{s}"),
            Error::Im(s) => write!(f, "{s}"),
            Error::Crypto(s) => write!(f, "security check failed: {s}"),
            Error::Io(s) => write!(f, "network error: {s}"),
            Error::Busy(s) => write!(f, "limit reached: {s}"),
            Error::Invalid(s) => write!(f, "{s}"),
            Error::Commissioning { step, reason } => write!(f, "commissioning failed at {step}: {reason}"),
            Error::Shutdown => write!(f, "shutting down"),
        }
    }
}

impl std::error::Error for Error {}

impl From<mtsm_proto::Error> for Error {
    fn from(e: mtsm_proto::Error) -> Error {
        Error::Protocol(e.to_string())
    }
}

impl From<mtsm_tlv::Error> for Error {
    fn from(e: mtsm_tlv::Error) -> Error {
        Error::Protocol(e.to_string())
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Error {
        Error::Io(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
