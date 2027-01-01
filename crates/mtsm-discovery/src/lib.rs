//! mtsm-discovery: how mtsm finds Matter devices and first talks to them.
//!
//! - [`setup_payload`]: QR code and manual pairing code payloads (Matter Core Specification 5.1).
//! - [`dns`]: the DNS message codec with the multicast DNS bits.
//! - [`mdns`]: the mDNS querier and cache for commissionable and operational nodes (4.3).
//! - [`btp`]: the Bluetooth Transport Protocol (4.19): codec, session state machine, async
//!   channel over any GATT link.
//! - [`ble`]: the BlueZ central on Linux (scan for Matter advertisements, connect, BTP over
//!   GATT); other platforms report `Unsupported`.
//!
//! Every queue, cache and buffer has a limit; the constants named `MAX_*` and `*_QUEUE` in each
//! module hold them, with the reason next to them.

pub mod ble;
pub mod btp;
pub mod dns;
pub mod mdns;
pub mod setup_payload;

pub use setup_payload::{SetupPayload, parse};

/// Locks a mutex whose holder may have panicked: the data is plain state that stays usable.
pub(crate) fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}
