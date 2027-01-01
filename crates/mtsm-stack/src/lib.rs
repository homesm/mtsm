//! The Matter controller.
//!
//! - [`exchange`]: the UDP socket and links, sessions, encryption, MRP and exchanges.
//! - [`pase`], [`case`]: the two handshakes.
//! - [`im`]: the interaction model client.
//! - [`commission`]: commissioning a device.
//! - [`node`]: a node's attribute cache.
//! - [`controller`]: the fabric, the nodes, their connections and subscriptions.

pub mod case;
pub mod clusters;
pub mod commission;
pub mod controller;
mod cr;
pub mod error;
pub mod exchange;
pub mod fabric;
pub mod im;
pub mod node;
pub mod pase;
pub mod session;

pub use controller::{
    CommissionOptions, Controller, ControllerConfig, ControllerEvent, DeviceFilter, Restored, Storage,
};
pub use error::{Error, Result};
