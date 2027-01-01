//! The BLE central for commissioning (Matter Core Specification 4.18, 5.4.2.5): scanning for the
//! Matter service data of commissionable devices and opening a [`BtpChannel`] to one of them.
//!
//! On Linux [`Central`] talks to BlueZ over the system D-Bus. On other platforms the same API
//! exists and every call fails with [`std::io::ErrorKind::Unsupported`].

#[cfg(target_os = "linux")]
mod bluez;

use crate::setup_payload::Discriminator;

pub use crate::btp::BtpChannel;
#[cfg(target_os = "linux")]
pub use bluez::Central;

/// The Matter BLE service, as a full 128-bit UUID.
pub const SERVICE_UUID: &str = "0000fff6-0000-1000-8000-00805f9b34fb";
/// C1: written by the central.
pub const C1_UUID: &str = "18ee2ef5-263d-4559-959f-4f9c429f9d11";
/// C2: indicated by the peripheral.
pub const C2_UUID: &str = "18ee2ef5-263d-4559-959f-4f9c429f9d12";
/// C3: additional commissioning-related data (optional, read).
pub const C3_UUID: &str = "64630238-8772-45f2-b87d-748a83218f04";
/// Limit: Matter devices remembered during one scan.
pub const MAX_SCAN_RESULTS: usize = 64;
/// Limit: bytes kept from C3.
pub const MAX_ADDITIONAL_DATA: usize = 1024;

/// The Matter service data of a BLE advertisement (5.4.2.5.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Advertisement {
    pub discriminator: u16,
    /// The advertisement version (the upper 4 bits beside the discriminator).
    pub version: u8,
    pub vendor_id: u16,
    pub product_id: u16,
    /// C3 holds additional data.
    pub additional_data: bool,
    /// An extended announcement (vendor and product are 0).
    pub extended: bool,
}

/// Parses the service data of UUID 0xFFF6: opcode 0 (commissionable), discriminator and version
/// (16 bits LE), vendor id, product id, flags.
pub fn parse_service_data(data: &[u8]) -> Option<Advertisement> {
    if data.len() < 8 || data[0] != 0x00 {
        return None;
    }
    let word = |i: usize| u16::from_le_bytes([data[i], data[i + 1]]);
    let dv = word(1);
    let flags = data.get(7).copied().unwrap_or(0);
    Some(Advertisement {
        discriminator: dv & 0x0FFF,
        version: (dv >> 12) as u8,
        vendor_id: word(3),
        product_id: word(5),
        additional_data: flags & 0x01 != 0,
        extended: flags & 0x02 != 0,
    })
}

/// Which advertisements a scan keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanFilter {
    Any,
    /// From a setup code: long (QR) or short (manual code).
    Discriminator(Discriminator),
    Vendor(u16),
    VendorProduct(u16, u16),
}

impl ScanFilter {
    pub fn matches(&self, ad: &Advertisement) -> bool {
        match self {
            ScanFilter::Any => true,
            ScanFilter::Discriminator(d) => d.matches(ad.discriminator),
            ScanFilter::Vendor(v) => ad.vendor_id == *v,
            ScanFilter::VendorProduct(v, p) => ad.vendor_id == *v && ad.product_id == *p,
        }
    }

    /// Filters that name one device: the scan returns once it is seen.
    pub fn is_specific(&self) -> bool {
        matches!(self, ScanFilter::Discriminator(_))
    }
}

/// A commissionable device seen in a scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BleCommissionable {
    /// The Bluetooth device address (`AA:BB:CC:DD:EE:FF`).
    pub address: String,
    pub discriminator: u16,
    pub vendor_id: u16,
    pub product_id: u16,
    /// C3 holds additional data.
    pub additional_data: bool,
    pub rssi: Option<i16>,
    /// The BlueZ object path of the device.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) path: String,
}

impl BleCommissionable {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn new(
        address: String,
        path: String,
        ad: &Advertisement,
        rssi: Option<i16>,
    ) -> BleCommissionable {
        BleCommissionable {
            address,
            discriminator: ad.discriminator,
            vendor_id: ad.vendor_id,
            product_id: ad.product_id,
            additional_data: ad.additional_data,
            rssi,
            path,
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod unsupported {
    use std::io;
    use std::time::Duration;

    use super::{BleCommissionable, BtpChannel, ScanFilter};

    fn unsupported() -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "BLE commissioning needs Linux and BlueZ",
        )
    }

    /// The BLE central; only Linux has one.
    pub struct Central {
        _private: (),
    }

    impl Central {
        pub async fn new() -> io::Result<Central> {
            Err(unsupported())
        }

        pub async fn with_adapter(_name: &str) -> io::Result<Central> {
            Err(unsupported())
        }

        pub async fn scan(
            &self,
            _filter: ScanFilter,
            _timeout: Duration,
        ) -> io::Result<Vec<BleCommissionable>> {
            Err(unsupported())
        }

        pub async fn connect(&self, _device: &BleCommissionable) -> io::Result<BtpChannel> {
            Err(unsupported())
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub use unsupported::Central;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_service_data() {
        // matter.js encodeBleAdvertisementData(discriminator 3840, vendor 0xFFF1, product 0x8000)
        // without the AD headers: opcode, discriminator, vendor, product, flags.
        let ad = parse_service_data(&[0x00, 0x00, 0x0F, 0xF1, 0xFF, 0x00, 0x80, 0x00]).unwrap();
        assert_eq!(
            ad,
            Advertisement {
                discriminator: 3840,
                version: 0,
                vendor_id: 0xFFF1,
                product_id: 0x8000,
                additional_data: false,
                extended: false
            }
        );
        let ad = parse_service_data(&[0x00, 0x34, 0x12, 0x01, 0x00, 0x02, 0x00, 0x03, 0xAA]).unwrap();
        assert_eq!((ad.discriminator, ad.version), (0x234, 1));
        assert_eq!((ad.vendor_id, ad.product_id), (1, 2));
        assert!(ad.additional_data && ad.extended);
        assert_eq!(parse_service_data(&[0x01, 0, 0, 0, 0, 0, 0, 0]), None);
        assert_eq!(parse_service_data(&[0x00, 0, 0, 0, 0, 0, 0]), None);
    }

    #[test]
    fn filters() {
        let ad = parse_service_data(&[0x00, 0x00, 0x0F, 0xF1, 0xFF, 0x00, 0x80, 0x00]).unwrap();
        assert!(ScanFilter::Any.matches(&ad));
        assert!(ScanFilter::Discriminator(Discriminator::Long(3840)).matches(&ad));
        assert!(!ScanFilter::Discriminator(Discriminator::Long(3841)).matches(&ad));
        assert!(ScanFilter::Discriminator(Discriminator::Short(15)).matches(&ad));
        assert!(!ScanFilter::Discriminator(Discriminator::Short(14)).matches(&ad));
        assert!(ScanFilter::Vendor(0xFFF1).matches(&ad));
        assert!(ScanFilter::VendorProduct(0xFFF1, 0x8000).matches(&ad));
        assert!(!ScanFilter::VendorProduct(0xFFF1, 0x8001).matches(&ad));
        assert!(ScanFilter::Discriminator(Discriminator::Short(15)).is_specific());
    }
}
