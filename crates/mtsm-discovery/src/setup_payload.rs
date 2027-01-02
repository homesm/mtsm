//! Matter onboarding payloads (Matter Core Specification 5.1): the QR code payload (`MT:` and
//! base-38 text) and the manual pairing code (11 or 21 decimal digits ending in a Verhoeff check
//! digit).
//!
//! [`parse`] takes either form, as a person types or a scanner reads it. [`SetupPayload::to_qr`]
//! and [`SetupPayload::to_manual`] write them back, and [`SetupPayload::random_on_network`] makes
//! the payload of a commissioning window that mtsm opens on a device it already controls.

use std::fmt;

use mtsm_tlv::{Element, Tag, Value};

/// The smallest valid setup passcode (5.1.1.6).
pub const PASSCODE_MIN: u32 = 1;
/// The largest valid setup passcode (5.1.1.6).
pub const PASSCODE_MAX: u32 = 99_999_998;
/// Passcodes that are in range but SHALL NOT be used (5.1.7.1).
pub const INVALID_PASSCODES: [u32; 12] = [
    0, 11_111_111, 22_222_222, 33_333_333, 44_444_444, 55_555_555, 66_666_666, 77_777_777, 88_888_888,
    99_999_999, 12_345_678, 87_654_321,
];
/// The largest long (12-bit) discriminator.
pub const MAX_DISCRIMINATOR: u16 = 0x0FFF;
/// Limit: one QR payload, `MT:` included (5.1.3.2: 255 characters).
pub const MAX_QR_PAYLOAD_LEN: usize = 255;
/// Limit: a concatenated multi-device QR code, `MT:` and the `*` separators included (5.1.3.2).
pub const MAX_QR_CODE_LEN: usize = 4296;
/// The last vendor id a payload may name (0xFFF1..=0xFFF4 are the test vendors, 2.5.2).
pub const MAX_VENDOR_ID: u16 = 0xFFF4;

const QR_PREFIX: &str = "MT:";
/// The fixed part of a QR payload: 84 bits of fields and 4 bits of padding.
const QR_FIXED_LEN: usize = 11;
const BASE38: &[u8; 38] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-.";
/// Rejection-sampling rounds for a random passcode; each round succeeds with p ≈ 0.745.
const RANDOM_ROUNDS: usize = 64;

/// Why a code could not be read or written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The text is neither a QR payload nor a manual pairing code.
    Format(&'static str),
    /// A character outside the base-38 alphabet, or a group that decodes past its byte count.
    Base38(&'static str),
    /// The code is longer than [`MAX_QR_PAYLOAD_LEN`] / [`MAX_QR_CODE_LEN`].
    TooLong(usize),
    /// The Verhoeff check digit of a manual code does not match.
    Checksum,
    /// A payload version this implementation does not know (only 0 exists).
    Version(u8),
    /// A passcode outside 1..=99999998 or on the list of trivial passcodes.
    Passcode(u32),
    /// The reserved commissioning flow value 3.
    Flow(u8),
    /// A vendor id past [`MAX_VENDOR_ID`].
    VendorId(u32),
    /// A product id outside 16 bits.
    ProductId(u32),
    /// A payload names a vendor but leaves the product unstated (2.5.3).
    MissingProduct(u16),
    /// A discriminator past 12 bits, or a short discriminator where a long one is needed.
    Discriminator(u16),
    /// The system random source failed.
    Random,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Format(why) => write!(f, "not a Matter setup code: {why}"),
            Error::Base38(why) => write!(f, "bad base-38 text: {why}"),
            Error::TooLong(n) => write!(f, "setup code too long ({n} characters)"),
            Error::Checksum => write!(f, "manual pairing code check digit does not match"),
            Error::Version(v) => write!(f, "unsupported onboarding payload version {v}"),
            Error::Passcode(p) => write!(f, "invalid setup passcode {p}"),
            Error::Flow(v) => write!(f, "reserved commissioning flow {v}"),
            Error::VendorId(v) => write!(f, "invalid vendor id {v}"),
            Error::ProductId(p) => write!(f, "invalid product id {p}"),
            Error::MissingProduct(v) => write!(f, "payload names vendor {v} but no product"),
            Error::Discriminator(d) => write!(f, "invalid discriminator {d}"),
            Error::Random => write!(f, "the system random source failed"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// The discriminator a code carries: the full 12 bits (QR code) or the upper 4 bits (manual
/// code).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Discriminator {
    Long(u16),
    Short(u8),
}

impl Discriminator {
    /// The upper 4 bits, which every advertisement filter can use.
    pub fn short(self) -> u8 {
        match self {
            Discriminator::Long(d) => ((d >> 8) & 0x0F) as u8,
            Discriminator::Short(s) => s & 0x0F,
        }
    }

    /// The full value, when the code carries it.
    pub fn long(self) -> Option<u16> {
        match self {
            Discriminator::Long(d) => Some(d),
            Discriminator::Short(_) => None,
        }
    }

    /// Whether a device advertising the long discriminator `long` is the one this code names.
    pub fn matches(self, long: u16) -> bool {
        match self {
            Discriminator::Long(d) => d == long,
            Discriminator::Short(s) => ((long >> 8) & 0x0F) as u8 == s,
        }
    }
}

/// How a device enters commissioning mode (5.1.3.1, Table 41).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CommissioningFlow {
    /// Commissionable whenever it is not commissioned.
    Standard = 0,
    /// A user action (a button) is needed first.
    UserIntent = 1,
    /// Vendor-specific steps are needed first.
    Custom = 2,
}

impl CommissioningFlow {
    fn from_bits(v: u8) -> Result<CommissioningFlow> {
        match v {
            0 => Ok(CommissioningFlow::Standard),
            1 => Ok(CommissioningFlow::UserIntent),
            2 => Ok(CommissioningFlow::Custom),
            other => Err(Error::Flow(other)),
        }
    }
}

/// The discovery capabilities bitmap of a QR payload (5.1.3.1, Table 42).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct DiscoveryCapabilities(pub u8);

impl DiscoveryCapabilities {
    pub const SOFT_AP: u8 = 0x01;
    pub const BLE: u8 = 0x02;
    pub const ON_NETWORK: u8 = 0x04;
    pub const WIFI_PAF: u8 = 0x08;
    pub const NFC: u8 = 0x10;

    pub fn soft_ap(self) -> bool {
        self.0 & Self::SOFT_AP != 0
    }
    pub fn ble(self) -> bool {
        self.0 & Self::BLE != 0
    }
    pub fn on_network(self) -> bool {
        self.0 & Self::ON_NETWORK != 0
    }
    pub fn wifi_paf(self) -> bool {
        self.0 & Self::WIFI_PAF != 0
    }
    pub fn nfc(self) -> bool {
        self.0 & Self::NFC != 0
    }
}

/// A decoded onboarding payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupPayload {
    /// Always 0 in a payload that [`parse`] accepts.
    pub version: u8,
    /// 0 when the code does not state it.
    pub vendor_id: u16,
    /// 0 when the code does not state it.
    pub product_id: u16,
    /// A 21-digit manual code implies [`CommissioningFlow::Custom`], an 11-digit one
    /// [`CommissioningFlow::Standard`].
    pub flow: CommissioningFlow,
    /// Present in QR payloads only.
    pub capabilities: Option<DiscoveryCapabilities>,
    pub discriminator: Discriminator,
    pub passcode: u32,
    /// The optional TLV data of a QR payload exactly as it travelled (5.1.5: an anonymous
    /// structure), empty when there is none. [`SetupPayload::extra_elements`] decodes it.
    pub extra: Vec<u8>,
}

/// Reads a QR payload (`MT:…`) or a manual pairing code (dashes and spaces are ignored). A
/// concatenated QR code (`MT:a*b`) yields its first payload; [`parse_all`] returns all of them.
pub fn parse(code: &str) -> Result<SetupPayload> {
    let mut all = parse_all(code)?;
    if all.is_empty() {
        return Err(Error::Format("empty QR code"));
    }
    Ok(all.swap_remove(0))
}

/// Like [`parse`], but returns every payload of a concatenated multi-device QR code.
pub fn parse_all(code: &str) -> Result<Vec<SetupPayload>> {
    let code = code.trim();
    match code.get(..QR_PREFIX.len()) {
        Some(prefix) if prefix.eq_ignore_ascii_case(QR_PREFIX) => parse_qr(code),
        _ => Ok(vec![parse_manual(code)?]),
    }
}

fn parse_qr(code: &str) -> Result<Vec<SetupPayload>> {
    if code.len() > MAX_QR_CODE_LEN {
        return Err(Error::TooLong(code.len()));
    }
    let body = code.get(QR_PREFIX.len()..).unwrap_or("");
    let mut out = Vec::new();
    for part in body.split('*') {
        if part.is_empty() {
            return Err(Error::Format("empty QR payload"));
        }
        if QR_PREFIX.len() + part.len() > MAX_QR_PAYLOAD_LEN {
            return Err(Error::TooLong(QR_PREFIX.len() + part.len()));
        }
        let bytes = base38_decode(part)?;
        let p = decode_qr_bytes(&bytes)?;
        p.validate()?;
        out.push(p);
    }
    Ok(out)
}

fn decode_qr_bytes(bytes: &[u8]) -> Result<SetupPayload> {
    let Some(fixed) = bytes.get(..QR_FIXED_LEN) else {
        return Err(Error::Format("QR payload shorter than 11 bytes"));
    };
    let mut le = [0u8; 16];
    le[..QR_FIXED_LEN].copy_from_slice(fixed);
    let v = u128::from_le_bytes(le);
    let bits = |offset: u32, len: u32| ((v >> offset) & ((1u128 << len) - 1)) as u32;
    Ok(SetupPayload {
        version: bits(0, 3) as u8,
        vendor_id: bits(3, 16) as u16,
        product_id: bits(19, 16) as u16,
        flow: CommissioningFlow::from_bits(bits(35, 2) as u8)?,
        capabilities: Some(DiscoveryCapabilities(bits(37, 8) as u8)),
        discriminator: Discriminator::Long(bits(45, 12) as u16),
        passcode: bits(57, 27),
        extra: bytes.get(QR_FIXED_LEN..).unwrap_or(&[]).to_vec(),
    })
}

fn parse_manual(code: &str) -> Result<SetupPayload> {
    let mut digits: Vec<u8> = Vec::with_capacity(21);
    for c in code.chars() {
        match c {
            '0'..='9' => {
                if digits.len() == 21 {
                    return Err(Error::Format("a manual pairing code has 11 or 21 digits"));
                }
                digits.push(c as u8 - b'0');
            }
            '-' | ' ' => {}
            c if c.is_whitespace() => {}
            _ => return Err(Error::Format("unexpected character in a manual pairing code")),
        }
    }
    if digits.len() != 11 && digits.len() != 21 {
        return Err(Error::Format("a manual pairing code has 11 or 21 digits"));
    }
    let first = digits[0];
    // 8 and 9 would set the version bit: a future format (5.1.4.1).
    if first >= 8 {
        return Err(Error::Version(first >> 3));
    }
    let (body, check) = digits.split_at(digits.len() - 1);
    if verhoeff_check_digit(body) != check[0] {
        return Err(Error::Checksum);
    }
    let long = first & 0x04 != 0;
    if long != (digits.len() == 21) {
        return Err(Error::Format(
            "the VID/PID-present bit does not match the code length",
        ));
    }
    let number =
        |range: std::ops::Range<usize>| digits[range].iter().fold(0u32, |n, d| n * 10 + u32::from(*d));
    let chunk2 = number(1..6);
    let chunk3 = number(6..10);
    if chunk2 > 0xFFFF || chunk3 > 0x1FFF {
        return Err(Error::Format("manual pairing code digits out of range"));
    }
    let short = ((first & 0x03) << 2) | ((chunk2 >> 14) & 0x03) as u8;
    let passcode = (chunk2 & 0x3FFF) | (chunk3 << 14);
    let (vendor, product) = if long {
        (number(10..15), number(15..20))
    } else {
        (0, 0)
    };
    if vendor > u32::from(MAX_VENDOR_ID) {
        return Err(Error::VendorId(vendor));
    }
    if product > 0xFFFF {
        return Err(Error::ProductId(product));
    }
    let p = SetupPayload {
        version: 0,
        vendor_id: vendor as u16,
        product_id: product as u16,
        flow: if long {
            CommissioningFlow::Custom
        } else {
            CommissioningFlow::Standard
        },
        capabilities: None,
        discriminator: Discriminator::Short(short),
        passcode,
        extra: Vec::new(),
    };
    p.validate()?;
    Ok(p)
}

impl SetupPayload {
    /// The rules every payload read or written obeys: version 0, a usable passcode, a 12-bit
    /// discriminator, a valid vendor id, and a product named wherever a vendor is.
    pub fn validate(&self) -> Result<()> {
        if self.version != 0 {
            return Err(Error::Version(self.version));
        }
        if !is_valid_passcode(self.passcode) {
            return Err(Error::Passcode(self.passcode));
        }
        match self.discriminator {
            Discriminator::Long(d) if d > MAX_DISCRIMINATOR => return Err(Error::Discriminator(d)),
            Discriminator::Short(s) if s > 0x0F => return Err(Error::Discriminator(u16::from(s))),
            _ => {}
        }
        if self.vendor_id > MAX_VENDOR_ID {
            return Err(Error::VendorId(u32::from(self.vendor_id)));
        }
        if self.vendor_id != 0 && self.product_id == 0 {
            return Err(Error::MissingProduct(self.vendor_id));
        }
        Ok(())
    }

    /// The QR code text (`MT:…`). Needs a long discriminator and discovery capabilities.
    pub fn to_qr(&self) -> Result<String> {
        let mut out = String::from(QR_PREFIX);
        self.push_qr(&mut out)?;
        Ok(out)
    }

    fn push_qr(&self, out: &mut String) -> Result<()> {
        self.validate()?;
        let Discriminator::Long(discriminator) = self.discriminator else {
            return Err(Error::Discriminator(u16::from(self.discriminator.short())));
        };
        let Some(caps) = self.capabilities else {
            return Err(Error::Format("a QR payload needs discovery capabilities"));
        };
        let v = u128::from(self.version & 0x07)
            | u128::from(self.vendor_id) << 3
            | u128::from(self.product_id) << 19
            | (self.flow as u128) << 35
            | u128::from(caps.0) << 37
            | u128::from(discriminator & MAX_DISCRIMINATOR) << 45
            | u128::from(self.passcode & 0x07FF_FFFF) << 57;
        let mut bytes = v.to_le_bytes()[..QR_FIXED_LEN].to_vec();
        bytes.extend_from_slice(&self.extra);
        let start = out.len();
        base38_encode(&bytes, out);
        let len = QR_PREFIX.len() + out.len() - start;
        if len > MAX_QR_PAYLOAD_LEN {
            return Err(Error::TooLong(len));
        }
        Ok(())
    }

    /// The manual pairing code: 11 digits for the standard commissioning flow, 21 digits (with
    /// vendor and product id) otherwise, as the reference implementation chooses.
    pub fn to_manual(&self) -> Result<String> {
        self.validate()?;
        let long = self.flow != CommissioningFlow::Standard;
        if long && (self.vendor_id == 0 || self.product_id == 0) {
            return Err(Error::Format(
                "a non-standard commissioning flow needs a vendor and product id",
            ));
        }
        let short = self.discriminator.short();
        let first = (short >> 2) | if long { 0x04 } else { 0 };
        let chunk2 = (u32::from(short & 0x03) << 14) | (self.passcode & 0x3FFF);
        let chunk3 = self.passcode >> 14;
        let mut s = format!("{first}{chunk2:05}{chunk3:04}");
        if long {
            s.push_str(&format!("{:05}{:05}", self.vendor_id, self.product_id));
        }
        let digits: Vec<u8> = s.bytes().map(|b| b - b'0').collect();
        s.push(char::from(b'0' + verhoeff_check_digit(&digits)));
        Ok(s)
    }

    /// A payload for a commissioning window on a device already on the network: random passcode
    /// and discriminator, standard flow, on-network discovery.
    pub fn random_on_network(vendor_id: u16, product_id: u16) -> Result<SetupPayload> {
        let p = SetupPayload {
            version: 0,
            vendor_id,
            product_id,
            flow: CommissioningFlow::Standard,
            capabilities: Some(DiscoveryCapabilities(DiscoveryCapabilities::ON_NETWORK)),
            discriminator: Discriminator::Long(random_discriminator()?),
            passcode: random_passcode()?,
            extra: Vec::new(),
        };
        p.validate()?;
        Ok(p)
    }

    /// The members of the optional TLV structure, or `None` when there is none or it is not
    /// well-formed TLV.
    pub fn extra_elements(&self) -> Option<Vec<Element>> {
        if self.extra.is_empty() {
            return None;
        }
        match mtsm_tlv::decode(&self.extra).ok()?.value {
            Value::Struct(members) => Some(members),
            _ => None,
        }
    }

    /// The serial number of the optional TLV data (tag 0: a string or an unsigned integer).
    pub fn serial_number(&self) -> Option<String> {
        let members = self.extra_elements()?;
        let e = members.iter().find(|e| e.tag == Tag::Context(0))?;
        match &e.value {
            Value::Str(s) => Some(s.clone()),
            Value::UInt(n) => Some(n.to_string()),
            _ => None,
        }
    }
}

/// The QR code of several payloads, concatenated with `*` (5.1.3.2).
pub fn qr_code_of(payloads: &[SetupPayload]) -> Result<String> {
    let mut out = String::from(QR_PREFIX);
    for (i, p) in payloads.iter().enumerate() {
        if i > 0 {
            out.push('*');
        }
        let start = out.len();
        p.push_qr(&mut out)?;
        if QR_PREFIX.len() + out.len() - start > MAX_QR_PAYLOAD_LEN {
            return Err(Error::TooLong(QR_PREFIX.len() + out.len() - start));
        }
    }
    if payloads.is_empty() {
        return Err(Error::Format("no payload"));
    }
    if out.len() > MAX_QR_CODE_LEN {
        return Err(Error::TooLong(out.len()));
    }
    Ok(out)
}

/// Whether `passcode` may be used for PASE (5.1.1.6, 5.1.7.1).
pub fn is_valid_passcode(passcode: u32) -> bool {
    (PASSCODE_MIN..=PASSCODE_MAX).contains(&passcode) && !INVALID_PASSCODES.contains(&passcode)
}

/// A uniformly random valid passcode from the system random source.
pub fn random_passcode() -> Result<u32> {
    for _ in 0..RANDOM_ROUNDS {
        let mut b = [0u8; 4];
        getrandom::fill(&mut b).map_err(|_| Error::Random)?;
        let candidate = u32::from_le_bytes(b) & 0x07FF_FFFF;
        if is_valid_passcode(candidate) {
            return Ok(candidate);
        }
    }
    Err(Error::Random)
}

/// A uniformly random 12-bit discriminator.
pub fn random_discriminator() -> Result<u16> {
    let mut b = [0u8; 2];
    getrandom::fill(&mut b).map_err(|_| Error::Random)?;
    Ok(u16::from_le_bytes(b) & MAX_DISCRIMINATOR)
}

// ---------------------------------------------------------------------------------------------
// Base-38 (5.1.3.1.5): 3 bytes → 5 characters, 2 → 4, 1 → 2, little-endian, least significant
// character first.

/// Appends the base-38 text of `data` to `out`.
pub fn base38_encode(data: &[u8], out: &mut String) {
    for chunk in data.chunks(3) {
        let (mut value, chars) = match *chunk {
            [a, b, c] => (u32::from(a) | u32::from(b) << 8 | u32::from(c) << 16, 5),
            [a, b] => (u32::from(a) | u32::from(b) << 8, 4),
            [a] => (u32::from(a), 2),
            _ => continue,
        };
        for _ in 0..chars {
            out.push(char::from(BASE38[(value % 38) as usize]));
            value /= 38;
        }
    }
}

/// Decodes base-38 text (lower-case letters are accepted).
pub fn base38_decode(text: &str) -> Result<Vec<u8>> {
    let chars = text.as_bytes();
    if !matches!(chars.len() % 5, 0 | 2 | 4) {
        return Err(Error::Base38("length is not a whole number of groups"));
    }
    let mut out = Vec::with_capacity(chars.len() / 5 * 3 + 2);
    for group in chars.chunks(5) {
        let bytes = match group.len() {
            5 => 3,
            4 => 2,
            _ => 1,
        };
        let mut value: u32 = 0;
        for &c in group.iter().rev() {
            let Some(code) = base38_value(c) else {
                return Err(Error::Base38("character outside the alphabet"));
            };
            value = value * 38 + u32::from(code);
        }
        if value >= 1 << (8 * bytes) {
            return Err(Error::Base38("group decodes past its byte count"));
        }
        out.extend_from_slice(&value.to_le_bytes()[..bytes]);
    }
    Ok(out)
}

fn base38_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'A'..=b'Z' => Some(c - b'A' + 10),
        b'a'..=b'z' => Some(c - b'a' + 10),
        b'-' => Some(36),
        b'.' => Some(37),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Verhoeff check digit

const VERHOEFF_D: [[u8; 10]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const VERHOEFF_P: [[u8; 10]; 8] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];
const VERHOEFF_INV: [u8; 10] = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];

/// The Verhoeff check digit of `digits` (each 0..=9).
pub fn verhoeff_check_digit(digits: &[u8]) -> u8 {
    let mut c = 0usize;
    for (i, &d) in digits.iter().rev().enumerate() {
        let d = usize::from(d % 10);
        c = usize::from(VERHOEFF_D[c][usize::from(VERHOEFF_P[(i + 1) % 8][d])]);
    }
    VERHOEFF_INV[c]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // matter.js PairingCodeSchemaTest
    const QR: &str = "MT:YNJV7VSC00CMVH7SR00";
    const QR_TLV: &str = "MT:YNJV7VSC00CMVH7E4810AK00";

    fn qr_data() -> SetupPayload {
        SetupPayload {
            version: 0,
            vendor_id: 9050,
            product_id: 65279,
            flow: CommissioningFlow::Standard,
            capabilities: Some(DiscoveryCapabilities(DiscoveryCapabilities::BLE)),
            discriminator: Discriminator::Long(2976),
            passcode: 34567890,
            extra: Vec::new(),
        }
    }

    #[test]
    fn base38_vectors() {
        let decoded = hex("88ffa7915040004751dd02");
        let mut s = String::new();
        base38_encode(&decoded, &mut s);
        assert_eq!(s, "-MOA57ZU02IT2L2BJ00");
        assert_eq!(base38_decode("-MOA57ZU02IT2L2BJ00").unwrap(), decoded);
        for len in 1..=24usize {
            let bytes: Vec<u8> = (0..len).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect();
            let mut s = String::new();
            base38_encode(&bytes, &mut s);
            assert_eq!(base38_decode(&s).unwrap(), bytes, "{len} bytes");
        }
        assert!(base38_decode("0").is_err());
        assert!(base38_decode("000").is_err());
        assert!(base38_decode("..").is_err());
        assert!(base38_decode(".....").is_err());
        assert!(base38_decode("0_").is_err());
    }

    #[test]
    fn qr_decode_and_encode() {
        assert_eq!(parse(QR).unwrap(), qr_data());
        assert_eq!(qr_data().to_qr().unwrap(), QR);
        let mut with_tlv = qr_data();
        with_tlv.extra = vec![1, 2, 3];
        assert_eq!(parse(QR_TLV).unwrap(), with_tlv);
        assert_eq!(with_tlv.to_qr().unwrap(), QR_TLV);
        // Not well-formed TLV, kept raw all the same.
        assert_eq!(with_tlv.extra_elements(), None);
        assert!(qr_data().capabilities.unwrap().ble());
        assert!(!qr_data().capabilities.unwrap().on_network());
        // Lower case and surrounding blanks are fine.
        assert_eq!(
            parse(&format!("  {}\n", QR.to_ascii_lowercase())).unwrap(),
            qr_data()
        );
    }

    #[test]
    fn qr_multi() {
        let multi = format!("{QR}*{}", &QR_TLV[3..]);
        let all = parse_all(&multi).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0], qr_data());
        assert_eq!(all[1].extra, vec![1, 2, 3]);
        assert_eq!(parse(&multi).unwrap(), qr_data());
        assert_eq!(qr_code_of(&all).unwrap(), multi);
        assert!(parse_all("MT:").is_err());
        assert!(parse_all(&format!("{QR}*")).is_err());
    }

    #[test]
    fn qr_validation() {
        // passcode 12345678
        assert_eq!(parse("MT:YNJV7VSC00ANG46Y900"), Err(Error::Passcode(12345678)));
        // version 1
        assert_eq!(parse("MT:ZNJV7VSC00CMVH7SR00"), Err(Error::Version(1)));
        // product 0 beside vendor 65521
        assert_eq!(parse("MT:Y.K904KP00KA0648G00"), Err(Error::MissingProduct(65521)));
        // neither vendor nor product
        let p = parse("MT:000004KP00KA0648G00").unwrap();
        assert_eq!((p.vendor_id, p.product_id), (0, 0));
        assert_eq!(p.to_qr().unwrap(), "MT:000004KP00KA0648G00");
        // vendor past the last test vendor
        assert_eq!(parse("MT:U34J029Q00KA0648G00"), Err(Error::VendorId(65525)));
        assert!(matches!(parse("MT:YNJV7VSC00"), Err(Error::Format(_))));
        let mut bad = qr_data();
        bad.passcode = 12345678;
        assert_eq!(bad.to_qr(), Err(Error::Passcode(12345678)));
        let mut short = qr_data();
        short.discriminator = Discriminator::Short(11);
        assert!(short.to_qr().is_err());
        let mut nocaps = qr_data();
        nocaps.capabilities = None;
        assert!(nocaps.to_qr().is_err());
        let mut one = qr_data();
        one.passcode = 1;
        assert_eq!(parse(&one.to_qr().unwrap()).unwrap().passcode, 1);
    }

    #[test]
    fn qr_length_limit() {
        // 0x15 0x2c 0x82 <len> "1"*len 0x18: an anonymous struct with one string
        let tlv = |len: usize| {
            let mut v = vec![0x15, 0x2c, 0x82, len as u8];
            v.extend(std::iter::repeat_n(b'1', len));
            v.push(0x18);
            v
        };
        let mut p = qr_data();
        p.extra = tlv(135);
        let qr = p.to_qr().unwrap();
        assert_eq!(qr.len(), 255);
        assert_eq!(parse(&qr).unwrap(), p);
        p.extra = tlv(136);
        assert_eq!(p.to_qr(), Err(Error::TooLong(257)));
    }

    #[test]
    fn qr_tlv_serial_number() {
        let mut p = qr_data();
        p.extra = hex("152C000A3132333435363738393018");
        assert_eq!(p.serial_number().as_deref(), Some("1234567890"));
        assert_eq!(
            parse(&p.to_qr().unwrap()).unwrap().serial_number().as_deref(),
            Some("1234567890")
        );
        p.extra = hex("152600d202964918");
        assert_eq!(p.serial_number().as_deref(), Some("1234567890"));
        p.extra = hex("152C810656656E646F722C000A3132333435363738393018");
        let members = p.extra_elements().unwrap();
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].tag, Tag::Context(0x81));
        assert_eq!(p.serial_number().as_deref(), Some("1234567890"));
    }

    #[test]
    fn manual_vectors() {
        for (code, short, passcode) in [
            ("26318621095", 11u8, 34567890u32),
            ("0112 761 4316", 0, 23456780),
            ("1604-371-4310", 7, 23456789),
        ] {
            let p = parse(code).unwrap();
            assert_eq!(p.discriminator, Discriminator::Short(short), "{code}");
            assert_eq!(p.passcode, passcode);
            assert_eq!(p.flow, CommissioningFlow::Standard);
            assert_eq!(p.capabilities, None);
            let digits: String = code.chars().filter(char::is_ascii_digit).collect();
            assert_eq!(p.to_manual().unwrap(), digits);
        }
        // From a long discriminator.
        let p = SetupPayload {
            discriminator: Discriminator::Long(2976),
            ..qr_data()
        };
        assert_eq!(p.to_manual().unwrap(), "26318621095");
        let p = SetupPayload {
            discriminator: Discriminator::Long(10),
            passcode: 23456780,
            ..qr_data()
        };
        assert_eq!(p.to_manual().unwrap(), "01127614316");
        let p = SetupPayload {
            discriminator: Discriminator::Long(2001),
            passcode: 23456789,
            ..qr_data()
        };
        assert_eq!(p.to_manual().unwrap(), "16043714310");
        for passcode in [1, 123456] {
            let p = SetupPayload {
                discriminator: Discriminator::Long(1234),
                passcode,
                ..qr_data()
            };
            let code = p.to_manual().unwrap();
            assert_eq!(code.len(), 11);
            assert_eq!(parse(&code).unwrap().passcode, passcode);
        }
    }

    #[test]
    fn manual_long_codes() {
        let p = parse("749701123365521327694").unwrap();
        assert_eq!((p.vendor_id, p.product_id), (0xFFF1, 0x8001));
        assert_eq!(p.flow, CommissioningFlow::Custom);
        assert_eq!(p.to_manual().unwrap(), "749701123365521327694");
        assert_eq!(parse("749701123365524327693").unwrap().vendor_id, 0xFFF4);
        assert!(matches!(parse("349701123365521327696"), Err(Error::Format(_))));
        assert!(matches!(parse("74970112334"), Err(Error::Format(_))));
        assert_eq!(parse("749701123365521000006"), Err(Error::MissingProduct(0xFFF1)));
        assert_eq!(parse("749701123365521655363"), Err(Error::ProductId(65536)));
        assert_eq!(parse("749701123370000327699"), Err(Error::VendorId(70000)));
        assert_eq!(parse("749701123365525327699"), Err(Error::VendorId(65525)));
        let custom = SetupPayload {
            flow: CommissioningFlow::Custom,
            ..qr_data()
        };
        let code = custom.to_manual().unwrap();
        assert_eq!(code.len(), 21);
        let back = parse(&code).unwrap();
        assert_eq!(
            (back.vendor_id, back.product_id, back.passcode),
            (9050, 65279, 34567890)
        );
        let anonymous = SetupPayload {
            flow: CommissioningFlow::UserIntent,
            vendor_id: 0,
            product_id: 0,
            ..qr_data()
        };
        assert!(anonymous.to_manual().is_err());
    }

    #[test]
    fn manual_validation() {
        assert_eq!(parse("00852607537"), Err(Error::Passcode(12345678)));
        assert!(matches!(parse("80000000000"), Err(Error::Version(_))));
        assert_eq!(parse("26318621096"), Err(Error::Checksum));
        assert!(parse("2631862109").is_err());
        assert!(parse("2631862109x").is_err());
        assert!(parse("").is_err());
        assert!(parse("1234567890123456789012").is_err());
    }

    #[test]
    fn passcodes() {
        assert!(is_valid_passcode(PASSCODE_MIN));
        assert!(is_valid_passcode(PASSCODE_MAX));
        assert!(is_valid_passcode(20202021));
        assert!(!is_valid_passcode(PASSCODE_MAX + 1));
        for p in INVALID_PASSCODES {
            assert!(!is_valid_passcode(p));
        }
    }

    #[test]
    fn random_payloads() {
        for _ in 0..200 {
            let p = SetupPayload::random_on_network(0xFFF1, 0x8000).unwrap();
            assert!(is_valid_passcode(p.passcode));
            let qr = p.to_qr().unwrap();
            assert_eq!(parse(&qr).unwrap(), p);
            let manual = parse(&p.to_manual().unwrap()).unwrap();
            assert_eq!(manual.passcode, p.passcode);
            assert_eq!(manual.discriminator.short(), p.discriminator.short());
            assert!(p.discriminator.long().unwrap() <= MAX_DISCRIMINATOR);
            assert!(manual.discriminator.matches(p.discriminator.long().unwrap()));
        }
    }

    #[test]
    fn verhoeff() {
        // Wikipedia: 236 → check digit 3
        assert_eq!(verhoeff_check_digit(&[2, 3, 6]), 3);
        assert_eq!(verhoeff_check_digit(&[1, 2, 3, 4, 5]), 1);
    }
}
