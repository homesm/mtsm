//! Matter cryptography for mtsm (Matter Core Specification, chapters 3 and 6).
//!
//! - primitives: [`rand`], [`sha256`]/[`Sha256`], [`hmac_sha256`], [`hkdf_sha256`],
//!   [`pbkdf2_sha256`], [`aead`] (AES-128-CCM), P-256 ECDSA/ECDH ([`KeyPair`], [`verify`]);
//! - [`spake2p`]: SPAKE2+ for PASE;
//! - [`cert`]: Matter operational certificates (TLV ⇄ X.509 DER) and a certificate authority;
//! - [`csr`]: PKCS#10 certificate signing requests;
//! - [`x509`]: a small X.509 parser for attestation certificates (DAC, PAI, PAA);
//! - [`attestation`]: device attestation (certificate chain, certification declaration) and
//!   NOCSR verification, with the bundled PAA trust store;
//! - [`fabric`]: compressed fabric id, operational IPK, CASE destination id;
//! - [`der`]: the minimal DER reader and writer the modules above share.
//!
//! Nothing here allocates more than a few kilobytes; inputs from peers are bounded by the
//! constants next to their parsers (certificates, CSRs, attestation elements).

use std::fmt;

pub mod aead;
pub mod attestation;
pub mod cert;
pub mod csr;
pub mod der;
mod ec;
pub mod fabric;
pub mod rand;
mod sha1;
pub mod spake2p;
mod time;
pub mod x509;

pub use ec::{
    KeyPair, PUBLIC_KEY_LEN, SECRET_KEY_LEN, SIGNATURE_LEN, signature_from_der, signature_to_der,
    validate_public_key, verify, verify_parts,
};

use hmac::{KeyInit, Mac};
use sha2::Digest;

/// Length of a SHA-256 digest.
pub const SHA256_LEN: usize = 32;

/// Why a cryptographic operation failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The operating system's random number generator failed.
    Random,
    /// A key, point or scalar is malformed: wrong length, not on the curve, zero or out of range.
    InvalidKey,
    /// A signature does not verify.
    BadSignature,
    /// A signature is malformed (DER or length).
    SignatureFormat,
    /// AES-CCM authentication failed.
    Decrypt,
    /// An input or output is longer than the algorithm or a documented limit allows.
    TooLong,
    /// DER that cannot be decoded; the text names the structure.
    Der(&'static str),
    /// Matter TLV that cannot be decoded.
    Tlv(mtsm_tlv::Error),
    /// A certificate that is malformed or breaks the Matter certificate rules.
    Certificate(&'static str),
    /// A certificate signing request that is malformed or whose signature does not verify.
    Csr(&'static str),
    /// A SPAKE2+ key confirmation value does not match.
    Confirmation,
    /// A NOCSR or attestation response that breaks its rules; the text names the rule.
    Attestation(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Random => write!(f, "the random number generator failed"),
            Error::InvalidKey => write!(f, "invalid key or curve point"),
            Error::BadSignature => write!(f, "signature does not verify"),
            Error::SignatureFormat => write!(f, "malformed signature"),
            Error::Decrypt => write!(f, "message authentication failed"),
            Error::TooLong => write!(f, "input too long"),
            Error::Der(what) => write!(f, "malformed DER: {what}"),
            Error::Tlv(e) => write!(f, "malformed TLV: {e}"),
            Error::Certificate(what) => write!(f, "certificate: {what}"),
            Error::Csr(what) => write!(f, "certificate signing request: {what}"),
            Error::Confirmation => write!(f, "key confirmation failed"),
            Error::Attestation(what) => write!(f, "attestation: {what}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<mtsm_tlv::Error> for Error {
    fn from(e: mtsm_tlv::Error) -> Error {
        Error::Tlv(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(data).into()
}

/// SHA-256 over the concatenation of `parts`, without concatenating them.
pub fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = sha2::Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Incremental SHA-256 (the CASE and PASE transcripts).
#[derive(Clone, Default)]
pub struct Sha256(sha2::Sha256);

impl Sha256 {
    pub fn new() -> Sha256 {
        Sha256(sha2::Sha256::new())
    }

    pub fn update(&mut self, data: &[u8]) -> &mut Self {
        self.0.update(data);
        self
    }

    /// The digest of everything fed so far; the hasher can keep going.
    pub fn current(&self) -> [u8; 32] {
        self.0.clone().finalize().into()
    }

    pub fn finish(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

impl fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sha256")
    }
}

type HmacSha256 = hmac::Hmac<sha2::Sha256>;

fn hmac_init(key: &[u8]) -> HmacSha256 {
    // HMAC accepts keys of any length (longer ones are hashed), so this cannot fail; the
    // fallback keeps the function total without a panic path.
    match HmacSha256::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => HmacSha256::new(&Default::default()),
    }
}

/// HMAC-SHA256 of `data` under `key`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = hmac_init(key);
    m.update(data);
    m.finalize().into_bytes().into()
}

/// HMAC-SHA256 over the concatenation of `parts`.
pub fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = hmac_init(key);
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// The largest HKDF-SHA256 output (255 blocks of 32 bytes).
pub const HKDF_MAX_OUTPUT: usize = 255 * 32;

/// HKDF-SHA256 (RFC 5869): fills `out` from `ikm`, `salt` (empty = no salt) and `info`.
/// Fails only if `out` is longer than [`HKDF_MAX_OUTPUT`].
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), ikm);
    hk.expand(info, out).map_err(|_| Error::TooLong)
}

/// HKDF-SHA256 into a fixed-size array; `N` is checked against [`HKDF_MAX_OUTPUT`] at compile
/// time.
pub fn hkdf_sha256_array<const N: usize>(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; N] {
    const { assert!(N <= HKDF_MAX_OUTPUT) };
    let mut out = [0u8; N];
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), ikm);
    // Cannot fail: N is within the HKDF limit (checked above at compile time).
    if hk.expand(info, &mut out).is_err() {
        out = [0u8; N];
    }
    out
}

/// PBKDF2-HMAC-SHA256 (RFC 8018): fills `out`.
pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password, salt, iterations, out);
}

/// Decodes lower-case hex at compile time (for built-in keys and points).
pub(crate) const fn hex_const<const N: usize>(s: &[u8]) -> [u8; N] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => 0,
        }
    }
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N && 2 * i + 1 < s.len() {
        out[i] = (nibble(s[2 * i]) << 4) | nibble(s[2 * i + 1]);
        i += 1;
    }
    out
}

/// Compares two byte strings in time that depends only on their lengths.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
pub(crate) mod testutil {
    /// Decodes hex (whitespace ignored); panics on bad input, which is fine in tests.
    pub fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(s.len().is_multiple_of(2), "odd hex length");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    pub fn hex_array<const N: usize>(s: &str) -> [u8; N] {
        hex(s).try_into().unwrap()
    }

    pub fn to_hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::{hex, to_hex};
    use super::*;

    #[test]
    fn sha256_vectors() {
        assert_eq!(
            to_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            to_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let mut h = Sha256::new();
        h.update(b"a").update(b"bc");
        assert_eq!(h.current(), sha256(b"abc"));
        h.update(b"d");
        assert_eq!(h.finish(), sha256(b"abcd"));
        assert_eq!(sha256_parts(&[b"ab", b"", b"c"]), sha256(b"abc"));
    }

    #[test]
    fn spake2p_context_hash() {
        // matter.js Spake2pTest "context hash test" (captured from connectedhomeip).
        let req = hex(
            "15300120b2901e92036f7bca007a3a1bf24bd71f18772105e83479c92b7a8af35e8182742502498d240300280435052501881325022c011818",
        );
        let resp = hex(
            "15300120b2901e92036f7bca007a3a1bf24bd71f18772105e83479c92b7a8af35e81827430022008070f685f2077779b824adf91e4bab6253b9d1a3c0f6615c6d447780f0feef325039c8d35042501e803300220163f8501fbbc0e6a8f69a9b999d038ca388ecffccc18fe259c4253f26e494dda1835052501881325022c011818",
        );
        assert_eq!(
            to_hex(&spake2p::context(&req, &resp)),
            "c49718b0275b6f81fd6a081f6c34c5833382b75b3bd997895d13a51c71a02855"
        );
    }

    #[test]
    fn hmac_rfc4231() {
        // RFC 4231 test case 1 and 2.
        let key = [0x0bu8; 20];
        assert_eq!(
            to_hex(&hmac_sha256(&key, b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            to_hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hmac_sha256_parts(b"Jefe", &[b"what do ya ", b"want for nothing?"]),
            hmac_sha256(b"Jefe", b"what do ya want for nothing?")
        );
        // Test case 6: a key longer than the block size.
        let long = [0xaau8; 131];
        assert_eq!(
            to_hex(&hmac_sha256(
                &long,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn hkdf_rfc5869() {
        // RFC 5869 test case 1.
        let ikm = [0x0bu8; 22];
        let salt = hex("000102030405060708090a0b0c");
        let info = hex("f0f1f2f3f4f5f6f7f8f9");
        let mut okm = [0u8; 42];
        hkdf_sha256(&ikm, &salt, &info, &mut okm).unwrap();
        assert_eq!(
            to_hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
        let arr: [u8; 42] = hkdf_sha256_array(&ikm, &salt, &info);
        assert_eq!(arr, okm);
        // Test case 3: no salt, no info.
        hkdf_sha256(&ikm, &[], &[], &mut okm).unwrap();
        assert_eq!(
            to_hex(&okm),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );
        let mut too_long = vec![0u8; HKDF_MAX_OUTPUT + 1];
        assert_eq!(hkdf_sha256(&ikm, &[], &[], &mut too_long), Err(Error::TooLong));
    }

    #[test]
    fn pbkdf2_rfc7914() {
        // RFC 7914 section 11 (PBKDF2-HMAC-SHA256).
        let mut out = [0u8; 64];
        pbkdf2_sha256(b"passwd", b"salt", 1, &mut out);
        assert_eq!(
            to_hex(&out),
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
        );
        // connectedhomeip PBKDF2_SHA256_test_vectors.h, vector 1 ("password", "salt", 1, 20).
        let mut out = [0u8; 20];
        pbkdf2_sha256(b"password", b"salt", 1, &mut out);
        assert_eq!(to_hex(&out), "120fb6cffcf8b32c43e7225256c4f837a86548c9");
    }

    #[test]
    fn constant_time_compare() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(ct_eq(b"", b""));
    }

    #[test]
    fn error_display() {
        assert_eq!(Error::Der("Name").to_string(), "malformed DER: Name");
        assert_eq!(
            Error::Tlv(mtsm_tlv::Error::Truncated).to_string(),
            "malformed TLV: TLV ends inside an element"
        );
    }
}
