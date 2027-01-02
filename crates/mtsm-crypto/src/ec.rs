//! P-256 keys (Matter Core spec 3.5): ECDSA with SHA-256 (RFC 6979 deterministic nonces) and
//! ECDH. Public keys travel as 65-byte uncompressed SEC1 points, signatures as 64-byte `r || s`.

use p256::ecdsa::signature::{MultipartSigner, MultipartVerifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::elliptic_curve::zeroize::Zeroize;

use crate::der;
use crate::{Error, Result};

pub const PUBLIC_KEY_LEN: usize = 65;
pub const SECRET_KEY_LEN: usize = 32;
pub const SIGNATURE_LEN: usize = 64;

/// A P-256 key pair. The secret scalar is wiped when the pair is dropped.
#[derive(Clone)]
pub struct KeyPair {
    signing: SigningKey,
    public: [u8; PUBLIC_KEY_LEN],
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair")
            .field("public", &crate::cert::Hex(&self.public))
            .finish_non_exhaustive()
    }
}

fn encode_public(key: &VerifyingKey) -> [u8; PUBLIC_KEY_LEN] {
    let point = key.as_affine().to_sec1_point(false);
    let mut out = [0u8; PUBLIC_KEY_LEN];
    let bytes = point.as_bytes();
    if bytes.len() == PUBLIC_KEY_LEN {
        out.copy_from_slice(bytes);
    }
    out
}

impl KeyPair {
    /// A new random key pair.
    pub fn generate() -> KeyPair {
        loop {
            let mut secret: [u8; SECRET_KEY_LEN] = crate::rand::array();
            let pair = KeyPair::from_secret(&secret);
            secret.zeroize();
            // A random 256-bit value is a valid scalar unless it is zero or >= n (p < 2^-32).
            if let Ok(pair) = pair {
                return pair;
            }
        }
    }

    /// The key pair of a stored secret scalar (32 bytes, big-endian, 1 ≤ s < n).
    pub fn from_secret(secret: &[u8; SECRET_KEY_LEN]) -> Result<KeyPair> {
        let signing = SigningKey::from_slice(secret).map_err(|_| Error::InvalidKey)?;
        let public = encode_public(signing.verifying_key());
        Ok(KeyPair { signing, public })
    }

    /// The secret scalar, for storage. Callers should not keep copies longer than needed.
    pub fn secret(&self) -> [u8; SECRET_KEY_LEN] {
        self.signing.to_bytes().into()
    }

    /// The public key as an uncompressed point.
    pub fn public(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.public
    }

    pub fn public_ref(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.public
    }

    /// ECDSA P-256/SHA-256 signature `r || s` over `msg`.
    pub fn sign(&self, msg: &[u8]) -> Result<[u8; SIGNATURE_LEN]> {
        self.sign_parts(&[msg])
    }

    /// Signature over the concatenation of `parts`, without concatenating them.
    pub fn sign_parts(&self, parts: &[&[u8]]) -> Result<[u8; SIGNATURE_LEN]> {
        let sig: Signature = self
            .signing
            .try_multipart_sign(parts)
            .map_err(|_| Error::InvalidKey)?;
        Ok(sig.to_bytes().into())
    }

    /// ECDH with a peer's uncompressed public key: the x coordinate of the shared point.
    pub fn ecdh(&self, peer_public: &[u8]) -> Result<[u8; 32]> {
        let peer = parse_public(peer_public)?;
        let shared = p256::ecdh::diffie_hellman(self.signing.as_nonzero_scalar(), peer.as_affine());
        Ok((*shared.raw_secret_bytes()).into())
    }
}

/// Parses an uncompressed P-256 point that lies on the curve.
pub(crate) fn parse_public(public: &[u8]) -> Result<p256::PublicKey> {
    if public.len() != PUBLIC_KEY_LEN || public[0] != 0x04 {
        return Err(Error::InvalidKey);
    }
    p256::PublicKey::from_sec1_bytes(public).map_err(|_| Error::InvalidKey)
}

/// Checks that `public` is an uncompressed P-256 point on the curve.
pub fn validate_public_key(public: &[u8]) -> Result<()> {
    parse_public(public).map(|_| ())
}

/// Verifies an ECDSA P-256/SHA-256 signature `r || s` over `msg`.
pub fn verify(public: &[u8], msg: &[u8], signature: &[u8; SIGNATURE_LEN]) -> Result<()> {
    verify_parts(public, &[msg], signature)
}

/// Verifies a signature over the concatenation of `parts`.
pub fn verify_parts(public: &[u8], parts: &[&[u8]], signature: &[u8; SIGNATURE_LEN]) -> Result<()> {
    let key = VerifyingKey::from(parse_public(public)?);
    let sig = Signature::from_slice(signature).map_err(|_| Error::SignatureFormat)?;
    key.multipart_verify(parts, &sig).map_err(|_| Error::BadSignature)
}

/// DER `ECDSA-Sig-Value` (SEQUENCE of two INTEGERs) of a raw `r || s` signature.
pub fn signature_to_der(signature: &[u8; SIGNATURE_LEN]) -> Vec<u8> {
    let mut w = der::Writer::with_capacity(72);
    w.sequence(|w| {
        w.unsigned_integer(&signature[..32]);
        w.unsigned_integer(&signature[32..]);
    });
    w.into_bytes()
}

/// Raw `r || s` of a DER `ECDSA-Sig-Value`. Each integer must be positive and fit 32 bytes.
pub fn signature_from_der(der_sig: &[u8]) -> Result<[u8; SIGNATURE_LEN]> {
    let mut outer = der::Reader::new(der_sig);
    let seq = outer.expect(der::SEQUENCE).map_err(|_| Error::SignatureFormat)?;
    outer.finish().map_err(|_| Error::SignatureFormat)?;
    let mut r = der::Reader::new(seq);
    let mut out = [0u8; SIGNATURE_LEN];
    for half in out.chunks_mut(32) {
        let int = r.expect(der::INTEGER).map_err(|_| Error::SignatureFormat)?;
        let mag = der::unsigned_magnitude(int).ok_or(Error::SignatureFormat)?;
        if mag.len() > 32 || mag.is_empty() {
            return Err(Error::SignatureFormat);
        }
        half[32 - mag.len()..].copy_from_slice(mag);
    }
    r.finish().map_err(|_| Error::SignatureFormat)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{hex, hex_array, to_hex};

    #[test]
    fn rfc6979_vector() {
        // RFC 6979 A.2.5, P-256 with SHA-256, message "sample".
        let pair = KeyPair::from_secret(&hex_array(
            "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
        ))
        .unwrap();
        assert_eq!(
            to_hex(&pair.public()),
            "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
        );
        let sig = pair.sign(b"sample").unwrap();
        assert_eq!(
            to_hex(&sig),
            "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
        );
        verify(&pair.public(), b"sample", &sig).unwrap();
        assert_eq!(verify(&pair.public(), b"sampl3", &sig), Err(Error::BadSignature));
        assert_eq!(pair.sign_parts(&[b"sam", b"ple"]).unwrap(), sig);
        verify_parts(&pair.public(), &[b"s", b"ample"], &sig).unwrap();
    }

    #[test]
    fn generate_round_trip() {
        let a = KeyPair::generate();
        let b = KeyPair::from_secret(&a.secret()).unwrap();
        assert_eq!(a.public(), b.public());
        let sig = a.sign(b"msg").unwrap();
        verify(&b.public(), b"msg", &sig).unwrap();
        assert!(KeyPair::from_secret(&[0u8; 32]).is_err());
        assert!(KeyPair::from_secret(&[0xffu8; 32]).is_err());
        assert!(!format!("{a:?}").contains(&to_hex(&a.secret())));
    }

    #[test]
    fn ecdh_agrees() {
        let a = KeyPair::generate();
        let b = KeyPair::generate();
        assert_eq!(a.ecdh(&b.public()).unwrap(), b.ecdh(&a.public()).unwrap());
        let mut bad = b.public();
        bad[64] ^= 1;
        assert_eq!(a.ecdh(&bad), Err(Error::InvalidKey));
        assert_eq!(a.ecdh(&b.public()[..33]), Err(Error::InvalidKey));
        assert_eq!(validate_public_key(&bad), Err(Error::InvalidKey));
        validate_public_key(&a.public()).unwrap();
    }

    #[test]
    fn ecdh_chip_vectors() {
        // connectedhomeip src/crypto/tests/ECDH_P256_test_vectors.h, vectors 1 and 3.
        for (secret, remote, shared) in [
            (
                "7d7dc5f71eb29ddaf80d6214632eeae03d9058af1fb6d22ed80badb62bc1a534",
                "04700c48f77f56584c5cc632ca65640db91b6bacce3a4df6b42ce7cc838833d287db71e509e3fd9b060ddb20ba5c51dcc5948d46fbf640dfe0441782cab85fa4ac",
                "46fc62106420ff012e54a434fbdd2d25ccc5852060561e68040dd7778997bd7b",
            ),
            (
                "7ae67afcf2505c12b7600fa225859afe36fa01e7b0789cf59b06a1c9b8ef90d2",
                "04196c32a9901bdc8170280c78947132b92c9a7b8d4f597a18337125458ccf92561ba3809ec1b9668a29036866e6d8458911013e2e78f9296e86d6817f7ae6f309",
                "0013b576c6c02702b1b66c67fab46da854880a39d75fa744641ffa6111823a4e",
            ),
        ] {
            let pair = KeyPair::from_secret(&hex_array(secret)).unwrap();
            assert_eq!(to_hex(&pair.ecdh(&hex(remote)).unwrap()), shared);
        }
    }

    #[test]
    fn der_signatures() {
        // High bits need a 0x00 pad, leading zeros are dropped.
        let mut raw = [0u8; 64];
        raw[0] = 0x80;
        raw[31] = 1;
        raw[63] = 5;
        let der = signature_to_der(&raw);
        assert_eq!(to_hex(&der[..6]), "302602210080");
        assert_eq!(der.len(), 2 + 35 + 3);
        assert_eq!(signature_from_der(&der).unwrap(), raw);
        let small = hex("3006020101020102");
        let mut expect = [0u8; 64];
        expect[31] = 1;
        expect[63] = 2;
        assert_eq!(signature_from_der(&small).unwrap(), expect);
        assert_eq!(signature_to_der(&expect), small);
        // Trailing bytes, negative integer, too long.
        assert!(signature_from_der(&hex("300602010102010200")).is_err());
        assert!(signature_from_der(&hex("3006020181020102")).is_err());
        let mut long = hex("3026022201");
        long.extend_from_slice(&[0x11; 33]);
        long.extend_from_slice(&hex("020102"));
        assert!(signature_from_der(&long).is_err());
    }
}
