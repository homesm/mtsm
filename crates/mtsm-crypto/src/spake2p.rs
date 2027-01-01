//! SPAKE2+ over P-256 with SHA-256, HKDF and HMAC (Matter Core spec 3.10), the key exchange of
//! PASE. The commissioner is the [`Prover`]; [`Verifier`] is the device side, for tests and
//! loopback.
//!
//! The transcript `TT` is Context, the empty prover and verifier identities, M, N, X, Y, Z, V
//! and w0, each preceded by its length as 8 bytes little-endian; `Ka || Ke = SHA256(TT)`,
//! `KcA || KcB = HKDF(Ka, no salt, "ConfirmationKeys")`, `cA = HMAC(KcA, Y)`,
//! `cB = HMAC(KcB, X)`.

use p256::elliptic_curve::Group;
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p256::elliptic_curve::zeroize::Zeroize;
use p256::elliptic_curve::{Field, PrimeField};
use p256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar};
use sha2::Digest;

use crate::{Error, Result, ct_eq, hkdf_sha256_array, hmac_sha256};

/// Prefix of the PASE context hash.
pub const CONTEXT_PREFIX: &[u8] = b"CHIP PAKE V1 Commissioning";
/// PBKDF2 iteration bounds (spec 3.9).
pub const ITERATIONS_MIN: u32 = 1000;
pub const ITERATIONS_MAX: u32 = 100_000;
/// PBKDF2 salt length bounds (spec 3.9).
pub const SALT_MIN: usize = 16;
pub const SALT_MAX: usize = 32;
/// Length of a serialized verifier, `w0 || L`.
pub const VERIFIER_LEN: usize = 97;

/// SPAKE2+ M for P-256 (draft-bar-cfrg-spake2plus-01), uncompressed.
const M: [u8; 65] = crate::hex_const(
    b"04886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f5ff355163e43ce224e0b0e65ff02ac8e5c7be09419c785e0ca547d55a12e2d20",
);
/// SPAKE2+ N for P-256, uncompressed.
const N: [u8; 65] = crate::hex_const(
    b"04d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b4907d60aa6bfade45008a636337f5168c64d9bd36034808cd564490b1e656edbe7",
);

/// The PASE context hash: SHA-256 of the prefix, the PBKDFParamRequest and the
/// PBKDFParamResponse (both as sent, TLV).
pub fn context(pbkdf_param_request: &[u8], pbkdf_param_response: &[u8]) -> [u8; 32] {
    crate::sha256_parts(&[CONTEXT_PREFIX, pbkdf_param_request, pbkdf_param_response])
}

/// A 320-bit big-endian value reduced modulo the group order.
fn reduce_40(b: &[u8; 40]) -> Scalar {
    let mut hi = [0u8; 8];
    hi.copy_from_slice(&b[..8]);
    let mut lo = [0u8; 32];
    lo.copy_from_slice(&b[8..40]);
    let two_64 = Scalar::from(u64::MAX) + Scalar::ONE;
    let two_256 = two_64.square().square();
    Scalar::from(u64::from_be_bytes(hi)) * two_256
        + <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(lo))
}

fn scalar_bytes(s: &Scalar) -> [u8; 32] {
    s.to_repr().into()
}

fn scalar_from(b: &[u8; 32]) -> Result<Scalar> {
    Scalar::from_repr(FieldBytes::from(*b))
        .into_option()
        .ok_or(Error::InvalidKey)
}

fn point_bytes(p: &ProjectivePoint) -> Result<[u8; 65]> {
    let enc = p.to_affine().to_sec1_point(false);
    enc.as_bytes().try_into().map_err(|_| Error::InvalidKey)
}

fn point_from(b: &[u8]) -> Result<ProjectivePoint> {
    if b.len() != 65 || b[0] != 0x04 {
        return Err(Error::InvalidKey);
    }
    let a = AffinePoint::from_sec1_bytes(b).map_err(|_| Error::InvalidKey)?;
    let p = ProjectivePoint::from(a);
    if bool::from(p.is_identity()) {
        return Err(Error::InvalidKey);
    }
    Ok(p)
}

fn random_scalar() -> Scalar {
    loop {
        let mut b: [u8; 32] = crate::rand::array();
        let s = Scalar::from_repr(FieldBytes::from(b)).into_option();
        b.zeroize();
        if let Some(s) = s
            && !bool::from(s.is_zero())
        {
            return s;
        }
    }
}

/// w0 and w1 of a passcode (spec 3.10): PBKDF2 of the passcode (4 bytes little-endian) into
/// 80 bytes, each 40-byte half reduced modulo the group order.
pub fn w0_w1(passcode: u32, salt: &[u8], iterations: u32) -> ([u8; 32], [u8; 32]) {
    let mut ws = [[0u8; 40]; 2];
    crate::pbkdf2_sha256(&passcode.to_le_bytes(), salt, iterations, ws.as_flattened_mut());
    let mut w0 = reduce_40(&ws[0]);
    let mut w1 = reduce_40(&ws[1]);
    ws.zeroize();
    let out = (scalar_bytes(&w0), scalar_bytes(&w1));
    w0.zeroize();
    w1.zeroize();
    out
}

/// `L = w1·G` for a w1.
pub fn l_of(w1: &[u8; 32]) -> Result<[u8; 65]> {
    point_bytes(&(ProjectivePoint::GENERATOR * scalar_from(w1)?))
}

/// The verifier a device stores for a passcode: `w0 || L`.
pub fn verifier(passcode: u32, salt: &[u8], iterations: u32) -> [u8; VERIFIER_LEN] {
    let (w0, w1) = w0_w1(passcode, salt, iterations);
    let mut out = [0u8; VERIFIER_LEN];
    out[..32].copy_from_slice(&w0);
    // w1 comes reduced from w0_w1, so it is a valid scalar and L is a valid point.
    if let Ok(l) = l_of(&w1) {
        out[32..].copy_from_slice(&l);
    }
    out
}

fn item(h: &mut sha2::Sha256, data: &[u8]) {
    h.update((data.len() as u64).to_le_bytes());
    h.update(data);
}

/// The transcript up to and including N.
fn transcript_prefix(context: &[u8]) -> sha2::Sha256 {
    let mut h = sha2::Sha256::new();
    item(&mut h, context);
    item(&mut h, b"");
    item(&mut h, b"");
    item(&mut h, &M);
    item(&mut h, &N);
    h
}

struct Keys {
    ke: [u8; 16],
    ca: [u8; 32],
    cb: [u8; 32],
}

fn key_schedule(
    mut tt: sha2::Sha256,
    x: &[u8; 65],
    y: &[u8; 65],
    z: &[u8; 65],
    v: &[u8; 65],
    w0: &[u8; 32],
) -> Keys {
    item(&mut tt, x);
    item(&mut tt, y);
    item(&mut tt, z);
    item(&mut tt, v);
    item(&mut tt, w0);
    let hash: [u8; 32] = tt.finalize().into();
    let kc: [u8; 32] = hkdf_sha256_array(&hash[..16], &[], b"ConfirmationKeys");
    let mut ke = [0u8; 16];
    ke.copy_from_slice(&hash[16..]);
    Keys {
        ke,
        ca: hmac_sha256(&kc[..16], y),
        cb: hmac_sha256(&kc[16..], x),
    }
}

/// The result of a successful exchange on the prover side.
#[derive(Clone, PartialEq, Eq)]
pub struct Confirmed {
    /// cA, sent to the device in Pake3.
    pub ca: [u8; 32],
    /// Ke, the input of the session key derivation.
    pub ke: [u8; 16],
}

impl std::fmt::Debug for Confirmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("spake2p::Confirmed")
    }
}

/// The commissioner side of SPAKE2+.
pub struct Prover {
    x: Scalar,
    w0: Scalar,
    w1: Scalar,
    pa: [u8; 65],
    transcript: sha2::Sha256,
}

impl std::fmt::Debug for Prover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("spake2p::Prover")
    }
}

impl Drop for Prover {
    fn drop(&mut self) {
        self.x.zeroize();
        self.w0.zeroize();
        self.w1.zeroize();
    }
}

impl Prover {
    /// A prover with a fresh random x. `context` is the PASE context hash ([`context`]).
    pub fn new(context: &[u8], w0: &[u8; 32], w1: &[u8; 32]) -> Result<Prover> {
        Prover::with_x(context, w0, w1, random_scalar())
    }

    fn with_x(context: &[u8], w0: &[u8; 32], w1: &[u8; 32], x: Scalar) -> Result<Prover> {
        let w0 = scalar_from(w0)?;
        let w1 = scalar_from(w1)?;
        let pa = point_bytes(&(ProjectivePoint::GENERATOR * x + point_from(&M)? * w0))?;
        Ok(Prover {
            x,
            w0,
            w1,
            pa,
            transcript: transcript_prefix(context),
        })
    }

    /// pA = X = x·G + w0·M, sent in Pake1.
    pub fn pa(&self) -> [u8; 65] {
        self.pa
    }

    /// Takes pB (Y) and cB from Pake2; checks cB and returns cA and Ke.
    pub fn finish(self, pb: &[u8], cb: &[u8]) -> Result<Confirmed> {
        let y_point = point_from(pb)?;
        let t = y_point - point_from(&N)? * self.w0;
        if bool::from(t.is_identity()) {
            return Err(Error::InvalidKey);
        }
        let z = point_bytes(&(t * self.x))?;
        let v = point_bytes(&(t * self.w1))?;
        let y = point_bytes(&y_point)?;
        let keys = key_schedule(
            self.transcript.clone(),
            &self.pa,
            &y,
            &z,
            &v,
            &scalar_bytes(&self.w0),
        );
        if !ct_eq(&keys.cb, cb) {
            return Err(Error::Confirmation);
        }
        Ok(Confirmed {
            ca: keys.ca,
            ke: keys.ke,
        })
    }
}

/// The device side of SPAKE2+ (tests, loopback).
pub struct Verifier {
    y: Scalar,
    w0: Scalar,
    l: ProjectivePoint,
    pb: [u8; 65],
    transcript: sha2::Sha256,
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("spake2p::Verifier")
    }
}

impl Drop for Verifier {
    fn drop(&mut self) {
        self.y.zeroize();
        self.w0.zeroize();
    }
}

/// What the device side derives from pA.
#[derive(Clone)]
pub struct VerifierKeys {
    /// cB, sent in Pake2.
    pub cb: [u8; 32],
    ca: [u8; 32],
    ke: [u8; 16],
}

impl std::fmt::Debug for VerifierKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("spake2p::VerifierKeys")
    }
}

impl VerifierKeys {
    /// Checks the prover's cA (Pake3); returns Ke.
    pub fn confirm(&self, ca: &[u8]) -> Result<[u8; 16]> {
        if ct_eq(&self.ca, ca) {
            Ok(self.ke)
        } else {
            Err(Error::Confirmation)
        }
    }
}

impl Verifier {
    /// A verifier with a fresh random y, from w0 and L.
    pub fn new(context: &[u8], w0: &[u8; 32], l: &[u8; 65]) -> Result<Verifier> {
        Verifier::with_y(context, w0, l, random_scalar())
    }

    /// A verifier from a stored `w0 || L`.
    pub fn from_verifier(context: &[u8], verifier: &[u8; VERIFIER_LEN]) -> Result<Verifier> {
        let mut w0 = [0u8; 32];
        w0.copy_from_slice(&verifier[..32]);
        let mut l = [0u8; 65];
        l.copy_from_slice(&verifier[32..]);
        Verifier::new(context, &w0, &l)
    }

    fn with_y(context: &[u8], w0: &[u8; 32], l: &[u8; 65], y: Scalar) -> Result<Verifier> {
        let w0 = scalar_from(w0)?;
        let l = point_from(l)?;
        let pb = point_bytes(&(ProjectivePoint::GENERATOR * y + point_from(&N)? * w0))?;
        Ok(Verifier {
            y,
            w0,
            l,
            pb,
            transcript: transcript_prefix(context),
        })
    }

    /// pB = Y = y·G + w0·N.
    pub fn pb(&self) -> [u8; 65] {
        self.pb
    }

    /// Takes pA (X); returns cB and what is needed to check cA.
    pub fn respond(&self, pa: &[u8]) -> Result<VerifierKeys> {
        let x_point = point_from(pa)?;
        let t = x_point - point_from(&M)? * self.w0;
        if bool::from(t.is_identity()) {
            return Err(Error::InvalidKey);
        }
        let z = point_bytes(&(t * self.y))?;
        let v = point_bytes(&(self.l * self.y))?;
        let x = point_bytes(&x_point)?;
        let keys = key_schedule(
            self.transcript.clone(),
            &x,
            &self.pb,
            &z,
            &v,
            &scalar_bytes(&self.w0),
        );
        Ok(VerifierKeys {
            cb: keys.cb,
            ca: keys.ca,
            ke: keys.ke,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{hex, hex_array, to_hex};

    // draft-bar-cfrg-spake2plus-01 vectors as matter.js Spake2pTest uses them (empty identities).
    const CONTEXT: &[u8] = b"SPAKE2+-P256-SHA256-HKDF draft-01";
    const W0: &str = "e6887cf9bdfb7579c69bf47928a84514b5e355ac034863f7ffaf4390e67d798c";
    const W1: &str = "24b5ae4abda868ec9336ffc3b78ee31c5755bef1759227ef5372ca139b94e512";
    const L: &str = "0495645cfb74df6e58f9748bb83a86620bab7c82e107f57d6870da8cbcb2ff9f7063a14b6402c62f99afcb9706a4d1a143273259fe76f1c605a3639745a92154b9";
    const X_SCALAR: &str = "5b478619804f4938d361fbba3a20648725222f0a54cc4c876139efe7d9a21786";
    const Y_SCALAR: &str = "766770dad8c8eecba936823c0aed044b8c3c4f7655e8beec44a15dcbcaf78e5e";
    const X: &str = "04a6db23d001723fb01fcfc9d08746c3c2a0a3feff8635d29cad2853e7358623425cf39712e928054561ba71e2dc11f300f1760e71eb177021a8f85e78689071cd";
    const Y: &str = "04390d29bf185c3abf99f150ae7c13388c82b6be0c07b1b8d90d26853e84374bbdc82becdb978ca3792f472424106a2578012752c11938fcf60a41df75ff7cf947";
    const KE: &str = "ea3276d68334576097e04b19ee5a3a8b";
    const CA: &str = "71d9412779b6c45a2c615c9df3f1fd93dc0aaf63104da8ece4aa1b5a3a415fea";
    const CB: &str = "095dc0400355cc233fde7437811815b3c1524aae80fd4e6810cf531cf11d20e3";

    fn scalar(s: &str) -> Scalar {
        scalar_from(&hex_array(s)).unwrap()
    }

    #[test]
    fn m_and_n_are_the_spec_points() {
        // The compressed forms from the draft decompress to the constants used here.
        let m = AffinePoint::from_sec1_bytes(&hex(
            "02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f",
        ))
        .unwrap();
        assert_eq!(m.to_sec1_point(false).as_bytes(), &M[..]);
        let n = AffinePoint::from_sec1_bytes(&hex(
            "03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49",
        ))
        .unwrap();
        assert_eq!(n.to_sec1_point(false).as_bytes(), &N[..]);
    }

    #[test]
    fn draft01_vectors() {
        let w0: [u8; 32] = hex_array(W0);
        let w1: [u8; 32] = hex_array(W1);
        assert_eq!(to_hex(&l_of(&w1).unwrap()), L);

        let prover = Prover::with_x(CONTEXT, &w0, &w1, scalar(X_SCALAR)).unwrap();
        assert_eq!(to_hex(&prover.pa()), X);
        let verifier = Verifier::with_y(CONTEXT, &w0, &hex_array(L), scalar(Y_SCALAR)).unwrap();
        assert_eq!(to_hex(&verifier.pb()), Y);

        let vk = verifier.respond(&hex(X)).unwrap();
        assert_eq!(to_hex(&vk.cb), CB);
        let confirmed = prover.finish(&hex(Y), &hex(CB)).unwrap();
        assert_eq!(to_hex(&confirmed.ca), CA);
        assert_eq!(to_hex(&confirmed.ke), KE);
        assert_eq!(to_hex(&vk.confirm(&confirmed.ca).unwrap()), KE);
    }

    #[test]
    fn wrong_confirmation_and_points() {
        let w0: [u8; 32] = hex_array(W0);
        let w1: [u8; 32] = hex_array(W1);
        let prover = Prover::with_x(CONTEXT, &w0, &w1, scalar(X_SCALAR)).unwrap();
        let mut cb = hex(CB);
        cb[0] ^= 1;
        assert_eq!(prover.finish(&hex(Y), &cb).err(), Some(Error::Confirmation));
        let prover = Prover::with_x(CONTEXT, &w0, &w1, scalar(X_SCALAR)).unwrap();
        let mut y = hex(Y);
        y[64] ^= 1;
        assert_eq!(prover.finish(&y, &hex(CB)).err(), Some(Error::InvalidKey));
        let prover = Prover::with_x(CONTEXT, &w0, &w1, scalar(X_SCALAR)).unwrap();
        assert_eq!(prover.finish(&[0u8], &hex(CB)).err(), Some(Error::InvalidKey));
        // pB = w0·N would make Y - w0·N the identity.
        let prover = Prover::with_x(CONTEXT, &w0, &w1, scalar(X_SCALAR)).unwrap();
        let w0n = point_bytes(&(point_from(&N).unwrap() * scalar(W0))).unwrap();
        assert_eq!(prover.finish(&w0n, &hex(CB)).err(), Some(Error::InvalidKey));
        let vk = Verifier::with_y(CONTEXT, &w0, &hex_array(L), scalar(Y_SCALAR))
            .unwrap()
            .respond(&hex(X))
            .unwrap();
        assert_eq!(vk.confirm(&[0u8; 32]), Err(Error::Confirmation));
        assert!(Prover::new(CONTEXT, &[0xff; 32], &w1).is_err());
    }

    #[test]
    fn passcode_round_trip() {
        let salt = b"SPAKE2P Key Salt";
        let (w0, w1) = w0_w1(20202021, salt, 1000);
        let v = verifier(20202021, salt, 1000);
        assert_eq!(&v[..32], &w0);
        assert_eq!(&v[32..], &l_of(&w1).unwrap());

        let ctx = context(b"request", b"response");
        let prover = Prover::new(&ctx, &w0, &w1).unwrap();
        let device = Verifier::from_verifier(&ctx, &v).unwrap();
        let vk = device.respond(&prover.pa()).unwrap();
        let confirmed = prover.finish(&device.pb(), &vk.cb).unwrap();
        assert_eq!(vk.confirm(&confirmed.ca).unwrap(), confirmed.ke);

        // A wrong passcode fails at cB.
        let (bw0, bw1) = w0_w1(20202022, salt, 1000);
        let prover = Prover::new(&ctx, &bw0, &bw1).unwrap();
        let device = Verifier::from_verifier(&ctx, &v).unwrap();
        let vk = device.respond(&prover.pa()).unwrap();
        assert_eq!(
            prover.finish(&device.pb(), &vk.cb).err(),
            Some(Error::Confirmation)
        );
    }

    #[test]
    fn chip_test_verifier() {
        // The test verifier of connectedhomeip's examples (CHIP_DEVICE_CONFIG_USE_TEST_SPAKE2P):
        // passcode 20202021, salt "SPAKE2P Key Salt", 1000 iterations.
        let v = verifier(20202021, b"SPAKE2P Key Salt", 1000);
        assert_eq!(
            to_hex(&v),
            "b96170aae803346884724fe9a3b287c30330c2a660375d17bb205a8cf1aecb350457f8ab79ee253ab6a8e46bb09e543ae422736de501e3db37d441fe344920d09548e4c18240630c4ff4913c53513839b7c07fcc0627a1b8573a149fcd1fa466cf"
        );
    }

    #[test]
    fn reduction_matches_big_integer_arithmetic() {
        // 2^320 - 1 mod n, computed independently (Python big integers).
        let r = reduce_40(&[0xff; 40]);
        assert_eq!(
            to_hex(&scalar_bytes(&r)),
            "fffffffe00000001431905529c0166cd22159165b6faae70f756a571fc632550"
        );
        // The first half of the CHIP test verifier's PBKDF2 output, reduced (hashlib).
        let (w0, _) = w0_w1(20202021, b"SPAKE2P Key Salt", 1000);
        assert_eq!(
            to_hex(&w0),
            "b96170aae803346884724fe9a3b287c30330c2a660375d17bb205a8cf1aecb35"
        );
    }
}
