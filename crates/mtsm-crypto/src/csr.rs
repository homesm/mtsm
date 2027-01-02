//! PKCS#10 certificate signing requests (RFC 2986) as Matter uses them (spec 6.4.7, 11.18.5.6):
//! the node's operational public key arrives in a CSR inside the NOCSR elements.

use crate::der::{self, oid};
use crate::{Error, KeyPair, PUBLIC_KEY_LEN, Result};

/// Largest CSR accepted (the NOCSR response that carries it is at most 900 bytes).
pub const MAX_CSR_LEN: usize = 900;

/// The public key of a DER CSR, after checking that the CSR's own signature verifies with it.
pub fn public_key_of(csr: &[u8]) -> Result<[u8; PUBLIC_KEY_LEN]> {
    if csr.len() > MAX_CSR_LEN {
        return Err(Error::TooLong);
    }
    let outer = der::parse_one(csr).map_err(|_| Error::Csr("not DER"))?;
    if outer.tag != der::SEQUENCE {
        return Err(Error::Csr("not a SEQUENCE"));
    }
    let mut r = der::Reader::new(outer.value);
    let info = r
        .expect_element(der::SEQUENCE)
        .map_err(|_| Error::Csr("request info"))?;
    let alg = r
        .expect(der::SEQUENCE)
        .map_err(|_| Error::Csr("signature algorithm"))?;
    let sig = r.expect(der::BIT_STRING).map_err(|_| Error::Csr("signature"))?;
    r.finish().map_err(|_| Error::Csr("trailing data"))?;

    let mut a = der::Reader::new(alg);
    if a.expect(der::OID).ok() != Some(oid::ECDSA_WITH_SHA256) {
        return Err(Error::Csr("signature algorithm is not ecdsa-with-SHA256"));
    }

    let mut i = der::Reader::new(info.value);
    let version = i.expect(der::INTEGER).map_err(|_| Error::Csr("version"))?;
    if version != [0] {
        return Err(Error::Csr("version is not 1"));
    }
    i.expect(der::SEQUENCE).map_err(|_| Error::Csr("subject"))?;
    let mut spki = der::Reader::new(
        i.expect(der::SEQUENCE)
            .map_err(|_| Error::Csr("public key info"))?,
    );
    let mut key_alg = der::Reader::new(
        spki.expect(der::SEQUENCE)
            .map_err(|_| Error::Csr("public key algorithm"))?,
    );
    if key_alg.expect(der::OID).ok() != Some(oid::EC_PUBLIC_KEY) {
        return Err(Error::Csr("public key is not an EC key"));
    }
    if key_alg.expect(der::OID).ok() != Some(oid::PRIME256V1) {
        return Err(Error::Csr("public key is not on P-256"));
    }
    let (unused, key) = der::bit_string(
        spki.expect(der::BIT_STRING)
            .map_err(|_| Error::Csr("public key"))?,
    )
    .map_err(|_| Error::Csr("public key"))?;
    if unused != 0 {
        return Err(Error::Csr("public key"));
    }
    let public: [u8; PUBLIC_KEY_LEN] = key.try_into().map_err(|_| Error::Csr("public key length"))?;
    crate::validate_public_key(&public).map_err(|_| Error::Csr("public key is not a valid point"))?;
    // attributes [0] follow (RFC 2986 makes them mandatory, possibly empty); not interpreted.
    if let Some(t) = i.peek_tag()
        && t != der::context(0)
    {
        return Err(Error::Csr("attributes"));
    }

    let (unused, sig) = der::bit_string(sig).map_err(|_| Error::Csr("signature"))?;
    if unused != 0 {
        return Err(Error::Csr("signature"));
    }
    let sig = crate::signature_from_der(sig).map_err(|_| Error::Csr("signature encoding"))?;
    crate::verify(&public, info.raw, &sig).map_err(|_| Error::Csr("signature does not verify"))?;
    Ok(public)
}

/// A CSR for `key` with subject `O=CSR`, as matter.js and connectedhomeip make them.
pub fn build(key: &KeyPair) -> Result<Vec<u8>> {
    let mut info = der::Writer::with_capacity(128);
    info.sequence(|w| {
        w.small_integer(0);
        w.sequence(|w| {
            w.set(|w| {
                w.sequence(|w| {
                    w.oid(&[0x55, 0x04, 0x0a]).string(der::UTF8_STRING, "CSR");
                })
            })
        });
        w.sequence(|w| {
            w.sequence(|w| {
                w.oid(oid::EC_PUBLIC_KEY).oid(oid::PRIME256V1);
            });
            w.bit_string_octets(key.public_ref());
        });
        w.constructed(der::context(0), |_| {});
    });
    let info = info.into_bytes();
    let sig = crate::signature_to_der(&key.sign(&info)?);
    let mut w = der::Writer::with_capacity(info.len() + 90);
    w.sequence(|w| {
        w.raw(&info);
        w.sequence(|w| {
            w.oid(oid::ECDSA_WITH_SHA256);
        });
        w.bit_string_octets(&sig);
    });
    Ok(w.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{hex, hex_array};

    #[test]
    fn matter_js_request_info() {
        // matter.js CertificatesTest createCertificateSigningRequest (TEST_PRIVATE_KEY).
        let key = KeyPair::from_secret(&hex_array(
            "727F1005CBA47ED7822A9D930943621617CFD3B79D9AF528B801ECF9F1992204",
        ))
        .unwrap();
        assert_eq!(
            key.public().to_vec(),
            hex(
                "0462e2b6e1baff8d74a6fd8216c4cb67a3363a31e691492792e61aee610261481396725ef95e142686ba98f339b0ff65bc338bec7b9e8be0bdf3b2774982476220"
            )
        );
        let csr = build(&key).unwrap();
        let expected_info = hex(
            "3070020100300e310c300a060355040a0c034353523059301306072a8648ce3d020106082a8648ce3d0301070342000462e2b6e1baff8d74a6fd8216c4cb67a3363a31e691492792e61aee610261481396725ef95e142686ba98f339b0ff65bc338bec7b9e8be0bdf3b2774982476220a000",
        );
        let outer = der::parse_one(&csr).unwrap();
        let info = der::Reader::new(outer.value).read().unwrap();
        assert_eq!(info.raw, &expected_info[..]);
        assert_eq!(public_key_of(&csr).unwrap(), key.public());
    }

    #[test]
    fn rejects_bad_requests() {
        let key = KeyPair::generate();
        let csr = build(&key).unwrap();
        // Flip a bit of the public key: the signature no longer verifies (or the point is off curve).
        let mut bad = csr.clone();
        let pos = bad.windows(65).position(|w| w == key.public_ref()).unwrap();
        bad[pos + 40] ^= 1;
        assert!(public_key_of(&bad).is_err());
        // Flip a bit of the subject.
        let mut bad = csr.clone();
        let pos = bad.windows(3).position(|w| w == b"CSR").unwrap();
        bad[pos] = b'D';
        assert_eq!(public_key_of(&bad), Err(Error::Csr("signature does not verify")));
        assert!(public_key_of(&csr[..csr.len() - 2]).is_err());
        assert!(public_key_of(&[]).is_err());
        assert_eq!(public_key_of(&vec![0x30; MAX_CSR_LEN + 1]), Err(Error::TooLong));
        // The request info of one CSR with the signature of another.
        let other = build(&KeyPair::generate()).unwrap();
        let o = der::parse_one(&other).unwrap();
        let mut r = der::Reader::new(o.value);
        r.read().unwrap();
        r.read().unwrap();
        let other_sig = r.read().unwrap();
        let c = der::parse_one(&csr).unwrap();
        let mut r = der::Reader::new(c.value);
        let info = r.read().unwrap();
        let alg = r.read().unwrap();
        let mut w = der::Writer::new();
        w.sequence(|w| {
            w.raw(info.raw).raw(alg.raw).raw(other_sig.raw);
        });
        assert!(public_key_of(w.as_bytes()).is_err());
    }
}
