//! Operational certificate vectors from connectedhomeip (CHIPCert_test_vectors.cpp: TLV and the
//! signed DER) and matter.js (TestCertificates.ts: TLV of real ecosystems' certificates, some with
//! their TBSCertificate DER), see tests/data/opcerts.txt and PROVENANCE.md.

// Test code may unwrap and panic (clippy.toml allows it in #[test] functions; this covers
// the helpers too).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use mtsm_crypto::cert::{self, DnAttr, MatterCert};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Vector {
    origin: &'static str,
    name: &'static str,
    tlv: Option<Vec<u8>>,
    tbs: Option<Vec<u8>>,
    der: Option<Vec<u8>>,
}

fn vectors() -> Vec<Vector> {
    include_str!("data/opcerts.txt")
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let p: Vec<&str> = l.split('|').collect();
            let opt = |s: &str| if s == "-" { None } else { Some(hex(s)) };
            Vector {
                origin: p[0],
                name: p[1],
                tlv: opt(p[2]),
                tbs: opt(p[3]),
                der: opt(p[4]),
            }
        })
        .collect()
}

fn decoded() -> Vec<(&'static str, &'static str, MatterCert)> {
    vectors()
        .into_iter()
        .filter_map(|v| {
            let c = match (&v.tlv, &v.der) {
                (Some(t), _) => MatterCert::decode_tlv(t).unwrap(),
                (None, Some(d)) => MatterCert::from_der(d).unwrap(),
                _ => return None,
            };
            Some((v.origin, v.name, c))
        })
        .collect()
}

#[test]
fn tlv_and_der_conversions() {
    let mut checked = 0;
    for v in vectors() {
        let ctx = format!("{}/{}", v.origin, v.name);
        match (&v.tlv, &v.der) {
            (Some(tlv), der) => {
                let c = MatterCert::decode_tlv(tlv).unwrap_or_else(|e| panic!("{ctx}: {e}"));
                assert_eq!(&c.encode_tlv(), tlv, "{ctx}: TLV re-encoding");
                if let Some(tbs) = &v.tbs {
                    assert_eq!(&c.tbs_der().unwrap(), tbs, "{ctx}: TBS DER");
                }
                let full = c.to_der().unwrap();
                if let Some(der) = der {
                    assert_eq!(&full, der, "{ctx}: signed DER");
                }
                let back = MatterCert::from_der(&full).unwrap_or_else(|e| panic!("{ctx}: from DER: {e}"));
                assert_eq!(back, c, "{ctx}: DER -> TLV");
                assert_eq!(&back.encode_tlv(), tlv, "{ctx}: DER -> TLV bytes");
                checked += 1;
            }
            (None, Some(der)) => {
                let c = MatterCert::from_der(der).unwrap_or_else(|e| panic!("{ctx}: {e}"));
                assert_eq!(&c.to_der().unwrap(), der, "{ctx}: DER round trip");
                assert_eq!(MatterCert::decode_tlv(&c.encode_tlv()).unwrap(), c);
                checked += 1;
            }
            _ => {}
        }
    }
    assert!(checked >= 47, "{checked}");
}

#[test]
fn signatures_verify() {
    let all = decoded();
    let mut verified = 0;
    for (origin, name, c) in &all {
        // The network identity vector (PDCID01) has no key identifiers.
        let Some(akid) = c.authority_key_id() else {
            continue;
        };
        // The issuer is the certificate of the same origin (and set) whose SKID is the AKID.
        let set = name.rsplit_once('/').map(|(s, _)| s).unwrap_or("");
        let issuer = all
            .iter()
            .find(|(o, n, i)| {
                o == origin
                    && i.subject_key_id() == Some(akid)
                    && n.rsplit_once('/').map(|(s, _)| s).unwrap_or("") == set
            })
            .map(|(_, _, i)| i);
        let Some(issuer) = issuer else { continue };
        c.verify_signed_by(&issuer.public_key)
            .unwrap_or_else(|e| panic!("{origin}/{name}: {e}"));
        verified += 1;
        // A wrong key fails.
        let other = all
            .iter()
            .find(|(_, _, o)| o.public_key != issuer.public_key)
            .unwrap();
        assert!(c.verify_signed_by(&other.2.public_key).is_err());
    }
    assert!(verified >= 40, "{verified}");
}

#[test]
fn matter_js_chains_validate() {
    let all = decoded();
    let sets: Vec<&str> = all
        .iter()
        .filter(|(o, n, _)| *o == "matterjs" && n.ends_with("/ROOT"))
        .map(|(_, n, _)| n.trim_end_matches("/ROOT"))
        .collect();
    assert!(sets.len() >= 10);
    for set in sets {
        let get = |kind: &str| {
            all.iter()
                .find(|(o, n, _)| *o == "matterjs" && *n == format!("{set}/{kind}"))
                .map(|(_, _, c)| c)
        };
        let root = get("ROOT").unwrap();
        let icac = get("ICAC");
        let noc = get("NOC").unwrap();
        root.validate_rcac().unwrap_or_else(|e| panic!("{set} root: {e}"));
        if let Some(i) = icac {
            i.validate_icac(root)
                .unwrap_or_else(|e| panic!("{set} icac: {e}"));
        }
        // One set has its NOC signed by the root although an ICAC exists; the issuer is found
        // by the authority key identifier.
        noc.validate_noc(root, icac)
            .unwrap_or_else(|e| panic!("{set} noc: {e}"));
        cert::verify_chain(noc, icac, root).unwrap();
    }
}

#[test]
fn external_chain_validates() {
    let all = decoded();
    let get = |n: &str| &all.iter().find(|(_, name, _)| *name == n).unwrap().2;
    let (r, i, n) = (get("external/RCAC"), get("external/ICAC"), get("external/NOC"));
    cert::verify_chain(n, Some(i), r).unwrap();
    assert_eq!(i.issuer_rcac_id(), r.rcac_id());
    assert_eq!(n.issuer_icac_id(), i.icac_id());
}

#[test]
fn three_cats_tbs() {
    // matter.js "generates the correct ASN1 bytes with three different CASE Authenticated Tags".
    let all = decoded();
    let base = &all
        .iter()
        .find(|(_, n, _)| *n == "General Test Certificates/NOC")
        .unwrap()
        .2;
    let mut c = base.clone();
    c.subject.retain(|a| !matches!(a, DnAttr::NocCat(_)));
    c.subject
        .extend([0x1234_5678, 0x5678_9012, 0x9012_3456].map(DnAttr::NocCat));
    let expected = vectors()
        .into_iter()
        .find(|v| v.name == "cat3/NOC_TBS")
        .unwrap()
        .tbs
        .unwrap();
    assert_eq!(c.tbs_der().unwrap(), expected);
    assert_eq!(c.cats(), vec![0x1234_5678, 0x5678_9012, 0x9012_3456]);
    // A fourth CAT is refused by NOC validation.
    c.subject.push(DnAttr::NocCat(0x1111_0001));
    assert!(cert::validate_cats(&c.cats()).is_err());
}

#[test]
fn spec_icac_fields() {
    // matter.js CertificatesTest "decodes a correct ICAC cert" (Matter 1.2 specification vector).
    let all = decoded();
    let c = &all
        .iter()
        .find(|(_, n, _)| *n == "Matter 1.2 Specification Certificates/ICAC")
        .unwrap()
        .2;
    assert_eq!(c.serial, [45, 180, 68, 133, 86, 65, 174, 223]);
    assert_eq!(c.issuer_rcac_id(), Some(14612714909889200129));
    assert_eq!(c.icac_id(), Some(14612714909889200131));
    assert_eq!((c.not_before, c.not_after), (656087023, 1287239022));
    assert_eq!(
        c.key_usage(),
        Some(cert::key_usage::KEY_CERT_SIGN | cert::key_usage::CRL_SIGN)
    );
    assert_eq!(c.basic_constraints(), Some((true, None)));
    assert_eq!(
        c.subject_key_id().unwrap(),
        &[
            83, 82, 215, 5, 158, 156, 21, 165, 8, 144, 104, 98, 134, 72, 1, 162, 159, 31, 65, 211
        ]
    );
}

#[test]
fn misordered_tlv_is_refused() {
    let all = vectors();
    let tlv = all
        .iter()
        .find(|v| v.name == "Root01")
        .unwrap()
        .tlv
        .clone()
        .unwrap();
    // Root01 starts 15 30 01 08 <serial> 24 02 01: move the signature algorithm before the serial.
    let mut swapped = vec![0x15, 0x24, 0x02, 0x01];
    swapped.extend_from_slice(&tlv[1..12]);
    swapped.extend_from_slice(&tlv[15..]);
    assert!(MatterCert::decode_tlv(&swapped).is_err());
    assert!(MatterCert::decode_tlv(&tlv).is_ok());
}

#[test]
fn chip_error_vector_is_refused() {
    // CHIPCert_test_vectors.cpp sTestCert_Node01_01_Err01_Chip: a subject tag replaced by an
    // invalid one (0x30 0x04 -> 0x50 0xee 0x04).
    let all = vectors();
    let v = all.iter().find(|v| v.name == "Node01_01").unwrap();
    let mut tlv = v.tlv.clone().unwrap();
    let pos = tlv.windows(3).position(|w| w == [0x30, 0x04, 0x14]).unwrap();
    tlv.splice(pos..pos + 2, [0x50, 0xee, 0x04]);
    assert!(MatterCert::decode_tlv(&tlv).is_err());
}

#[test]
fn der_that_cannot_round_trip_is_refused() {
    let all = vectors();
    let der = all
        .iter()
        .find(|v| v.name == "Root01")
        .unwrap()
        .der
        .clone()
        .unwrap();
    // A PrintableString-tagged Matter attribute is not representable.
    let mut bad = der.clone();
    let pos = bad
        .windows(4)
        .position(|w| w == [0x7c, 0x01, 0x04, 0x0c])
        .unwrap();
    bad[pos + 3] = 0x13;
    assert!(MatterCert::from_der(&bad).is_err());
    // Lower-case hex in a Matter attribute is refused.
    let mut bad = der.clone();
    let pos = bad.windows(4).position(|w| w == *b"CACA").unwrap();
    bad[pos] = b'c';
    assert!(MatterCert::from_der(&bad).is_err());
    // Truncated input.
    assert!(MatterCert::from_der(&der[..der.len() - 1]).is_err());
}
