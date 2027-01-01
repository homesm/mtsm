//! Device attestation against connectedhomeip's commissioner DUT vectors
//! (credentials/development/commissioner_dut, run as TestCommissionerDUTVectors.cpp runs them)
//! and its test DAC/PAI/PAA certificates (credentials/test/attestation).

// Test code may unwrap and panic (clippy.toml allows it in #[test] functions; this covers
// the helpers too).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::{SystemTime, UNIX_EPOCH};

use mtsm_crypto::attestation::{
    self, AttestationInput, CertificationDeclaration, Failure, PaaStore, build_elements, sign_cms,
};
use mtsm_crypto::x509::Certificate;
use mtsm_crypto::{KeyPair, rand};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

/// Cases connectedhomeip treats as successes for a commissioner: the checks need the DCL
/// (device type, certificate id, software version) or the fields are to be ignored (6.3.1).
const COMMISSIONER_SUCCESS: &[&str] = &[
    "struct_cd_device_type_id_mismatch",
    "struct_cd_security_info_wrong",
    "struct_cd_security_level_wrong",
    "struct_cd_version_number_wrong",
    "struct_cd_cert_id_mismatch",
];

struct Case {
    name: &'static str,
    success: bool,
    pid: u16,
    dac: Vec<u8>,
    pai: Vec<u8>,
    cd: Vec<u8>,
    key: Vec<u8>,
}

fn cases() -> Vec<Case> {
    include_str!("data/commissioner_dut.txt")
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let p: Vec<&'static str> = l.split('|').collect();
            Case {
                name: p[0],
                success: p[1] == "1" || COMMISSIONER_SUCCESS.contains(&p[0]),
                pid: p[2].parse().unwrap(),
                dac: hex(p[3]),
                pai: hex(p[4]),
                cd: hex(p[5]),
                key: hex(p[6]),
            }
        })
        .collect()
}

fn run(case: &Case, store: &PaaStore) -> attestation::AttestationReport {
    let nonce: [u8; 32] = rand::array();
    let challenge: [u8; 16] = rand::array();
    let elements = build_elements(&case.cd, &nonce, 0, None);
    // The secp256k1 case cannot be signed with a P-256 key; any signature will do, since the
    // DAC must be refused before it matters.
    let key =
        KeyPair::from_secret(&case.key.clone().try_into().unwrap()).unwrap_or_else(|_| KeyPair::generate());
    let signature = key.sign_parts(&[&elements, &challenge]).unwrap();
    let input = AttestationInput {
        dac: &case.dac,
        pai: &case.pai,
        elements: &elements,
        signature: &signature,
        challenge: &challenge,
        nonce: &nonce,
        vendor_id: 0xFFF1,
        product_id: case.pid,
    };
    attestation::verify(&input, store, Some(now()))
}

fn is_cd_failure(f: &Failure) -> bool {
    matches!(
        f,
        Failure::CdMalformed(_)
            | Failure::CdSignerUnknown
            | Failure::CdSignatureInvalid
            | Failure::CdTestKeyOfficial
            | Failure::CdFormatVersion(_)
            | Failure::CdCertificationTypeReserved(_)
            | Failure::CdVendorIdMismatch { .. }
            | Failure::CdProductIdMismatch { .. }
            | Failure::CdDacVendorIdMismatch
            | Failure::CdPaiVendorIdMismatch
            | Failure::CdDacProductIdMismatch
            | Failure::CdPaiProductIdMismatch
            | Failure::CdPaaNotAuthorized
    )
}

#[test]
fn commissioner_dut_vectors() {
    let store = PaaStore::bundled();
    let all = cases();
    assert_eq!(all.len(), 159);
    let mut wrong = Vec::new();
    for case in &all {
        let report = run(case, &store);
        // MTSM_SHOW_DUT=1 prints the failures of every vector.
        if std::env::var_os("MTSM_SHOW_DUT").is_some() {
            eprintln!("{}: {:?}", case.name, report.failures);
        }
        // Failures must come from the part the vector breaks.
        if case.name.starts_with("struct_cd_") {
            assert!(
                report.failures.iter().all(is_cd_failure),
                "{}: {:?}",
                case.name,
                report.failures
            );
        }
        if case.name == "invalid_paa" {
            assert!(report.failures.contains(&Failure::PaaNotFound));
        }
        if report.ok != case.success {
            wrong.push(format!(
                "{}: expected {}, got {:?}",
                case.name,
                if case.success { "success" } else { "failure" },
                report
                    .failures
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            ));
        }
        if report.ok {
            // Every SDK vector chains to a test PAA and uses the test CD key.
            assert!(
                report.paa_is_test && report.cd_signed_by_test_key,
                "{}",
                case.name
            );
            assert!(!report.ok_for_production());
            assert!(report.dac_vendor_id.is_some(), "{}", case.name);
            assert!(report.dac_public_key.is_some());
            assert!(report.declaration.is_some());
        }
    }
    assert!(
        wrong.is_empty(),
        "{} mismatches:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn commissioner_dut_vectors_without_test_roots() {
    // As TestCommissionerDUTVectorsNoTestKeys: nothing passes with production trust only.
    let store = PaaStore::production();
    for case in cases() {
        let report = run(&case, &store);
        assert!(!report.ok_for_production(), "{}", case.name);
        if case.success {
            assert_eq!(report.failures, vec![Failure::PaaNotFound], "{}", case.name);
        }
    }
}

fn chip_certs() -> Vec<(&'static str, Vec<u8>, Vec<u8>)> {
    include_str!("data/chip_attestation.txt")
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let p: Vec<&str> = l.split('|').collect();
            (p[0], hex(p[1]), if p[2] == "-" { Vec::new() } else { hex(p[2]) })
        })
        .collect()
}

fn test_cd(vendor_id: u16, product_ids: Vec<u16>, certification_type: u8) -> Vec<u8> {
    let cd = CertificationDeclaration {
        format_version: 1,
        vendor_id,
        product_ids,
        device_type_id: 0x0016,
        certificate_id: "ZIG20142ZB330003-24".into(),
        security_level: 0,
        security_information: 0,
        version_number: 0x2694,
        certification_type,
        dac_origin_vendor_id: None,
        dac_origin_product_id: None,
        authorized_paa_list: None,
    };
    // The Matter test CD signing key (spec Appendix F).
    let key = KeyPair::from_secret(
        &hex("aef3484116e9481ec57be0472df41bf499064e5024ad869eca5e889802d48075")
            .try_into()
            .unwrap(),
    )
    .unwrap();
    sign_cms(&cd.encode(), &attestation::CD_SIGNERS[0].key_id, &key).unwrap()
}

#[test]
fn chip_test_dac_chain() {
    let certs = chip_certs();
    let get = |n: &str| certs.iter().find(|(name, _, _)| *name == n).unwrap();
    let (_, dac, dac_key) = get("Chip-Test-DAC-FFF1-8000-0000");
    let (_, pai, _) = get("Chip-Test-PAI-FFF1-8000");
    let (_, paa, _) = get("Chip-Test-PAA-FFF1");
    let d = Certificate::parse(dac).unwrap();
    let p = Certificate::parse(pai).unwrap();
    let a = Certificate::parse(paa).unwrap();
    d.verify_signed_by(&p.public_key).unwrap();
    p.verify_signed_by(&a.public_key).unwrap();
    a.verify_signed_by(&a.public_key).unwrap();
    assert_eq!(d.subject_vid_pid().unwrap().product_id, Some(0x8000));
    assert_eq!(p.subject_vid_pid().unwrap().vendor_id, Some(0xFFF1));
    let key = KeyPair::from_secret(&dac_key.clone().try_into().unwrap()).unwrap();
    assert_eq!(key.public(), d.public_key);

    let nonce: [u8; 32] = rand::array();
    let challenge: [u8; 16] = rand::array();
    let cd = test_cd(0xFFF1, vec![0x8000, 0x8001], 0);
    let elements = build_elements(&cd, &nonce, 1234, Some(b"firmware"));
    let signature = key.sign_parts(&[&elements, &challenge]).unwrap();
    let input = AttestationInput {
        dac,
        pai,
        elements: &elements,
        signature: &signature,
        challenge: &challenge,
        nonce: &nonce,
        vendor_id: 0xFFF1,
        product_id: 0x8000,
    };
    let store = PaaStore::bundled();
    let report = attestation::verify(&input, &store, Some(now()));
    assert!(report.ok, "{:?}", report.failures);
    assert_eq!(report.timestamp, Some(1234));
    assert_eq!(report.firmware_info.as_deref(), Some(&b"firmware"[..]));
    assert_eq!(report.dac_product_id, Some(0x8000));
    assert_eq!(report.paa_key_id.as_ref().map(|k| &k[..]), a.subject_key_id);

    // Without a clock the DAC's validity is not checked against it; far in the past it fails.
    assert!(attestation::verify(&input, &store, None).ok);
    let early = attestation::verify(&input, &store, Some(0));
    assert_eq!(early.failures, vec![Failure::DacNotYetValid]);

    // A different nonce, challenge, product or vendor.
    let other_nonce: [u8; 32] = rand::array();
    let r = attestation::verify(
        &AttestationInput {
            nonce: &other_nonce,
            ..input
        },
        &store,
        None,
    );
    assert_eq!(r.failures, vec![Failure::NonceMismatch]);
    let other_challenge: [u8; 16] = rand::array();
    let r = attestation::verify(
        &AttestationInput {
            challenge: &other_challenge,
            ..input
        },
        &store,
        None,
    );
    assert_eq!(r.failures, vec![Failure::AttestationSignatureInvalid]);
    let r = attestation::verify(
        &AttestationInput {
            product_id: 0x8002,
            ..input
        },
        &store,
        None,
    );
    assert_eq!(r.failures, vec![Failure::CdProductIdMismatch { device: 0x8002 }]);
    let r = attestation::verify(
        &AttestationInput {
            vendor_id: 0xFFF2,
            ..input
        },
        &store,
        None,
    );
    assert_eq!(
        r.failures,
        vec![Failure::CdVendorIdMismatch {
            cd: 0xFFF1,
            device: 0xFFF2
        }]
    );
    // A PAI from another chain.
    let (_, other_pai, _) = get("Chip-Test-PAI-FFF2-8001");
    let r = attestation::verify(
        &AttestationInput {
            pai: other_pai,
            ..input
        },
        &store,
        None,
    );
    assert!(!r.ok);
    // An official CD signed with the test key.
    let official = test_cd(0xFFF1, vec![0x8000], 2);
    let elements = build_elements(&official, &nonce, 0, None);
    let signature = key.sign_parts(&[&elements, &challenge]).unwrap();
    let r = attestation::verify(
        &AttestationInput {
            elements: &elements,
            signature: &signature,
            ..input
        },
        &store,
        None,
    );
    assert_eq!(r.failures, vec![Failure::CdTestKeyOfficial]);
    // An empty store.
    let r = attestation::verify(&input, &PaaStore::empty(), None);
    assert_eq!(r.failures, vec![Failure::PaaNotFound]);
    // Garbage certificates.
    let r = attestation::verify(
        &AttestationInput {
            dac: &dac[..100],
            ..input
        },
        &store,
        None,
    );
    assert!(matches!(r.failures[..], [Failure::DacFormat(_)]));
}

#[test]
fn added_roots() {
    let certs = chip_certs();
    let (_, paa, _) = certs
        .iter()
        .find(|(n, _, _)| *n == "Chip-Test-PAA-NoVID")
        .unwrap();
    let mut store = PaaStore::empty();
    store.add_der(paa, true).unwrap();
    store.add_der(paa, true).unwrap();
    assert_eq!(store.len(), 1);
    let skid = Certificate::parse(paa).unwrap().subject_key_id.unwrap().to_vec();
    assert!(store.lookup(&skid).unwrap().test);
    // A leaf certificate is not a root.
    let (_, dac, _) = certs
        .iter()
        .find(|(n, _, _)| *n == "Chip-Test-DAC-FFF1-8000-0000")
        .unwrap();
    assert!(store.add_der(dac, false).is_err());
    assert!(store.add_der(&[0x30, 0x00], false).is_err());
}

#[test]
fn cd_signing_certificates() {
    // connectedhomeip credentials/development/cd-certs: the built-in signer table matches the
    // certificates, and the CSA keys chain to the CSA CD root.
    let certs = chip_certs();
    let signers: Vec<_> = certs
        .iter()
        .filter(|(n, _, _)| n.starts_with("CSA_Matter_CD_Signing_Key") || *n == "Chip-Test-CD-Cert")
        .collect();
    assert_eq!(signers.len(), 6);
    for (name, der, _) in signers {
        let c = Certificate::parse(der).unwrap();
        let s = PaaStore::empty()
            .cd_signer(c.subject_key_id.unwrap())
            .unwrap_or_else(|| panic!("{name}"));
        assert_eq!(s.public_key, c.public_key, "{name}");
        assert_eq!(s.test, *name == "Chip-Test-CD-Cert", "{name}");
        let mut store = PaaStore::empty();
        assert_eq!(store.add_cd_signer_der(der).is_ok(), !s.test, "{name}");
    }
    let (_, root, _) = certs
        .iter()
        .find(|(n, _, _)| *n == "CSA_Matter_Certificate_and_Testing_Root.cert")
        .unwrap();
    assert!(PaaStore::empty().add_cd_signer_der(root).is_err());
}

/// `paa` with its notAfter replaced by the 15-character GeneralizedTime `not_after`, re-signed.
fn resign_paa(paa: &[u8], key: &KeyPair, not_after: &[u8; 15]) -> Vec<u8> {
    use mtsm_crypto::der;
    let outer = der::parse_one(paa).unwrap();
    let mut r = der::Reader::new(outer.value);
    let tbs = r.read().unwrap();
    let alg = r.read().unwrap();
    let mut tbs = tbs.raw.to_vec();
    // notAfter is the last GeneralizedTime of the TBSCertificate.
    let last = tbs
        .windows(17)
        .rposition(|w| w[..2] == [0x18, 0x0f] && w[2..].iter().all(u8::is_ascii_alphanumeric))
        .unwrap();
    tbs[last + 2..last + 17].copy_from_slice(not_after);
    let sig = mtsm_crypto::signature_to_der(&key.sign(&tbs).unwrap());
    let mut w = der::Writer::new();
    w.sequence(|w| {
        w.raw(&tbs).raw(alg.raw).bit_string_octets(&sig);
    });
    w.into_bytes()
}

#[test]
fn resigned_paa_with_the_same_key() {
    let certs = chip_certs();
    let get = |n: &str| certs.iter().find(|(name, _, _)| *name == n).unwrap();
    let (_, dac, dac_key) = get("Chip-Test-DAC-FFF1-8000-0000");
    let (_, pai, _) = get("Chip-Test-PAI-FFF1-8000");
    let (_, paa, paa_key) = get("Chip-Test-PAA-FFF1");
    let paa_key = KeyPair::from_secret(&paa_key.clone().try_into().unwrap()).unwrap();
    // A copy whose validity ends the second the DAC was issued (2021-06-28T14:23:43Z); X.509
    // path validation counts notAfter itself as expired.
    let expired = resign_paa(paa, &paa_key, b"20210628142343Z");
    let e = Certificate::parse(&expired).unwrap();
    e.verify_signed_by(&paa_key.public()).unwrap();

    let key = KeyPair::from_secret(&dac_key.clone().try_into().unwrap()).unwrap();
    let nonce: [u8; 32] = rand::array();
    let challenge: [u8; 16] = rand::array();
    let cd = test_cd(0xFFF1, vec![0x8000], 0);
    let elements = build_elements(&cd, &nonce, 0, None);
    let signature = key.sign_parts(&[&elements, &challenge]).unwrap();
    let input = AttestationInput {
        dac,
        pai,
        elements: &elements,
        signature: &signature,
        challenge: &challenge,
        nonce: &nonce,
        vendor_id: 0xFFF1,
        product_id: 0x8000,
    };
    let mut only_expired = PaaStore::empty();
    only_expired.add_der(&expired, true).unwrap();
    let r = attestation::verify(&input, &only_expired, None);
    assert!(
        matches!(r.failures[..], [Failure::ChainInvalid(_)]),
        "{:?}",
        r.failures
    );
    let mut both = only_expired.clone();
    both.add_der(paa, true).unwrap();
    assert_eq!(both.len(), 2);
    let r = attestation::verify(&input, &both, None);
    assert!(r.ok, "{:?}", r.failures);
}
