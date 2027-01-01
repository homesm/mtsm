//! Device attestation (Matter Core spec 6.2.3, 6.3, 11.18.4.7) and NOCSR verification
//! (11.18.4.9), following connectedhomeip's `DefaultDACVerifier`:
//!
//! - the DAC and PAI against their certificate profiles, their VendorID/ProductID, the
//!   attestation signature by the DAC key, the DAC validity now;
//! - the chain DAC → PAI → PAA as X.509 path validation checks it at the DAC's issuance time,
//!   with the PAA looked up by the PAI's authority key identifier in a [`PaaStore`];
//! - the attestation elements and nonce, and the certification declaration: its CMS envelope,
//!   the signature by a known CSA signing key, and its content against the device.
//!
//! [`verify`] collects every failure it can tell apart into an [`AttestationReport`]; whether a
//! test PAA or the test CD signing key may be trusted is the caller's policy, so they are only
//! flagged.

use std::fmt;

use mtsm_tlv::{Tag, Value, Writer, ctx};

use crate::der::{self, oid};
use crate::x509::{self, Certificate, VidPid};
use crate::{Error, KeyPair, PUBLIC_KEY_LEN, Result, SIGNATURE_LEN};

/// Largest attestation or NOCSR response elements (spec 11.18.4.7, RESP_MAX).
pub const MAX_ELEMENTS_LEN: usize = 900;
/// Length of the attestation and CSR nonces.
pub const NONCE_LEN: usize = 32;
/// Length of the attestation challenge (from the PASE session).
pub const CHALLENGE_LEN: usize = 16;
/// Most product ids in a certification declaration.
pub const MAX_PRODUCT_IDS: usize = 100;
/// Most entries in a certification declaration's authorized PAA list.
pub const MAX_AUTHORIZED_PAAS: usize = 10;
/// Length of a certification declaration's certificate id.
pub const CERTIFICATE_ID_LEN: usize = 19;
/// Most PAA roots [`PaaStore::add_der`] keeps (each holds its DER, at most 1 KiB).
pub const MAX_ADDED_ROOTS: usize = 1024;
/// Most CD signing keys [`PaaStore::add_cd_signer_der`] keeps.
pub const MAX_ADDED_CD_SIGNERS: usize = 64;

/// `certification_type` values (spec 6.3.1).
pub mod certification_type {
    pub const TEST: u8 = 0;
    pub const PROVISIONAL: u8 = 1;
    pub const OFFICIAL: u8 = 2;
}

// ---------------------------------------------------------------------------------------------
// Trust store

/// Production PAA roots of the DCL (connectedhomeip credentials/production/paa-root-certs),
/// concatenated DER; see PROVENANCE.md.
static PRODUCTION_ROOTS: &[u8] = include_bytes!("../data/paa-production.der");
/// Test-net PAA roots (credentials/development/paa-root-certs) not in the production list.
static TEST_ROOTS: &[u8] = include_bytes!("../data/paa-test.der");

/// The certificates of a blob of concatenated DER.
fn certs_in(blob: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut r = der::Reader::new(blob);
    std::iter::from_fn(move || {
        if r.is_empty() {
            None
        } else {
            r.read().ok().map(|e| e.raw)
        }
    })
}

/// A trusted PAA root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaaRoot<'a> {
    pub der: &'a [u8],
    /// From the test net or added as a test root.
    pub test: bool,
}

/// A key that may sign certification declarations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CdSigner {
    pub key_id: [u8; 20],
    pub public_key: [u8; PUBLIC_KEY_LEN],
    /// The Matter test CD signing key (spec Appendix F); for test and provisional CDs only.
    pub test: bool,
}

const fn signer(kid: &[u8], public: &[u8], test: bool) -> CdSigner {
    CdSigner {
        key_id: crate::hex_const(kid),
        public_key: crate::hex_const(public),
        test,
    }
}

/// The CD signing keys connectedhomeip and matter.js build in: the test key and CSA
/// "Certification Declaration Signing Key 001" to "005".
pub const CD_SIGNERS: [CdSigner; 6] = [
    signer(
        b"62fa823359acfaa9963e1cfa140addf504f37160",
        b"043c398922452b55caf389c25bd1bca4656952ccb90e8869249ad8474653014cbf95d687965e036b521c51037e6b8cedefca1eb44046694fa08882eed6519decbaa",
        true,
    ),
    signer(
        b"fe343f959947763b61ee4539131338494fe67d8e",
        b"04cdeee93e44f8b72be3d1a9c07e21968b9afff3b403f05e1669d7b1e5caee6fc7714b42e7e23695e92cd7635473a280ae688f37bb9489e11629b9b94ff7b09929",
        false,
    ),
    signer(
        b"dd04db585b214c1c581587e6568df487b6ddc701",
        b"04031937e8f94251045df27457bb46253ee3754e8c12ae28557d8027b9d4c356d91b408cff32275017b25f8c8ba20516d5c83af2b724128013dfcc8f95d200a90b",
        false,
    ),
    signer(
        b"471035e7c04eaaa8be7c4d4c13e3e4c20995a84b",
        b"049f575cd5fdb7521f10a4df31f073912b614728f2d37f5b6b96bc2cbf7c0b119690577d555d21a09660a8b082a339ea530f7a812d8693b56fd764185fabcd32f5",
        false,
    ),
    signer(
        b"f68603a3692e981072419ea1e1ab3854bd7795d3",
        b"047cfc8d8810a89cf4fa191778f2afec78f8517a97a3e57fc213bad888e3611e74ffb684bdeba8a68b25234a5c358f373bab9b6d304e1306dd7620a528d1161c0b",
        false,
    ),
    signer(
        b"637f2634ad62eafe6af662efb96f6fd2fcbffc2f",
        b"04438a52c662a2a6d72647f95eb753136ee4ae0fdb3aa9c16931426b3d0867f9103ae7d7a1b887e9f813a6f26f76bbcda93593787c12778ca8f2975dc45a2042f9",
        false,
    ),
];

/// Subject key identifier of the CSA "Matter Certification and Testing CA", the root of every
/// CD signing key.
const CSA_CD_ROOT_KEY_ID: [u8; 20] = crate::hex_const(b"97e469d0c50414c26fc701f77e947739098df6a5");
const CSA_CD_ROOT_PUBLIC: [u8; 65] = crate::hex_const(
    b"04384a3ac3aa5dbecb720fe6211d3cad48626ff711a0a4929fadd860f8e277ffc0de1f3eb6337a34847b5a3a056ea8710e9377eeedee251703fdd9350125cb8e48",
);
/// Validity of the CSA CD root (unix): 2022-07-07T19:28:04Z to 2122-06-13T19:28:04Z.
const CSA_CD_ROOT_VALIDITY: (i64, i64) = (1_657_222_084, 4_810_822_084);

/// The PAA roots and CD signing keys attestation trusts: the bundled roots (production, and
/// optionally the test net's) plus roots and keys added at run time (e.g. from the DCL).
#[derive(Clone, Debug, Default)]
pub struct PaaStore {
    production: bool,
    test: bool,
    added: Vec<(Vec<u8>, bool)>,
    cd_signers: Vec<CdSigner>,
}

impl PaaStore {
    /// The bundled production and test-net roots.
    pub fn bundled() -> PaaStore {
        PaaStore {
            production: true,
            test: true,
            ..PaaStore::default()
        }
    }

    /// The bundled production roots only.
    pub fn production() -> PaaStore {
        PaaStore {
            production: true,
            ..PaaStore::default()
        }
    }

    /// No roots at all.
    pub fn empty() -> PaaStore {
        PaaStore::default()
    }

    /// Adds a PAA root (DER). It must parse, be a CA and have a subject key identifier.
    pub fn add_der(&mut self, der: &[u8], test: bool) -> Result<()> {
        let c = Certificate::parse(der)?;
        if !c.is_ca() {
            return Err(Error::Certificate("PAA is not a CA"));
        }
        let skid = c
            .subject_key_id
            .ok_or(Error::Certificate("PAA without subject key identifier"))?;
        if self.added.iter().any(|(d, _)| d == der) {
            return Ok(());
        }
        if self.added.len() >= MAX_ADDED_ROOTS {
            return Err(Error::TooLong);
        }
        if skid.len() != 20 {
            return Err(Error::Certificate("PAA subject key identifier length"));
        }
        self.added.push((der.to_vec(), test));
        Ok(())
    }

    /// Adds a CD signing key from its certificate, which the CSA CD root must have issued.
    pub fn add_cd_signer_der(&mut self, der: &[u8]) -> Result<()> {
        let c = Certificate::parse(der)?;
        let kid: [u8; 20] = c
            .subject_key_id
            .and_then(|k| k.try_into().ok())
            .ok_or(Error::Certificate(
                "CD signer without a 20-byte subject key identifier",
            ))?;
        if kid == CSA_CD_ROOT_KEY_ID {
            return Err(Error::Certificate("the CSA CD root is not a CD signer"));
        }
        if c.authority_key_id != Some(&CSA_CD_ROOT_KEY_ID[..]) {
            return Err(Error::Certificate("CD signer not issued by the CSA CD root"));
        }
        if c.not_before < CSA_CD_ROOT_VALIDITY.0 || c.not_before > CSA_CD_ROOT_VALIDITY.1 {
            return Err(Error::Certificate(
                "CD signer issued outside the CSA CD root's validity",
            ));
        }
        c.verify_signed_by(&CSA_CD_ROOT_PUBLIC)?;
        if self.cd_signer(&kid).is_some() {
            return Ok(());
        }
        if self.cd_signers.len() >= MAX_ADDED_CD_SIGNERS {
            return Err(Error::TooLong);
        }
        self.cd_signers.push(CdSigner {
            key_id: kid,
            public_key: c.public_key,
            test: false,
        });
        Ok(())
    }

    /// Every root, production first.
    pub fn roots(&self) -> impl Iterator<Item = PaaRoot<'_>> {
        let production = certs_in(if self.production { PRODUCTION_ROOTS } else { &[] });
        let added = self.added.iter().map(|(d, t)| PaaRoot { der: d, test: *t });
        let test = certs_in(if self.test { TEST_ROOTS } else { &[] });
        production
            .map(|der| PaaRoot { der, test: false })
            .chain(added)
            .chain(test.map(|der| PaaRoot { der, test: true }))
    }

    pub fn len(&self) -> usize {
        self.roots().count()
    }

    pub fn is_empty(&self) -> bool {
        self.roots().next().is_none()
    }

    /// The first root whose subject key identifier is `key_id`.
    pub fn lookup(&self, key_id: &[u8]) -> Option<PaaRoot<'_>> {
        self.roots()
            .find(|r| Certificate::parse(r.der).ok().and_then(|c| c.subject_key_id) == Some(key_id))
    }

    /// Every root whose subject key identifier is `key_id`, production first.
    pub fn lookup_all<'s>(&'s self, key_id: &'s [u8]) -> impl Iterator<Item = PaaRoot<'s>> {
        self.roots()
            .filter(move |r| Certificate::parse(r.der).ok().and_then(|c| c.subject_key_id) == Some(key_id))
    }

    /// The CD signing key with `key_id`: built in or added.
    pub fn cd_signer(&self, key_id: &[u8]) -> Option<CdSigner> {
        CD_SIGNERS
            .iter()
            .chain(&self.cd_signers)
            .find(|s| s.key_id[..] == *key_id)
            .copied()
    }
}

// ---------------------------------------------------------------------------------------------
// Certification declaration

/// The content of a certification declaration (spec 6.3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificationDeclaration {
    pub format_version: u16,
    pub vendor_id: u16,
    pub product_ids: Vec<u16>,
    pub device_type_id: u32,
    pub certificate_id: String,
    pub security_level: u8,
    pub security_information: u16,
    pub version_number: u16,
    pub certification_type: u8,
    pub dac_origin_vendor_id: Option<u16>,
    pub dac_origin_product_id: Option<u16>,
    pub authorized_paa_list: Option<Vec<[u8; 20]>>,
}

fn uint(v: &Value, what: &'static str) -> Result<u64> {
    match v {
        Value::UInt(u) => Ok(*u),
        _ => Err(Error::Attestation(what)),
    }
}

fn uint_as<T: TryFrom<u64>>(v: &Value, what: &'static str) -> Result<T> {
    T::try_from(uint(v, what)?).map_err(|_| Error::Attestation(what))
}

impl CertificationDeclaration {
    /// Decodes the TLV content as connectedhomeip does: fields 0 to 8 in order, then optionally
    /// the DAC origin pair and the authorized PAA list; later fields are ignored.
    pub fn decode(tlv: &[u8]) -> Result<CertificationDeclaration> {
        let e = mtsm_tlv::decode(tlv)?;
        let (Tag::Anonymous, Value::Struct(m)) = (e.tag, &e.value) else {
            return Err(Error::Attestation("certification declaration is not a structure"));
        };
        let mut i = 0usize;
        let mut next = |n: u8, what: &'static str| -> Result<&Value> {
            let f = m
                .get(i)
                .filter(|f| f.tag == ctx(n))
                .ok_or(Error::Attestation(what))?;
            i += 1;
            Ok(&f.value)
        };
        let format_version = uint_as(next(0, "format_version")?, "format_version")?;
        let vendor_id = uint_as(next(1, "vendor_id")?, "vendor_id")?;
        let Value::Array(pids) = next(2, "product_id_array")? else {
            return Err(Error::Attestation("product_id_array"));
        };
        if pids.len() > MAX_PRODUCT_IDS {
            return Err(Error::Attestation("product_id_array too long"));
        }
        let product_ids = pids
            .iter()
            .map(|p| {
                if p.tag == Tag::Anonymous {
                    uint_as(&p.value, "product_id_array")
                } else {
                    Err(Error::Attestation("product_id_array"))
                }
            })
            .collect::<Result<Vec<u16>>>()?;
        let device_type_id = uint_as(next(3, "device_type_id")?, "device_type_id")?;
        let certificate_id = next(4, "certificate_id")?
            .as_str()
            .ok_or(Error::Attestation("certificate_id"))?;
        if certificate_id.len() != CERTIFICATE_ID_LEN {
            return Err(Error::Attestation("certificate_id length"));
        }
        let certificate_id = certificate_id.to_owned();
        let security_level = uint_as(next(5, "security_level")?, "security_level")?;
        let security_information = uint_as(next(6, "security_information")?, "security_information")?;
        let version_number = uint_as(next(7, "version_number")?, "version_number")?;
        let certification_type = uint_as(next(8, "certification_type")?, "certification_type")?;
        let mut cd = CertificationDeclaration {
            format_version,
            vendor_id,
            product_ids,
            device_type_id,
            certificate_id,
            security_level,
            security_information,
            version_number,
            certification_type,
            dac_origin_vendor_id: None,
            dac_origin_product_id: None,
            authorized_paa_list: None,
        };
        if m.get(i).is_some_and(|f| f.tag == ctx(9)) {
            cd.dac_origin_vendor_id = Some(uint_as(&m[i].value, "dac_origin_vendor_id")?);
            i += 1;
            let p = m
                .get(i)
                .filter(|f| f.tag == ctx(10))
                .ok_or(Error::Attestation("dac_origin_product_id missing"))?;
            cd.dac_origin_product_id = Some(uint_as(&p.value, "dac_origin_product_id")?);
            i += 1;
        }
        if m.get(i).is_some_and(|f| f.tag == ctx(10)) {
            return Err(Error::Attestation(
                "dac_origin_product_id without dac_origin_vendor_id",
            ));
        }
        if let Some(f) = m.get(i).filter(|f| f.tag == ctx(11)) {
            let Value::Array(list) = &f.value else {
                return Err(Error::Attestation("authorized_paa_list"));
            };
            if list.len() > MAX_AUTHORIZED_PAAS {
                return Err(Error::Attestation("authorized_paa_list too long"));
            }
            let mut paas = Vec::with_capacity(list.len());
            for p in list {
                let kid = p
                    .value
                    .as_bytes()
                    .filter(|_| p.tag == Tag::Anonymous)
                    .ok_or(Error::Attestation("authorized_paa_list"))?;
                paas.push(
                    kid.try_into()
                        .map_err(|_| Error::Attestation("authorized_paa_list entry length"))?,
                );
            }
            cd.authorized_paa_list = Some(paas);
        }
        Ok(cd)
    }

    /// The TLV encoding (as connectedhomeip's `EncodeCertificationElements`).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(128 + 3 * self.product_ids.len());
        w.start_struct(Tag::Anonymous)
            .uint(ctx(0), u64::from(self.format_version))
            .uint(ctx(1), u64::from(self.vendor_id))
            .start_array(ctx(2));
        for p in &self.product_ids {
            w.uint(Tag::Anonymous, u64::from(*p));
        }
        w.end()
            .uint(ctx(3), u64::from(self.device_type_id))
            .str(ctx(4), &self.certificate_id)
            .uint(ctx(5), u64::from(self.security_level))
            .uint(ctx(6), u64::from(self.security_information))
            .uint(ctx(7), u64::from(self.version_number))
            .uint(ctx(8), u64::from(self.certification_type));
        if let (Some(v), Some(p)) = (self.dac_origin_vendor_id, self.dac_origin_product_id) {
            w.uint(ctx(9), u64::from(v)).uint(ctx(10), u64::from(p));
        }
        if let Some(list) = &self.authorized_paa_list {
            w.start_array(ctx(11));
            for k in list {
                w.bytes(Tag::Anonymous, k);
            }
            w.end();
        }
        w.end();
        w.into_bytes()
    }
}

/// The parts of a CMS-signed certification declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedCd<'a> {
    /// The TLV content (the signed data).
    pub content: &'a [u8],
    pub signer_key_id: &'a [u8],
    pub signature: [u8; SIGNATURE_LEN],
}

fn algorithm_is(content: &[u8], expected: &[u8]) -> bool {
    let mut r = der::Reader::new(content);
    if r.expect(der::OID).ok() != Some(expected) {
        return false;
    }
    // Parameters, if any, must be NULL.
    match r.optional(der::NULL) {
        Ok(_) => r.is_empty(),
        Err(_) => false,
    }
}

/// Parses the CMS `SignedData` of a certification declaration (spec 6.3.1): version 3, SHA-256
/// digests, pkcs7-data content, one signer identified by subject key identifier, ECDSA with
/// SHA-256 over the content.
pub fn parse_cms(cd: &[u8]) -> Result<SignedCd<'_>> {
    let bad = Error::Attestation;
    let outer = der::parse_one(cd)?;
    if outer.tag != der::SEQUENCE {
        return Err(bad("CMS ContentInfo"));
    }
    let mut r = der::Reader::new(outer.value);
    if r.expect(der::OID)? != oid::PKCS7_SIGNED_DATA {
        return Err(bad("CMS content type is not signedData"));
    }
    let wrapped = r.expect(der::context(0))?;
    r.finish()?;
    let mut sd = der::Reader::new(der::parse_one(wrapped)?.value);
    if der::small_unsigned(sd.expect(der::INTEGER)?) != Some(3) {
        return Err(bad("CMS version is not 3"));
    }
    let mut digests = der::Reader::new(sd.expect(der::SET)?);
    if digests.is_empty() {
        return Err(bad("CMS digest algorithms empty"));
    }
    while !digests.is_empty() {
        if !algorithm_is(digests.expect(der::SEQUENCE)?, oid::SHA256) {
            return Err(bad("CMS digest algorithm is not SHA-256"));
        }
    }
    let mut encap = der::Reader::new(sd.expect(der::SEQUENCE)?);
    if encap.expect(der::OID)? != oid::PKCS7_DATA {
        return Err(bad("CMS content is not pkcs7-data"));
    }
    let mut econtent = der::Reader::new(encap.expect(der::context(0))?);
    let content = econtent.expect(der::OCTET_STRING)?;
    econtent.finish()?;
    encap.finish()?;
    // certificates [0] and crls [1] are optional and not used.
    sd.optional(der::context(0))?;
    sd.optional(der::context(1))?;
    let mut signers = der::Reader::new(sd.expect(der::SET)?);
    let mut si = der::Reader::new(signers.expect(der::SEQUENCE)?);
    if der::small_unsigned(si.expect(der::INTEGER)?) != Some(3) {
        return Err(bad("CMS SignerInfo version is not 3"));
    }
    let signer_key_id = si
        .expect(der::context_primitive(0))
        .map_err(|_| bad("CMS signer is not a key identifier"))?;
    if signer_key_id.len() != 20 {
        return Err(bad("CMS signer key identifier length"));
    }
    if !algorithm_is(si.expect(der::SEQUENCE)?, oid::SHA256) {
        return Err(bad("CMS SignerInfo digest algorithm is not SHA-256"));
    }
    let alg = si
        .expect(der::SEQUENCE)
        .map_err(|_| bad("CMS signed attributes are not supported"))?;
    if !algorithm_is(alg, oid::ECDSA_WITH_SHA256) {
        return Err(bad("CMS signature algorithm is not ecdsa-with-SHA256"));
    }
    let signature = crate::signature_from_der(si.expect(der::OCTET_STRING)?)?;
    Ok(SignedCd {
        content,
        signer_key_id,
        signature,
    })
}

/// Signs certification declaration content into its CMS form (as connectedhomeip's `CMS_Sign`),
/// for tests and tools.
pub fn sign_cms(content: &[u8], signer_key_id: &[u8; 20], key: &KeyPair) -> Result<Vec<u8>> {
    let sig = crate::signature_to_der(&key.sign(content)?);
    let mut w = der::Writer::with_capacity(content.len() + 200);
    w.sequence(|w| {
        w.oid(oid::PKCS7_SIGNED_DATA);
        w.constructed(der::context(0), |w| {
            w.sequence(|w| {
                w.small_integer(3);
                w.set(|w| {
                    w.sequence(|w| {
                        w.oid(oid::SHA256);
                    })
                });
                w.sequence(|w| {
                    w.oid(oid::PKCS7_DATA);
                    w.constructed(der::context(0), |w| {
                        w.octet_string(content);
                    });
                });
                w.set(|w| {
                    w.sequence(|w| {
                        w.small_integer(3);
                        w.primitive(der::context_primitive(0), signer_key_id);
                        w.sequence(|w| {
                            w.oid(oid::SHA256);
                        });
                        w.sequence(|w| {
                            w.oid(oid::ECDSA_WITH_SHA256);
                        });
                        w.octet_string(&sig);
                    })
                });
            })
        });
    });
    Ok(w.into_bytes())
}

// ---------------------------------------------------------------------------------------------
// Attestation and NOCSR elements

/// Decoded attestation elements (spec 11.18.4.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationElements {
    pub certification_declaration: Vec<u8>,
    pub nonce: Vec<u8>,
    pub timestamp: u32,
    pub firmware_info: Option<Vec<u8>>,
}

/// Walks the context-tagged members of response elements as connectedhomeip does: tags in
/// increasing order starting with `first`; the first profile-tagged member (vendor reserved)
/// ends them.
fn context_members(elements: &[u8], first: u8) -> Result<Vec<(u8, Value)>> {
    if elements.is_empty() || elements.len() > MAX_ELEMENTS_LEN {
        return Err(Error::Attestation("elements empty or too long"));
    }
    let e = mtsm_tlv::decode(elements)?;
    let (Tag::Anonymous, Value::Struct(members)) = (e.tag, e.value) else {
        return Err(Error::Attestation("elements are not a structure"));
    };
    let mut out: Vec<(u8, Value)> = Vec::with_capacity(members.len());
    for m in members {
        let Tag::Context(n) = m.tag else { break };
        match out.last() {
            None if n != first => {
                return Err(Error::Attestation("elements do not start with the first field"));
            }
            Some((last, _)) if n <= *last => return Err(Error::Attestation("element tags out of order")),
            _ => {}
        }
        out.push((n, m.value));
    }
    Ok(out)
}

/// Decodes attestation elements: `{1 certification_declaration, 2 attestation_nonce,
/// 3 timestamp, 4 firmware_information?}` followed by vendor reserved fields.
pub fn parse_elements(elements: &[u8]) -> Result<AttestationElements> {
    let mut cd = None;
    let mut nonce = None;
    let mut timestamp = None;
    let mut firmware_info = None;
    for (n, v) in context_members(elements, 1)? {
        let bytes = || {
            v.as_bytes()
                .map(<[u8]>::to_vec)
                .ok_or(Error::Attestation("element type"))
        };
        match n {
            1 => cd = Some(bytes()?),
            2 => nonce = Some(bytes()?),
            3 => timestamp = Some(uint_as::<u32>(&v, "timestamp")?),
            4 => firmware_info = Some(bytes()?),
            _ => {}
        }
    }
    Ok(AttestationElements {
        certification_declaration: cd.ok_or(Error::Attestation("certification declaration missing"))?,
        nonce: nonce.ok_or(Error::Attestation("attestation nonce missing"))?,
        timestamp: timestamp.ok_or(Error::Attestation("timestamp missing"))?,
        firmware_info,
    })
}

/// Encodes attestation elements (the device side; for tests and loopback).
pub fn build_elements(
    cd: &[u8],
    nonce: &[u8; NONCE_LEN],
    timestamp: u32,
    firmware_info: Option<&[u8]>,
) -> Vec<u8> {
    let mut w = Writer::with_capacity(cd.len() + 64);
    w.start_struct(Tag::Anonymous)
        .bytes(ctx(1), cd)
        .bytes(ctx(2), nonce)
        .uint(ctx(3), u64::from(timestamp));
    if let Some(f) = firmware_info {
        w.bytes(ctx(4), f);
    }
    w.end();
    w.into_bytes()
}

/// Encodes NOCSR elements `{1 csr, 2 CSRNonce}` (the device side; for tests and loopback).
pub fn build_nocsr_elements(csr: &[u8], nonce: &[u8; NONCE_LEN]) -> Vec<u8> {
    let mut w = Writer::with_capacity(csr.len() + 48);
    w.start_struct(Tag::Anonymous)
        .bytes(ctx(1), csr)
        .bytes(ctx(2), nonce)
        .end();
    w.into_bytes()
}

/// Verifies a CSRResponse (spec 11.18.4.9): the NOCSR elements `{1 csr, 2 CSRNonce, 3..5 vendor
/// reserved}`, the nonce the commissioner sent, the attestation signature over
/// `elements || challenge` by the DAC key, and the CSR's own signature. Returns the CSR's public
/// key (the node's operational key).
pub fn verify_nocsr(
    elements: &[u8],
    signature: &[u8],
    challenge: &[u8],
    dac_public: &[u8],
    csr_nonce: &[u8],
) -> Result<[u8; PUBLIC_KEY_LEN]> {
    if challenge.len() != CHALLENGE_LEN || csr_nonce.len() != NONCE_LEN {
        return Err(Error::Attestation("challenge or nonce length"));
    }
    let mut csr = None;
    let mut nonce = None;
    for (n, v) in context_members(elements, 1)? {
        match n {
            1 => {
                csr = Some(
                    v.as_bytes()
                        .map(<[u8]>::to_vec)
                        .ok_or(Error::Attestation("csr type"))?,
                )
            }
            2 => {
                nonce = Some(
                    v.as_bytes()
                        .map(<[u8]>::to_vec)
                        .ok_or(Error::Attestation("CSRNonce type"))?,
                )
            }
            _ => {}
        }
    }
    let csr = csr.ok_or(Error::Attestation("csr missing"))?;
    let nonce = nonce.ok_or(Error::Attestation("CSRNonce missing"))?;
    if !crate::ct_eq(&nonce, csr_nonce) {
        return Err(Error::Attestation("CSRNonce does not match"));
    }
    let sig: [u8; SIGNATURE_LEN] = signature.try_into().map_err(|_| Error::SignatureFormat)?;
    crate::verify_parts(dac_public, &[elements, challenge], &sig)?;
    crate::csr::public_key_of(&csr)
}

// ---------------------------------------------------------------------------------------------
// Attestation

/// What [`verify`] needs from the AttestationResponse, the certificate chain requests and the
/// Basic Information cluster.
#[derive(Clone, Copy, Debug)]
pub struct AttestationInput<'a> {
    pub dac: &'a [u8],
    pub pai: &'a [u8],
    pub elements: &'a [u8],
    /// `r || s` (64 bytes).
    pub signature: &'a [u8],
    /// The attestation challenge of the PASE session (16 bytes).
    pub challenge: &'a [u8],
    /// The AttestationNonce the commissioner sent (32 bytes).
    pub nonce: &'a [u8],
    /// VendorID and ProductID attributes of the Basic Information cluster.
    pub vendor_id: u16,
    pub product_id: u16,
}

/// One reason attestation failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The challenge, nonce, signature or elements have the wrong size.
    InvalidInput(&'static str),
    /// The DAC cannot be parsed or breaks the DAC profile (spec 6.2.2.3).
    DacFormat(&'static str),
    /// The PAI cannot be parsed or breaks the PAI profile (spec 6.2.2.4).
    PaiFormat(&'static str),
    /// No trusted PAA has the PAI's authority key identifier.
    PaaNotFound,
    /// The PAA's VendorID/ProductID are unreadable, or it states a ProductID.
    PaaFormat(&'static str),
    /// The DAC's VendorID differs from the PAI's (or the PAI states none).
    DacVendorIdMismatch {
        dac: Option<u16>,
        pai: Option<u16>,
    },
    /// The DAC states no ProductID.
    DacProductIdMissing,
    /// The PAI states a ProductID that differs from the DAC's.
    DacProductIdMismatch {
        dac: Option<u16>,
        pai: u16,
    },
    /// The PAA states a VendorID that differs from the PAI's.
    PaiVendorIdMismatch {
        paa: u16,
        pai: Option<u16>,
    },
    /// The DAC is not valid at the given time.
    DacExpired,
    DacNotYetValid,
    /// The DAC → PAI → PAA chain does not validate at the DAC's issuance.
    ChainInvalid(&'static str),
    /// The attestation signature does not verify with the DAC key.
    AttestationSignatureInvalid,
    /// The attestation elements cannot be decoded.
    ElementsMalformed(&'static str),
    /// The attestation nonce differs from the one sent.
    NonceMismatch,
    /// The certification declaration cannot be decoded or breaks its encoding rules.
    CdMalformed(&'static str),
    /// No known CD signing key has the CD's signer key identifier.
    CdSignerUnknown,
    CdSignatureInvalid,
    /// The test CD signing key signed an official CD.
    CdTestKeyOfficial,
    CdFormatVersion(u16),
    CdCertificationTypeReserved(u8),
    /// The CD's vendor_id differs from the Basic Information VendorID.
    CdVendorIdMismatch {
        cd: u16,
        device: u16,
    },
    /// The Basic Information ProductID is not in the CD's product_id_array.
    CdProductIdMismatch {
        device: u16,
    },
    /// The DAC's VendorID differs from the CD's (dac_origin_)vendor_id.
    CdDacVendorIdMismatch,
    /// The PAI's VendorID differs from the CD's (dac_origin_)vendor_id.
    CdPaiVendorIdMismatch,
    /// The DAC's ProductID differs from the CD's dac_origin_product_id or is not in its
    /// product_id_array.
    CdDacProductIdMismatch,
    /// Like [`Failure::CdDacProductIdMismatch`] for a ProductID the PAI states.
    CdPaiProductIdMismatch,
    /// The PAA is not in the CD's authorized_paa_list.
    CdPaaNotAuthorized,
}

fn id(v: Option<u16>) -> String {
    v.map_or_else(|| "none".to_owned(), |v| format!("0x{v:04X}"))
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::InvalidInput(w) => write!(f, "invalid attestation input: {w}"),
            Failure::DacFormat(w) => write!(f, "DAC is malformed: {w}"),
            Failure::PaiFormat(w) => write!(f, "PAI is malformed: {w}"),
            Failure::PaaNotFound => write!(f, "no trusted PAA for the PAI"),
            Failure::PaaFormat(w) => write!(f, "PAA is malformed: {w}"),
            Failure::DacVendorIdMismatch { dac, pai } => {
                write!(
                    f,
                    "DAC VendorID {} does not match PAI VendorID {}",
                    id(*dac),
                    id(*pai)
                )
            }
            Failure::DacProductIdMissing => write!(f, "DAC states no ProductID"),
            Failure::DacProductIdMismatch { dac, pai } => {
                write!(
                    f,
                    "DAC ProductID {} does not match PAI ProductID {}",
                    id(*dac),
                    id(Some(*pai))
                )
            }
            Failure::PaiVendorIdMismatch { paa, pai } => {
                write!(
                    f,
                    "PAI VendorID {} does not match PAA VendorID {}",
                    id(*pai),
                    id(Some(*paa))
                )
            }
            Failure::DacExpired => write!(f, "DAC has expired"),
            Failure::DacNotYetValid => write!(f, "DAC is not valid yet"),
            Failure::ChainInvalid(w) => write!(f, "certificate chain is invalid: {w}"),
            Failure::AttestationSignatureInvalid => {
                write!(f, "attestation signature does not verify with the DAC")
            }
            Failure::ElementsMalformed(w) => write!(f, "attestation elements are malformed: {w}"),
            Failure::NonceMismatch => write!(f, "attestation nonce does not match"),
            Failure::CdMalformed(w) => write!(f, "certification declaration is malformed: {w}"),
            Failure::CdSignerUnknown => write!(f, "certification declaration signed by an unknown key"),
            Failure::CdSignatureInvalid => write!(f, "certification declaration signature does not verify"),
            Failure::CdTestKeyOfficial => {
                write!(f, "official certification declaration signed by the test key")
            }
            Failure::CdFormatVersion(v) => write!(f, "certification declaration format_version {v} is not 1"),
            Failure::CdCertificationTypeReserved(t) => write!(f, "certification_type {t} is reserved"),
            Failure::CdVendorIdMismatch { cd, device } => write!(
                f,
                "certification declaration vendor_id {} does not match the device VendorID {}",
                id(Some(*cd)),
                id(Some(*device))
            ),
            Failure::CdProductIdMismatch { device } => {
                write!(
                    f,
                    "device ProductID {} is not in the certification declaration",
                    id(Some(*device))
                )
            }
            Failure::CdDacVendorIdMismatch => {
                write!(f, "DAC VendorID does not match the certification declaration")
            }
            Failure::CdPaiVendorIdMismatch => {
                write!(f, "PAI VendorID does not match the certification declaration")
            }
            Failure::CdDacProductIdMismatch => {
                write!(f, "DAC ProductID does not match the certification declaration")
            }
            Failure::CdPaiProductIdMismatch => {
                write!(f, "PAI ProductID does not match the certification declaration")
            }
            Failure::CdPaaNotAuthorized => {
                write!(f, "PAA is not in the certification declaration's authorized list")
            }
        }
    }
}

/// The outcome of [`verify`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttestationReport {
    /// No failures.
    pub ok: bool,
    pub failures: Vec<Failure>,
    pub dac_vendor_id: Option<u16>,
    pub dac_product_id: Option<u16>,
    /// The DAC's public key (needed for the CSR response).
    pub dac_public_key: Option<[u8; PUBLIC_KEY_LEN]>,
    /// The subject key identifier of the PAA that was found.
    pub paa_key_id: Option<[u8; 20]>,
    /// The PAA is a test-net or test root.
    pub paa_is_test: bool,
    /// The certification declaration is signed with the Matter test CD signing key.
    pub cd_signed_by_test_key: bool,
    pub declaration: Option<CertificationDeclaration>,
    pub timestamp: Option<u32>,
    pub firmware_info: Option<Vec<u8>>,
}

impl AttestationReport {
    /// The device passed and relies on no test root or test key.
    pub fn ok_for_production(&self) -> bool {
        self.ok && !self.paa_is_test && !self.cd_signed_by_test_key
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Dac,
    Pai,
}

/// The DAC and PAI profiles as connectedhomeip's `VerifyAttestationCertificateFormat` checks
/// them (spec 6.2.2.3, 6.2.2.4).
fn check_profile(c: &Certificate<'_>, kind: Kind) -> std::result::Result<(), &'static str> {
    if c.version != 2 {
        return Err("version is not v3");
    }
    if c.extension_flags.duplicate {
        return Err("an extension occurs twice");
    }
    let bc = c.basic_constraints.ok_or("basic constraints missing")?;
    if !bc.critical {
        return Err("basic constraints not critical");
    }
    match kind {
        Kind::Dac if bc.ca || bc.path_len.is_some() => {
            return Err("basic constraints must be cA FALSE without pathLen");
        }
        Kind::Pai if !bc.ca || bc.path_len != Some(0) => {
            return Err("basic constraints must be cA TRUE, pathLen 0");
        }
        _ => {}
    }
    let ku = c.key_usage.ok_or("key usage missing")?;
    if !ku.critical {
        return Err("key usage not critical");
    }
    match kind {
        Kind::Dac if ku.bits != 0x0001 => return Err("key usage must be digitalSignature only"),
        Kind::Pai if ku.bits & 0x60 != 0x60 || ku.bits & !0x61 != 0 => {
            return Err("key usage must be keyCertSign and cRLSign, optionally digitalSignature");
        }
        _ => {}
    }
    match c.subject_key_id {
        Some(k) if k.len() == 20 && !c.extension_flags.subject_key_id_critical => {}
        _ => return Err("subject key identifier missing, critical or not 20 bytes"),
    }
    match c.authority_key_id {
        Some(k) if k.len() == 20 && !c.extension_flags.authority_key_id_critical => {}
        _ => return Err("authority key identifier missing, critical or not 20 bytes"),
    }
    Ok(())
}

/// X.509 path validation of DAC → PAI → PAA at the DAC's notBefore, with the strict rules
/// connectedhomeip enables (OpenSSL `X509_V_FLAG_X509_STRICT`).
fn check_chain(
    dac: &Certificate<'_>,
    pai: &Certificate<'_>,
    paa: &Certificate<'_>,
) -> std::result::Result<(), &'static str> {
    let t = dac.not_before;
    if !dac.valid_at(t) {
        return Err("DAC validity period is empty");
    }
    if !pai.valid_at(t) {
        return Err("PAI was not valid when the DAC was issued");
    }
    if !paa.valid_at(t) {
        return Err("PAA was not valid when the DAC was issued");
    }
    if !x509::names_match(dac.issuer, pai.subject) {
        return Err("DAC issuer is not the PAI subject");
    }
    if !x509::names_match(pai.issuer, paa.subject) {
        return Err("PAI issuer is not the PAA subject");
    }
    for c in [dac, pai, paa] {
        if c.extension_flags.unknown_critical {
            return Err("unknown critical extension");
        }
        if c.extension_flags.duplicate {
            return Err("duplicate extension");
        }
        if c.extension_flags.subject_key_id_critical || c.extension_flags.authority_key_id_critical {
            return Err("critical key identifier extension");
        }
        if x509::name_attributes(c.issuer).map_or(true, |a| a.is_empty()) {
            return Err("empty issuer name");
        }
    }
    if let Some(bc) = dac.basic_constraints
        && !bc.ca
        && bc.path_len.is_some()
    {
        return Err("path length on a non-CA certificate");
    }
    for (c, below) in [(pai, 0u32), (paa, 1u32)] {
        let bc = c.basic_constraints.ok_or("issuer without basic constraints")?;
        if !bc.ca {
            return Err("issuer is not a CA");
        }
        if !bc.critical {
            return Err("CA basic constraints not critical");
        }
        if c.key_usage.is_none_or(|k| k.bits & 0x20 == 0) {
            return Err("CA without keyCertSign");
        }
        if bc.path_len.is_some_and(|p| p < below) {
            return Err("path length exceeded");
        }
        if c.subject_key_id.is_none() {
            return Err("CA without subject key identifier");
        }
        if x509::name_attributes(c.subject).map_or(true, |a| a.is_empty()) {
            return Err("CA with an empty subject");
        }
    }
    for (child, parent) in [(dac, pai), (pai, paa)] {
        let akid = child.authority_key_id.ok_or("missing authority key identifier")?;
        if parent.subject_key_id.is_some_and(|s| s != akid) {
            return Err("authority key identifier does not match the issuer");
        }
    }
    pai.verify_signed_by(&paa.public_key)
        .map_err(|_| "PAI signature does not verify with the PAA")?;
    dac.verify_signed_by(&pai.public_key)
        .map_err(|_| "DAC signature does not verify with the PAI")?;
    Ok(())
}

/// Device attestation (spec 6.2.3.1). `now_unix` is the current time, or `None` when the clock
/// is not known (the DAC's validity is then not checked against it).
pub fn verify(input: &AttestationInput<'_>, store: &PaaStore, now_unix: Option<i64>) -> AttestationReport {
    let mut r = AttestationReport::default();
    let fail = |r: &mut AttestationReport, f: Failure| r.failures.push(f);

    if input.challenge.len() != CHALLENGE_LEN {
        fail(&mut r, Failure::InvalidInput("challenge is not 16 bytes"));
    }
    if input.nonce.len() != NONCE_LEN {
        fail(&mut r, Failure::InvalidInput("nonce is not 32 bytes"));
    }
    if input.elements.is_empty() || input.elements.len() > MAX_ELEMENTS_LEN {
        fail(
            &mut r,
            Failure::InvalidInput("attestation elements empty or longer than 900 bytes"),
        );
    }

    // Parse the PAI and the DAC; without them nothing else can be checked.
    let pai = Certificate::parse(input.pai).map_err(|e| fail_text(&e));
    let dac = Certificate::parse(input.dac).map_err(|e| fail_text(&e));
    let (pai, dac) = match (pai, dac) {
        (Ok(p), Ok(d)) => (p, d),
        (p, d) => {
            if let Err(w) = p {
                fail(&mut r, Failure::PaiFormat(w));
            }
            if let Err(w) = d {
                fail(&mut r, Failure::DacFormat(w));
            }
            r.ok = false;
            return r;
        }
    };
    r.dac_public_key = Some(dac.public_key);
    if let Err(w) = check_profile(&pai, Kind::Pai) {
        fail(&mut r, Failure::PaiFormat(w));
    }
    if let Err(w) = check_profile(&dac, Kind::Dac) {
        fail(&mut r, Failure::DacFormat(w));
    }

    // VendorID and ProductID of DAC and PAI.
    let dac_ids = dac.subject_vid_pid();
    let pai_ids = pai.subject_vid_pid();
    if dac_ids.is_err() {
        fail(&mut r, Failure::DacFormat("unreadable VendorID/ProductID"));
    }
    if pai_ids.is_err() {
        fail(&mut r, Failure::PaiFormat("unreadable VendorID/ProductID"));
    }
    let dac_ids = dac_ids.unwrap_or_default();
    let pai_ids = pai_ids.unwrap_or_default();
    r.dac_vendor_id = dac_ids.vendor_id;
    r.dac_product_id = dac_ids.product_id;
    if pai_ids.vendor_id.is_none() || pai_ids.vendor_id != dac_ids.vendor_id {
        fail(
            &mut r,
            Failure::DacVendorIdMismatch {
                dac: dac_ids.vendor_id,
                pai: pai_ids.vendor_id,
            },
        );
    }
    if dac_ids.product_id.is_none() {
        fail(&mut r, Failure::DacProductIdMissing);
    }
    if let Some(p) = pai_ids.product_id
        && dac_ids.product_id != Some(p)
    {
        fail(
            &mut r,
            Failure::DacProductIdMismatch {
                dac: dac_ids.product_id,
                pai: p,
            },
        );
    }

    // The attestation signature over elements || challenge.
    let sig_ok = <[u8; SIGNATURE_LEN]>::try_from(input.signature)
        .ok()
        .is_some_and(|sig| {
            crate::verify_parts(&dac.public_key, &[input.elements, input.challenge], &sig).is_ok()
        });
    if !sig_ok {
        fail(&mut r, Failure::AttestationSignatureInvalid);
    }

    // The PAA, by the PAI's authority key identifier. Several roots may share the key (a PAA
    // re-signed with another validity); the first whose chain validates is used.
    let mut paa: Option<(PaaRoot<'_>, Certificate<'_>, Option<&'static str>)> = None;
    for root in pai
        .authority_key_id
        .into_iter()
        .flat_map(|akid| store.lookup_all(akid))
    {
        let Ok(cert) = Certificate::parse(root.der) else {
            continue;
        };
        let chain = check_chain(&dac, &pai, &cert).err();
        let valid = chain.is_none();
        if paa.is_none() || valid {
            paa = Some((root, cert, chain));
        }
        if valid {
            break;
        }
    }
    match &paa {
        None => fail(&mut r, Failure::PaaNotFound),
        Some((root, cert, _)) => {
            r.paa_is_test = root.test;
            r.paa_key_id = cert.subject_key_id.and_then(|k| k.try_into().ok());
            match cert.subject_vid_pid() {
                Err(_) => fail(&mut r, Failure::PaaFormat("unreadable VendorID")),
                Ok(VidPid {
                    vendor_id,
                    product_id,
                }) => {
                    if let Some(v) = vendor_id
                        && pai_ids.vendor_id != Some(v)
                    {
                        fail(
                            &mut r,
                            Failure::PaiVendorIdMismatch {
                                paa: v,
                                pai: pai_ids.vendor_id,
                            },
                        );
                    }
                    if product_id.is_some() {
                        fail(&mut r, Failure::PaaFormat("PAA states a ProductID"));
                    }
                }
            }
        }
    }

    if let Some(now) = now_unix {
        if now < dac.not_before {
            fail(&mut r, Failure::DacNotYetValid);
        } else if now >= dac.not_after {
            fail(&mut r, Failure::DacExpired);
        }
    }
    if let Some((_, _, Some(w))) = paa {
        fail(&mut r, Failure::ChainInvalid(w));
    }

    // Attestation elements and nonce.
    let elements = match parse_elements(input.elements) {
        Ok(e) => e,
        Err(e) => {
            fail(&mut r, Failure::ElementsMalformed(fail_text(&e)));
            r.ok = r.failures.is_empty();
            return r;
        }
    };
    if !crate::ct_eq(&elements.nonce, input.nonce) {
        fail(&mut r, Failure::NonceMismatch);
    }
    r.timestamp = Some(elements.timestamp);
    r.firmware_info.clone_from(&elements.firmware_info);

    // The certification declaration.
    let cd = check_cd(&mut r, &elements.certification_declaration, store);
    if let Some(cd) = &cd {
        check_cd_content(&mut r, cd, input, dac_ids, pai_ids);
    }
    r.declaration = cd;
    r.ok = r.failures.is_empty();
    r
}

fn fail_text(e: &Error) -> &'static str {
    match e {
        Error::Der(w) | Error::Certificate(w) | Error::Attestation(w) => w,
        Error::Tlv(_) => "malformed TLV",
        Error::TooLong => "too long",
        Error::InvalidKey => "invalid key",
        Error::SignatureFormat => "malformed signature",
        _ => "malformed",
    }
}

fn check_cd(r: &mut AttestationReport, cms: &[u8], store: &PaaStore) -> Option<CertificationDeclaration> {
    let signed = match parse_cms(cms) {
        Ok(s) => s,
        Err(e) => {
            r.failures.push(Failure::CdMalformed(fail_text(&e)));
            return None;
        }
    };
    let Some(signer) = store.cd_signer(signed.signer_key_id) else {
        r.failures.push(Failure::CdSignerUnknown);
        return None;
    };
    if crate::verify(&signer.public_key, signed.content, &signed.signature).is_err() {
        r.failures.push(Failure::CdSignatureInvalid);
        return None;
    }
    r.cd_signed_by_test_key = signer.test;
    match CertificationDeclaration::decode(signed.content) {
        Ok(cd) => {
            if signer.test && cd.certification_type == certification_type::OFFICIAL {
                r.failures.push(Failure::CdTestKeyOfficial);
            }
            Some(cd)
        }
        Err(e) => {
            r.failures.push(Failure::CdMalformed(fail_text(&e)));
            None
        }
    }
}

fn check_cd_content(
    r: &mut AttestationReport,
    cd: &CertificationDeclaration,
    input: &AttestationInput<'_>,
    dac: VidPid,
    pai: VidPid,
) {
    let f = &mut r.failures;
    // security_level, security_information and version_number are not interpreted (6.3.1).
    if cd.format_version != 1 {
        f.push(Failure::CdFormatVersion(cd.format_version));
    }
    if cd.certification_type > certification_type::OFFICIAL {
        f.push(Failure::CdCertificationTypeReserved(cd.certification_type));
    }
    if cd.vendor_id != input.vendor_id {
        f.push(Failure::CdVendorIdMismatch {
            cd: cd.vendor_id,
            device: input.vendor_id,
        });
    }
    if !cd.product_ids.contains(&input.product_id) {
        f.push(Failure::CdProductIdMismatch {
            device: input.product_id,
        });
    }
    match (cd.dac_origin_vendor_id, cd.dac_origin_product_id) {
        (Some(ov), Some(op)) => {
            if dac.vendor_id != Some(ov) {
                f.push(Failure::CdDacVendorIdMismatch);
            }
            if pai.vendor_id != Some(ov) {
                f.push(Failure::CdPaiVendorIdMismatch);
            }
            if dac.product_id != Some(op) {
                f.push(Failure::CdDacProductIdMismatch);
            }
            if pai.product_id.is_some_and(|p| p != op) {
                f.push(Failure::CdPaiProductIdMismatch);
            }
        }
        _ => {
            if dac.vendor_id != Some(cd.vendor_id) {
                f.push(Failure::CdDacVendorIdMismatch);
            }
            if pai.vendor_id != Some(cd.vendor_id) {
                f.push(Failure::CdPaiVendorIdMismatch);
            }
            if !dac.product_id.is_some_and(|p| cd.product_ids.contains(&p)) {
                f.push(Failure::CdDacProductIdMismatch);
            }
            if pai.product_id.is_some_and(|p| !cd.product_ids.contains(&p)) {
                f.push(Failure::CdPaiProductIdMismatch);
            }
        }
    }
    if let Some(list) = &cd.authorized_paa_list {
        match r.paa_key_id {
            Some(k) if list.contains(&k) => {}
            // Without a PAA the chain has already failed; the list cannot be checked.
            None => {}
            Some(_) => f.push(Failure::CdPaaNotAuthorized),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_roots_parse() {
        let store = PaaStore::bundled();
        let mut prod = 0;
        let mut test = 0;
        for root in store.roots() {
            let c = Certificate::parse(root.der).unwrap();
            assert!(c.is_ca(), "PAA is a CA");
            assert_eq!(c.subject_key_id.map(<[u8]>::len), Some(20));
            if root.test { test += 1 } else { prod += 1 }
        }
        assert_eq!(
            certs_in(PRODUCTION_ROOTS).map(<[u8]>::len).sum::<usize>(),
            PRODUCTION_ROOTS.len()
        );
        assert_eq!(
            certs_in(TEST_ROOTS).map(<[u8]>::len).sum::<usize>(),
            TEST_ROOTS.len()
        );
        assert!(prod > 50, "{prod}");
        assert!(test > 20, "{test}");
        assert_eq!(PaaStore::production().len(), prod);
        assert!(PaaStore::empty().is_empty());
        // The Matter test PAA (FFF1) is a test root.
        let fff1 = store
            .lookup(&crate::hex_const::<20>(
                b"6afd22771f511fecbf1641976710dcdc31a1717e",
            ))
            .unwrap();
        assert!(fff1.test);
        assert!(
            PaaStore::production()
                .lookup(&crate::hex_const::<20>(
                    b"6afd22771f511fecbf1641976710dcdc31a1717e"
                ))
                .is_none()
        );
    }

    #[test]
    fn cd_signer_table_is_valid() {
        for s in CD_SIGNERS {
            crate::validate_public_key(&s.public_key).unwrap();
        }
        assert_eq!(CD_SIGNERS.iter().filter(|s| s.test).count(), 1);
        let store = PaaStore::empty();
        assert!(store.cd_signer(&CD_SIGNERS[3].key_id).is_some());
        assert!(store.cd_signer(&[0u8; 20]).is_none());
    }

    #[test]
    fn cd_round_trip_and_rules() {
        let cd = CertificationDeclaration {
            format_version: 1,
            vendor_id: 0xfff1,
            product_ids: vec![0x8000, 0x8001],
            device_type_id: 0x0016,
            certificate_id: "CSA00000SWC00000-00".into(),
            security_level: 0,
            security_information: 0,
            version_number: 1,
            certification_type: 0,
            dac_origin_vendor_id: Some(0xfff1),
            dac_origin_product_id: Some(0x8000),
            authorized_paa_list: Some(vec![[7u8; 20]]),
        };
        let tlv = cd.encode();
        assert_eq!(CertificationDeclaration::decode(&tlv).unwrap(), cd);
        // The test key from spec Appendix F signs; the CMS parses back.
        let key = KeyPair::from_secret(&crate::hex_const(
            b"aef3484116e9481ec57be0472df41bf499064e5024ad869eca5e889802d48075",
        ))
        .unwrap();
        assert_eq!(key.public(), CD_SIGNERS[0].public_key);
        let cms = sign_cms(&tlv, &CD_SIGNERS[0].key_id, &key).unwrap();
        let signed = parse_cms(&cms).unwrap();
        assert_eq!(signed.content, &tlv[..]);
        assert_eq!(signed.signer_key_id, &CD_SIGNERS[0].key_id[..]);
        crate::verify(&key.public(), signed.content, &signed.signature).unwrap();

        // Missing or misplaced fields.
        let mut no_pid = cd.clone();
        no_pid.dac_origin_product_id = None;
        assert!(
            CertificationDeclaration::decode(&no_pid.encode())
                .is_ok_and(|c| c.dac_origin_vendor_id.is_none())
        );
        let mut long_id = cd.clone();
        long_id.certificate_id.push('0');
        assert!(CertificationDeclaration::decode(&long_id.encode()).is_err());
        assert!(CertificationDeclaration::decode(&[0x15, 0x24, 0x00, 0x01, 0x18]).is_err());
    }

    #[test]
    fn elements_rules() {
        let nonce = [5u8; 32];
        let e = build_elements(b"cd", &nonce, 7, Some(b"fw"));
        let p = parse_elements(&e).unwrap();
        assert_eq!(p.certification_declaration, b"cd");
        assert_eq!(p.nonce, nonce);
        assert_eq!(p.timestamp, 7);
        assert_eq!(p.firmware_info.as_deref(), Some(&b"fw"[..]));
        // Out of order, missing timestamp, not starting with tag 1.
        let mut w = Writer::new();
        w.start_struct(Tag::Anonymous)
            .bytes(ctx(2), &nonce)
            .bytes(ctx(1), b"cd")
            .uint(ctx(3), 0)
            .end();
        assert!(parse_elements(w.as_bytes()).is_err());
        let mut w = Writer::new();
        w.start_struct(Tag::Anonymous)
            .bytes(ctx(1), b"cd")
            .bytes(ctx(2), &nonce)
            .end();
        assert!(parse_elements(w.as_bytes()).is_err());
        // Vendor reserved members after the context ones are fine.
        let mut w = Writer::new();
        w.start_struct(Tag::Anonymous)
            .bytes(ctx(1), b"cd")
            .bytes(ctx(2), &nonce)
            .uint(ctx(3), 0)
            .bytes(
                Tag::Full {
                    vendor: 0xfff1,
                    profile: 1,
                    tag: 1,
                },
                b"v",
            )
            .end();
        assert!(parse_elements(w.as_bytes()).is_ok());
        assert!(parse_elements(&[0u8; MAX_ELEMENTS_LEN + 1]).is_err());
    }

    #[test]
    fn nocsr() {
        let dac = KeyPair::generate();
        let node = KeyPair::generate();
        let csr = crate::csr::build(&node).unwrap();
        let nonce = [9u8; 32];
        let challenge = [3u8; 16];
        let elements = build_nocsr_elements(&csr, &nonce);
        let sig = dac.sign_parts(&[&elements, &challenge]).unwrap();
        assert_eq!(
            verify_nocsr(&elements, &sig, &challenge, &dac.public(), &nonce).unwrap(),
            node.public()
        );
        assert!(verify_nocsr(&elements, &sig, &challenge, &dac.public(), &[8u8; 32]).is_err());
        assert!(verify_nocsr(&elements, &sig, &[4u8; 16], &dac.public(), &nonce).is_err());
        assert!(verify_nocsr(&elements, &sig, &challenge, &node.public(), &nonce).is_err());
        assert!(verify_nocsr(&elements, &sig[..63], &challenge, &dac.public(), &nonce).is_err());
        let mut bad_csr = csr.clone();
        let last = bad_csr.len() - 1;
        bad_csr[last] ^= 1;
        let elements = build_nocsr_elements(&bad_csr, &nonce);
        let sig = dac.sign_parts(&[&elements, &challenge]).unwrap();
        assert!(verify_nocsr(&elements, &sig, &challenge, &dac.public(), &nonce).is_err());
    }

    #[test]
    fn failure_texts() {
        assert_eq!(
            Failure::DacVendorIdMismatch {
                dac: Some(0xfff1),
                pai: None
            }
            .to_string(),
            "DAC VendorID 0xFFF1 does not match PAI VendorID none"
        );
        assert_eq!(Failure::PaaNotFound.to_string(), "no trusted PAA for the PAI");
    }
}
