//! A small X.509 parser for attestation certificates (DAC, PAI, PAA; Matter Core spec 6.2.2):
//! names with the Matter VendorID/ProductID attributes (and the legacy `Mvid:`/`Mpid:` form in
//! the common name), validity, the P-256 public key, the extensions attestation needs, and the
//! signature. It borrows from the DER and allocates only when listing name attributes.

use crate::der::{self, oid};
use crate::time::parse_asn1_time;
use crate::{Error, PUBLIC_KEY_LEN, Result, SIGNATURE_LEN};

/// Largest attestation certificate accepted (spec 6.1.3 caps DER certificates at 600 bytes;
/// some PAAs in the DCL are slightly larger).
pub const MAX_CERT_LEN: usize = 1024;
/// How much of a common name is searched for `Mvid:`/`Mpid:` (connectedhomeip's limit).
pub const MAX_FALLBACK_CN_LEN: usize = 64;

/// The basic constraints extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BasicConstraints {
    pub ca: bool,
    pub path_len: Option<u32>,
    pub critical: bool,
}

/// The key usage extension; `bits` uses X.509 numbering (bit 0 = digitalSignature).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyUsage {
    pub bits: u32,
    pub critical: bool,
}

/// What the extensions say beyond their values, for profile checks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExtensionFlags {
    /// An extension occurs more than once (RFC 5280 4.2 forbids it).
    pub duplicate: bool,
    pub subject_key_id_critical: bool,
    pub authority_key_id_critical: bool,
    /// A critical extension that X.509 path validation does not know.
    pub unknown_critical: bool,
    pub extended_key_usage: bool,
}

/// VendorID and ProductID stated by a distinguished name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VidPid {
    pub vendor_id: Option<u16>,
    pub product_id: Option<u16>,
}

/// One attribute of a distinguished name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NameAttr<'a> {
    pub oid: &'a [u8],
    /// The DER string type tag of the value.
    pub tag: u8,
    pub value: &'a [u8],
}

/// A parsed X.509 certificate. Times are unix seconds.
#[derive(Clone, Debug)]
pub struct Certificate<'a> {
    pub der: &'a [u8],
    /// The `TBSCertificate`, which the signature covers.
    pub tbs: &'a [u8],
    /// The `version` field: 2 for v3, 0 when absent (v1).
    pub version: u8,
    /// Serial number INTEGER content.
    pub serial: &'a [u8],
    /// The issuer Name (whole DER element).
    pub issuer: &'a [u8],
    /// The subject Name (whole DER element).
    pub subject: &'a [u8],
    pub not_before: i64,
    pub not_after: i64,
    pub public_key: [u8; PUBLIC_KEY_LEN],
    pub basic_constraints: Option<BasicConstraints>,
    pub key_usage: Option<KeyUsage>,
    pub subject_key_id: Option<&'a [u8]>,
    pub authority_key_id: Option<&'a [u8]>,
    pub extension_flags: ExtensionFlags,
    pub signature: [u8; SIGNATURE_LEN],
}

/// Critical extensions that X.509 path validation implementations handle (OpenSSL's list).
const KNOWN_CRITICAL: &[&[u8]] = &[
    oid::KEY_USAGE,
    oid::SUBJECT_ALT_NAME,
    oid::BASIC_CONSTRAINTS,
    oid::CERTIFICATE_POLICIES,
    oid::CRL_DISTRIBUTION_POINTS,
    oid::EXT_KEY_USAGE,
    oid::POLICY_CONSTRAINTS,
    oid::NAME_CONSTRAINTS,
    oid::POLICY_MAPPINGS,
    oid::INHIBIT_ANY_POLICY,
];

/// ecdsa-with-SHA256, without parameters as RFC 5758 requires, or with NULL ones as some
/// certificates have and X.509 path validation accepts.
fn ecdsa_algorithm(content: &[u8]) -> bool {
    let mut r = der::Reader::new(content);
    matches!(r.expect(der::OID), Ok(o) if o == oid::ECDSA_WITH_SHA256)
        && (r.is_empty()
            || (r
                .optional(der::NULL)
                .is_ok_and(|n| n.is_some_and(|n| n.value.is_empty()))
                && r.is_empty()))
}

/// Checks the structure of a Name and returns its attributes in order.
pub fn name_attributes(name: &[u8]) -> Result<Vec<NameAttr<'_>>> {
    let e = der::parse_one(name)?;
    if e.tag != der::SEQUENCE {
        return Err(Error::Der("Name"));
    }
    let mut out = Vec::new();
    let mut r = der::Reader::new(e.value);
    while !r.is_empty() {
        let mut set = der::Reader::new(r.expect(der::SET)?);
        if set.is_empty() {
            return Err(Error::Der("empty RDN"));
        }
        while !set.is_empty() {
            let mut atv = der::Reader::new(set.expect(der::SEQUENCE)?);
            let o = atv.expect(der::OID)?;
            let v = atv.read()?;
            atv.finish()?;
            out.push(NameAttr {
                oid: o,
                tag: v.tag,
                value: v.value,
            });
        }
    }
    Ok(out)
}

const VID_OID: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xa2, 0x7c, 0x02, 0x01];
const PID_OID: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xa2, 0x7c, 0x02, 0x02];
const CN_OID: [u8; 3] = [0x55, 0x04, 0x03];

fn upper_hex16(s: &[u8]) -> Option<u16> {
    if s.len() != 4 {
        return None;
    }
    let mut v = 0u16;
    for c in s {
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'A'..=b'F' => c - b'A' + 10,
            _ => return None,
        };
        v = (v << 4) | u16::from(d);
    }
    Some(v)
}

/// The leftmost `prefix` followed by four upper-case hex digits; an error if the prefix occurs
/// but never with a valid value (spec 6.2.2.2).
fn fallback(cn: &[u8], prefix: &[u8]) -> Result<Option<u16>> {
    let mut seen = false;
    for i in 0..cn.len() {
        if cn[i..].starts_with(prefix) {
            seen = true;
            if let Some(v) = cn
                .get(i + prefix.len()..i + prefix.len() + 4)
                .and_then(upper_hex16)
            {
                return Ok(Some(v));
            }
        }
    }
    if seen {
        Err(Error::Certificate("malformed Mvid:/Mpid: in the common name"))
    } else {
        Ok(None)
    }
}

/// VendorID and ProductID of a Name: the Matter attributes (1.3.6.1.4.1.37244.2.1/.2), or if
/// neither is present the `Mvid:`/`Mpid:` form in the first common name that has one. Malformed
/// or repeated values are errors, as in connectedhomeip's `ExtractVIDPIDFromX509Cert`.
pub fn vid_pid(name: &[u8]) -> Result<VidPid> {
    let mut attrs = VidPid::default();
    let mut from_cn = VidPid::default();
    for a in name_attributes(name)? {
        if a.oid == VID_OID || a.oid == PID_OID {
            let v =
                upper_hex16(a.value).ok_or(Error::Certificate("malformed VendorID/ProductID attribute"))?;
            let slot = if a.oid == VID_OID {
                &mut attrs.vendor_id
            } else {
                &mut attrs.product_id
            };
            if slot.is_some() {
                return Err(Error::Certificate("repeated VendorID/ProductID attribute"));
            }
            *slot = Some(v);
        } else if a.oid == CN_OID && from_cn.vendor_id.is_none() && from_cn.product_id.is_none() {
            if a.value.is_empty() {
                return Err(Error::Certificate("empty common name"));
            }
            let cn = &a.value[..a.value.len().min(MAX_FALLBACK_CN_LEN)];
            from_cn.vendor_id = fallback(cn, b"Mvid:")?;
            from_cn.product_id = fallback(cn, b"Mpid:")?;
        }
    }
    if attrs.vendor_id.is_some() || attrs.product_id.is_some() {
        Ok(attrs)
    } else {
        Ok(from_cn)
    }
}

fn is_string_tag(tag: u8) -> bool {
    matches!(
        tag,
        der::UTF8_STRING | der::PRINTABLE_STRING | der::IA5_STRING | der::T61_STRING
    )
}

/// RFC 5280 7.1 style canonical form: ASCII case folded, surrounding white space removed and
/// inner runs of white space collapsed to one space.
fn canonical(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len());
    let mut space = false;
    for &c in v.iter().skip_while(|c| c.is_ascii_whitespace()) {
        if c.is_ascii_whitespace() {
            space = true;
        } else {
            if space {
                out.push(b' ');
                space = false;
            }
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

/// Whether two Names are the same: byte-identical, or equal attribute by attribute after
/// canonicalizing string values (as X.509 path validation compares them).
pub fn names_match(a: &[u8], b: &[u8]) -> bool {
    if a == b {
        return true;
    }
    let (Ok(x), Ok(y)) = (name_attributes(a), name_attributes(b)) else {
        return false;
    };
    x.len() == y.len()
        && x.iter().zip(&y).all(|(p, q)| {
            p.oid == q.oid
                && if is_string_tag(p.tag) && is_string_tag(q.tag) {
                    canonical(p.value) == canonical(q.value)
                } else {
                    p.tag == q.tag && p.value == q.value
                }
        })
}

impl<'a> Certificate<'a> {
    /// Parses a DER certificate with a P-256 key signed with ecdsa-with-SHA256.
    pub fn parse(der: &'a [u8]) -> Result<Certificate<'a>> {
        if der.len() > MAX_CERT_LEN {
            return Err(Error::TooLong);
        }
        let outer = der::parse_one(der)?;
        if outer.tag != der::SEQUENCE {
            return Err(Error::Der("certificate"));
        }
        let mut r = der::Reader::new(outer.value);
        let tbs = r.expect_element(der::SEQUENCE)?;
        let alg = r.expect(der::SEQUENCE)?;
        let sig = r.expect(der::BIT_STRING)?;
        r.finish()?;
        if !ecdsa_algorithm(alg) {
            return Err(Error::Certificate("signature algorithm is not ecdsa-with-SHA256"));
        }
        let (unused, sig) = der::bit_string(sig)?;
        if unused != 0 {
            return Err(Error::Der("signature"));
        }
        let signature = crate::signature_from_der(sig)?;

        let mut t = der::Reader::new(tbs.value);
        let version = match t.optional(der::context(0))? {
            Some(v) => {
                let v = der::small_unsigned(der::parse_one(v.value)?.value).ok_or(Error::Der("version"))?;
                u8::try_from(v).map_err(|_| Error::Der("version"))?
            }
            None => 0,
        };
        let serial = t.expect(der::INTEGER)?;
        if serial.is_empty() {
            return Err(Error::Der("serial number"));
        }
        if t.expect(der::SEQUENCE)? != alg {
            return Err(Error::Certificate(
                "signature algorithm differs from the TBSCertificate's",
            ));
        }
        let issuer = t.expect_element(der::SEQUENCE)?.raw;
        name_attributes(issuer)?;
        let mut validity = der::Reader::new(t.expect(der::SEQUENCE)?);
        let nb = validity.read()?;
        let na = validity.read()?;
        validity.finish()?;
        let not_before = parse_asn1_time(nb.tag, nb.value)?;
        let not_after = parse_asn1_time(na.tag, na.value)?;
        let subject = t.expect_element(der::SEQUENCE)?.raw;
        name_attributes(subject)?;
        let public_key = read_public_key(t.expect(der::SEQUENCE)?)?;
        // issuerUniqueID [1] and subjectUniqueID [2] are not used by Matter certificates.
        if t.optional(der::context_primitive(1))?.is_some()
            || t.optional(der::context_primitive(2))?.is_some()
        {
            return Err(Error::Certificate("unique identifiers are not supported"));
        }
        let mut cert = Certificate {
            der,
            tbs: tbs.raw,
            version,
            serial,
            issuer,
            subject,
            not_before,
            not_after,
            public_key,
            basic_constraints: None,
            key_usage: None,
            subject_key_id: None,
            authority_key_id: None,
            extension_flags: ExtensionFlags::default(),
            signature,
        };
        if let Some(exts) = t.optional(der::context(3))? {
            cert.read_extensions(der::parse_one(exts.value)?)?;
        }
        t.finish()?;
        Ok(cert)
    }

    fn read_extensions(&mut self, seq: der::Element<'a>) -> Result<()> {
        if seq.tag != der::SEQUENCE || seq.value.is_empty() {
            return Err(Error::Der("extensions"));
        }
        let mut seen: Vec<&[u8]> = Vec::new();
        let mut r = der::Reader::new(seq.value);
        while !r.is_empty() {
            let mut e = der::Reader::new(r.expect(der::SEQUENCE)?);
            let o = e.expect(der::OID)?;
            let critical = match e.optional(der::BOOLEAN)? {
                Some(b) => der::boolean(b.value)?,
                None => false,
            };
            let value = e.expect(der::OCTET_STRING)?;
            e.finish()?;
            if seen.contains(&o) {
                self.extension_flags.duplicate = true;
            }
            seen.push(o);
            match o {
                _ if o == oid::BASIC_CONSTRAINTS => {
                    let mut s = der::Reader::new(der::parse_one(value)?.value);
                    let ca = match s.optional(der::BOOLEAN)? {
                        Some(b) => der::boolean(b.value)?,
                        None => false,
                    };
                    let path_len = match s.optional(der::INTEGER)? {
                        Some(i) => Some(
                            der::small_unsigned(i.value)
                                .and_then(|v| u32::try_from(v).ok())
                                .ok_or(Error::Der("path length"))?,
                        ),
                        None => None,
                    };
                    s.finish()?;
                    self.basic_constraints = Some(BasicConstraints {
                        ca,
                        path_len,
                        critical,
                    });
                }
                _ if o == oid::KEY_USAGE => {
                    let (bits, overflow) = der::read_named_bits(der::parse_one(value)?.value)?;
                    // Bits past the defined nine read as an unknown usage bit.
                    let bits = if overflow { bits | 1 << 31 } else { bits };
                    self.key_usage = Some(KeyUsage { bits, critical });
                }
                _ if o == oid::SUBJECT_KEY_ID => {
                    let k = der::parse_one(value)?;
                    if k.tag != der::OCTET_STRING {
                        return Err(Error::Der("subject key identifier"));
                    }
                    self.subject_key_id = Some(k.value);
                    self.extension_flags.subject_key_id_critical = critical;
                }
                _ if o == oid::AUTHORITY_KEY_ID => {
                    let a = der::parse_one(value)?;
                    if a.tag != der::SEQUENCE {
                        return Err(Error::Der("authority key identifier"));
                    }
                    let mut s = der::Reader::new(a.value);
                    self.authority_key_id = s.optional(der::context_primitive(0))?.map(|k| k.value);
                    // authorityCertIssuer [1] and authorityCertSerialNumber [2] may follow.
                    s.optional(der::context(1))?;
                    s.optional(der::context_primitive(2))?;
                    s.finish()?;
                    self.extension_flags.authority_key_id_critical = critical;
                }
                _ if o == oid::EXT_KEY_USAGE => {
                    let s = der::parse_one(value)?;
                    if s.tag != der::SEQUENCE {
                        return Err(Error::Der("extended key usage"));
                    }
                    self.extension_flags.extended_key_usage = true;
                }
                _ => {
                    if critical && !KNOWN_CRITICAL.contains(&o) {
                        self.extension_flags.unknown_critical = true;
                    }
                }
            }
        }
        Ok(())
    }

    /// Verifies the issuer's signature over the `TBSCertificate`.
    pub fn verify_signed_by(&self, issuer_public: &[u8]) -> Result<()> {
        crate::verify(issuer_public, self.tbs, &self.signature)
    }

    pub fn subject_vid_pid(&self) -> Result<VidPid> {
        vid_pid(self.subject)
    }

    pub fn issuer_vid_pid(&self) -> Result<VidPid> {
        vid_pid(self.issuer)
    }

    /// The first common name of the subject, if it is text.
    pub fn subject_common_name(&self) -> Option<&'a str> {
        name_attributes(self.subject)
            .ok()?
            .into_iter()
            .find(|a| a.oid == CN_OID)
            .and_then(|a| std::str::from_utf8(a.value).ok())
    }

    pub fn is_ca(&self) -> bool {
        matches!(self.basic_constraints, Some(BasicConstraints { ca: true, .. }))
    }

    /// Whether `unix` is within the validity period (`not_before <= t < not_after`, as X.509
    /// path validation compares).
    pub fn valid_at(&self, unix: i64) -> bool {
        self.not_before <= unix && unix < self.not_after
    }
}

fn read_public_key(spki: &[u8]) -> Result<[u8; PUBLIC_KEY_LEN]> {
    let mut r = der::Reader::new(spki);
    let mut alg = der::Reader::new(r.expect(der::SEQUENCE)?);
    if alg.expect(der::OID)? != oid::EC_PUBLIC_KEY {
        return Err(Error::Certificate("public key is not an EC key"));
    }
    if alg.expect(der::OID).ok() != Some(oid::PRIME256V1) {
        return Err(Error::Certificate("public key is not on P-256"));
    }
    alg.finish()?;
    let (unused, key) = der::bit_string(r.expect(der::BIT_STRING)?)?;
    r.finish()?;
    if unused != 0 {
        return Err(Error::Der("public key"));
    }
    let key: [u8; PUBLIC_KEY_LEN] = key
        .try_into()
        .map_err(|_| Error::Certificate("public key length"))?;
    crate::validate_public_key(&key).map_err(|_| Error::Certificate("public key is not a valid point"))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{hex, to_hex};

    // Nuki DAC and PAI with VendorID/ProductID only in the common name (matter.js CertificatesTest).
    const NUKI_DAC: &str = "308201c130820167a003020102020e03ff135d00a1001b000802d19da9300a06082a8648ce3d040302303431323030060355040313294b7564656c736b69204d61747465722050414920666f72204e756b69204d7669643a313335442030313020170d3236303532323039313332365a180f39393939313233313233353935395a302f312d302b060355040313244d7669643a31333544204d7069643a3030413120303031623030303830326431396461393059301306072a8648ce3d020106082a8648ce3d0301070342000494f0ff20d3df40660f59e3838a97b26188d6004db8f670b6ff7b1f1b952cfcb63516bbc379204ec542fdaf5809360b28c76d1b2b30862a6dafaf0454b301921ea360305e300e0603551d0f0101ff040403020780300c0603551d130101ff04023000301d0603551d0e041604140ac17a032b81fd47c00388872acae54850b231c3301f0603551d2304183016801448fd5991116b0a91759346351ea4728e51fb7c39300a06082a8648ce3d0403020348003045022012e4f811b5b2d14feeb86c28ba744895e5bd1925506a4f9bdb130b4366b3f45a022100f4b82b41df0b14aeea9eaa1ef95439ac75d687199c53e6369da8cf9047f36e51";
    const NUKI_PAI: &str = "308201b83082015da003020102020e02ff135d000001897333e3210001300a06082a8648ce3d0403023021311f301d060355040313164b7564656c736b69204d617474657220504141203031301e170d3233303732303132303834375a170d3238303732303132303834375a303431323030060355040313294b7564656c736b69204d61747465722050414920666f72204e756b69204d7669643a313335442030313059301306072a8648ce3d020106082a8648ce3d0301070342000455687c57f5c97097b23945b5fbd3578b53038cfae793a098771e7f88337fe694e26b441f75939e574b21126fc4c947c29658fe1cb085c2c4b2b2a92cb728c073a3663064300e0603551d0f0101ff04040302010630120603551d130101ff040830060101ff020100301d0603551d0e0416041448fd5991116b0a91759346351ea4728e51fb7c39301f0603551d23041830168014a607c3607b7150e3622ab0ba889e6cbc3fc552f9300a06082a8648ce3d0403020349003046022100caef1def29bf5069f1ae3928f3cab0ba88171f65bb5ee98fdf549f0e1ec5cb5b022100897030f94de3efcb5ff0b1ceb6a755edc811a9559f3048d129fc26c61462d631";

    #[test]
    fn fallback_vid_pid() {
        let dac_der = hex(NUKI_DAC);
        let pai_der = hex(NUKI_PAI);
        let dac = Certificate::parse(&dac_der).unwrap();
        let pai = Certificate::parse(&pai_der).unwrap();
        assert_eq!(
            dac.subject_vid_pid().unwrap(),
            VidPid {
                vendor_id: Some(0x135d),
                product_id: Some(0x00a1)
            }
        );
        assert_eq!(
            dac.issuer_vid_pid().unwrap(),
            VidPid {
                vendor_id: Some(0x135d),
                product_id: None
            }
        );
        assert_eq!(pai.subject_vid_pid().unwrap().vendor_id, Some(0x135d));
        dac.verify_signed_by(&pai.public_key).unwrap();
        assert!(names_match(dac.issuer, pai.subject));
        assert_eq!(
            dac.basic_constraints,
            Some(BasicConstraints {
                ca: false,
                path_len: None,
                critical: true
            })
        );
        assert_eq!(
            dac.key_usage,
            Some(KeyUsage {
                bits: 1,
                critical: true
            })
        );
        assert_eq!(
            pai.basic_constraints,
            Some(BasicConstraints {
                ca: true,
                path_len: Some(0),
                critical: true
            })
        );
        assert_eq!(pai.key_usage.map(|k| k.bits), Some(0x60));
        assert_eq!(
            to_hex(pai.subject_key_id.unwrap()),
            "48fd5991116b0a91759346351ea4728e51fb7c39"
        );
        assert_eq!(dac.authority_key_id, pai.subject_key_id);
        assert_eq!(dac.not_after, crate::time::NO_EXPIRY_UNIX);
        assert_eq!(
            dac.subject_common_name(),
            Some("Mvid:135D Mpid:00A1 001b000802d19da9")
        );
        assert_eq!(dac.version, 2);
    }

    fn name(cns: &[&str], extra: &[(&[u8], &str)]) -> Vec<u8> {
        let mut w = der::Writer::new();
        w.sequence(|w| {
            for cn in cns {
                w.set(|w| {
                    w.sequence(|w| {
                        w.oid(&CN_OID).string(der::UTF8_STRING, cn);
                    })
                });
            }
            for (o, v) in extra {
                w.set(|w| {
                    w.sequence(|w| {
                        w.oid(o).string(der::UTF8_STRING, v);
                    })
                });
            }
        });
        w.into_bytes()
    }

    #[test]
    fn spec_fallback_examples() {
        // Spec 6.2.2.2.1 examples, all VendorID 0xFFF1 and ProductID 0x00B1.
        for cn in [
            "ACME Matter Devel DAC 5CDA9899 Mvid:FFF1 Mpid:00B1",
            "ACME Matter Devel DAC 5CDA9899 Mpid:00B1 Mvid:FFF1",
            "Mpid:00B1,ACME Matter Devel DAC 5CDA9899,Mvid:FFF1",
            "ACME Matter Devel DAC 5CDA9899 Mvid:FFF1Mpid:00B1",
            "Mvid:FFF1ACME Matter Devel DAC 5CDAMpid:00B19899",
        ] {
            assert_eq!(
                vid_pid(&name(&[cn], &[])).unwrap(),
                VidPid {
                    vendor_id: Some(0xfff1),
                    product_id: Some(0x00b1)
                },
                "{cn}"
            );
        }
        // The leftmost well-formed value wins.
        assert_eq!(
            vid_pid(&name(&["Mpid:Mvid:FFF1 Mpid:12cd Matter Test Mpid:FE67"], &[]))
                .unwrap()
                .product_id,
            Some(0xfe67)
        );
        for bad in [
            "DAC Mvid:FF1 Mpid:00B1",
            "DAC Mvid:fff1 Mpid:00B1",
            "DAC Mvid:FFF1 Mpid:B1",
            "DAC Mpid: Mvid:FFF1",
        ] {
            assert!(vid_pid(&name(&[bad], &[])).is_err(), "{bad}");
        }
        assert_eq!(
            vid_pid(&name(&["Matter Test Cert"], &[])).unwrap(),
            VidPid::default()
        );
        // Matter attributes win over the common name, and must be well formed and unique.
        let n = name(&["Mvid:FFF2"], &[(&VID_OID, "FFF1"), (&PID_OID, "8000")]);
        assert_eq!(
            vid_pid(&n).unwrap(),
            VidPid {
                vendor_id: Some(0xfff1),
                product_id: Some(0x8000)
            }
        );
        assert!(vid_pid(&name(&[], &[(&VID_OID, "fff1")])).is_err());
        assert!(vid_pid(&name(&[], &[(&VID_OID, "FFF1"), (&VID_OID, "FFF1")])).is_err());
        assert!(vid_pid(&name(&[], &[(&PID_OID, "80001")])).is_err());
        // Only the first common name with a value counts; a later one is not searched.
        let n = name(&["Mvid:FFF1", "Mpid:8000"], &[]);
        assert_eq!(
            vid_pid(&n).unwrap(),
            VidPid {
                vendor_id: Some(0xfff1),
                product_id: None
            }
        );
    }

    #[test]
    fn name_comparison() {
        let a = name(&["Matter  Test PAI"], &[(&VID_OID, "FFF1")]);
        let b = name(&["matter test pai "], &[(&VID_OID, "FFF1")]);
        assert!(names_match(&a, &b));
        let c = name(&["Matter Test PAI"], &[(&VID_OID, "FFF2")]);
        assert!(!names_match(&a, &c));
        assert!(!names_match(&a, &name(&["Matter Test PAI"], &[])));
    }

    #[test]
    fn rejects_malformed() {
        let der_bytes = hex(NUKI_DAC);
        assert!(Certificate::parse(&der_bytes[..der_bytes.len() - 1]).is_err());
        let mut bad = der_bytes.clone();
        // ecdsa-with-SHA256 -> ecdsa-with-SHA1 in the outer algorithm.
        let pos = bad.windows(8).rposition(|w| w == oid::ECDSA_WITH_SHA256).unwrap();
        bad[pos + 6] = 0x01;
        bad.remove(pos + 7);
        assert!(Certificate::parse(&bad).is_err());
        assert_eq!(
            Certificate::parse(&vec![0u8; MAX_CERT_LEN + 1]).err(),
            Some(Error::TooLong)
        );
        let mut tampered = der_bytes.clone();
        let pos = tampered.windows(5).position(|w| w == b"Mvid:").unwrap();
        tampered[pos + 5] = b'F';
        let c = Certificate::parse(&tampered).unwrap();
        assert!(
            c.verify_signed_by(&Certificate::parse(&hex(NUKI_PAI)).unwrap().public_key)
                .is_err()
        );
    }
}
