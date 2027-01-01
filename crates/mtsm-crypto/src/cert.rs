//! Matter operational certificates (Matter Core spec 6.5): the TLV form ([`MatterCert`]), its
//! X.509 DER form (6.5.12/6.5.13 conversion rules), chain validation for RCAC/ICAC/NOC, and a
//! certificate [`Authority`] that makes a root and issues node certificates.
//!
//! Signatures are over the DER `TBSCertificate`, so a certificate converted from DER is only
//! accepted if converting it back reproduces the signed bytes exactly.

use std::fmt;

use mtsm_tlv::{Element, Tag, Value, Writer, ctx};

use crate::der::{self, oid};
use crate::time::{matter_to_unix, parse_asn1_time, unix_to_matter, write_asn1_time};
use crate::{Error, KeyPair, PUBLIC_KEY_LEN, Result, SIGNATURE_LEN};

/// Largest TLV certificate accepted (spec 6.1.3, kMaxCHIPCertLength).
pub const MAX_TLV_LEN: usize = 400;
/// Largest DER certificate accepted (spec 6.1.3, kMaxDERCertLength).
pub const MAX_DER_LEN: usize = 600;
/// Most attributes in one distinguished name (spec 6.5.6.3).
pub const MAX_RDNS: usize = 5;
/// Most CASE Authenticated Tags in a NOC (spec 6.5.6.3).
pub const MAX_CATS: usize = 3;
/// Length of subject and authority key identifiers.
pub const KEY_ID_LEN: usize = 20;
/// Longest serial number accepted: the spec allows 20 octets; 21 are seen in the field.
pub const MAX_SERIAL_LEN: usize = 21;
/// The largest operational node id (spec 2.5.5.1).
pub const MAX_OPERATIONAL_NODE_ID: u64 = 0xFFFF_FFEF_FFFF_FFFF;

/// `sig-algo` value of ecdsa-with-SHA256.
pub const SIG_ALGO_ECDSA_SHA256: u8 = 1;
/// `pub-key-algo` value of id-ecPublicKey.
pub const PUB_KEY_ALGO_EC: u8 = 1;
/// `ec-curve-id` value of prime256v1.
pub const CURVE_PRIME256V1: u8 = 1;

/// Key usage flags (the TLV `key-usage` bits, X.509 bit numbering).
pub mod key_usage {
    pub const DIGITAL_SIGNATURE: u16 = 0x0001;
    pub const NON_REPUDIATION: u16 = 0x0002;
    pub const KEY_ENCIPHERMENT: u16 = 0x0004;
    pub const DATA_ENCIPHERMENT: u16 = 0x0008;
    pub const KEY_AGREEMENT: u16 = 0x0010;
    pub const KEY_CERT_SIGN: u16 = 0x0020;
    pub const CRL_SIGN: u16 = 0x0040;
    pub const ENCIPHER_ONLY: u16 = 0x0080;
    pub const DECIPHER_ONLY: u16 = 0x0100;
    pub(crate) const ALL: u16 = 0x01ff;
}

/// Key purpose ids of the extended key usage extension.
pub mod key_purpose {
    pub const SERVER_AUTH: u8 = 1;
    pub const CLIENT_AUTH: u8 = 2;
    pub const CODE_SIGNING: u8 = 3;
    pub const EMAIL_PROTECTION: u8 = 4;
    pub const TIME_STAMPING: u8 = 5;
    pub const OCSP_SIGNING: u8 = 6;
}

/// The last OID arc of each key purpose id (1.3.6.1.5.5.7.3.n).
fn key_purpose_arc(id: u8) -> Option<u8> {
    match id {
        1..=4 => Some(id),
        5 => Some(8),
        6 => Some(9),
        _ => None,
    }
}

fn key_purpose_of_arc(arc: u8) -> Option<u8> {
    match arc {
        1..=4 => Some(arc),
        8 => Some(5),
        9 => Some(6),
        _ => None,
    }
}

/// Bytes printed as hex in `Debug` output.
pub(crate) struct Hex<'a>(pub &'a [u8]);

impl fmt::Debug for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// The standard string attributes of a distinguished name, numbered by their TLV tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TextAttr {
    CommonName = 1,
    Surname = 2,
    SerialNumber = 3,
    CountryName = 4,
    LocalityName = 5,
    StateOrProvinceName = 6,
    OrganizationName = 7,
    OrganizationalUnitName = 8,
    Title = 9,
    Name = 10,
    GivenName = 11,
    Initials = 12,
    GenerationQualifier = 13,
    DnQualifier = 14,
    Pseudonym = 15,
    DomainComponent = 16,
}

const TEXT_ATTRS: [TextAttr; 16] = [
    TextAttr::CommonName,
    TextAttr::Surname,
    TextAttr::SerialNumber,
    TextAttr::CountryName,
    TextAttr::LocalityName,
    TextAttr::StateOrProvinceName,
    TextAttr::OrganizationName,
    TextAttr::OrganizationalUnitName,
    TextAttr::Title,
    TextAttr::Name,
    TextAttr::GivenName,
    TextAttr::Initials,
    TextAttr::GenerationQualifier,
    TextAttr::DnQualifier,
    TextAttr::Pseudonym,
    TextAttr::DomainComponent,
];

impl TextAttr {
    /// The attribute with TLV tag `tag` (1..=16).
    pub fn from_tag(tag: u8) -> Option<TextAttr> {
        TEXT_ATTRS.get(usize::from(tag).checked_sub(1)?).copied()
    }

    pub fn tag(self) -> u8 {
        self as u8
    }

    /// The last arc of the X.520 OID 2.5.4.n (`None` for domainComponent).
    fn x520_arc(self) -> Option<u8> {
        Some(match self {
            TextAttr::CommonName => 3,
            TextAttr::Surname => 4,
            TextAttr::SerialNumber => 5,
            TextAttr::CountryName => 6,
            TextAttr::LocalityName => 7,
            TextAttr::StateOrProvinceName => 8,
            TextAttr::OrganizationName => 10,
            TextAttr::OrganizationalUnitName => 11,
            TextAttr::Title => 12,
            TextAttr::Name => 41,
            TextAttr::GivenName => 42,
            TextAttr::Initials => 43,
            TextAttr::GenerationQualifier => 44,
            TextAttr::DnQualifier => 46,
            TextAttr::Pseudonym => 65,
            TextAttr::DomainComponent => return None,
        })
    }

    fn of_oid(o: &[u8]) -> Option<TextAttr> {
        if o == oid::DOMAIN_COMPONENT {
            return Some(TextAttr::DomainComponent);
        }
        match o {
            [0x55, 0x04, arc] => TEXT_ATTRS.iter().copied().find(|a| a.x520_arc() == Some(*arc)),
            _ => None,
        }
    }
}

/// One attribute of a subject or issuer (spec 6.5.6). Each is its own RDN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnAttr {
    /// A standard string attribute; `printable` selects PrintableString over UTF8String (TLV tag
    /// `0x80 | tag`). A domainComponent is always an IA5String in DER.
    Text {
        attr: TextAttr,
        printable: bool,
        value: String,
    },
    NodeId(u64),
    FirmwareSigningId(u64),
    IcacId(u64),
    RcacId(u64),
    FabricId(u64),
    /// A CASE Authenticated Tag: identifier (upper 16 bits) and version (lower 16 bits).
    NocCat(u32),
    VvsId(u64),
}

impl DnAttr {
    /// A UTF8String common name.
    pub fn common_name(s: &str) -> DnAttr {
        DnAttr::Text {
            attr: TextAttr::CommonName,
            printable: false,
            value: s.to_owned(),
        }
    }

    /// TLV tag and Matter OID arc (17..=23 ↔ 1..=7) of a Matter attribute.
    fn matter_tag(&self) -> Option<(u8, u64)> {
        Some(match self {
            DnAttr::NodeId(v) => (17, *v),
            DnAttr::FirmwareSigningId(v) => (18, *v),
            DnAttr::IcacId(v) => (19, *v),
            DnAttr::RcacId(v) => (20, *v),
            DnAttr::FabricId(v) => (21, *v),
            DnAttr::NocCat(v) => (22, u64::from(*v)),
            DnAttr::VvsId(v) => (23, *v),
            DnAttr::Text { .. } => return None,
        })
    }

    fn matter_of(tag: u8, v: u64) -> Result<DnAttr> {
        Ok(match tag {
            17 => DnAttr::NodeId(v),
            18 => DnAttr::FirmwareSigningId(v),
            19 => DnAttr::IcacId(v),
            20 => DnAttr::RcacId(v),
            21 => DnAttr::FabricId(v),
            22 => DnAttr::NocCat(u32::try_from(v).map_err(|_| Error::Certificate("CAT out of range"))?),
            23 => DnAttr::VvsId(v),
            _ => return Err(Error::Certificate("unknown DN attribute")),
        })
    }
}

/// A certificate extension (spec 6.5.11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Extension {
    BasicConstraints {
        is_ca: bool,
        path_len: Option<u8>,
    },
    /// [`key_usage`] flags.
    KeyUsage(u16),
    /// [`key_purpose`] ids.
    ExtendedKeyUsage(Vec<u8>),
    SubjectKeyId([u8; KEY_ID_LEN]),
    AuthorityKeyId([u8; KEY_ID_LEN]),
    /// Any other extension, as its whole DER `Extension` encoding.
    Future(Vec<u8>),
}

/// A Matter operational certificate (RCAC, ICAC or NOC) in its TLV form.
#[derive(Clone, PartialEq, Eq)]
pub struct MatterCert {
    /// The serial number as DER INTEGER content octets.
    pub serial: Vec<u8>,
    pub sig_algo: u8,
    pub issuer: Vec<DnAttr>,
    /// Matter epoch seconds.
    pub not_before: u32,
    /// Matter epoch seconds; 0 means no expiry.
    pub not_after: u32,
    pub subject: Vec<DnAttr>,
    pub pub_key_algo: u8,
    pub curve_id: u8,
    pub public_key: [u8; PUBLIC_KEY_LEN],
    pub extensions: Vec<Extension>,
    /// ECDSA `r || s` over [`MatterCert::tbs_der`].
    pub signature: [u8; SIGNATURE_LEN],
}

impl fmt::Debug for MatterCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MatterCert")
            .field("serial", &Hex(&self.serial))
            .field("issuer", &self.issuer)
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .field("subject", &self.subject)
            .field("public_key", &Hex(&self.public_key))
            .field("extensions", &self.extensions)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------------------------
// TLV

fn tlv_u64(v: &Value, what: &'static str) -> Result<u64> {
    match v {
        Value::UInt(u) => Ok(*u),
        _ => Err(Error::Certificate(what)),
    }
}

fn tlv_u8(v: &Value, what: &'static str) -> Result<u8> {
    u8::try_from(tlv_u64(v, what)?).map_err(|_| Error::Certificate(what))
}

fn tlv_u16(v: &Value, what: &'static str) -> Result<u16> {
    u16::try_from(tlv_u64(v, what)?).map_err(|_| Error::Certificate(what))
}

fn tlv_u32(v: &Value, what: &'static str) -> Result<u32> {
    u32::try_from(tlv_u64(v, what)?).map_err(|_| Error::Certificate(what))
}

fn tlv_bytes<'a>(v: &'a Value, what: &'static str) -> Result<&'a [u8]> {
    v.as_bytes().ok_or(Error::Certificate(what))
}

fn decode_dn(v: &Value) -> Result<Vec<DnAttr>> {
    let Value::List(members) = v else {
        return Err(Error::Certificate("distinguished name is not a list"));
    };
    if members.len() > MAX_RDNS {
        return Err(Error::Certificate("too many DN attributes"));
    }
    let mut out = Vec::with_capacity(members.len());
    for e in members {
        let Tag::Context(tag) = e.tag else {
            return Err(Error::Certificate("DN attribute tag"));
        };
        let attr = match tag {
            1..=16 | 0x81..=0x90 => {
                let printable = tag & 0x80 != 0;
                let attr = TextAttr::from_tag(tag & 0x7f).ok_or(Error::Certificate("DN attribute tag"))?;
                let value = e
                    .value
                    .as_str()
                    .ok_or(Error::Certificate("DN attribute is not a string"))?;
                DnAttr::Text {
                    attr,
                    printable,
                    value: value.to_owned(),
                }
            }
            17..=23 => DnAttr::matter_of(
                tag,
                tlv_u64(&e.value, "Matter DN attribute is not an unsigned integer")?,
            )?,
            _ => return Err(Error::Certificate("unknown DN attribute")),
        };
        out.push(attr);
    }
    Ok(out)
}

fn encode_dn(w: &mut Writer, tag: u8, dn: &[DnAttr]) {
    w.start_list(ctx(tag));
    for a in dn {
        match a {
            DnAttr::Text {
                attr,
                printable,
                value,
            } => {
                let t = if *printable { 0x80 | attr.tag() } else { attr.tag() };
                w.str(ctx(t), value);
            }
            other => {
                if let Some((t, v)) = other.matter_tag() {
                    w.uint(ctx(t), v);
                }
            }
        }
    }
    w.end();
}

fn key_id(v: &Value, what: &'static str) -> Result<[u8; KEY_ID_LEN]> {
    tlv_bytes(v, what)?
        .try_into()
        .map_err(|_| Error::Certificate(what))
}

fn decode_extensions(v: &Value) -> Result<Vec<Extension>> {
    let Value::List(members) = v else {
        return Err(Error::Certificate("extensions are not a list"));
    };
    let mut out = Vec::with_capacity(members.len());
    for e in members {
        let ext = match e.tag {
            Tag::Context(1) => {
                let Value::Struct(_) = &e.value else {
                    return Err(Error::Certificate("basic constraints"));
                };
                let is_ca = e
                    .value
                    .field(1)
                    .and_then(Value::as_bool)
                    .ok_or(Error::Certificate("basic constraints"))?;
                let path_len = match e.value.field(2) {
                    Some(p) => Some(tlv_u8(p, "path length")?),
                    None => None,
                };
                if e.value
                    .members()
                    .iter()
                    .any(|m| !matches!(m.tag, Tag::Context(1) | Tag::Context(2)))
                {
                    return Err(Error::Certificate("basic constraints"));
                }
                Extension::BasicConstraints { is_ca, path_len }
            }
            Tag::Context(2) => {
                let bits = tlv_u16(&e.value, "key usage")?;
                if bits & !key_usage::ALL != 0 {
                    return Err(Error::Certificate("key usage"));
                }
                Extension::KeyUsage(bits)
            }
            Tag::Context(3) => {
                let Value::Array(items) = &e.value else {
                    return Err(Error::Certificate("extended key usage"));
                };
                let mut ids = Vec::with_capacity(items.len());
                for i in items {
                    let id = tlv_u8(&i.value, "extended key usage")?;
                    key_purpose_arc(id).ok_or(Error::Certificate("unknown key purpose"))?;
                    ids.push(id);
                }
                Extension::ExtendedKeyUsage(ids)
            }
            Tag::Context(4) => Extension::SubjectKeyId(key_id(&e.value, "subject key identifier")?),
            Tag::Context(5) => Extension::AuthorityKeyId(key_id(&e.value, "authority key identifier")?),
            Tag::Context(6) => {
                let raw = tlv_bytes(&e.value, "future extension")?;
                der::parse_one(raw).map_err(|_| Error::Certificate("future extension is not DER"))?;
                Extension::Future(raw.to_vec())
            }
            _ => return Err(Error::Certificate("unknown extension")),
        };
        out.push(ext);
    }
    Ok(out)
}

fn encode_extensions(w: &mut Writer, exts: &[Extension]) {
    w.start_list(ctx(10));
    for e in exts {
        match e {
            Extension::BasicConstraints { is_ca, path_len } => {
                w.start_struct(ctx(1)).bool(ctx(1), *is_ca);
                if let Some(p) = path_len {
                    w.uint(ctx(2), u64::from(*p));
                }
                w.end();
            }
            Extension::KeyUsage(bits) => {
                w.uint(ctx(2), u64::from(*bits));
            }
            Extension::ExtendedKeyUsage(ids) => {
                w.start_array(ctx(3));
                for id in ids {
                    w.uint(Tag::Anonymous, u64::from(*id));
                }
                w.end();
            }
            Extension::SubjectKeyId(k) => {
                w.bytes(ctx(4), k);
            }
            Extension::AuthorityKeyId(k) => {
                w.bytes(ctx(5), k);
            }
            Extension::Future(raw) => {
                w.bytes(ctx(6), raw);
            }
        }
    }
    w.end();
}

impl MatterCert {
    /// Decodes a TLV certificate (an anonymous structure, at most [`MAX_TLV_LEN`] bytes).
    pub fn decode_tlv(data: &[u8]) -> Result<MatterCert> {
        if data.len() > MAX_TLV_LEN {
            return Err(Error::TooLong);
        }
        let e = mtsm_tlv::decode(data)?;
        MatterCert::from_element(&e)
    }

    /// The certificate in an already decoded TLV element.
    pub fn from_element(e: &Element) -> Result<MatterCert> {
        let Value::Struct(members) = &e.value else {
            return Err(Error::Certificate("not a structure"));
        };
        // Fields 1 to 11, each once and in tag order.
        let mut last = 0u8;
        for m in members {
            match m.tag {
                Tag::Context(n @ 1..=11) if n > last => last = n,
                _ => return Err(Error::Certificate("unknown, repeated or misordered field")),
            }
        }
        let v = &e.value;
        let field = |n: u8, what: &'static str| v.field(n).ok_or(Error::Certificate(what));
        let serial = tlv_bytes(field(1, "serial number")?, "serial number")?;
        if serial.is_empty() || serial.len() > MAX_SERIAL_LEN {
            return Err(Error::Certificate("serial number length"));
        }
        let public_key: [u8; PUBLIC_KEY_LEN] = tlv_bytes(field(9, "public key")?, "public key")?
            .try_into()
            .map_err(|_| Error::Certificate("public key length"))?;
        let signature: [u8; SIGNATURE_LEN] = tlv_bytes(field(11, "signature")?, "signature")?
            .try_into()
            .map_err(|_| Error::Certificate("signature length"))?;
        Ok(MatterCert {
            serial: serial.to_vec(),
            sig_algo: tlv_u8(field(2, "signature algorithm")?, "signature algorithm")?,
            issuer: decode_dn(field(3, "issuer")?)?,
            not_before: tlv_u32(field(4, "not before")?, "not before")?,
            not_after: tlv_u32(field(5, "not after")?, "not after")?,
            subject: decode_dn(field(6, "subject")?)?,
            pub_key_algo: tlv_u8(field(7, "public key algorithm")?, "public key algorithm")?,
            curve_id: tlv_u8(field(8, "curve")?, "curve")?,
            public_key,
            extensions: decode_extensions(field(10, "extensions")?)?,
            signature,
        })
    }

    /// The TLV encoding (anonymous structure).
    pub fn encode_tlv(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(MAX_TLV_LEN);
        self.write_tlv(&mut w, Tag::Anonymous);
        w.into_bytes()
    }

    /// Writes the certificate as a structure under `tag`.
    pub fn write_tlv(&self, w: &mut Writer, tag: Tag) {
        w.start_struct(tag)
            .bytes(ctx(1), &self.serial)
            .uint(ctx(2), u64::from(self.sig_algo));
        encode_dn(w, 3, &self.issuer);
        w.uint(ctx(4), u64::from(self.not_before))
            .uint(ctx(5), u64::from(self.not_after));
        encode_dn(w, 6, &self.subject);
        w.uint(ctx(7), u64::from(self.pub_key_algo))
            .uint(ctx(8), u64::from(self.curve_id))
            .bytes(ctx(9), &self.public_key);
        encode_extensions(w, &self.extensions);
        w.bytes(ctx(11), &self.signature).end();
    }

    // -----------------------------------------------------------------------------------------
    // DER

    /// The X.509 `TBSCertificate` DER that the signature covers.
    pub fn tbs_der(&self) -> Result<Vec<u8>> {
        let mut w = der::Writer::with_capacity(MAX_DER_LEN);
        self.write_tbs(&mut w)?;
        Ok(w.into_bytes())
    }

    fn write_tbs(&self, w: &mut der::Writer) -> Result<()> {
        if self.sig_algo != SIG_ALGO_ECDSA_SHA256 {
            return Err(Error::Certificate("unsupported signature algorithm"));
        }
        if self.pub_key_algo != PUB_KEY_ALGO_EC || self.curve_id != CURVE_PRIME256V1 {
            return Err(Error::Certificate("unsupported public key algorithm"));
        }
        w.sequence(|w| -> Result<()> {
            w.constructed(der::context(0), |w| {
                w.small_integer(2);
            });
            w.integer_content(&self.serial);
            w.sequence(|w| {
                w.oid(oid::ECDSA_WITH_SHA256);
            });
            write_name(w, &self.issuer)?;
            w.sequence(|w| {
                write_asn1_time(w, matter_to_unix(self.not_before));
                write_asn1_time(w, matter_to_unix(self.not_after));
            });
            write_name(w, &self.subject)?;
            w.sequence(|w| {
                w.sequence(|w| {
                    w.oid(oid::EC_PUBLIC_KEY);
                    w.oid(oid::PRIME256V1);
                });
                w.bit_string_octets(&self.public_key);
            });
            w.constructed(der::context(3), |w| {
                w.sequence(|w| -> Result<()> {
                    for e in &self.extensions {
                        write_extension(w, e)?;
                    }
                    Ok(())
                })
            })
        })
    }

    /// The complete X.509 certificate in DER.
    pub fn to_der(&self) -> Result<Vec<u8>> {
        let mut w = der::Writer::with_capacity(MAX_DER_LEN);
        w.sequence(|w| -> Result<()> {
            self.write_tbs(w)?;
            w.sequence(|w| {
                w.oid(oid::ECDSA_WITH_SHA256);
            });
            let sig = crate::signature_to_der(&self.signature);
            w.bit_string_octets(&sig);
            Ok(())
        })?;
        Ok(w.into_bytes())
    }

    /// Converts an X.509 certificate (at most [`MAX_DER_LEN`] bytes) into the Matter form.
    /// Fails unless converting the result back gives the same `TBSCertificate`.
    pub fn from_der(data: &[u8]) -> Result<MatterCert> {
        if data.len() > MAX_DER_LEN {
            return Err(Error::TooLong);
        }
        let outer = der::parse_one(data)?;
        if outer.tag != der::SEQUENCE {
            return Err(Error::Der("certificate"));
        }
        let mut r = der::Reader::new(outer.value);
        let tbs = r.expect_element(der::SEQUENCE)?;
        let alg = r.expect_element(der::SEQUENCE)?;
        let sig = r.expect(der::BIT_STRING)?;
        r.finish()?;
        if alg.value != ecdsa_algorithm_content() {
            return Err(Error::Certificate("unsupported signature algorithm"));
        }
        let (unused, sig) = der::bit_string(sig)?;
        if unused != 0 {
            return Err(Error::Der("signature"));
        }
        let signature = crate::signature_from_der(sig)?;

        let mut t = der::Reader::new(tbs.value);
        let version = t.expect(der::context(0))?;
        if der::small_unsigned(der::parse_one(version)?.value) != Some(2) {
            return Err(Error::Certificate("not a v3 certificate"));
        }
        let serial = t.expect(der::INTEGER)?;
        if serial.is_empty() || serial.len() > MAX_SERIAL_LEN {
            return Err(Error::Certificate("serial number length"));
        }
        let inner_alg = t.expect_element(der::SEQUENCE)?;
        if inner_alg.raw != alg.raw {
            return Err(Error::Certificate("signature algorithm mismatch"));
        }
        let issuer = read_name(t.expect(der::SEQUENCE)?)?;
        let mut validity = der::Reader::new(t.expect(der::SEQUENCE)?);
        let nb = validity.read()?;
        let na = validity.read()?;
        validity.finish()?;
        let not_before = unix_to_matter(parse_asn1_time(nb.tag, nb.value)?)
            .ok_or(Error::Certificate("validity outside the Matter epoch"))?;
        let not_after = unix_to_matter(parse_asn1_time(na.tag, na.value)?)
            .ok_or(Error::Certificate("validity outside the Matter epoch"))?;
        let subject = read_name(t.expect(der::SEQUENCE)?)?;
        let public_key = read_spki(t.expect(der::SEQUENCE)?)?;
        let exts = t.expect(der::context(3))?;
        t.finish()?;
        let mut er = der::Reader::new(der::parse_one(exts)?.value);
        let mut extensions = Vec::new();
        while !er.is_empty() {
            extensions.push(read_extension(er.read()?)?);
        }

        let cert = MatterCert {
            serial: serial.to_vec(),
            sig_algo: SIG_ALGO_ECDSA_SHA256,
            issuer,
            not_before,
            not_after,
            subject,
            pub_key_algo: PUB_KEY_ALGO_EC,
            curve_id: CURVE_PRIME256V1,
            public_key,
            extensions,
            signature,
        };
        if cert.tbs_der()? != tbs.raw {
            return Err(Error::Certificate(
                "DER form does not follow the Matter conversion rules",
            ));
        }
        Ok(cert)
    }

    /// Verifies the issuer's signature over the `TBSCertificate`.
    pub fn verify_signed_by(&self, issuer_public: &[u8]) -> Result<()> {
        crate::verify(issuer_public, &self.tbs_der()?, &self.signature)
    }

    // -----------------------------------------------------------------------------------------
    // Accessors

    fn find(dn: &[DnAttr], f: impl Fn(&DnAttr) -> Option<u64>) -> Option<u64> {
        dn.iter().find_map(f)
    }

    /// The subject's matter-node-id.
    pub fn node_id(&self) -> Option<u64> {
        MatterCert::find(&self.subject, |a| {
            if let DnAttr::NodeId(v) = a { Some(*v) } else { None }
        })
    }

    /// The subject's matter-fabric-id.
    pub fn fabric_id(&self) -> Option<u64> {
        MatterCert::find(&self.subject, |a| {
            if let DnAttr::FabricId(v) = a {
                Some(*v)
            } else {
                None
            }
        })
    }

    /// The subject's matter-rcac-id.
    pub fn rcac_id(&self) -> Option<u64> {
        MatterCert::find(&self.subject, |a| {
            if let DnAttr::RcacId(v) = a { Some(*v) } else { None }
        })
    }

    /// The subject's matter-icac-id.
    pub fn icac_id(&self) -> Option<u64> {
        MatterCert::find(&self.subject, |a| {
            if let DnAttr::IcacId(v) = a { Some(*v) } else { None }
        })
    }

    /// The issuer's matter-rcac-id.
    pub fn issuer_rcac_id(&self) -> Option<u64> {
        MatterCert::find(&self.issuer, |a| {
            if let DnAttr::RcacId(v) = a { Some(*v) } else { None }
        })
    }

    /// The issuer's matter-icac-id.
    pub fn issuer_icac_id(&self) -> Option<u64> {
        MatterCert::find(&self.issuer, |a| {
            if let DnAttr::IcacId(v) = a { Some(*v) } else { None }
        })
    }

    /// The subject's CASE Authenticated Tags.
    pub fn cats(&self) -> Vec<u32> {
        self.subject
            .iter()
            .filter_map(|a| if let DnAttr::NocCat(v) = a { Some(*v) } else { None })
            .collect()
    }

    pub fn subject_key_id(&self) -> Option<&[u8; KEY_ID_LEN]> {
        self.extensions.iter().find_map(|e| {
            if let Extension::SubjectKeyId(k) = e {
                Some(k)
            } else {
                None
            }
        })
    }

    pub fn authority_key_id(&self) -> Option<&[u8; KEY_ID_LEN]> {
        self.extensions.iter().find_map(|e| {
            if let Extension::AuthorityKeyId(k) = e {
                Some(k)
            } else {
                None
            }
        })
    }

    /// `(is_ca, path_len)` of the basic constraints extension.
    pub fn basic_constraints(&self) -> Option<(bool, Option<u8>)> {
        self.extensions.iter().find_map(|e| match e {
            Extension::BasicConstraints { is_ca, path_len } => Some((*is_ca, *path_len)),
            _ => None,
        })
    }

    pub fn is_ca(&self) -> bool {
        matches!(self.basic_constraints(), Some((true, _)))
    }

    pub fn key_usage(&self) -> Option<u16> {
        self.extensions.iter().find_map(|e| {
            if let Extension::KeyUsage(k) = e {
                Some(*k)
            } else {
                None
            }
        })
    }

    pub fn extended_key_usage(&self) -> Option<&[u8]> {
        self.extensions.iter().find_map(|e| match e {
            Extension::ExtendedKeyUsage(ids) => Some(ids.as_slice()),
            _ => None,
        })
    }

    /// Whether `matter_time` (Matter epoch seconds) is within the validity period.
    pub fn valid_at(&self, matter_time: u32) -> bool {
        matter_time >= self.not_before && (self.not_after == 0 || matter_time <= self.not_after)
    }

    // -----------------------------------------------------------------------------------------
    // Validation (spec 6.5.x as matter.js and connectedhomeip apply it)

    fn general_checks(&self) -> Result<()> {
        if self.sig_algo != SIG_ALGO_ECDSA_SHA256 {
            return Err(Error::Certificate("unsupported signature algorithm"));
        }
        if self.pub_key_algo != PUB_KEY_ALGO_EC || self.curve_id != CURVE_PRIME256V1 {
            return Err(Error::Certificate("unsupported public key algorithm"));
        }
        crate::validate_public_key(&self.public_key).map_err(|_| Error::Certificate("invalid public key"))?;
        if self.subject.len() > MAX_RDNS || self.issuer.len() > MAX_RDNS {
            return Err(Error::Certificate("too many DN attributes"));
        }
        for dn in [&self.subject, &self.issuer] {
            check_dn_unique(dn)?;
        }
        let mut seen = [false; 6];
        for e in &self.extensions {
            let i = match e {
                Extension::BasicConstraints { .. } => 0,
                Extension::KeyUsage(_) => 1,
                Extension::ExtendedKeyUsage(_) => 2,
                Extension::SubjectKeyId(_) => 3,
                Extension::AuthorityKeyId(_) => 4,
                Extension::Future(_) => continue,
            };
            if seen[i] {
                return Err(Error::Certificate("duplicate extension"));
            }
            seen[i] = true;
        }
        if self.subject_key_id().is_none() || self.authority_key_id().is_none() {
            return Err(Error::Certificate("key identifier missing"));
        }
        if self.key_usage().is_none() || self.basic_constraints().is_none() {
            return Err(Error::Certificate("basic constraints or key usage missing"));
        }
        if let Some((false, Some(_))) = self.basic_constraints() {
            return Err(Error::Certificate("path length on a non-CA certificate"));
        }
        Ok(())
    }

    fn check_ca_profile(&self, what_ca: &'static str) -> Result<()> {
        if !self.is_ca() {
            return Err(Error::Certificate(what_ca));
        }
        match self.key_usage() {
            Some(0x0060 | 0x0061) => {}
            _ => return Err(Error::Certificate("CA key usage must be keyCertSign and cRLSign")),
        }
        if self.extended_key_usage().is_some() {
            return Err(Error::Certificate("CA certificate with extended key usage"));
        }
        Ok(())
    }

    /// Checks the RCAC rules (spec 6.5.x) and the self-signature.
    pub fn validate_rcac(&self) -> Result<()> {
        self.general_checks()?;
        self.check_ca_profile("root certificate is not a CA")?;
        if self.rcac_id().is_none() {
            return Err(Error::Certificate("root certificate without matter-rcac-id"));
        }
        if self.subject.iter().any(|a| {
            matches!(
                a,
                DnAttr::NodeId(_) | DnAttr::IcacId(_) | DnAttr::NocCat(_) | DnAttr::VvsId(_)
            )
        }) {
            return Err(Error::Certificate(
                "root certificate subject has node, ICAC, CAT or VVS attributes",
            ));
        }
        if self.fabric_id() == Some(0) {
            return Err(Error::Certificate("fabric id 0"));
        }
        if self.subject_key_id() != self.authority_key_id() {
            return Err(Error::Certificate("root certificate key identifiers differ"));
        }
        if self.issuer != self.subject {
            return Err(Error::Certificate("root certificate is not self-issued"));
        }
        self.verify_signed_by(&self.public_key)
    }

    /// Checks the ICAC rules and its signature by `rcac`.
    pub fn validate_icac(&self, rcac: &MatterCert) -> Result<()> {
        self.general_checks()?;
        self.check_ca_profile("intermediate certificate is not a CA")?;
        if self.icac_id().is_none() {
            return Err(Error::Certificate(
                "intermediate certificate without matter-icac-id",
            ));
        }
        if self.subject.iter().any(|a| {
            matches!(
                a,
                DnAttr::NodeId(_) | DnAttr::RcacId(_) | DnAttr::NocCat(_) | DnAttr::VvsId(_)
            )
        }) {
            return Err(Error::Certificate(
                "intermediate certificate subject has node, RCAC, CAT or VVS attributes",
            ));
        }
        if self.fabric_id() == Some(0) {
            return Err(Error::Certificate("fabric id 0"));
        }
        if let (Some(a), Some(b)) = (self.fabric_id(), rcac.fabric_id())
            && a != b
        {
            return Err(Error::Certificate("fabric id differs from the root's"));
        }
        if self.issuer != rcac.subject {
            return Err(Error::Certificate("issuer is not the root"));
        }
        if self.authority_key_id() != rcac.subject_key_id() {
            return Err(Error::Certificate("authority key identifier is not the root's"));
        }
        self.verify_signed_by(&rcac.public_key)
    }

    /// Checks the NOC rules and its signature by its issuer: `icac` if the NOC's authority key
    /// identifier names it, else `rcac`.
    pub fn validate_noc(&self, rcac: &MatterCert, icac: Option<&MatterCert>) -> Result<()> {
        self.general_checks()?;
        if self.is_ca() {
            return Err(Error::Certificate("node certificate is a CA"));
        }
        let node_id = self
            .node_id()
            .ok_or(Error::Certificate("node certificate without matter-node-id"))?;
        if node_id == 0 || node_id > MAX_OPERATIONAL_NODE_ID {
            return Err(Error::Certificate("node id is not an operational node id"));
        }
        let fabric_id = self
            .fabric_id()
            .ok_or(Error::Certificate("node certificate without matter-fabric-id"))?;
        if fabric_id == 0 {
            return Err(Error::Certificate("fabric id 0"));
        }
        if self
            .subject
            .iter()
            .any(|a| matches!(a, DnAttr::IcacId(_) | DnAttr::RcacId(_) | DnAttr::VvsId(_)))
        {
            return Err(Error::Certificate(
                "node certificate subject has ICAC, RCAC or VVS attributes",
            ));
        }
        validate_cats(&self.cats())?;
        for parent in std::iter::once(rcac).chain(icac) {
            if let Some(f) = parent.fabric_id()
                && f != fabric_id
            {
                return Err(Error::Certificate("fabric id differs from the issuer chain's"));
            }
        }
        if self
            .key_usage()
            .is_none_or(|k| k & key_usage::DIGITAL_SIGNATURE == 0)
        {
            return Err(Error::Certificate("node certificate without digitalSignature"));
        }
        if !self
            .extended_key_usage()
            .is_some_and(|ids| ids.contains(&key_purpose::SERVER_AUTH))
        {
            return Err(Error::Certificate("node certificate without serverAuth"));
        }
        let issuer = match icac {
            Some(i) if self.authority_key_id() == i.subject_key_id() => i,
            _ => rcac,
        };
        if self.issuer != issuer.subject {
            return Err(Error::Certificate(
                "issuer does not match the issuing certificate",
            ));
        }
        if self.authority_key_id() != issuer.subject_key_id() {
            return Err(Error::Certificate(
                "authority key identifier does not match the issuer",
            ));
        }
        self.verify_signed_by(&issuer.public_key)
    }
}

/// Validates a chain: RCAC, optional ICAC, NOC (profiles and signatures).
pub fn verify_chain(noc: &MatterCert, icac: Option<&MatterCert>, rcac: &MatterCert) -> Result<()> {
    rcac.validate_rcac()?;
    if let Some(i) = icac {
        i.validate_icac(rcac)?;
    }
    noc.validate_noc(rcac, icac)
}

/// Checks a NOC's CATs: at most three, non-zero versions, distinct identifiers.
pub fn validate_cats(cats: &[u32]) -> Result<()> {
    if cats.len() > MAX_CATS {
        return Err(Error::Certificate("more than three CATs"));
    }
    for (i, c) in cats.iter().enumerate() {
        if c & 0xffff == 0 {
            return Err(Error::Certificate("CAT version 0"));
        }
        if cats[..i].iter().any(|o| o >> 16 == c >> 16) {
            return Err(Error::Certificate("CATs with the same identifier"));
        }
    }
    Ok(())
}

fn check_dn_unique(dn: &[DnAttr]) -> Result<()> {
    for (i, a) in dn.iter().enumerate() {
        if let (Some((t, _)), false) = (a.matter_tag(), matches!(a, DnAttr::NocCat(_)))
            && dn[..i].iter().any(|b| b.matter_tag().map(|(u, _)| u) == Some(t))
        {
            return Err(Error::Certificate("repeated Matter DN attribute"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// DER pieces

fn ecdsa_algorithm_content() -> &'static [u8] {
    // SEQUENCE content: OBJECT IDENTIFIER ecdsa-with-SHA256, no parameters.
    &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]
}

fn upper_hex(v: u64, digits: usize) -> String {
    format!("{v:0digits$X}")
}

fn write_name(w: &mut der::Writer, dn: &[DnAttr]) -> Result<()> {
    w.sequence(|w| -> Result<()> {
        for a in dn {
            w.set(|w| -> Result<()> {
                w.sequence(|w| -> Result<()> {
                    match a {
                        DnAttr::Text {
                            attr,
                            printable,
                            value,
                        } => {
                            match attr.x520_arc() {
                                Some(arc) => w.oid(&[0x55, 0x04, arc]),
                                None => w.oid(oid::DOMAIN_COMPONENT),
                            };
                            let tag = if *attr == TextAttr::DomainComponent {
                                if !value.is_ascii() {
                                    return Err(Error::Certificate("domainComponent is not IA5"));
                                }
                                der::IA5_STRING
                            } else if *printable {
                                if !is_printable(value) {
                                    return Err(Error::Certificate("not a PrintableString"));
                                }
                                der::PRINTABLE_STRING
                            } else {
                                der::UTF8_STRING
                            };
                            w.string(tag, value);
                        }
                        other => {
                            if let Some((tag, v)) = other.matter_tag() {
                                let mut o = [0u8; 10];
                                o[..9].copy_from_slice(oid::MATTER_OP_PREFIX);
                                o[9] = tag - 16;
                                w.oid(&o);
                                let digits = if matches!(other, DnAttr::NocCat(_)) { 8 } else { 16 };
                                w.string(der::UTF8_STRING, &upper_hex(v, digits));
                            }
                        }
                    }
                    Ok(())
                })
            })?;
        }
        Ok(())
    })
}

fn is_printable(s: &str) -> bool {
    s.bytes()
        .all(|c| c.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&c))
}

fn parse_upper_hex(s: &[u8], digits: usize) -> Option<u64> {
    if s.len() != digits {
        return None;
    }
    let mut v = 0u64;
    for c in s {
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'A'..=b'F' => c - b'A' + 10,
            _ => return None,
        };
        v = (v << 4) | u64::from(d);
    }
    Some(v)
}

fn read_name(content: &[u8]) -> Result<Vec<DnAttr>> {
    let mut r = der::Reader::new(content);
    let mut out = Vec::new();
    while !r.is_empty() {
        let mut set = der::Reader::new(r.expect(der::SET)?);
        let mut atv = der::Reader::new(set.expect(der::SEQUENCE)?);
        set.finish()
            .map_err(|_| Error::Certificate("RDN with more than one attribute"))?;
        let o = atv.expect(der::OID)?;
        let val = atv.read()?;
        atv.finish()?;
        if out.len() >= MAX_RDNS {
            return Err(Error::Certificate("too many DN attributes"));
        }
        if let Some(arc) = o.strip_prefix(oid::MATTER_OP_PREFIX) {
            if val.tag != der::UTF8_STRING {
                return Err(Error::Certificate("Matter DN attribute is not a UTF8String"));
            }
            let (tag, digits) = match arc {
                [6] => (22, 8),
                [n @ 1..=7] => (n + 16, 16),
                _ => return Err(Error::Certificate("unknown Matter DN attribute")),
            };
            let v =
                parse_upper_hex(val.value, digits).ok_or(Error::Certificate("Matter DN attribute value"))?;
            out.push(DnAttr::matter_of(tag, v)?);
            continue;
        }
        let attr =
            TextAttr::of_oid(o).ok_or(Error::Certificate("DN attribute not representable in Matter TLV"))?;
        let printable = match val.tag {
            der::UTF8_STRING => false,
            der::PRINTABLE_STRING => true,
            der::IA5_STRING if attr == TextAttr::DomainComponent => false,
            _ => return Err(Error::Certificate("DN attribute string type")),
        };
        let value =
            std::str::from_utf8(val.value).map_err(|_| Error::Certificate("DN attribute is not UTF-8"))?;
        out.push(DnAttr::Text {
            attr,
            printable,
            value: value.to_owned(),
        });
    }
    Ok(out)
}

fn read_spki(content: &[u8]) -> Result<[u8; PUBLIC_KEY_LEN]> {
    let mut r = der::Reader::new(content);
    let mut alg = der::Reader::new(r.expect(der::SEQUENCE)?);
    if alg.expect(der::OID)? != oid::EC_PUBLIC_KEY || alg.expect(der::OID)? != oid::PRIME256V1 {
        return Err(Error::Certificate("public key is not P-256"));
    }
    alg.finish()?;
    let (unused, key) = der::bit_string(r.expect(der::BIT_STRING)?)?;
    r.finish()?;
    if unused != 0 {
        return Err(Error::Der("public key"));
    }
    key.try_into()
        .map_err(|_| Error::Certificate("public key length"))
}

fn write_extension(w: &mut der::Writer, e: &Extension) -> Result<()> {
    match e {
        Extension::Future(raw) => {
            w.raw(raw);
            return Ok(());
        }
        Extension::ExtendedKeyUsage(ids) if ids.is_empty() => {
            return Err(Error::Certificate("empty extended key usage"));
        }
        _ => {}
    }
    w.sequence(|w| -> Result<()> {
        match e {
            Extension::BasicConstraints { is_ca, path_len } => {
                w.oid(oid::BASIC_CONSTRAINTS).boolean(true);
                w.octet_string_wrapping(|w| {
                    w.sequence(|w| {
                        if *is_ca {
                            w.boolean(true);
                        }
                        if let Some(p) = path_len {
                            w.small_integer(u64::from(*p));
                        }
                    })
                });
            }
            Extension::KeyUsage(bits) => {
                w.oid(oid::KEY_USAGE).boolean(true);
                w.octet_string_wrapping(|w| {
                    w.named_bits(u32::from(*bits));
                });
            }
            Extension::ExtendedKeyUsage(ids) => {
                w.oid(oid::EXT_KEY_USAGE).boolean(true);
                w.octet_string_wrapping(|w| -> Result<()> {
                    w.sequence(|w| -> Result<()> {
                        for id in ids {
                            let arc =
                                key_purpose_arc(*id).ok_or(Error::Certificate("unknown key purpose"))?;
                            let mut o = [0u8; 8];
                            o[..7].copy_from_slice(oid::KEY_PURPOSE_PREFIX);
                            o[7] = arc;
                            w.oid(&o);
                        }
                        Ok(())
                    })
                })?;
            }
            Extension::SubjectKeyId(k) => {
                w.oid(oid::SUBJECT_KEY_ID);
                w.octet_string_wrapping(|w| {
                    w.octet_string(k);
                });
            }
            Extension::AuthorityKeyId(k) => {
                w.oid(oid::AUTHORITY_KEY_ID);
                w.octet_string_wrapping(|w| {
                    w.sequence(|w| {
                        w.primitive(der::context_primitive(0), k);
                    });
                });
            }
            Extension::Future(_) => {}
        }
        Ok(())
    })
}

fn read_extension(e: der::Element<'_>) -> Result<Extension> {
    if e.tag != der::SEQUENCE {
        return Err(Error::Der("extension"));
    }
    let mut r = der::Reader::new(e.value);
    let o = r.expect(der::OID)?;
    let critical = match r.optional(der::BOOLEAN)? {
        Some(b) => der::boolean(b.value)?,
        None => false,
    };
    let value = r.expect(der::OCTET_STRING)?;
    r.finish()?;
    let parsed = match o {
        _ if o == oid::BASIC_CONSTRAINTS => {
            let mut s = der::Reader::new(der::parse_one(value)?.value);
            let is_ca = match s.optional(der::BOOLEAN)? {
                Some(b) => der::boolean(b.value)?,
                None => false,
            };
            let path_len = match s.optional(der::INTEGER)? {
                Some(i) => Some(
                    der::small_unsigned(i.value)
                        .and_then(|v| u8::try_from(v).ok())
                        .ok_or(Error::Certificate("path length"))?,
                ),
                None => None,
            };
            s.finish()?;
            Extension::BasicConstraints { is_ca, path_len }
        }
        _ if o == oid::KEY_USAGE => {
            let (bits, overflow) = der::read_named_bits(der::parse_one(value)?.value)?;
            if overflow || bits & !u32::from(key_usage::ALL) != 0 {
                return Err(Error::Certificate("key usage"));
            }
            Extension::KeyUsage(bits as u16)
        }
        _ if o == oid::EXT_KEY_USAGE => {
            let mut s = der::Reader::new(der::parse_one(value)?.value);
            let mut ids = Vec::new();
            while !s.is_empty() {
                let p = s.expect(der::OID)?;
                let id = p
                    .strip_prefix(oid::KEY_PURPOSE_PREFIX)
                    .and_then(|a| {
                        if let [arc] = a {
                            key_purpose_of_arc(*arc)
                        } else {
                            None
                        }
                    })
                    .ok_or(Error::Certificate("key purpose not representable in Matter TLV"))?;
                ids.push(id);
            }
            Extension::ExtendedKeyUsage(ids)
        }
        _ if o == oid::SUBJECT_KEY_ID => {
            let k = der::parse_one(value)?;
            if k.tag != der::OCTET_STRING {
                return Err(Error::Der("subject key identifier"));
            }
            Extension::SubjectKeyId(
                k.value
                    .try_into()
                    .map_err(|_| Error::Certificate("key identifier length"))?,
            )
        }
        _ if o == oid::AUTHORITY_KEY_ID => {
            let mut s = der::Reader::new(der::parse_one(value)?.value);
            let k = s.expect(der::context_primitive(0))?;
            s.finish()
                .map_err(|_| Error::Certificate("authority key identifier with issuer and serial"))?;
            Extension::AuthorityKeyId(
                k.try_into()
                    .map_err(|_| Error::Certificate("key identifier length"))?,
            )
        }
        _ => return Ok(Extension::Future(e.raw.to_vec())),
    };
    let expected_critical = matches!(
        parsed,
        Extension::BasicConstraints { .. } | Extension::KeyUsage(_) | Extension::ExtendedKeyUsage(_)
    );
    if critical != expected_critical {
        return Err(Error::Certificate(
            "extension criticality not representable in Matter TLV",
        ));
    }
    Ok(parsed)
}

// ---------------------------------------------------------------------------------------------
// Certificate authority

/// The validity of a certificate to issue, in Matter epoch seconds (`not_after` 0 = no expiry).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Validity {
    pub not_before: u32,
    pub not_after: u32,
}

impl Validity {
    /// Valid from a year before `now_unix` (devices with slow or unset clocks still accept it)
    /// and without expiry.
    pub fn from_unix(now_unix: i64) -> Validity {
        let start = now_unix.saturating_sub(365 * 86_400);
        Validity {
            not_before: unix_to_matter(start).unwrap_or(0).max(1),
            not_after: 0,
        }
    }
}

/// The key identifier of a public key: SHA-1 of the 65-byte point (RFC 5280 4.2.1.2 method 1).
pub fn key_identifier(public: &[u8]) -> [u8; KEY_ID_LEN] {
    crate::sha1::sha1(public)
}

/// A random positive 8-byte serial number.
fn random_serial() -> Vec<u8> {
    let mut s: [u8; 8] = crate::rand::array();
    s[0] = (s[0] & 0x7f) | 0x01;
    s.to_vec()
}

fn sign(cert: &mut MatterCert, key: &KeyPair) -> Result<()> {
    cert.signature = key.sign(&cert.tbs_der()?)?;
    Ok(())
}

/// A fabric's root certificate authority: the root key pair and its self-signed RCAC. NOCs are
/// signed by the root directly (no ICAC).
pub struct Authority {
    key: KeyPair,
    root: MatterCert,
}

impl fmt::Debug for Authority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authority")
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

impl Authority {
    /// A new root: a random key and an RCAC with `rcac_id` and, if given, `fabric_id`.
    pub fn new(rcac_id: u64, fabric_id: Option<u64>, validity: Validity) -> Result<Authority> {
        Authority::with_key(KeyPair::generate(), rcac_id, fabric_id, validity)
    }

    /// A root from an existing key pair.
    pub fn with_key(
        key: KeyPair,
        rcac_id: u64,
        fabric_id: Option<u64>,
        validity: Validity,
    ) -> Result<Authority> {
        if fabric_id == Some(0) {
            return Err(Error::Certificate("fabric id 0"));
        }
        let mut dn = vec![DnAttr::RcacId(rcac_id)];
        if let Some(f) = fabric_id {
            dn.push(DnAttr::FabricId(f));
        }
        let kid = key_identifier(key.public_ref());
        let mut root = MatterCert {
            serial: random_serial(),
            sig_algo: SIG_ALGO_ECDSA_SHA256,
            issuer: dn.clone(),
            not_before: validity.not_before,
            not_after: validity.not_after,
            subject: dn,
            pub_key_algo: PUB_KEY_ALGO_EC,
            curve_id: CURVE_PRIME256V1,
            public_key: key.public(),
            extensions: vec![
                Extension::BasicConstraints {
                    is_ca: true,
                    path_len: None,
                },
                Extension::KeyUsage(key_usage::KEY_CERT_SIGN | key_usage::CRL_SIGN),
                Extension::SubjectKeyId(kid),
                Extension::AuthorityKeyId(kid),
            ],
            signature: [0u8; SIGNATURE_LEN],
        };
        sign(&mut root, &key)?;
        Ok(Authority { key, root })
    }

    /// Restores an authority from its stored root secret and RCAC (TLV). The certificate must be
    /// a valid RCAC for that key.
    pub fn from_parts(root_secret: &[u8; 32], root_cert_tlv: &[u8]) -> Result<Authority> {
        let key = KeyPair::from_secret(root_secret)?;
        let root = MatterCert::decode_tlv(root_cert_tlv)?;
        if root.public_key != key.public() {
            return Err(Error::Certificate("root key does not match the root certificate"));
        }
        root.validate_rcac()?;
        Ok(Authority { key, root })
    }

    pub fn root_cert(&self) -> &MatterCert {
        &self.root
    }

    pub fn root_cert_tlv(&self) -> Vec<u8> {
        self.root.encode_tlv()
    }

    pub fn root_public(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.root.public_key
    }

    pub fn keypair(&self) -> &KeyPair {
        &self.key
    }

    pub fn rcac_id(&self) -> Option<u64> {
        self.root.rcac_id()
    }

    /// The fabric id the root is bound to, if any.
    pub fn fabric_id(&self) -> Option<u64> {
        self.root.fabric_id()
    }

    /// Issues a NOC for `public_key` (a node's CSR key or the controller's own key).
    pub fn issue_noc(
        &self,
        public_key: &[u8],
        node_id: u64,
        fabric_id: u64,
        cats: &[u32],
        validity: Validity,
    ) -> Result<MatterCert> {
        crate::validate_public_key(public_key)?;
        if node_id == 0 || node_id > MAX_OPERATIONAL_NODE_ID {
            return Err(Error::Certificate("node id is not an operational node id"));
        }
        if fabric_id == 0 {
            return Err(Error::Certificate("fabric id 0"));
        }
        if let Some(f) = self.root.fabric_id()
            && f != fabric_id
        {
            return Err(Error::Certificate("fabric id differs from the root's"));
        }
        validate_cats(cats)?;
        let mut subject = vec![DnAttr::NodeId(node_id), DnAttr::FabricId(fabric_id)];
        subject.extend(cats.iter().map(|c| DnAttr::NocCat(*c)));
        let mut pk = [0u8; PUBLIC_KEY_LEN];
        pk.copy_from_slice(public_key);
        let root_kid = self
            .root
            .subject_key_id()
            .copied()
            .ok_or(Error::Certificate("root without key identifier"))?;
        let mut noc = MatterCert {
            serial: random_serial(),
            sig_algo: SIG_ALGO_ECDSA_SHA256,
            issuer: self.root.subject.clone(),
            not_before: validity.not_before,
            not_after: validity.not_after,
            subject,
            pub_key_algo: PUB_KEY_ALGO_EC,
            curve_id: CURVE_PRIME256V1,
            public_key: pk,
            extensions: vec![
                Extension::BasicConstraints {
                    is_ca: false,
                    path_len: None,
                },
                Extension::KeyUsage(key_usage::DIGITAL_SIGNATURE),
                Extension::ExtendedKeyUsage(vec![key_purpose::CLIENT_AUTH, key_purpose::SERVER_AUTH]),
                Extension::SubjectKeyId(key_identifier(&pk)),
                Extension::AuthorityKeyId(root_kid),
            ],
            signature: [0u8; SIGNATURE_LEN],
        };
        sign(&mut noc, &self.key)?;
        Ok(noc)
    }

    /// A new operational key pair for the controller itself and its NOC.
    pub fn issue_own_noc(
        &self,
        node_id: u64,
        fabric_id: u64,
        cats: &[u32],
        validity: Validity,
    ) -> Result<(KeyPair, MatterCert)> {
        let key = KeyPair::generate();
        let noc = self.issue_noc(key.public_ref(), node_id, fabric_id, cats, validity)?;
        Ok((key, noc))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_issues_valid_chain() {
        let validity = Validity::from_unix(1_762_000_000);
        let ca = Authority::new(1, Some(0x2906_C908_D115_D362), validity).unwrap();
        ca.root_cert().validate_rcac().unwrap();
        let node = KeyPair::generate();
        let noc = ca
            .issue_noc(
                node.public_ref(),
                0x1234,
                0x2906_C908_D115_D362,
                &[0x0001_0001],
                validity,
            )
            .unwrap();
        verify_chain(&noc, None, ca.root_cert()).unwrap();
        assert_eq!(noc.node_id(), Some(0x1234));
        assert_eq!(noc.fabric_id(), Some(0x2906_C908_D115_D362));
        assert_eq!(noc.cats(), vec![0x0001_0001]);
        assert_eq!(noc.issuer_rcac_id(), Some(1));
        assert_eq!(noc.subject_key_id(), Some(&key_identifier(&node.public())));
        assert_eq!(noc.authority_key_id(), ca.root_cert().subject_key_id());
        assert!(noc.encode_tlv().len() <= MAX_TLV_LEN);
        assert!(noc.to_der().unwrap().len() <= MAX_DER_LEN);

        // TLV and DER round trips.
        assert_eq!(MatterCert::decode_tlv(&noc.encode_tlv()).unwrap(), noc);
        assert_eq!(MatterCert::from_der(&noc.to_der().unwrap()).unwrap(), noc);
        assert_eq!(
            MatterCert::from_der(&ca.root_cert().to_der().unwrap()).unwrap(),
            *ca.root_cert()
        );

        // Restore and keep issuing.
        let restored = Authority::from_parts(&ca.keypair().secret(), &ca.root_cert_tlv()).unwrap();
        let (own_key, own) = restored
            .issue_own_noc(0x1, 0x2906_C908_D115_D362, &[], validity)
            .unwrap();
        verify_chain(&own, None, ca.root_cert()).unwrap();
        assert_eq!(own.public_key, own_key.public());
        // A different key does not restore the authority.
        assert!(Authority::from_parts(&KeyPair::generate().secret(), &ca.root_cert_tlv()).is_err());
    }

    #[test]
    fn issuing_rules() {
        let v = Validity {
            not_before: 1000,
            not_after: 0,
        };
        let ca = Authority::new(7, Some(5), v).unwrap();
        let pk = KeyPair::generate().public();
        assert!(ca.issue_noc(&pk, 0, 5, &[], v).is_err());
        assert!(ca.issue_noc(&pk, MAX_OPERATIONAL_NODE_ID + 1, 5, &[], v).is_err());
        assert!(ca.issue_noc(&pk, 1, 6, &[], v).is_err());
        assert!(ca.issue_noc(&pk, 1, 0, &[], v).is_err());
        assert!(ca.issue_noc(&pk, 1, 5, &[0x0001_0000], v).is_err());
        assert!(ca.issue_noc(&pk, 1, 5, &[0x0001_0001, 0x0001_0002], v).is_err());
        assert!(
            ca.issue_noc(&pk, 1, 5, &[1, 0x10001, 0x20001, 0x30001], v)
                .is_err()
        );
        assert!(ca.issue_noc(&pk[..64], 1, 5, &[], v).is_err());
        assert!(Authority::new(1, Some(0), v).is_err());
        let any_fabric = Authority::new(8, None, v).unwrap();
        let noc = any_fabric.issue_noc(&pk, 1, 99, &[], v).unwrap();
        verify_chain(&noc, None, any_fabric.root_cert()).unwrap();
        // A NOC does not verify against another root.
        assert!(verify_chain(&noc, None, ca.root_cert()).is_err());
    }

    #[test]
    fn tampered_certificates_fail() {
        let v = Validity {
            not_before: 1000,
            not_after: 0,
        };
        let ca = Authority::new(7, None, v).unwrap();
        let pk = KeyPair::generate().public();
        let noc = ca.issue_noc(&pk, 1, 5, &[], v).unwrap();
        let mut t = noc.clone();
        t.subject[0] = DnAttr::NodeId(2);
        assert_eq!(t.verify_signed_by(&ca.root_public()), Err(Error::BadSignature));
        let mut t = noc.clone();
        t.extensions
            .retain(|e| !matches!(e, Extension::ExtendedKeyUsage(_)));
        assert!(t.validate_noc(ca.root_cert(), None).is_err());
        let mut t = noc.clone();
        t.extensions.push(Extension::KeyUsage(1));
        assert!(t.validate_noc(ca.root_cert(), None).is_err());
        assert!(noc.validate_rcac().is_err());
    }

    #[test]
    fn tlv_limits() {
        assert_eq!(
            MatterCert::decode_tlv(&[0u8; MAX_TLV_LEN + 1]),
            Err(Error::TooLong)
        );
        assert_eq!(MatterCert::from_der(&[0u8; MAX_DER_LEN + 1]), Err(Error::TooLong));
        assert!(MatterCert::decode_tlv(&[0x15, 0x18]).is_err());
        assert!(MatterCert::decode_tlv(&[]).is_err());
    }
}
