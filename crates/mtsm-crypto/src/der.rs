//! A minimal DER reader and writer (ITU-T X.690) for certificates, CSRs and CMS.
//!
//! Only single-byte tags occur in these structures; high tag numbers are refused. The reader
//! borrows from its input and allocates nothing; the writer builds into one `Vec`, closing each
//! constructed value by inserting its length header once the content is known.

use crate::{Error, Result};

pub const BOOLEAN: u8 = 0x01;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const NULL: u8 = 0x05;
pub const OID: u8 = 0x06;
pub const UTF8_STRING: u8 = 0x0c;
pub const PRINTABLE_STRING: u8 = 0x13;
pub const T61_STRING: u8 = 0x14;
pub const IA5_STRING: u8 = 0x16;
pub const UTC_TIME: u8 = 0x17;
pub const GENERALIZED_TIME: u8 = 0x18;
pub const BMP_STRING: u8 = 0x1e;
pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;

/// Context-specific constructed tag `[n]` (explicit tagging).
pub const fn context(n: u8) -> u8 {
    0xa0 | n
}

/// Context-specific primitive tag `[n]` (implicit tagging of a primitive).
pub const fn context_primitive(n: u8) -> u8 {
    0x80 | n
}

/// One decoded element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Element<'a> {
    pub tag: u8,
    /// The content octets.
    pub value: &'a [u8],
    /// The whole encoding: tag, length and content.
    pub raw: &'a [u8],
}

/// Reads consecutive elements from a byte string.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Reader<'a> {
        Reader { data, pos: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    /// The bytes not read yet.
    pub fn rest(&self) -> &'a [u8] {
        self.data.get(self.pos..).unwrap_or(&[])
    }

    /// The tag of the next element, if any.
    pub fn peek_tag(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    /// Reads the next element.
    pub fn read(&mut self) -> Result<Element<'a>> {
        let start = self.pos;
        let tag = *self.data.get(start).ok_or(Error::Der("truncated"))?;
        if tag & 0x1f == 0x1f {
            return Err(Error::Der("high tag number"));
        }
        let first = *self.data.get(start + 1).ok_or(Error::Der("truncated"))?;
        let (len, header) = if first < 0x80 {
            (usize::from(first), 2)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 {
                return Err(Error::Der("indefinite length"));
            }
            if n > 3 {
                return Err(Error::Der("length too large"));
            }
            let bytes = self
                .data
                .get(start + 2..start + 2 + n)
                .ok_or(Error::Der("truncated"))?;
            let mut len = 0usize;
            for b in bytes {
                len = (len << 8) | usize::from(*b);
            }
            // Non-minimal long forms (BER) are accepted: signatures cover the original bytes, and
            // nothing is re-encoded from a parse without being compared to its source.
            (len, 2 + n)
        };
        let end = start
            .checked_add(header)
            .and_then(|v| v.checked_add(len))
            .ok_or(Error::Der("length too large"))?;
        let raw = self.data.get(start..end).ok_or(Error::Der("truncated"))?;
        self.pos = end;
        Ok(Element {
            tag,
            value: &raw[header..],
            raw,
        })
    }

    /// Reads the next element, which must have tag `tag`; returns its content.
    pub fn expect(&mut self, tag: u8) -> Result<&'a [u8]> {
        let e = self.read()?;
        if e.tag != tag {
            return Err(Error::Der("unexpected tag"));
        }
        Ok(e.value)
    }

    /// Like [`Reader::expect`] but returns the whole element.
    pub fn expect_element(&mut self, tag: u8) -> Result<Element<'a>> {
        let e = self.read()?;
        if e.tag != tag {
            return Err(Error::Der("unexpected tag"));
        }
        Ok(e)
    }

    /// Reads the next element if it has tag `tag`.
    pub fn optional(&mut self, tag: u8) -> Result<Option<Element<'a>>> {
        if self.peek_tag() == Some(tag) {
            self.read().map(Some)
        } else {
            Ok(None)
        }
    }

    /// Fails if anything is left.
    pub fn finish(&self) -> Result<()> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(Error::Der("trailing data"))
        }
    }
}

/// Parses `data` as exactly one element.
pub fn parse_one(data: &[u8]) -> Result<Element<'_>> {
    let mut r = Reader::new(data);
    let e = r.read()?;
    r.finish()?;
    Ok(e)
}

/// The magnitude of a non-negative DER INTEGER (content octets without the sign byte), or
/// `None` if the integer is negative, empty or not minimally encoded.
pub fn unsigned_magnitude(int: &[u8]) -> Option<&[u8]> {
    let first = *int.first()?;
    if first & 0x80 != 0 {
        return None;
    }
    if first == 0 && int.len() > 1 {
        if int[1] & 0x80 == 0 {
            return None;
        }
        return Some(&int[1..]);
    }
    Some(int)
}

/// The value of a small non-negative INTEGER.
pub fn small_unsigned(int: &[u8]) -> Option<u64> {
    let mag = unsigned_magnitude(int)?;
    if mag.len() > 8 {
        return None;
    }
    Some(mag.iter().fold(0u64, |v, b| (v << 8) | u64::from(*b)))
}

/// A BOOLEAN's value (DER: 0x00 or 0xff).
pub fn boolean(content: &[u8]) -> Result<bool> {
    match content {
        [0x00] => Ok(false),
        [0xff] => Ok(true),
        _ => Err(Error::Der("BOOLEAN")),
    }
}

/// A BIT STRING's unused-bit count and data octets.
pub fn bit_string(content: &[u8]) -> Result<(u8, &[u8])> {
    let (&unused, bits) = content.split_first().ok_or(Error::Der("BIT STRING"))?;
    if unused > 7 || (bits.is_empty() && unused != 0) {
        return Err(Error::Der("BIT STRING"));
    }
    Ok((unused, bits))
}

/// Builds DER into a growing buffer.
#[derive(Clone, Debug, Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Writer {
        Writer {
            buf: Vec::with_capacity(256),
        }
    }

    pub fn with_capacity(n: usize) -> Writer {
        Writer {
            buf: Vec::with_capacity(n),
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn header(tag: u8, len: usize) -> ([u8; 6], usize) {
        let mut h = [0u8; 6];
        h[0] = tag;
        if len < 0x80 {
            h[1] = len as u8;
            (h, 2)
        } else {
            let bytes = (len as u32).to_be_bytes();
            let skip = bytes.iter().take_while(|b| **b == 0).count();
            let n = 4 - skip;
            h[1] = 0x80 | n as u8;
            h[2..2 + n].copy_from_slice(&bytes[skip..]);
            (h, 2 + n)
        }
    }

    /// A primitive element.
    pub fn primitive(&mut self, tag: u8, content: &[u8]) -> &mut Self {
        let (h, n) = Writer::header(tag, content.len());
        self.buf.extend_from_slice(&h[..n]);
        self.buf.extend_from_slice(content);
        self
    }

    /// A constructed element whose content `f` writes.
    pub fn constructed<R>(&mut self, tag: u8, f: impl FnOnce(&mut Writer) -> R) -> R {
        let start = self.buf.len();
        let r = f(self);
        let len = self.buf.len() - start;
        let (h, n) = Writer::header(tag, len);
        self.buf.splice(start..start, h[..n].iter().copied());
        r
    }

    pub fn sequence<R>(&mut self, f: impl FnOnce(&mut Writer) -> R) -> R {
        self.constructed(SEQUENCE, f)
    }

    pub fn set<R>(&mut self, f: impl FnOnce(&mut Writer) -> R) -> R {
        self.constructed(SET, f)
    }

    /// An OCTET STRING whose content is DER that `f` writes (extension values, signatures).
    pub fn octet_string_wrapping<R>(&mut self, f: impl FnOnce(&mut Writer) -> R) -> R {
        self.constructed(OCTET_STRING, f)
    }

    /// Already-encoded DER.
    pub fn raw(&mut self, der: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(der);
        self
    }

    /// An INTEGER from its content octets, written as given (two's complement).
    pub fn integer_content(&mut self, content: &[u8]) -> &mut Self {
        self.primitive(INTEGER, content)
    }

    /// A non-negative INTEGER from big-endian magnitude bytes: leading zeros are dropped and a
    /// 0x00 is prepended when the top bit is set.
    pub fn unsigned_integer(&mut self, magnitude: &[u8]) -> &mut Self {
        let skip = magnitude.iter().take_while(|b| **b == 0).count();
        let mag = &magnitude[skip..];
        if mag.is_empty() {
            return self.primitive(INTEGER, &[0]);
        }
        if mag[0] & 0x80 != 0 {
            let (h, n) = Writer::header(INTEGER, mag.len() + 1);
            self.buf.extend_from_slice(&h[..n]);
            self.buf.push(0);
            self.buf.extend_from_slice(mag);
            self
        } else {
            self.primitive(INTEGER, mag)
        }
    }

    pub fn small_integer(&mut self, v: u64) -> &mut Self {
        self.unsigned_integer(&v.to_be_bytes())
    }

    pub fn boolean(&mut self, v: bool) -> &mut Self {
        self.primitive(BOOLEAN, &[if v { 0xff } else { 0x00 }])
    }

    pub fn oid(&mut self, encoded: &[u8]) -> &mut Self {
        self.primitive(OID, encoded)
    }

    pub fn octet_string(&mut self, v: &[u8]) -> &mut Self {
        self.primitive(OCTET_STRING, v)
    }

    pub fn null(&mut self) -> &mut Self {
        self.primitive(NULL, &[])
    }

    /// A BIT STRING of whole octets (no unused bits).
    pub fn bit_string_octets(&mut self, data: &[u8]) -> &mut Self {
        let (h, n) = Writer::header(BIT_STRING, data.len() + 1);
        self.buf.extend_from_slice(&h[..n]);
        self.buf.push(0);
        self.buf.extend_from_slice(data);
        self
    }

    /// A BIT STRING holding a named-bit list (X.680 22.7): bit `i` of `bits` is bit `i` of the
    /// string (the most significant bit of the first octet is bit 0); trailing zero bits are
    /// dropped as DER requires.
    pub fn named_bits(&mut self, bits: u32) -> &mut Self {
        if bits == 0 {
            return self.primitive(BIT_STRING, &[0]);
        }
        let highest = 31 - bits.leading_zeros();
        let octets = (highest / 8 + 1) as usize;
        let mut data = [0u8; 4];
        for i in 0..=highest {
            if bits & (1 << i) != 0 {
                data[(i / 8) as usize] |= 0x80 >> (i % 8);
            }
        }
        let unused = (octets * 8 - 1 - highest as usize) as u8;
        let (h, n) = Writer::header(BIT_STRING, octets + 1);
        self.buf.extend_from_slice(&h[..n]);
        self.buf.push(unused);
        self.buf.extend_from_slice(&data[..octets]);
        self
    }

    /// A string of the given universal string type.
    pub fn string(&mut self, tag: u8, s: &str) -> &mut Self {
        self.primitive(tag, s.as_bytes())
    }
}

/// The bits of a named-bit-list BIT STRING, numbered as in [`Writer::named_bits`]; bits past 31
/// are reported through `overflow`.
pub fn read_named_bits(content: &[u8]) -> Result<(u32, bool)> {
    let (_, data) = bit_string(content)?;
    let mut bits = 0u32;
    let mut overflow = false;
    for (i, byte) in data.iter().enumerate() {
        for b in 0..8 {
            if byte & (0x80 >> b) != 0 {
                let n = i * 8 + b;
                if n < 32 {
                    bits |= 1 << n;
                } else {
                    overflow = true;
                }
            }
        }
    }
    Ok((bits, overflow))
}

/// Well-known object identifiers (content octets).
pub mod oid {
    pub const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    pub const PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    pub const ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    pub const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    pub const PKCS7_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
    pub const PKCS7_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];

    /// X.520 attribute types `2.5.4.n` share this prefix; the last octet is `n`.
    pub const X520_PREFIX: &[u8] = &[0x55, 0x04];
    pub const DOMAIN_COMPONENT: &[u8] = &[0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19];
    /// Matter operational DN attributes `1.3.6.1.4.1.37244.1.n`.
    pub const MATTER_OP_PREFIX: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xa2, 0x7c, 0x01];
    /// Matter attestation DN attributes `1.3.6.1.4.1.37244.2.n` (1 = VID, 2 = PID).
    pub const MATTER_ATT_PREFIX: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xa2, 0x7c, 0x02];

    /// Certificate extensions `2.5.29.n`.
    pub const EXT_PREFIX: &[u8] = &[0x55, 0x1d];
    pub const SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 0x0e];
    pub const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
    pub const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
    pub const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
    pub const NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e];
    pub const CRL_DISTRIBUTION_POINTS: &[u8] = &[0x55, 0x1d, 0x1f];
    pub const CERTIFICATE_POLICIES: &[u8] = &[0x55, 0x1d, 0x20];
    pub const POLICY_MAPPINGS: &[u8] = &[0x55, 0x1d, 0x21];
    pub const AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 0x23];
    pub const POLICY_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x24];
    pub const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
    pub const INHIBIT_ANY_POLICY: &[u8] = &[0x55, 0x1d, 0x36];

    /// Key purposes `1.3.6.1.5.5.7.3.n` (1 serverAuth, 2 clientAuth, 3 codeSigning,
    /// 4 emailProtection, 8 timeStamping, 9 OCSPSigning).
    pub const KEY_PURPOSE_PREFIX: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03];
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{hex, to_hex};

    #[test]
    fn lengths() {
        let mut w = Writer::new();
        w.octet_string(&[1; 3]);
        w.octet_string(&[2; 200]);
        w.octet_string(&[3; 300]);
        let b = w.into_bytes();
        assert_eq!(&b[..2], &[0x04, 0x03]);
        assert_eq!(&b[5..8], &[0x04, 0x81, 200]);
        assert_eq!(&b[208..212], &[0x04, 0x82, 0x01, 0x2c]);
        let mut r = Reader::new(&b);
        assert_eq!(r.expect(OCTET_STRING).unwrap(), &[1; 3]);
        assert_eq!(r.expect(OCTET_STRING).unwrap().len(), 200);
        let e = r.read().unwrap();
        assert_eq!(e.value.len(), 300);
        assert_eq!(e.raw.len(), 304);
        r.finish().unwrap();
    }

    #[test]
    fn malformed() {
        assert!(Reader::new(&hex("04")).read().is_err());
        assert!(Reader::new(&hex("0405")).read().is_err());
        assert!(Reader::new(&hex("0480")).read().is_err());
        // A non-minimal long-form length is accepted.
        assert_eq!(
            Reader::new(&hex("0481050102030405")).read().unwrap().value,
            &[1, 2, 3, 4, 5]
        );
        assert!(Reader::new(&hex("1f0100")).read().is_err());
        assert!(Reader::new(&hex("04850000000001")).read().is_err());
        assert!(parse_one(&hex("040100ff")).is_err());
        assert!(Reader::new(&hex("0401")).read().is_err());
    }

    #[test]
    fn nested_and_integers() {
        let mut w = Writer::new();
        w.sequence(|w| {
            w.small_integer(0);
            w.small_integer(127);
            w.small_integer(128);
            w.unsigned_integer(&[0, 0, 0xff]);
            w.integer_content(&[0x00, 0x01]);
            w.sequence(|w| {
                w.boolean(true);
            });
        });
        assert_eq!(
            to_hex(w.as_bytes()),
            "301702010002017f02020080020200ff0202000130030101ff"
        );
        let seq = parse_one(w.as_bytes()).unwrap();
        let mut r = Reader::new(seq.value);
        assert_eq!(small_unsigned(r.expect(INTEGER).unwrap()), Some(0));
        assert_eq!(small_unsigned(r.expect(INTEGER).unwrap()), Some(127));
        assert_eq!(small_unsigned(r.expect(INTEGER).unwrap()), Some(128));
        assert_eq!(unsigned_magnitude(r.expect(INTEGER).unwrap()), Some(&[0xff][..]));
        assert_eq!(unsigned_magnitude(r.expect(INTEGER).unwrap()), None); // non-minimal
        assert_eq!(unsigned_magnitude(&[0x80]), None); // negative
    }

    #[test]
    fn named_bit_strings() {
        let enc = |bits| {
            let mut w = Writer::new();
            w.named_bits(bits);
            to_hex(w.as_bytes())
        };
        // keyUsage digitalSignature (bit 0), keyCertSign|cRLSign (bits 5, 6), decipherOnly (8).
        assert_eq!(enc(0x01), "03020780");
        assert_eq!(enc(0x60), "03020106");
        assert_eq!(enc(0x61), "03020186");
        assert_eq!(enc(0x101), "0303078080");
        assert_eq!(enc(0), "030100");
        for bits in [0x01u32, 0x60, 0x61, 0x101, 0x1ff, 0x80] {
            let mut w = Writer::new();
            w.named_bits(bits);
            let e = parse_one(w.as_bytes()).unwrap();
            assert_eq!(read_named_bits(e.value).unwrap(), (bits, false));
        }
    }
}
