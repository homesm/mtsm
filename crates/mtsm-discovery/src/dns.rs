//! DNS messages (RFC 1035) with the multicast DNS bits (RFC 6762): the unicast-response bit of a
//! question, the cache-flush bit of a record, and name compression.
//!
//! Names are dotted text without the trailing dot (`_matterc._udp.local`). A label holding a dot
//! or a backslash has it escaped (`\.`, `\\`), so every name round-trips. Comparisons are the
//! caller's business and should ignore ASCII case ([`name_eq`]).
//!
//! The decoder is defensive: a compression pointer must point before the name it continues, so
//! that pointer chains end, and a record whose data cannot be read is skipped, not fatal.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Limit: the largest message decoded or encoded (RFC 6762 §17).
pub const MAX_MESSAGE: usize = 9000;
/// Limit: questions and records decoded from one message, all sections together; the rest of a
/// message beyond this is ignored.
pub const MAX_RECORDS: usize = 256;
/// Limit: strings kept from one TXT record; later strings are dropped.
pub const MAX_TXT_ENTRIES: usize = 64;
/// Limit: the wire length of a name (RFC 1035 §3.1).
pub const MAX_NAME: usize = 255;
/// Limit: the length of one label (RFC 1035 §3.1).
pub const MAX_LABEL: usize = 63;
/// Limit: compression pointers followed while reading one name.
pub const MAX_POINTER_HOPS: usize = 32;
/// Limit: name suffixes remembered for compression while encoding one message.
pub const MAX_COMPRESSION_ENTRIES: usize = 64;

/// Record types used by DNS-SD.
pub mod rtype {
    pub const A: u16 = 1;
    pub const PTR: u16 = 12;
    pub const TXT: u16 = 16;
    pub const AAAA: u16 = 28;
    pub const SRV: u16 = 33;
    pub const OPT: u16 = 41;
    pub const NSEC: u16 = 47;
    pub const ANY: u16 = 255;
}

/// The Internet class.
pub const CLASS_IN: u16 = 1;
/// Header flag: a response.
pub const FLAG_RESPONSE: u16 = 0x8000;
/// Header flag: an authoritative answer (set in every mDNS response).
pub const FLAG_AUTHORITATIVE: u16 = 0x0400;
/// Header flag: truncated (in an mDNS query: more known answers follow).
pub const FLAG_TRUNCATED: u16 = 0x0200;
/// Header bits that hold the opcode.
pub const OPCODE_MASK: u16 = 0x7800;

/// Why a message could not be decoded or encoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The input ends inside the header, a name or a record.
    Truncated,
    /// A compression pointer that points at or past the name it continues.
    BadPointer,
    /// More than [`MAX_POINTER_HOPS`] pointers in one name.
    PointerLoop,
    /// A label type other than a length or a pointer.
    BadLabel,
    /// A name longer than [`MAX_NAME`] or a label longer than [`MAX_LABEL`].
    NameTooLong,
    /// An empty label inside a name (`a..b`).
    EmptyLabel,
    /// A TXT string longer than 255 bytes.
    TxtTooLong,
    /// A message longer than [`MAX_MESSAGE`].
    TooLarge,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Error::Truncated => "DNS message truncated",
            Error::BadPointer => "DNS name compression pointer does not point backwards",
            Error::PointerLoop => "DNS name has too many compression pointers",
            Error::BadLabel => "DNS name has a reserved label type",
            Error::NameTooLong => "DNS name or label too long",
            Error::EmptyLabel => "DNS name has an empty label",
            Error::TxtTooLong => "DNS TXT string longer than 255 bytes",
            Error::TooLarge => "DNS message too large",
        };
        f.write_str(s)
    }
}

impl std::error::Error for Error {}

/// A question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// The mDNS QU bit: the asker prefers a unicast answer.
    pub unicast_response: bool,
}

impl Question {
    pub fn new(name: impl Into<String>, qtype: u16) -> Question {
        Question {
            name: name.into(),
            qtype,
            qclass: CLASS_IN,
            unicast_response: false,
        }
    }
}

/// The target of an SRV record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Srv {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: String,
}

/// Record data. Types this codec does not interpret (NSEC, OPT, …) are kept as raw bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ptr(String),
    Srv(Srv),
    /// The character strings of a TXT record, at most [`MAX_TXT_ENTRIES`].
    Txt(Vec<Vec<u8>>),
    Other(u16, Vec<u8>),
}

impl RData {
    pub fn rtype(&self) -> u16 {
        match self {
            RData::A(_) => rtype::A,
            RData::Aaaa(_) => rtype::AAAA,
            RData::Ptr(_) => rtype::PTR,
            RData::Srv(_) => rtype::SRV,
            RData::Txt(_) => rtype::TXT,
            RData::Other(t, _) => *t,
        }
    }
}

/// A resource record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub class: u16,
    /// The mDNS cache-flush bit: this record replaces the others of its name and type.
    pub cache_flush: bool,
    pub ttl: u32,
    pub data: RData,
}

impl Record {
    pub fn new(name: impl Into<String>, ttl: u32, data: RData) -> Record {
        Record {
            name: name.into(),
            class: CLASS_IN,
            cache_flush: false,
            ttl,
            data,
        }
    }

    pub fn rtype(&self) -> u16 {
        self.data.rtype()
    }
}

/// A DNS message.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Message {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub additionals: Vec<Record>,
}

impl Message {
    /// An empty mDNS query.
    pub fn query() -> Message {
        Message::default()
    }

    /// An empty mDNS response (QR and AA set).
    pub fn response() -> Message {
        Message {
            flags: FLAG_RESPONSE | FLAG_AUTHORITATIVE,
            ..Message::default()
        }
    }

    pub fn is_response(&self) -> bool {
        self.flags & FLAG_RESPONSE != 0
    }

    /// Every record of the answer, authority and additional sections.
    pub fn records(&self) -> impl Iterator<Item = &Record> {
        self.answers
            .iter()
            .chain(self.authorities.iter())
            .chain(self.additionals.iter())
    }

    /// Decodes a message. Records whose data cannot be read are left out; a message with more
    /// than [`MAX_RECORDS`] entries keeps the first ones.
    pub fn decode(data: &[u8]) -> Result<Message, Error> {
        if data.len() > MAX_MESSAGE {
            return Err(Error::TooLarge);
        }
        let mut r = Reader { msg: data, pos: 0 };
        let id = r.u16()?;
        let flags = r.u16()?;
        let counts = [r.u16()?, r.u16()?, r.u16()?, r.u16()?];
        let mut budget = MAX_RECORDS;
        let mut m = Message {
            id,
            flags,
            ..Message::default()
        };
        for _ in 0..counts[0] {
            if budget == 0 {
                return Ok(m);
            }
            budget -= 1;
            let (name, next) = decode_name(data, r.pos)?;
            r.pos = next;
            let qtype = r.u16()?;
            let class = r.u16()?;
            m.questions.push(Question {
                name,
                qtype,
                qclass: class & 0x7FFF,
                unicast_response: class & 0x8000 != 0,
            });
        }
        for (section, &count) in counts[1..].iter().enumerate() {
            for _ in 0..count {
                if budget == 0 {
                    return Ok(m);
                }
                budget -= 1;
                let Some(record) = r.record()? else { continue };
                match section {
                    0 => m.answers.push(record),
                    1 => m.authorities.push(record),
                    _ => m.additionals.push(record),
                }
            }
        }
        Ok(m)
    }

    /// Encodes the message, compressing names.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.encode_with(true)
    }

    /// Encodes the message, compressing names or not.
    pub fn encode_with(&self, compress: bool) -> Result<Vec<u8>, Error> {
        let mut w = Writer {
            buf: Vec::with_capacity(512),
            suffixes: Vec::new(),
            compress,
        };
        w.u16(self.id);
        w.u16(self.flags);
        for n in [
            self.questions.len(),
            self.answers.len(),
            self.authorities.len(),
            self.additionals.len(),
        ] {
            w.u16(u16::try_from(n).map_err(|_| Error::TooLarge)?);
        }
        for q in &self.questions {
            w.name(&q.name, true)?;
            w.u16(q.qtype);
            w.u16(q.qclass | if q.unicast_response { 0x8000 } else { 0 });
            w.check()?;
        }
        for r in self.records() {
            w.record(r)?;
        }
        Ok(w.buf)
    }
}

/// Whether two names are the same name (ASCII case ignored, RFC 1035 §2.3.3).
pub fn name_eq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Whether `name` ends with the labels of `suffix` (ASCII case ignored); `name` itself counts.
pub fn name_ends_with(name: &str, suffix: &str) -> bool {
    if name.len() < suffix.len() {
        return false;
    }
    let split = name.len() - suffix.len();
    let (head, tail) = name.as_bytes().split_at(split);
    tail.eq_ignore_ascii_case(suffix.as_bytes()) && (head.is_empty() || head.ends_with(b"."))
}

struct Reader<'a> {
    msg: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::Truncated)?;
        let s = self.msg.get(self.pos..end).ok_or(Error::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    fn u16(&mut self) -> Result<u16, Error> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// One record; `None` when its data cannot be read (the reader still moves past it).
    fn record(&mut self) -> Result<Option<Record>, Error> {
        let (name, next) = decode_name(self.msg, self.pos)?;
        self.pos = next;
        let t = self.u16()?;
        let class = self.u16()?;
        let ttl = self.u32()?;
        let len = usize::from(self.u16()?);
        let start = self.pos;
        let rdata = self.take(len)?;
        let end = start + len;
        let data = match decode_rdata(self.msg, t, start, end, rdata) {
            Ok(d) => d,
            Err(_) => return Ok(None),
        };
        Ok(Some(Record {
            name,
            class: class & 0x7FFF,
            cache_flush: class & 0x8000 != 0,
            ttl,
            data,
        }))
    }
}

fn decode_rdata(msg: &[u8], t: u16, start: usize, end: usize, rdata: &[u8]) -> Result<RData, Error> {
    let name_in_rdata = |pos: usize| -> Result<String, Error> {
        let (name, next) = decode_name(msg, pos)?;
        if next > end {
            return Err(Error::Truncated);
        }
        Ok(name)
    };
    Ok(match t {
        rtype::A => {
            let b: [u8; 4] = rdata.try_into().map_err(|_| Error::Truncated)?;
            RData::A(Ipv4Addr::from(b))
        }
        rtype::AAAA => {
            let b: [u8; 16] = rdata.try_into().map_err(|_| Error::Truncated)?;
            RData::Aaaa(Ipv6Addr::from(b))
        }
        rtype::PTR => RData::Ptr(name_in_rdata(start)?),
        rtype::SRV => {
            if rdata.len() < 7 {
                return Err(Error::Truncated);
            }
            RData::Srv(Srv {
                priority: u16::from_be_bytes([rdata[0], rdata[1]]),
                weight: u16::from_be_bytes([rdata[2], rdata[3]]),
                port: u16::from_be_bytes([rdata[4], rdata[5]]),
                target: name_in_rdata(start + 6)?,
            })
        }
        rtype::TXT => {
            let mut entries = Vec::new();
            let mut i = 0;
            while i < rdata.len() {
                let n = usize::from(rdata[i]);
                let s = rdata.get(i + 1..i + 1 + n).ok_or(Error::Truncated)?;
                if entries.len() < MAX_TXT_ENTRIES {
                    entries.push(s.to_vec());
                }
                i += 1 + n;
            }
            RData::Txt(entries)
        }
        other => RData::Other(other, rdata.to_vec()),
    })
}

/// Reads the name at `pos` of `msg`; returns it and the position after it (after the first
/// pointer, if it is compressed).
pub fn decode_name(msg: &[u8], pos: usize) -> Result<(String, usize), Error> {
    let mut name = String::new();
    let mut wire_len = 1usize;
    let mut cursor = pos;
    // A pointer must point before the start of the run of labels it ends, so the targets
    // strictly decrease and every chain ends.
    let mut run_start = pos;
    let mut after: Option<usize> = None;
    let mut hops = 0usize;
    loop {
        let len = *msg.get(cursor).ok_or(Error::Truncated)?;
        match len & 0xC0 {
            0x00 => {
                let n = usize::from(len);
                if n == 0 {
                    return Ok((name, after.unwrap_or(cursor + 1)));
                }
                let label = msg.get(cursor + 1..cursor + 1 + n).ok_or(Error::Truncated)?;
                wire_len += n + 1;
                if wire_len > MAX_NAME {
                    return Err(Error::NameTooLong);
                }
                if !name.is_empty() {
                    name.push('.');
                }
                push_label(&mut name, label);
                cursor += 1 + n;
            }
            0xC0 => {
                let low = *msg.get(cursor + 1).ok_or(Error::Truncated)?;
                let target = (usize::from(len & 0x3F) << 8) | usize::from(low);
                if target >= run_start {
                    return Err(Error::BadPointer);
                }
                hops += 1;
                if hops > MAX_POINTER_HOPS {
                    return Err(Error::PointerLoop);
                }
                after.get_or_insert(cursor + 2);
                run_start = target;
                cursor = target;
            }
            _ => return Err(Error::BadLabel),
        }
    }
}

fn push_label(name: &mut String, label: &[u8]) {
    let text = String::from_utf8_lossy(label);
    for c in text.chars() {
        if c == '.' || c == '\\' {
            name.push('\\');
        }
        name.push(c);
    }
}

/// Splits a dotted name into wire labels, undoing `\.` and `\\`.
fn labels_of(name: &str) -> Result<Vec<Vec<u8>>, Error> {
    let mut labels = Vec::new();
    let mut current = Vec::new();
    let mut chars = name.chars();
    let mut pending = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let escaped = chars.next().unwrap_or('\\');
                let mut b = [0u8; 4];
                current.extend_from_slice(escaped.encode_utf8(&mut b).as_bytes());
                pending = true;
            }
            '.' => {
                if current.is_empty() {
                    return Err(Error::EmptyLabel);
                }
                labels.push(std::mem::take(&mut current));
                pending = false;
            }
            c => {
                let mut b = [0u8; 4];
                current.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
                pending = true;
            }
        }
    }
    if pending {
        labels.push(current);
    }
    let mut wire = 1;
    for l in &labels {
        if l.len() > MAX_LABEL {
            return Err(Error::NameTooLong);
        }
        wire += l.len() + 1;
    }
    if wire > MAX_NAME {
        return Err(Error::NameTooLong);
    }
    Ok(labels)
}

struct Writer {
    buf: Vec<u8>,
    /// (lower-cased wire form of a name suffix, its offset)
    suffixes: Vec<(Vec<u8>, u16)>,
    compress: bool,
}

impl Writer {
    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn check(&self) -> Result<(), Error> {
        if self.buf.len() > MAX_MESSAGE {
            Err(Error::TooLarge)
        } else {
            Ok(())
        }
    }

    fn name(&mut self, name: &str, compress: bool) -> Result<(), Error> {
        let labels = labels_of(name)?;
        let compress = compress && self.compress;
        for i in 0..labels.len() {
            let key = suffix_key(&labels[i..]);
            if compress {
                if let Some(&(_, offset)) = self.suffixes.iter().find(|(k, _)| *k == key) {
                    self.u16(0xC000 | offset);
                    return Ok(());
                }
                if self.buf.len() <= 0x3FFF && self.suffixes.len() < MAX_COMPRESSION_ENTRIES {
                    self.suffixes.push((key, self.buf.len() as u16));
                }
            }
            self.buf.push(labels[i].len() as u8);
            self.buf.extend_from_slice(&labels[i]);
        }
        self.buf.push(0);
        Ok(())
    }

    fn record(&mut self, r: &Record) -> Result<(), Error> {
        self.name(&r.name, true)?;
        self.u16(r.rtype());
        self.u16(r.class | if r.cache_flush { 0x8000 } else { 0 });
        self.buf.extend_from_slice(&r.ttl.to_be_bytes());
        let len_at = self.buf.len();
        self.u16(0);
        match &r.data {
            RData::A(a) => self.buf.extend_from_slice(&a.octets()),
            RData::Aaaa(a) => self.buf.extend_from_slice(&a.octets()),
            RData::Ptr(n) => self.name(n, true)?,
            RData::Srv(s) => {
                self.u16(s.priority);
                self.u16(s.weight);
                self.u16(s.port);
                // RFC 2782: the target is not compressed.
                self.name(&s.target, false)?;
            }
            RData::Txt(entries) => {
                if entries.is_empty() {
                    // RFC 6763 §6.1: an empty TXT record holds one empty string.
                    self.buf.push(0);
                }
                for e in entries {
                    let n = u8::try_from(e.len()).map_err(|_| Error::TxtTooLong)?;
                    self.buf.push(n);
                    self.buf.extend_from_slice(e);
                }
            }
            RData::Other(_, bytes) => self.buf.extend_from_slice(bytes),
        }
        let len = u16::try_from(self.buf.len() - len_at - 2).map_err(|_| Error::TooLarge)?;
        self.buf[len_at..len_at + 2].copy_from_slice(&len.to_be_bytes());
        self.check()
    }
}

fn suffix_key(labels: &[Vec<u8>]) -> Vec<u8> {
    let mut key = Vec::new();
    for l in labels {
        key.push(l.len() as u8);
        key.extend(l.iter().map(u8::to_ascii_lowercase));
    }
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn txt(entries: &[&str]) -> RData {
        RData::Txt(entries.iter().map(|e| e.as_bytes().to_vec()).collect())
    }

    // matter.js DnsCodecTest: an uncompressed operational announcement.
    const RESULT: &str = "000084000000000400000004095f7365727669636573075f646e732d7364045f756470056c6f63616c00000c0001000000780014075f6d6174746572045f746370056c6f63616c00095f7365727669636573075f646e732d7364045f756470056c6f63616c00000c000100000078002c125f4944353539414633363135343941394132045f737562075f6d6174746572045f746370056c6f63616c00075f6d6174746572045f746370056c6f63616c00000c000100000078003621443535394146333631353439413941322d30303030303030303030303030303039075f6d6174746572045f746370056c6f63616c00125f4944353539414633363135343941394132045f737562075f6d6174746572045f746370056c6f63616c00000c000100000078003621443535394146333631353439413941322d30303030303030303030303030303039075f6d6174746572045f746370056c6f63616c001044434136333241303239354630303030056c6f63616c0000010001000000780004c0a8c82e1044434136333241303239354630303030056c6f63616c00001c0001000000780010fe800000000000009580b7336f549f4321443535394146333631353439413941322d30303030303030303030303030303039075f6d6174746572045f746370056c6f63616c000021000100000078001e0000000015a41044434136333241303239354630303030056c6f63616c0021443535394146333631353439413941322d30303030303030303030303030303039075f6d6174746572045f746370056c6f63616c0000100001000000780015085349493d35303030075341493d33303003543d31";

    fn result_message() -> Message {
        let instance = "D559AF361549A9A2-0000000000000009._matter._tcp.local";
        let host = "DCA632A0295F0000.local";
        Message {
            answers: vec![
                Record::new(
                    "_services._dns-sd._udp.local",
                    120,
                    RData::Ptr("_matter._tcp.local".into()),
                ),
                Record::new(
                    "_services._dns-sd._udp.local",
                    120,
                    RData::Ptr("_ID559AF361549A9A2._sub._matter._tcp.local".into()),
                ),
                Record::new("_matter._tcp.local", 120, RData::Ptr(instance.into())),
                Record::new(
                    "_ID559AF361549A9A2._sub._matter._tcp.local",
                    120,
                    RData::Ptr(instance.into()),
                ),
            ],
            additionals: vec![
                Record::new(host, 120, RData::A(Ipv4Addr::new(192, 168, 200, 46))),
                Record::new(
                    host,
                    120,
                    RData::Aaaa("fe80::9580:b733:6f54:9f43".parse().unwrap()),
                ),
                Record::new(
                    instance,
                    120,
                    RData::Srv(Srv {
                        priority: 0,
                        weight: 0,
                        port: 5540,
                        target: host.into(),
                    }),
                ),
                Record::new(instance, 120, txt(&["SII=5000", "SAI=300", "T=1"])),
            ],
            ..Message::response()
        }
    }

    #[test]
    fn decodes_and_encodes_matter_js_announcement() {
        let wire = hex(RESULT);
        let m = Message::decode(&wire).unwrap();
        assert_eq!(m, result_message());
        assert_eq!(m.encode_with(false).unwrap(), wire);
        let compressed = m.encode().unwrap();
        assert!(
            compressed.len() < wire.len() / 2,
            "{} vs {}",
            compressed.len(),
            wire.len()
        );
        assert_eq!(Message::decode(&compressed).unwrap(), m);
    }

    // matter.js DnsCodecTest: a compressed query with known answers and an OPT record.
    const ENCODED: &str = "000000000003000200000001026c62075f646e732d7364045f756470056c6f63616c00000c00010f5f636f6d70616e696f6e2d6c696e6b045f746370c01c000c0001085f686f6d656b6974c037000c0001c027000c000100001194000a074b69746368656ec027c042000c00010000119400272441423645433741312d333837422d353235332d413835342d394441353236333535363746c04200002905a00000119400120004000e0099929387b033db4275a6a31b2d";

    #[test]
    fn decodes_compressed_query() {
        let m = Message::decode(&hex(ENCODED)).unwrap();
        assert_eq!(m.flags, 0);
        let names: Vec<_> = m
            .questions
            .iter()
            .map(|q| (q.name.as_str(), q.qtype, q.unicast_response))
            .collect();
        assert_eq!(
            names,
            [
                ("lb._dns-sd._udp.local", 12, false),
                ("_companion-link._tcp.local", 12, false),
                ("_homekit._tcp.local", 12, false)
            ]
        );
        assert_eq!(m.answers.len(), 2);
        assert_eq!(m.answers[0].name, "_companion-link._tcp.local");
        assert_eq!(m.answers[0].ttl, 4500);
        assert_eq!(
            m.answers[0].data,
            RData::Ptr("Kitchen._companion-link._tcp.local".into())
        );
        assert_eq!(
            m.answers[1].data,
            RData::Ptr("AB6EC7A1-387B-5253-A854-9DA52635567F._homekit._tcp.local".into())
        );
        assert_eq!(m.additionals.len(), 1);
        let opt = &m.additionals[0];
        assert_eq!(
            (opt.name.as_str(), opt.class, opt.ttl, opt.cache_flush),
            ("", 1440, 4500, false)
        );
        assert_eq!(
            opt.data,
            RData::Other(41, hex("0004000e0099929387b033db4275a6a31b2d"))
        );
        // Round trip through our encoder.
        assert_eq!(Message::decode(&m.encode().unwrap()).unwrap(), m);
        assert_eq!(Message::decode(&m.encode_with(false).unwrap()).unwrap(), m);
    }

    // matter.js DnsCodecTest: a probe with records in the authority section and a private type.
    const PRIVATE_TYPE: &str = "0000000000010000000300001033424530464344363346373945454332085f6d617474657263045f756470056c6f63616c0000ff0001c00c001000010000119400720a56503d343837342b38330644543d3236360d444e3d45766520456e65726779075349493d383030075341493d38303003543d3006443d3233393104434d3d322752493d3039303036363945443446334338303433464344373741333945454244393646363732410550483d33360350493dc00cff2b000100000078000400000000c00c002100010000007800190000000015a41045454436323032303244373033313633c02b";

    #[test]
    fn decodes_private_record_type() {
        let m = Message::decode(&hex(PRIVATE_TYPE)).unwrap();
        let instance = "3BE0FCD63F79EEC2._matterc._udp.local";
        assert_eq!(m.questions, vec![Question::new(instance, rtype::ANY)]);
        assert_eq!(m.authorities.len(), 3);
        assert_eq!(m.authorities[0].name, instance);
        assert_eq!(
            m.authorities[0].data,
            txt(&[
                "VP=4874+83",
                "DT=266",
                "DN=Eve Energy",
                "SII=800",
                "SAI=800",
                "T=0",
                "D=2391",
                "CM=2",
                "RI=0900669ED4F3C8043FCD77A39EEBD96F672A",
                "PH=36",
                "PI="
            ])
        );
        assert_eq!(m.authorities[1].data, RData::Other(65323, vec![0, 0, 0, 0]));
        assert_eq!(
            m.authorities[2].data,
            RData::Srv(Srv {
                priority: 0,
                weight: 0,
                port: 5540,
                target: "EED620202D703163.local".into()
            })
        );
        assert_eq!(m.authorities[2].ttl, 120);
    }

    #[test]
    fn skips_unreadable_records() {
        // A TXT whose string overruns its data, then a valid A record.
        let m = Message::decode(&hex(
            "0000840000000002000000000162056c6f63616c00001000010000003c00030541420161056c6f63616c00000100010000003c0004c0a80101",
        ))
        .unwrap();
        assert_eq!(m.answers.len(), 1);
        assert_eq!(m.answers[0].name, "a.local");
        assert_eq!(m.answers[0].data, RData::A(Ipv4Addr::new(192, 168, 1, 1)));
        // A PTR pointing past the end, then a valid A record.
        let m = Message::decode(&hex(
            "0000840000000002000000000162056c6f63616c00000c00010000003c0002c0ff0161056c6f63616c00000100010000003c0004c0a80101",
        ))
        .unwrap();
        assert_eq!(m.answers.len(), 1);
        assert_eq!(m.answers[0].name, "a.local");
    }

    #[test]
    fn name_vectors() {
        let ok = |data: &[u8], pos: usize| decode_name(data, pos).map(|(n, _)| n);
        assert_eq!(ok(b"\x04test\x00", 0).unwrap(), "test");
        assert_eq!(ok(b"\x04test\x03com\x00", 0).unwrap(), "test.com");
        assert_eq!(
            ok(b"\x04this\x02is\x01a\x04test\x00", 0).unwrap(),
            "this.is.a.test"
        );
        assert_eq!(
            ok(b"\x03abc\x02is\x01a\x04test\x00\x04this\xc0\x04", 15).unwrap(),
            "this.is.a.test"
        );
        assert_eq!(
            decode_name(b"\x03abc\x02is\x01a\x04test\x00\x04this\xc0\x04", 15)
                .unwrap()
                .1,
            22
        );
        assert_eq!(ok(b"\x00\xc0\x00", 1).unwrap(), "");
        // loops
        assert!(ok(b"\x04this\xc0\x00\x03abc\x02is\x01a\x04test\xc0\x00", 7).is_err());
        assert!(ok(b"\x04this\xc0\x05\x03abc\x02is\x01a\x04test\xc0\x00", 7).is_err());
        assert!(ok(b"\x04test\xc0\x00", 0).is_err());
        assert!(ok(b"\x04test\xc0\x05", 0).is_err());
        assert!(ok(b"\xc0\x00", 0).is_err());
        // forward / out of bounds
        assert!(ok(b"\x04test\xc0\x07", 0).is_err());
        // truncated
        assert_eq!(ok(b"\x04test", 0), Err(Error::Truncated));
        assert_eq!(ok(b"\x02", 0), Err(Error::Truncated));
        assert_eq!(ok(b"\xc0", 0), Err(Error::Truncated));
        assert_eq!(ok(b"\x40", 0), Err(Error::BadLabel));
        // too long
        let mut long = Vec::new();
        for _ in 0..5 {
            long.push(63);
            long.extend_from_slice(&[b'a'; 63]);
        }
        long.push(0);
        assert_eq!(ok(&long, 0), Err(Error::NameTooLong));
    }

    #[test]
    fn escaped_labels_round_trip() {
        let m = Message {
            answers: vec![Record::new(
                r"My\.Light._matterc._udp.local",
                10,
                RData::Ptr(r"a\\b.local".into()),
            )],
            ..Message::response()
        };
        let wire = m.encode().unwrap();
        assert!(wire.windows(9).any(|w| w == b"\x08My.Light"));
        assert_eq!(Message::decode(&wire).unwrap(), m);
    }

    #[test]
    fn encode_rejects_bad_names() {
        let bad = |name: &str| Message {
            questions: vec![Question::new(name, rtype::PTR)],
            ..Message::query()
        };
        assert_eq!(bad("a..b").encode(), Err(Error::EmptyLabel));
        assert_eq!(bad(&"x".repeat(64)).encode(), Err(Error::NameTooLong));
        assert_eq!(
            bad(&vec!["y".repeat(60); 5].join(".")).encode(),
            Err(Error::NameTooLong)
        );
        assert!(bad("").encode().is_ok());
        assert!(bad("local.").encode().is_ok());
        let txt = Message {
            answers: vec![Record::new("a.local", 1, RData::Txt(vec![vec![0; 256]]))],
            ..Message::response()
        };
        assert_eq!(txt.encode(), Err(Error::TxtTooLong));
    }

    #[test]
    fn txt_edge_cases() {
        let m = Message {
            answers: vec![Record::new("a.local", 1, RData::Txt(vec![]))],
            ..Message::response()
        };
        let wire = m.encode().unwrap();
        assert_eq!(&wire[wire.len() - 3..], &[0, 1, 0]);
        let back = Message::decode(&wire).unwrap();
        assert_eq!(back.answers[0].data, RData::Txt(vec![vec![]]));
        let mut raw = b"xa=".to_vec();
        raw.extend_from_slice(&hex("5aaf359c0501a1b0"));
        let m = Message {
            answers: vec![Record::new("a.local", 1, RData::Txt(vec![raw]))],
            ..Message::response()
        };
        assert_eq!(Message::decode(&m.encode().unwrap()).unwrap(), m);
        let many: Vec<Vec<u8>> = (0..100).map(|i| format!("k{i}=v").into_bytes()).collect();
        let m = Message {
            answers: vec![Record::new("a.local", 1, RData::Txt(many))],
            ..Message::response()
        };
        let back = Message::decode(&m.encode().unwrap()).unwrap();
        assert!(matches!(&back.answers[0].data, RData::Txt(e) if e.len() == MAX_TXT_ENTRIES));
    }

    #[test]
    fn query_bits_and_compression() {
        let mut m = Message::query();
        let mut q = Question::new("_L3840._sub._matterc._udp.local", rtype::PTR);
        q.unicast_response = true;
        m.questions.push(q);
        m.questions.push(Question::new("_matterc._udp.local", rtype::PTR));
        m.answers.push(Record {
            cache_flush: true,
            ..Record::new(
                "_matterc._udp.local",
                4500,
                RData::Ptr("ABCD._matterc._udp.local".into()),
            )
        });
        let wire = m.encode().unwrap();
        // Suffixes are matched ignoring case: the PTR target reuses the question's labels.
        let mut upper = m.clone();
        upper.answers[0].data = RData::Ptr("ABCD._MATTERC._udp.local".into());
        assert_eq!(upper.encode().unwrap().len(), wire.len());
        // The second question is a single pointer into the first one.
        let second = 12 + "_L3840._sub._matterc._udp.local".len() + 2 + 4;
        assert_eq!(wire[second] & 0xC0, 0xC0);
        let back = Message::decode(&wire).unwrap();
        assert_eq!(back, m);
        assert!(back.questions[0].unicast_response);
        assert!(back.answers[0].cache_flush);
        assert!(!back.is_response());
    }

    #[test]
    fn limits() {
        assert_eq!(Message::decode(&[0; 11]), Err(Error::Truncated));
        assert_eq!(Message::decode(&vec![0; MAX_MESSAGE + 1]), Err(Error::TooLarge));
        // A header announcing 65535 questions of which none follow.
        assert_eq!(
            Message::decode(&hex("00000000ffff000000000000")),
            Err(Error::Truncated)
        );
        // More records than MAX_RECORDS: the first ones are kept.
        let mut m = Message::response();
        for i in 0..(MAX_RECORDS + 10) {
            m.answers
                .push(Record::new("h.local", 1, RData::A(Ipv4Addr::from(i as u32))));
        }
        let back = Message::decode(&m.encode().unwrap()).unwrap();
        assert_eq!(back.answers.len(), MAX_RECORDS);
        let mut big = Message::response();
        for i in 0..400 {
            big.answers.push(Record::new(
                format!("host{i}.local"),
                1,
                RData::Txt(vec![vec![b'x'; 200]]),
            ));
        }
        assert_eq!(big.encode(), Err(Error::TooLarge));
    }

    #[test]
    fn suffix_matching() {
        assert!(name_ends_with("ABC._matterc._udp.local", "_matterc._udp.local"));
        assert!(name_ends_with("_MATTERC._udp.local", "_matterc._udp.local"));
        assert!(!name_ends_with("x_matterc._udp.local", "_matterc._udp.local"));
        assert!(!name_ends_with("local", "_matterc._udp.local"));
        assert!(name_eq("Foo.Local", "foo.local"));
    }
}
