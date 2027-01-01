//! Matter TLV (Matter Core Specification, appendix A): a decoder into an owned tree of
//! [`Element`]s and a [`Writer`] that encodes straight into a byte buffer.
//!
//! Every message of the secure channel and the interaction model, every operational certificate
//! and every attribute value is TLV. The decoder accepts any well-formed input up to
//! [`MAX_DEPTH`] levels of containers; integers are kept as `i64`/`u64` whatever width they
//! travelled in, and the writer always picks the shortest width, as the reference implementation
//! does, so that what is signed over TLV encodes the same on both sides.

use std::fmt;

/// Containers nested deeper than this are refused (a report never nests more than ~8).
pub const MAX_DEPTH: usize = 24;

/// A TLV tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Tag {
    Anonymous,
    /// A context-specific tag: the field number inside a structure or list.
    Context(u8),
    /// A tag of the Matter common profile (2 or 4 bytes on the wire).
    Common(u32),
    /// An implicit-profile tag (2 or 4 bytes).
    Implicit(u32),
    /// A fully-qualified tag: vendor, profile and tag number.
    Full {
        vendor: u16,
        profile: u16,
        tag: u32,
    },
}

impl Tag {
    /// The field number of a context tag.
    pub fn context(self) -> Option<u8> {
        match self {
            Tag::Context(n) => Some(n),
            _ => None,
        }
    }
}

/// Shorthand for a context tag.
pub const fn ctx(n: u8) -> Tag {
    Tag::Context(n)
}

/// A decoded TLV value.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Int(i64),
    UInt(u64),
    Bool(bool),
    F32(f32),
    F64(f64),
    Str(String),
    Bytes(Vec<u8>),
    Null,
    Struct(Vec<Element>),
    Array(Vec<Element>),
    List(Vec<Element>),
}

/// A tagged value: a member of a container, or the top-level element.
#[derive(Clone, Debug, PartialEq)]
pub struct Element {
    pub tag: Tag,
    pub value: Value,
}

impl Element {
    pub fn new(tag: Tag, value: Value) -> Element {
        Element { tag, value }
    }

    pub fn anon(value: Value) -> Element {
        Element {
            tag: Tag::Anonymous,
            value,
        }
    }
}

/// Why TLV could not be decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The input ended inside an element.
    Truncated,
    /// A control byte with a reserved element type.
    BadType(u8),
    /// An end-of-container where none is open, or a container that is never closed.
    Unbalanced,
    /// Containers nested deeper than [`MAX_DEPTH`].
    TooDeep,
    /// A length that does not fit in memory.
    TooLong,
    /// Bytes after the element that was asked for.
    Trailing,
    /// A field was missing or of an unexpected type (used by the schema helpers).
    Field(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated => write!(f, "TLV ends inside an element"),
            Error::BadType(b) => write!(f, "TLV control byte {b:#04x} has a reserved type"),
            Error::Unbalanced => write!(f, "TLV containers are not balanced"),
            Error::TooDeep => write!(f, "TLV nests deeper than {MAX_DEPTH}"),
            Error::TooLong => write!(f, "TLV length too large"),
            Error::Trailing => write!(f, "bytes after the TLV element"),
            Error::Field(name) => write!(f, "TLV field {name} missing or of the wrong type"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

// ---------------------------------------------------------------------------------------------
// Decoding

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::TooLong)?;
        let s = self.data.get(self.pos..end).ok_or(Error::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    fn uint(&mut self, n: usize) -> Result<u64> {
        let s = self.take(n)?;
        let mut v = 0u64;
        for (i, b) in s.iter().enumerate() {
            v |= u64::from(*b) << (8 * i);
        }
        Ok(v)
    }

    fn tag(&mut self, control: u8) -> Result<Tag> {
        Ok(match control >> 5 {
            0 => Tag::Anonymous,
            1 => Tag::Context(self.uint(1)? as u8),
            2 => Tag::Common(self.uint(2)? as u32),
            3 => Tag::Common(self.uint(4)? as u32),
            4 => Tag::Implicit(self.uint(2)? as u32),
            5 => Tag::Implicit(self.uint(4)? as u32),
            6 => {
                let vendor = self.uint(2)? as u16;
                let profile = self.uint(2)? as u16;
                Tag::Full {
                    vendor,
                    profile,
                    tag: self.uint(2)? as u32,
                }
            }
            _ => {
                let vendor = self.uint(2)? as u16;
                let profile = self.uint(2)? as u16;
                Tag::Full {
                    vendor,
                    profile,
                    tag: self.uint(4)? as u32,
                }
            }
        })
    }

    /// Reads one element; `None` for an end-of-container marker.
    fn element(&mut self, depth: usize) -> Result<Option<Element>> {
        let control = self.uint(1)? as u8;
        let ty = control & 0x1f;
        if ty == 0x18 {
            if control >> 5 != 0 {
                return Err(Error::BadType(control));
            }
            return Ok(None);
        }
        let tag = self.tag(control)?;
        let value = match ty {
            0x00 => Value::Int(self.uint(1)? as u8 as i8 as i64),
            0x01 => Value::Int(self.uint(2)? as u16 as i16 as i64),
            0x02 => Value::Int(self.uint(4)? as u32 as i32 as i64),
            0x03 => Value::Int(self.uint(8)? as i64),
            0x04 => Value::UInt(self.uint(1)?),
            0x05 => Value::UInt(self.uint(2)?),
            0x06 => Value::UInt(self.uint(4)?),
            0x07 => Value::UInt(self.uint(8)?),
            0x08 => Value::Bool(false),
            0x09 => Value::Bool(true),
            0x0a => Value::F32(f32::from_bits(self.uint(4)? as u32)),
            0x0b => Value::F64(f64::from_bits(self.uint(8)?)),
            0x0c..=0x0f => {
                let len = self.uint(1 << (ty - 0x0c))?;
                let len = usize::try_from(len).map_err(|_| Error::TooLong)?;
                Value::Str(String::from_utf8_lossy(self.take(len)?).into_owned())
            }
            0x10..=0x13 => {
                let len = self.uint(1 << (ty - 0x10))?;
                let len = usize::try_from(len).map_err(|_| Error::TooLong)?;
                Value::Bytes(self.take(len)?.to_vec())
            }
            0x14 => Value::Null,
            0x15..=0x17 => {
                if depth >= MAX_DEPTH {
                    return Err(Error::TooDeep);
                }
                let mut members = Vec::new();
                loop {
                    if self.pos >= self.data.len() {
                        return Err(Error::Unbalanced);
                    }
                    match self.element(depth + 1)? {
                        Some(e) => members.push(e),
                        None => break,
                    }
                }
                members.shrink_to_fit();
                match ty {
                    0x15 => Value::Struct(members),
                    0x16 => Value::Array(members),
                    _ => Value::List(members),
                }
            }
            _ => return Err(Error::BadType(control)),
        };
        Ok(Some(Element { tag, value }))
    }
}

/// Decodes exactly one element that fills `data`.
pub fn decode(data: &[u8]) -> Result<Element> {
    let (e, used) = decode_prefix(data)?;
    if used != data.len() {
        return Err(Error::Trailing);
    }
    Ok(e)
}

/// Decodes the first element of `data`; returns it and the bytes it took.
pub fn decode_prefix(data: &[u8]) -> Result<(Element, usize)> {
    let mut r = Reader { data, pos: 0 };
    match r.element(0)? {
        Some(e) => Ok((e, r.pos)),
        None => Err(Error::Unbalanced),
    }
}

// ---------------------------------------------------------------------------------------------
// Encoding

/// Encodes TLV into a growing buffer. Containers are opened with `start_*` and closed with
/// [`Writer::end`]; the caller keeps them balanced.
#[derive(Default, Debug, Clone)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Writer {
        Writer {
            buf: Vec::with_capacity(64),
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

    fn control(&mut self, tag: Tag, ty: u8) {
        match tag {
            Tag::Anonymous => self.buf.push(ty),
            Tag::Context(n) => {
                self.buf.push(0x20 | ty);
                self.buf.push(n);
            }
            Tag::Common(n) if n <= 0xffff => {
                self.buf.push(0x40 | ty);
                self.buf.extend_from_slice(&(n as u16).to_le_bytes());
            }
            Tag::Common(n) => {
                self.buf.push(0x60 | ty);
                self.buf.extend_from_slice(&n.to_le_bytes());
            }
            Tag::Implicit(n) if n <= 0xffff => {
                self.buf.push(0x80 | ty);
                self.buf.extend_from_slice(&(n as u16).to_le_bytes());
            }
            Tag::Implicit(n) => {
                self.buf.push(0xa0 | ty);
                self.buf.extend_from_slice(&n.to_le_bytes());
            }
            Tag::Full { vendor, profile, tag } => {
                if tag <= 0xffff {
                    self.buf.push(0xc0 | ty);
                } else {
                    self.buf.push(0xe0 | ty);
                }
                self.buf.extend_from_slice(&vendor.to_le_bytes());
                self.buf.extend_from_slice(&profile.to_le_bytes());
                if tag <= 0xffff {
                    self.buf.extend_from_slice(&(tag as u16).to_le_bytes());
                } else {
                    self.buf.extend_from_slice(&tag.to_le_bytes());
                }
            }
        }
    }

    pub fn uint(&mut self, tag: Tag, v: u64) -> &mut Self {
        if v <= 0xff {
            self.control(tag, 0x04);
            self.buf.push(v as u8);
        } else if v <= 0xffff {
            self.control(tag, 0x05);
            self.buf.extend_from_slice(&(v as u16).to_le_bytes());
        } else if v <= 0xffff_ffff {
            self.control(tag, 0x06);
            self.buf.extend_from_slice(&(v as u32).to_le_bytes());
        } else {
            self.control(tag, 0x07);
            self.buf.extend_from_slice(&v.to_le_bytes());
        }
        self
    }

    pub fn int(&mut self, tag: Tag, v: i64) -> &mut Self {
        if i8::try_from(v).is_ok() {
            self.control(tag, 0x00);
            self.buf.push(v as i8 as u8);
        } else if i16::try_from(v).is_ok() {
            self.control(tag, 0x01);
            self.buf.extend_from_slice(&(v as i16).to_le_bytes());
        } else if i32::try_from(v).is_ok() {
            self.control(tag, 0x02);
            self.buf.extend_from_slice(&(v as i32).to_le_bytes());
        } else {
            self.control(tag, 0x03);
            self.buf.extend_from_slice(&v.to_le_bytes());
        }
        self
    }

    pub fn bool(&mut self, tag: Tag, v: bool) -> &mut Self {
        self.control(tag, if v { 0x09 } else { 0x08 });
        self
    }

    pub fn f32(&mut self, tag: Tag, v: f32) -> &mut Self {
        self.control(tag, 0x0a);
        self.buf.extend_from_slice(&v.to_bits().to_le_bytes());
        self
    }

    pub fn f64(&mut self, tag: Tag, v: f64) -> &mut Self {
        self.control(tag, 0x0b);
        self.buf.extend_from_slice(&v.to_bits().to_le_bytes());
        self
    }

    fn sized(&mut self, tag: Tag, base: u8, data: &[u8]) {
        let len = data.len();
        if len <= 0xff {
            self.control(tag, base);
            self.buf.push(len as u8);
        } else if len <= 0xffff {
            self.control(tag, base + 1);
            self.buf.extend_from_slice(&(len as u16).to_le_bytes());
        } else {
            self.control(tag, base + 2);
            self.buf.extend_from_slice(&(len as u32).to_le_bytes());
        }
        self.buf.extend_from_slice(data);
    }

    pub fn str(&mut self, tag: Tag, v: &str) -> &mut Self {
        self.sized(tag, 0x0c, v.as_bytes());
        self
    }

    pub fn bytes(&mut self, tag: Tag, v: &[u8]) -> &mut Self {
        self.sized(tag, 0x10, v);
        self
    }

    pub fn null(&mut self, tag: Tag) -> &mut Self {
        self.control(tag, 0x14);
        self
    }

    pub fn start_struct(&mut self, tag: Tag) -> &mut Self {
        self.control(tag, 0x15);
        self
    }

    pub fn start_array(&mut self, tag: Tag) -> &mut Self {
        self.control(tag, 0x16);
        self
    }

    pub fn start_list(&mut self, tag: Tag) -> &mut Self {
        self.control(tag, 0x17);
        self
    }

    pub fn end(&mut self) -> &mut Self {
        self.buf.push(0x18);
        self
    }

    /// Appends already-encoded TLV (one or more whole elements).
    pub fn raw(&mut self, encoded: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(encoded);
        self
    }

    /// Writes a decoded value under `tag`.
    pub fn value(&mut self, tag: Tag, v: &Value) -> &mut Self {
        match v {
            Value::Int(i) => {
                self.int(tag, *i);
            }
            Value::UInt(u) => {
                self.uint(tag, *u);
            }
            Value::Bool(b) => {
                self.bool(tag, *b);
            }
            Value::F32(f) => {
                self.f32(tag, *f);
            }
            Value::F64(f) => {
                self.f64(tag, *f);
            }
            Value::Str(s) => {
                self.str(tag, s);
            }
            Value::Bytes(b) => {
                self.bytes(tag, b);
            }
            Value::Null => {
                self.null(tag);
            }
            Value::Struct(m) | Value::Array(m) | Value::List(m) => {
                match v {
                    Value::Struct(_) => self.start_struct(tag),
                    Value::Array(_) => self.start_array(tag),
                    _ => self.start_list(tag),
                };
                for e in m {
                    self.value(e.tag, &e.value);
                }
                self.end();
            }
        }
        self
    }

    pub fn element(&mut self, e: &Element) -> &mut Self {
        self.value(e.tag, &e.value)
    }
}

/// Encodes one value under the anonymous tag.
pub fn encode(v: &Value) -> Vec<u8> {
    let mut w = Writer::new();
    w.value(Tag::Anonymous, v);
    w.into_bytes()
}

/// Encodes one element.
pub fn encode_element(e: &Element) -> Vec<u8> {
    let mut w = Writer::new();
    w.element(e);
    w.into_bytes()
}

// ---------------------------------------------------------------------------------------------
// Reading decoded values

impl Value {
    /// The members of a structure, array or list.
    pub fn members(&self) -> &[Element] {
        match self {
            Value::Struct(m) | Value::Array(m) | Value::List(m) => m,
            _ => &[],
        }
    }

    pub fn is_container(&self) -> bool {
        matches!(self, Value::Struct(_) | Value::Array(_) | Value::List(_))
    }

    /// The member with context tag `n` of a structure or list.
    pub fn field(&self, n: u8) -> Option<&Value> {
        self.members()
            .iter()
            .find(|e| e.tag == Tag::Context(n))
            .map(|e| &e.value)
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::UInt(u) => Some(*u),
            Value::Int(i) if *i >= 0 => Some(*i as u64),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            Value::UInt(u) => i64::try_from(*u).ok(),
            _ => None,
        }
    }

    pub fn as_u32(&self) -> Option<u32> {
        self.as_u64().and_then(|v| u32::try_from(v).ok())
    }

    pub fn as_u16(&self) -> Option<u16> {
        self.as_u64().and_then(|v| u16::try_from(v).ok())
    }

    pub fn as_u8(&self) -> Option<u8> {
        self.as_u64().and_then(|v| u8::try_from(v).ok())
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::F32(f) => Some(f64::from(*f)),
            Value::F64(f) => Some(*f),
            Value::Int(i) => Some(*i as f64),
            Value::UInt(u) => Some(*u as f64),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    /// A field that must be there: `Error::Field(name)` otherwise.
    pub fn req(&self, n: u8, name: &'static str) -> Result<&Value> {
        self.field(n).ok_or(Error::Field(name))
    }

    pub fn req_u64(&self, n: u8, name: &'static str) -> Result<u64> {
        self.field(n).and_then(Value::as_u64).ok_or(Error::Field(name))
    }

    pub fn req_u32(&self, n: u8, name: &'static str) -> Result<u32> {
        self.field(n).and_then(Value::as_u32).ok_or(Error::Field(name))
    }

    pub fn req_u16(&self, n: u8, name: &'static str) -> Result<u16> {
        self.field(n).and_then(Value::as_u16).ok_or(Error::Field(name))
    }

    pub fn req_u8(&self, n: u8, name: &'static str) -> Result<u8> {
        self.field(n).and_then(Value::as_u8).ok_or(Error::Field(name))
    }

    pub fn req_bytes(&self, n: u8, name: &'static str) -> Result<&[u8]> {
        self.field(n).and_then(Value::as_bytes).ok_or(Error::Field(name))
    }

    pub fn req_str(&self, n: u8, name: &'static str) -> Result<&str> {
        self.field(n).and_then(Value::as_str).ok_or(Error::Field(name))
    }

    pub fn req_bool(&self, n: u8, name: &'static str) -> Result<bool> {
        self.field(n).and_then(Value::as_bool).ok_or(Error::Field(name))
    }

    pub fn opt_u64(&self, n: u8) -> Option<u64> {
        self.field(n).and_then(Value::as_u64)
    }

    pub fn opt_u32(&self, n: u8) -> Option<u32> {
        self.field(n).and_then(Value::as_u32)
    }

    pub fn opt_u16(&self, n: u8) -> Option<u16> {
        self.field(n).and_then(Value::as_u16)
    }

    pub fn opt_bytes(&self, n: u8) -> Option<&[u8]> {
        self.field(n).and_then(Value::as_bytes)
    }

    pub fn opt_str(&self, n: u8) -> Option<&str> {
        self.field(n).and_then(Value::as_str)
    }

    pub fn opt_bool(&self, n: u8) -> Option<bool> {
        self.field(n).and_then(Value::as_bool)
    }

    /// A structure built from context-tagged members.
    pub fn structure<I: IntoIterator<Item = (u8, Value)>>(fields: I) -> Value {
        Value::Struct(
            fields
                .into_iter()
                .map(|(n, v)| Element::new(Tag::Context(n), v))
                .collect(),
        )
    }

    /// An array of anonymous members.
    pub fn array<I: IntoIterator<Item = Value>>(items: I) -> Value {
        Value::Array(items.into_iter().map(Element::anon).collect())
    }

    /// Approximate heap bytes this value holds (for memory accounting of caches).
    pub fn heap_size(&self) -> usize {
        match self {
            Value::Str(s) => s.capacity(),
            Value::Bytes(b) => b.capacity(),
            Value::Struct(m) | Value::Array(m) | Value::List(m) => {
                m.capacity() * std::mem::size_of::<Element>()
                    + m.iter().map(|e| e.value.heap_size()).sum::<usize>()
            }
            _ => 0,
        }
    }
}

impl From<u64> for Value {
    fn from(v: u64) -> Value {
        Value::UInt(v)
    }
}
impl From<u32> for Value {
    fn from(v: u32) -> Value {
        Value::UInt(u64::from(v))
    }
}
impl From<u16> for Value {
    fn from(v: u16) -> Value {
        Value::UInt(u64::from(v))
    }
}
impl From<u8> for Value {
    fn from(v: u8) -> Value {
        Value::UInt(u64::from(v))
    }
}
impl From<i64> for Value {
    fn from(v: i64) -> Value {
        Value::Int(v)
    }
}
impl From<bool> for Value {
    fn from(v: bool) -> Value {
        Value::Bool(v)
    }
}
impl From<&str> for Value {
    fn from(v: &str) -> Value {
        Value::Str(v.to_owned())
    }
}
impl From<String> for Value {
    fn from(v: String) -> Value {
        Value::Str(v)
    }
}
impl From<Vec<u8>> for Value {
    fn from(v: Vec<u8>) -> Value {
        Value::Bytes(v)
    }
}
impl From<&[u8]> for Value {
    fn from(v: &[u8]) -> Value {
        Value::Bytes(v.to_vec())
    }
}

// ---------------------------------------------------------------------------------------------
// Display: a compact, readable form for logs

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Int(i) => write!(f, "{i}"),
            Value::UInt(u) => write!(f, "{u}"),
            Value::Bool(b) => write!(f, "{b}"),
            Value::F32(x) => write!(f, "{x}"),
            Value::F64(x) => write!(f, "{x}"),
            Value::Str(s) => write!(f, "{s:?}"),
            Value::Bytes(b) => {
                write!(f, "h'")?;
                for x in b.iter().take(64) {
                    write!(f, "{x:02x}")?;
                }
                if b.len() > 64 {
                    write!(f, "…")?;
                }
                write!(f, "'")
            }
            Value::Null => write!(f, "null"),
            Value::Struct(m) | Value::Array(m) | Value::List(m) => {
                let (open, close) = match self {
                    Value::Struct(_) => ("{", "}"),
                    Value::Array(_) => ("[", "]"),
                    _ => ("[[", "]]"),
                };
                write!(f, "{open}")?;
                for (i, e) in m.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    match e.tag {
                        Tag::Anonymous => {}
                        Tag::Context(n) => write!(f, "{n}: ")?,
                        other => write!(f, "{other:?}: ")?,
                    }
                    write!(f, "{}", e.value)?;
                }
                write!(f, "{close}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_examples() {
        // Matter Core spec, A.12 (examples of encodings).
        assert_eq!(encode(&Value::Bool(false)), [0x08]);
        assert_eq!(encode(&Value::Bool(true)), [0x09]);
        assert_eq!(encode(&Value::Int(42)), [0x00, 0x2a]);
        assert_eq!(encode(&Value::Int(-17)), [0x00, 0xef]);
        assert_eq!(encode(&Value::UInt(42)), [0x04, 0x2a]);
        assert_eq!(encode(&Value::Int(-170000)), [0x02, 0xf0, 0x67, 0xfd, 0xff]);
        assert_eq!(
            encode(&Value::Int(40000000000)),
            [0x03, 0x00, 0x90, 0x2f, 0x50, 0x09, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            encode(&Value::from("Hello!")),
            [0x0c, 0x06, 0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21]
        );
        assert_eq!(
            encode(&Value::Bytes(vec![0, 1, 2, 3, 4])),
            [0x10, 0x05, 0x00, 0x01, 0x02, 0x03, 0x04]
        );
        assert_eq!(encode(&Value::Null), [0x14]);
        assert_eq!(encode(&Value::F32(0.0)), [0x0a, 0, 0, 0, 0]);
        assert_eq!(encode(&Value::Struct(vec![])), [0x15, 0x18]);
        assert_eq!(encode(&Value::Array(vec![])), [0x16, 0x18]);
        assert_eq!(encode(&Value::List(vec![])), [0x17, 0x18]);
        let s = Value::structure([(0, Value::Int(42)), (1, Value::Int(-17))]);
        assert_eq!(encode(&s), [0x15, 0x20, 0x00, 0x2a, 0x20, 0x01, 0xef, 0x18]);
        let a = Value::array([Value::Int(0), Value::Int(1), Value::Int(2)]);
        assert_eq!(encode(&a), [0x16, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x18]);
    }

    #[test]
    fn round_trip() {
        let v = Value::structure([
            (1, Value::Bytes(vec![7; 300])),
            (2, Value::UInt(0x1_0000_0000)),
            (
                3,
                Value::List(vec![
                    Element::new(ctx(0), Value::Bool(true)),
                    Element::anon(Value::Null),
                ]),
            ),
            (4, Value::F64(1.5)),
            (5, Value::from("ü")),
        ]);
        let enc = encode(&v);
        let dec = decode(&enc).unwrap();
        assert_eq!(dec.tag, Tag::Anonymous);
        assert_eq!(dec.value, v);
        assert_eq!(dec.value.req_u64(2, "x").unwrap(), 0x1_0000_0000);
        assert_eq!(dec.value.req_bytes(1, "x").unwrap().len(), 300);
    }

    #[test]
    fn tags() {
        let mut w = Writer::new();
        w.start_struct(Tag::Anonymous)
            .uint(Tag::Common(5), 1)
            .uint(Tag::Common(70000), 1)
            .uint(Tag::Implicit(5), 1)
            .uint(
                Tag::Full {
                    vendor: 0xfff1,
                    profile: 0xdead,
                    tag: 0x7000_0000,
                },
                1,
            )
            .end();
        let dec = decode(w.as_bytes()).unwrap();
        let tags: Vec<Tag> = dec.value.members().iter().map(|e| e.tag).collect();
        assert_eq!(
            tags,
            vec![
                Tag::Common(5),
                Tag::Common(70000),
                Tag::Implicit(5),
                Tag::Full {
                    vendor: 0xfff1,
                    profile: 0xdead,
                    tag: 0x7000_0000
                }
            ]
        );
    }

    #[test]
    fn malformed() {
        assert_eq!(decode(&[0x15]), Err(Error::Unbalanced));
        assert_eq!(decode(&[0x18]), Err(Error::Unbalanced));
        assert_eq!(decode(&[0x10, 0x05, 0x00]), Err(Error::Truncated));
        assert_eq!(decode(&[0x1f]), Err(Error::BadType(0x1f)));
        assert_eq!(decode(&[0x08, 0x08]), Err(Error::Trailing));
        let deep: Vec<u8> = std::iter::repeat_n(0x16u8, MAX_DEPTH + 2).collect();
        assert_eq!(decode(&deep), Err(Error::TooDeep));
    }
}
