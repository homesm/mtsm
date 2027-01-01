//! TLV ⇄ JSON.
//!
//! Two JSON forms:
//!
//! - [`tlv_to_json`], without a model: the form of the Matter server Home Assistant's Matter
//!   integration talks to. A structure is an object keyed by context tag number as text
//!   (`{"0": 22, "1": 1}`), an array is an array, octet strings are standard base64 with
//!   padding, numbers are numbers (NaN and infinities become `null`), values are raw (an
//!   `epoch_s` stays seconds since 2000).
//! - [`tlv_to_named`], with the model: structure members keyed by their [`wire_name`]
//!   (`"fabricIndex"`, `"NOCValue"`); enums and bitmaps stay numbers ([`enum_name`],
//!   [`bitmap_names`] give the names). Members the model does not know keep their tag number.
//!
//! [`json_to_tlv`] and [`command_fields`] go the other way and accept both forms: structure
//! members by tag number as text or by name in any letter case (`"PINCode"`, `"pinCode"` and
//! `"pincode"` are the same member). Integers are range-checked against the width of their
//! type and may also be given as text (decimal or `0x` hex, for 64-bit values that do not
//! survive a JavaScript number). Octet strings are base64 (standard alphabet, padding
//! optional), or hex after a `hex:` prefix (`"hex:0a0b"`). An enum takes its number or the name
//! of a value; a bitmap its number or an array of bit names. `null` is accepted where the model
//! says nullable; for a member that is optional and not nullable it means "absent" (clients
//! that send every field of a class send unset optional fields as `null`), and so is a `null`
//! for a member the model does not know; any other value for an unknown member is an error. The
//! FabricIndex of a fabric-scoped structure may be left out (the server fills it in).
//!
//! [`wire_name`]: crate::wire_name
//! [`enum_name`]: crate::enum_name
//! [`bitmap_names`]: crate::bitmap_names

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_PAD_INDIFFERENT};
use mtsm_tlv::{Element, Tag, Value};
use serde_json::{Map, Number, Value as Json};

use crate::{Attribute, Command, Event, Field, Type, field_by_tag, wire_name};

/// Something with a type: a [`Type`] (a single value), an [`Attribute`] or a [`Field`] (which
/// add whether the value is a list and whether it is nullable).
pub trait Typed {
    fn ty(&self) -> Type;
    fn is_list(&self) -> bool {
        false
    }
    fn is_nullable(&self) -> bool {
        false
    }
}

impl Typed for Type {
    fn ty(&self) -> Type {
        *self
    }
}

impl Typed for Attribute {
    fn ty(&self) -> Type {
        self.ty
    }
    fn is_list(&self) -> bool {
        self.list
    }
    fn is_nullable(&self) -> bool {
        self.nullable
    }
}

impl Typed for Field {
    fn ty(&self) -> Type {
        self.ty
    }
    fn is_list(&self) -> bool {
        self.list
    }
    fn is_nullable(&self) -> bool {
        self.nullable
    }
}

// ---------------------------------------------------------------------------------------------
// TLV to JSON

/// A value in the Matter-server form, without a model (see the module documentation).
pub fn tlv_to_json(v: &Value) -> Json {
    match v {
        Value::Int(i) => Json::Number(Number::from(*i)),
        Value::UInt(u) => Json::Number(Number::from(*u)),
        Value::Bool(b) => Json::Bool(*b),
        Value::F32(x) => f32_json(*x),
        Value::F64(x) => f64_json(*x),
        Value::Str(s) => Json::String(s.clone()),
        Value::Bytes(b) => Json::String(STANDARD.encode(b)),
        Value::Null => Json::Null,
        Value::Array(m) => Json::Array(m.iter().map(|e| tlv_to_json(&e.value)).collect()),
        Value::List(m) if m.iter().all(|e| e.tag == Tag::Anonymous) => {
            Json::Array(m.iter().map(|e| tlv_to_json(&e.value)).collect())
        }
        Value::Struct(m) | Value::List(m) => {
            let mut map = Map::new();
            for (i, e) in m.iter().enumerate() {
                map.insert(tag_key(e.tag, i), tlv_to_json(&e.value));
            }
            Json::Object(map)
        }
    }
}

/// The key of a member: its tag number; the position for an anonymous member.
fn tag_key(tag: Tag, index: usize) -> String {
    match tag {
        Tag::Context(n) => n.to_string(),
        Tag::Common(n) | Tag::Implicit(n) => n.to_string(),
        Tag::Full { tag, .. } => tag.to_string(),
        Tag::Anonymous => index.to_string(),
    }
}

fn f64_json(x: f64) -> Json {
    Number::from_f64(x).map_or(Json::Null, Json::Number)
}

/// The shortest decimal that reads back as the same `f32` (0.1, not 0.10000000149011612).
fn f32_json(x: f32) -> Json {
    if !x.is_finite() {
        return Json::Null;
    }
    let shortest = x.to_string().parse::<f64>().unwrap_or(f64::from(x));
    f64_json(shortest)
}

/// A value with the model: structure members by name (see the module documentation). Never
/// fails: whatever does not match the model is converted as [`tlv_to_json`] does.
pub fn tlv_to_named<T: Typed + ?Sized>(t: &T, v: &Value) -> Json {
    named(t.ty(), t.is_list(), v)
}

/// The fields of a command (request or response) or of an event, by name.
pub fn fields_to_named(fields: &'static [Field], v: &Value) -> Json {
    match v {
        Value::Struct(m) => members_named(fields, m),
        other => tlv_to_json(other),
    }
}

/// A command's fields (a request, or a response's payload), by name.
pub fn command_to_named(cmd: &Command, v: &Value) -> Json {
    fields_to_named(cmd.fields, v)
}

/// An event's data, by name.
pub fn event_to_named(ev: &Event, v: &Value) -> Json {
    fields_to_named(ev.fields, v)
}

fn named(ty: Type, list: bool, v: &Value) -> Json {
    if list {
        return match v {
            Value::Array(m) | Value::List(m) => {
                Json::Array(m.iter().map(|e| named(ty, false, &e.value)).collect())
            }
            other => tlv_to_json(other),
        };
    }
    match (ty, v) {
        (Type::Struct(def), Value::Struct(m)) => members_named(def.fields, m),
        (_, other) => tlv_to_json(other),
    }
}

fn members_named(fields: &'static [Field], members: &[Element]) -> Json {
    let mut map = Map::new();
    for (i, e) in members.iter().enumerate() {
        let known = e.tag.context().and_then(|n| field_by_tag(fields, n));
        match known {
            Some(f) => {
                map.insert(wire_name(f.name).into_owned(), named(f.ty, f.list, &e.value));
            }
            None => {
                map.insert(tag_key(e.tag, i), tlv_to_json(&e.value));
            }
        }
    }
    Json::Object(map)
}

// ---------------------------------------------------------------------------------------------
// JSON to TLV

/// A value for `t` from JSON (see the module documentation for what is accepted).
pub fn json_to_tlv<T: Typed + ?Sized>(t: &T, j: &Json) -> Result<Value, Error> {
    value(t.ty(), t.is_list(), t.is_nullable(), j)
}

/// The value to write to an attribute.
pub fn attribute_value(attr: &Attribute, j: &Json) -> Result<Value, Error> {
    json_to_tlv(attr, j)
}

/// The fields of a command as the TLV structure an invoke carries. `args` is an object of
/// fields (by name or tag number); `null` stands for no fields. Missing optional fields are
/// left out; a missing required field is an error.
pub fn command_fields(cmd: &Command, args: &Json) -> Result<Value, Error> {
    fields_from_json(cmd.fields, false, args)
}

/// A structure of `fields` from a JSON object. `fabric_scoped`: the FabricIndex field (254) may
/// be left out.
pub fn fields_from_json(fields: &'static [Field], fabric_scoped: bool, j: &Json) -> Result<Value, Error> {
    let empty = Map::new();
    let obj = match j {
        Json::Object(o) => o,
        Json::Null => &empty,
        other => {
            return Err(Error::new(ErrorKind::Expected {
                expected: "an object",
                found: kind(other),
            }));
        }
    };
    let mut values: Vec<Option<Value>> = vec![None; fields.len()];
    for (key, v) in obj {
        let Some(i) = field_index(fields, key) else {
            // A client built on a newer data model sends the optional fields it has and we do
            // not as null: nothing to encode. A value for an unknown field is an error.
            if v.is_null() {
                continue;
            }
            return Err(Error::new(ErrorKind::UnknownField).at_key(key));
        };
        let Some(f) = fields.get(i) else {
            return Err(Error::new(ErrorKind::UnknownField).at_key(key));
        };
        let may_omit = f.optional || (fabric_scoped && f.tag == 254);
        if v.is_null() && !f.nullable && may_omit {
            continue;
        }
        let slot = values
            .get_mut(i)
            .ok_or_else(|| Error::new(ErrorKind::UnknownField).at_key(key))?;
        if slot.is_some() {
            return Err(Error::new(ErrorKind::DuplicateField).at_field(f));
        }
        *slot = Some(value(f.ty, f.list, f.nullable, v).map_err(|e| e.at_field(f))?);
    }
    let mut members = Vec::with_capacity(fields.len());
    for (f, v) in fields.iter().zip(values) {
        match v {
            Some(v) => members.push(Element::new(Tag::Context(f.tag), v)),
            None if f.optional || (fabric_scoped && f.tag == 254) => {}
            None => return Err(Error::new(ErrorKind::MissingField).at_field(f)),
        }
    }
    Ok(Value::Struct(members))
}

/// The field a JSON key names: a tag number, or a name in any letter case.
fn field_index(fields: &[Field], key: &str) -> Option<usize> {
    if !key.is_empty() && key.bytes().all(|b| b.is_ascii_digit()) {
        let tag: u8 = key.parse().ok()?;
        return fields.binary_search_by_key(&tag, |f| f.tag).ok();
    }
    fields.iter().position(|f| f.name.eq_ignore_ascii_case(key))
}

fn value(ty: Type, list: bool, nullable: bool, j: &Json) -> Result<Value, Error> {
    if j.is_null() {
        return if nullable {
            Ok(Value::Null)
        } else {
            Err(Error::new(ErrorKind::NullNotAllowed))
        };
    }
    if !list {
        return single(ty, j);
    }
    let Json::Array(items) = j else {
        return Err(Error::new(ErrorKind::Expected {
            expected: "a list",
            found: kind(j),
        }));
    };
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        if item.is_null() {
            return Err(Error::new(ErrorKind::NullNotAllowed).at_index(i));
        }
        out.push(Element::anon(single(ty, item).map_err(|e| e.at_index(i))?));
    }
    Ok(Value::Array(out))
}

fn single(ty: Type, j: &Json) -> Result<Value, Error> {
    match ty {
        Type::Bool => match j {
            Json::Bool(b) => Ok(Value::Bool(*b)),
            other => Err(expected(ty, other)),
        },
        Type::UInt(bits, _) => uint(j, bits, ty).map(Value::UInt),
        Type::Int(bits, _) => int(j, bits, ty).map(Value::Int),
        Type::F32 | Type::F64 => {
            let x = match j {
                Json::Number(n) => n.as_f64().ok_or_else(|| expected(ty, j))?,
                other => return Err(expected(ty, other)),
            };
            Ok(if ty == Type::F32 {
                Value::F32(x as f32)
            } else {
                Value::F64(x)
            })
        }
        Type::Str { .. } => match j {
            Json::String(s) => Ok(Value::Str(s.clone())),
            other => Err(expected(ty, other)),
        },
        Type::Bytes { .. } => bytes(j).map(Value::Bytes),
        Type::Enum(def) => match j {
            Json::String(s) if !looks_numeric(s) => {
                def.value_of(s).map(|v| Value::UInt(u64::from(v))).ok_or_else(|| {
                    Error::new(ErrorKind::UnknownName {
                        name: s.clone(),
                        of: def.name,
                    })
                })
            }
            other => uint(other, def.width, ty).map(Value::UInt),
        },
        Type::Bitmap(def) => match j {
            Json::Array(names) => {
                let mut v = 0u64;
                for (i, n) in names.iter().enumerate() {
                    let Json::String(n) = n else {
                        return Err(Error::new(ErrorKind::Expected {
                            expected: "a bit name",
                            found: kind(n),
                        })
                        .at_index(i));
                    };
                    let mask = def.mask_of(n).ok_or_else(|| {
                        Error::new(ErrorKind::UnknownName {
                            name: n.clone(),
                            of: def.name,
                        })
                        .at_index(i)
                    })?;
                    v |= mask;
                }
                Ok(Value::UInt(v))
            }
            other => uint(other, def.width, ty).map(Value::UInt),
        },
        Type::Struct(def) => match j {
            Json::Object(_) => fields_from_json(def.fields, def.fabric_scoped, j),
            other => Err(expected(ty, other)),
        },
    }
}

fn looks_numeric(s: &str) -> bool {
    let t = s.trim();
    t.starts_with("0x") || t.starts_with("0X") || (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
}

/// An integer given as text: decimal (optionally negative) or `0x` hex.
fn parse_text(s: &str) -> Option<i128> {
    let t = s.trim();
    let (neg, t) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t),
    };
    let v = match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok()?,
        None => t.parse::<u64>().ok()?,
    };
    let v = i128::from(v);
    Some(if neg { -v } else { v })
}

/// The integer of a JSON number or numeric text, whatever its range.
fn integer(j: &Json, ty: Type) -> Result<i128, Error> {
    match j {
        Json::Number(n) => {
            if let Some(u) = n.as_u64() {
                Ok(i128::from(u))
            } else if let Some(i) = n.as_i64() {
                Ok(i128::from(i))
            } else {
                let x = n.as_f64().ok_or_else(|| expected(ty, j))?;
                // An integral float (1e3, 5.0) within ±2^64 converts exactly enough.
                if x.is_finite() && x.fract() == 0.0 && x.abs() < 18_446_744_073_709_551_616.0 {
                    Ok(x as i128)
                } else {
                    Err(expected(ty, j))
                }
            }
        }
        Json::String(s) => parse_text(s).ok_or_else(|| expected(ty, j)),
        other => Err(expected(ty, other)),
    }
}

fn uint(j: &Json, bits: u8, ty: Type) -> Result<u64, Error> {
    let v = integer(j, ty)?;
    let max: i128 = if bits >= 64 {
        i128::from(u64::MAX)
    } else {
        (1i128 << bits) - 1
    };
    if (0..=max).contains(&v) {
        u64::try_from(v).map_err(|_| Error::new(ErrorKind::OutOfRange { ty }))
    } else {
        Err(Error::new(ErrorKind::OutOfRange { ty }))
    }
}

fn int(j: &Json, bits: u8, ty: Type) -> Result<i64, Error> {
    let v = integer(j, ty)?;
    let bits = bits.clamp(1, 64);
    let max: i128 = (1i128 << (bits - 1)) - 1;
    let min: i128 = -(1i128 << (bits - 1));
    if (min..=max).contains(&v) {
        i64::try_from(v).map_err(|_| Error::new(ErrorKind::OutOfRange { ty }))
    } else {
        Err(Error::new(ErrorKind::OutOfRange { ty }))
    }
}

fn bytes(j: &Json) -> Result<Vec<u8>, Error> {
    let Json::String(s) = j else {
        return Err(Error::new(ErrorKind::Expected {
            expected: "base64 text",
            found: kind(j),
        }));
    };
    if let Some(hex) = s.strip_prefix("hex:") {
        return from_hex(hex).ok_or_else(|| Error::new(ErrorKind::BadBytes));
    }
    STANDARD_PAD_INDIFFERENT
        .decode(s.as_bytes())
        .map_err(|_| Error::new(ErrorKind::BadBytes))
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = s.bytes().filter(|b| !matches!(b, b' ' | b':' | b'-')).collect();
    let (pairs, rest) = digits.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    let nibble = |c: u8| (c as char).to_digit(16).and_then(|d| u8::try_from(d).ok());
    pairs
        .iter()
        .map(|[hi, lo]| Some((nibble(*hi)? << 4) | nibble(*lo)?))
        .collect()
}

fn kind(j: &Json) -> &'static str {
    match j {
        Json::Null => "null",
        Json::Bool(_) => "a boolean",
        Json::Number(_) => "a number",
        Json::String(_) => "text",
        Json::Array(_) => "an array",
        Json::Object(_) => "an object",
    }
}

fn expected(ty: Type, j: &Json) -> Error {
    Error::new(ErrorKind::ExpectedType { ty, found: kind(j) })
}

// ---------------------------------------------------------------------------------------------
// Errors

/// Why JSON did not convert; [`fmt::Display`] names the offending member (`targets[0].cluster:
/// …`).
#[derive(Clone, Debug, PartialEq)]
pub struct Error {
    /// Innermost first (the path is built while the error travels outwards).
    path: Vec<Segment>,
    kind: ErrorKind,
}

#[derive(Clone, Debug, PartialEq)]
enum Segment {
    Field(String),
    Index(usize),
}

#[derive(Clone, Debug, PartialEq)]
pub enum ErrorKind {
    /// A JSON value of the wrong kind for the type.
    ExpectedType {
        ty: Type,
        found: &'static str,
    },
    /// A JSON value of the wrong kind.
    Expected {
        expected: &'static str,
        found: &'static str,
    },
    /// A number outside the range of the type.
    OutOfRange {
        ty: Type,
    },
    NullNotAllowed,
    UnknownField,
    MissingField,
    /// The same member given twice (by name and by tag number).
    DuplicateField,
    /// A name that is not a value of the enum or a bit of the bitmap `of`.
    UnknownName {
        name: String,
        of: &'static str,
    },
    /// Text that is neither base64 nor `hex:` digits.
    BadBytes,
}

impl Error {
    fn new(kind: ErrorKind) -> Error {
        Error {
            path: Vec::new(),
            kind,
        }
    }

    fn at_field(mut self, f: &Field) -> Error {
        self.path.push(Segment::Field(wire_name(f.name).into_owned()));
        self
    }

    fn at_key(mut self, key: &str) -> Error {
        self.path.push(Segment::Field(key.to_owned()));
        self
    }

    fn at_index(mut self, i: usize) -> Error {
        self.path.push(Segment::Index(i));
        self
    }

    pub fn kind(&self) -> &ErrorKind {
        &self.kind
    }

    /// Where the error is: `"targets[0].cluster"`; empty for the value itself.
    pub fn path(&self) -> String {
        let mut s = String::new();
        for seg in self.path.iter().rev() {
            match seg {
                Segment::Field(name) => {
                    if !s.is_empty() {
                        s.push('.');
                    }
                    s.push_str(name);
                }
                Segment::Index(i) => {
                    s.push('[');
                    s.push_str(&i.to_string());
                    s.push(']');
                }
            }
        }
        s
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrorKind::ExpectedType { ty, found } => write!(f, "expected {}, found {found}", describe(*ty)),
            ErrorKind::Expected { expected, found } => write!(f, "expected {expected}, found {found}"),
            ErrorKind::OutOfRange { ty } => match range(*ty) {
                Some((lo, hi)) => write!(f, "out of range for {ty} ({lo} to {hi})"),
                None => write!(f, "out of range for {ty}"),
            },
            ErrorKind::NullNotAllowed => f.write_str("null is not allowed here"),
            ErrorKind::UnknownField => f.write_str("no such field"),
            ErrorKind::MissingField => f.write_str("required field missing"),
            ErrorKind::DuplicateField => f.write_str("field given twice"),
            ErrorKind::UnknownName { name, of } => write!(f, "{name:?} is not a name of {of}"),
            ErrorKind::BadBytes => f.write_str("expected base64 or hex:… octets"),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = self.path();
        if path.is_empty() {
            write!(f, "{}", self.kind)
        } else {
            write!(f, "{path}: {}", self.kind)
        }
    }
}

impl std::error::Error for Error {}

fn describe(ty: Type) -> String {
    match ty {
        Type::Bool => "true or false".to_owned(),
        Type::UInt(..) | Type::Int(..) => format!("an integer ({ty})"),
        Type::F32 | Type::F64 => "a number".to_owned(),
        Type::Str { .. } => "text".to_owned(),
        Type::Bytes { .. } => "base64 text".to_owned(),
        Type::Enum(d) => format!("a number or value name of {}", d.name),
        Type::Bitmap(d) => format!("a number or bit names of {}", d.name),
        Type::Struct(d) => format!("an object ({})", d.name),
    }
}

fn range(ty: Type) -> Option<(i128, i128)> {
    let bits = i32::from(ty.width()?.clamp(1, 64));
    match ty {
        Type::Int(..) => Some((-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1)),
        _ => Some((0, (1i128 << bits) - 1)),
    }
}
