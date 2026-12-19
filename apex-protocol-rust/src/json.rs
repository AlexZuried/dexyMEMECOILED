//! Canonical JSON value + encoder (byte-compatible with Python `canonical_bytes`).
//!
//! Python's reference implementation defines
//! `canonical_bytes(obj) = json.dumps(obj, sort_keys=True, separators=(",", ":"),
//!                                    ensure_ascii=True, allow_nan=False).encode("utf-8")`.
//! Every hash in APEX passes through that encoder, so a second implementation
//! in another language is only useful if it produces **the same bytes**.
//!
//! Rules implemented here:
//! * object keys sorted by Unicode code point (ASCII here, since every key is ASCII);
//! * no whitespace; `:` and `,` separators only;
//! * `ensure_ascii=True`: only printable ASCII is emitted literally; everything
//!   else becomes `\uXXXX` (or `\n`, `\t`, ... for the short escapes);
//! * integers are emitted in decimal with no leading zeros; unsigned 64-bit
//!   values are supported exactly (Python ints are arbitrary precision, so the
//!   protocol's amount fields are `u128` on the Rust side and serialized by a
//!   dedicated `Num` variant that preserves the exact decimal digits);
//! * `true` / `false` / `null` verbatim.
//!
//! Floats are deliberately NOT supported: a float would be a non-deterministic
//! value in a consensus-critical encoding. Protocol fields that look like
//! timestamps are carried as integers in milliseconds (see `SlotClaim`).

use std::collections::BTreeMap;
use std::fmt::Write as _;

/// The canonical JSON value type.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Json {
    /// `null`
    Null,
    /// `true` / `false`
    Bool(bool),
    /// Exact decimal integer, stored as digits (arbitrary precision preserved).
    Num(String),
    /// String value.
    Str(String),
    /// Array value.
    Arr(Vec<Self>),
    /// Object value (`BTreeMap` -> keys always iterate sorted).
    Obj(BTreeMap<String, Self>),
}

impl Json {
    /// Integer constructor from any displayable integer.
    #[must_use]
    pub fn int<T: std::fmt::Display>(v: T) -> Self {
        Self::Num(v.to_string())
    }

    /// `i64` constructor.
    #[must_use]
    pub fn i64(v: i64) -> Self {
        Self::Num(v.to_string())
    }

    /// `u64` constructor.
    #[must_use]
    pub fn u64(v: u64) -> Self {
        Self::Num(v.to_string())
    }

    /// `u128` constructor.
    #[must_use]
    pub fn u128(v: u128) -> Self {
        Self::Num(v.to_string())
    }

    /// Canonical bytes of this value.
    #[must_use]
    pub fn canonical(&self) -> Vec<u8> {
        let mut out = String::new();
        self.write_canonical(&mut out);
        out.into_bytes()
    }

    /// Write the canonical form into `out`.
    pub fn write_canonical(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Num(digits) => out.push_str(digits),
            Self::Str(s) => write_json_string(s, out),
            Self::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_canonical(out);
                }
                out.push(']');
            }
            Self::Obj(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_string(k, out);
                    out.push(':');
                    v.write_canonical(out);
                }
                out.push('}');
            }
        }
    }

    /// Build an object from key/value pairs (keys sorted by `BTreeMap`).
    #[must_use]
    pub fn obj(pairs: Vec<(&str, Self)>) -> Self {
        let mut map = BTreeMap::new();
        for (k, v) in pairs {
            map.insert(k.to_string(), v);
        }
        Self::Obj(map)
    }

    /// Build an array.
    #[must_use]
    pub const fn arr(items: Vec<Self>) -> Self {
        Self::Arr(items)
    }

    /// Build a string value.
    #[must_use]
    pub fn str(s: &str) -> Self {
        Self::Str(s.to_string())
    }

    /// Access an object field.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Obj(m) => m.get(key),
            _ => None,
        }
    }

    /// Parse a decimal integer field.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn as_i64(&self) -> Result<i64, String> {
        match self {
            Self::Num(s) => s.parse::<i64>().map_err(|e| e.to_string()),
            _ => Err("expected integer".into()),
        }
    }

    /// Parse a signed 128-bit integer field.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the value is not an integer or does not fit `i128`.
    pub fn as_i128(&self) -> Result<i128, String> {
        match self {
            Self::Num(s) => s.parse::<i128>().map_err(|e| e.to_string()),
            _ => Err("expected integer".into()),
        }
    }

    /// Parse an unsigned 128-bit integer field.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn as_u128(&self) -> Result<u128, String> {
        match self {
            Self::Num(s) => s.parse::<u128>().map_err(|e| e.to_string()),
            _ => Err("expected integer".into()),
        }
    }

    /// Parse a string field.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn as_str(&self) -> Result<&str, String> {
        match self {
            Self::Str(s) => Ok(s),
            _ => Err("expected string".into()),
        }
    }

    /// Parse a boolean field.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn as_bool(&self) -> Result<bool, String> {
        match self {
            Self::Bool(b) => Ok(*b),
            _ => Err("expected boolean".into()),
        }
    }

    /// Parse an array field.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn as_arr(&self) -> Result<&[Self], String> {
        match self {
            Self::Arr(a) => Ok(a),
            _ => Err("expected array".into()),
        }
    }
}

/// Write a JSON string the way Python's `json.dumps(..., ensure_ascii=True)` does.
fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                // Python emits lowercase \u00xx for control characters.
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if (c as u32) < 0x7f => out.push(c),
            c => {
                // Non-ASCII: \uXXXX, with surrogate pairs above the BMP.
                let cp = c as u32;
                if cp <= 0xffff {
                    let _ = write!(out, "\\u{cp:04x}");
                } else {
                    let v = cp - 0x10000;
                    let hi = 0xd800 + (v >> 10);
                    let lo = 0xdc00 + (v & 0x3ff);
                    let _ = write!(out, "\\u{hi:04x}\\u{lo:04x}");
                }
            }
        }
    }
    out.push('"');
}

/// Maximum nesting depth accepted by [`parse`].
///
/// A hostile document of 200 000 `[` bytes would otherwise recurse until the
/// native stack overflows and aborts the process — an unrecoverable crash in
/// a parser that is reachable from untrusted input. 64 is far beyond any
/// protocol document (`conformance.json` nests 6 deep) and fails with an
/// ordinary `Err` instead of killing the caller.
const MAX_DEPTH: usize = 64;

/// A tiny JSON parser (for reading the Python-generated conformance vectors).
///
/// Deliberately minimal: objects, arrays, strings (with `\uXXXX` and the short
/// escapes), integers (as `Num` digits), booleans, null. Floats are accepted
/// only as bare decimal text into `Num` so the parser never loses exact digits.
#[derive(Clone, Debug)]
struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

/// Parse a JSON document into `Json`.
///
/// # Errors
///
/// Returns `Err` when the input is invalid or verification fails.
pub fn parse(text: &str) -> Result<Json, String> {
    let mut p = Parser {
        bytes: text.as_bytes(),
        pos: 0,
        depth: 0,
    };
    p.skip_ws();
    let v = p.value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(format!("trailing bytes at {} while parsing JSON", p.pos));
    }
    Ok(v)
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek();
        if b.is_some() {
            self.pos += 1;
        }
        b
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if b == b' ' || b == b'\n' || b == b'\r' || b == b'\t' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect(&mut self, ch: u8) -> Result<(), String> {
        if self.bump() == Some(ch) {
            Ok(())
        } else {
            Err(format!("expected {:?} at {}", ch as char, self.pos))
        }
    }

    fn value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b't') => {
                self.literal("true")?;
                Ok(Json::Bool(true))
            }
            Some(b'f') => {
                self.literal("false")?;
                Ok(Json::Bool(false))
            }
            Some(b'n') => {
                self.literal("null")?;
                Ok(Json::Null)
            }
            Some(_) => self.number(),
            None => Err("unexpected end of JSON".into()),
        }
    }

    fn literal(&mut self, word: &str) -> Result<(), String> {
        let end = self.pos + word.len();
        if self.bytes.get(self.pos..end) == Some(word.as_bytes()) {
            self.pos = end;
            Ok(())
        } else {
            Err(format!("bad literal at {}", self.pos))
        }
    }

    fn number(&mut self) -> Result<Json, String> {
        // Strict RFC 8259 number grammar:
        //   -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
        // Leading zeros (`01`), bare `-`, `.5` and `1.` are rejected.
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err("leading zero in number".into());
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("expected number at {}", self.pos)),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("expected digit after decimal point".into());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("expected digit in exponent".into());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let raw = std::str::from_utf8(self.bytes.get(start..self.pos).ok_or("invalid slice")?)
            .map_err(|e| e.to_string())?;
        Ok(Json::Num(raw.to_string()))
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let b = self.bump().ok_or("unterminated string")?;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.bump().ok_or("unterminated escape")?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'u' => {
                            let hi = self.hex4()?;
                            if (0xd800..0xdc00).contains(&hi) {
                                // surrogate pair
                                if self.bump() != Some(b'\\') || self.bump() != Some(b'u') {
                                    return Err("bad surrogate pair".into());
                                }
                                let lo = self.hex4()?;
                                if !(0xdc00..0xe000).contains(&lo) {
                                    return Err("bad low surrogate".into());
                                }
                                let cp = 0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00);
                                out.push(char::from_u32(cp).ok_or("bad scalar")?);
                            } else {
                                out.push(char::from_u32(hi).ok_or("bad scalar")?);
                            }
                        }
                        _ => return Err("unknown escape".into()),
                    }
                }
                _ => {
                    // Reassemble UTF-8 from the raw bytes.
                    let start = self.pos - 1;
                    let len = utf8_len(b);
                    let end = start + len;
                    if self.bytes.get(start..end).is_none() {
                        return Err("truncated utf-8".into());
                    }
                    let chunk = std::str::from_utf8(self.bytes.get(start..end).ok_or("bad utf-8")?)
                        .map_err(|e| e.to_string())?;
                    out.push_str(chunk);
                    self.pos = end;
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let mut v = 0u32;
        for _ in 0..4 {
            let b = self.bump().ok_or("truncated \\u escape")?;
            let d = match b {
                b'0'..=b'9' => u32::from(b - b'0'),
                b'a'..=b'f' => u32::from(b - b'a' + 10),
                b'A'..=b'F' => u32::from(b - b'A' + 10),
                _ => return Err("bad \\u escape".into()),
            };
            v = (v << 4) | d;
        }
        Ok(v)
    }

    /// Enter one nesting level, refusing documents past [`MAX_DEPTH`].
    fn close_depth(&mut self) -> Result<(), String> {
        if self.depth >= MAX_DEPTH {
            return Err(format!("JSON nesting exceeds {MAX_DEPTH} levels"));
        }
        self.depth += 1;
        Ok(())
    }

    fn array(&mut self) -> Result<Json, String> {
        self.close_depth()?;
        self.expect(b'[')?;
        let result = self.array_body();
        self.depth -= 1;
        result
    }

    fn array_body(&mut self) -> Result<Json, String> {
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            items.push(self.value()?);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => return Ok(Json::Arr(items)),
                _ => return Err("expected ',' or ']' in array".into()),
            }
        }
    }

    fn object(&mut self) -> Result<Json, String> {
        self.close_depth()?;
        self.expect(b'{')?;
        let result = self.object_body();
        self.depth -= 1;
        result
    }

    fn object_body(&mut self) -> Result<Json, String> {
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Obj(map));
        }
        loop {
            self.skip_ws();
            let key = self.string()?;
            self.skip_ws();
            self.expect(b':')?;
            let val = self.value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => return Ok(Json::Obj(map)),
                _ => return Err("expected ',' or '}' in object".into()),
            }
        }
    }
}

const fn utf8_len(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first >> 5 == 0b110 {
        2
    } else if first >> 4 == 0b1110 {
        3
    } else {
        4
    }
}
