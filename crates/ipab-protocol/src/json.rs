//! ABI §3 strict JSON parsing and canonical serialization helpers.

use std::collections::HashSet;

use serde::de::{value::MapAccessDeserializer, DeserializeOwned, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::error::{ErrorCode, ProtocolError};
use crate::MAX_SAFE_INTEGER;

const MAX_JSON_DEPTH: usize = 128;

// Serde's derived structs and internally tagged enums also accept positional
// arrays. Require a JSON map at each wire boundary, including nested objects.
pub(crate) fn object<'de, T: Deserialize<'de>, D: Deserializer<'de>>(de: D) -> Result<T, D::Error> {
    struct Object<T>(std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }

    de.deserialize_map(Object(std::marker::PhantomData))
}

fn invalid_json(msg: impl Into<String>) -> ProtocolError {
    ProtocolError::new(ErrorCode::ProtocolInvalidRequest, msg)
}

struct StrictJsonValidator<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> StrictJsonValidator<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            pos: 0,
            depth: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn validate_value(&mut self) -> Result<(), ProtocolError> {
        self.skip_ws();
        let b = self.peek().ok_or_else(|| invalid_json("unexpected EOF"))?;
        match b {
            b'{' => self.validate_object(),
            b'[' => self.validate_array(),
            b'"' => {
                let _ = self.parse_string()?;
                Ok(())
            }
            b't' => self.expect_literal(b"true"),
            b'f' => self.expect_literal(b"false"),
            b'n' => self.expect_literal(b"null"),
            b'-' | b'0'..=b'9' => self.validate_number(),
            _ => Err(invalid_json("unexpected token in JSON")),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), ProtocolError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(invalid_json("invalid JSON literal"))
        }
    }

    fn validate_object(&mut self) -> Result<(), ProtocolError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(ProtocolError::new(
                ErrorCode::ProtocolTooLarge,
                "JSON nesting depth exceeded",
            ));
        }
        self.pos += 1; // '{'
        self.skip_ws();

        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(());
        }

        let mut keys = HashSet::new();
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(invalid_json("expected string key in JSON object"));
            }
            let key = self.parse_string()?;
            if !keys.insert(key) {
                return Err(invalid_json("duplicate key in JSON object"));
            }
            self.skip_ws();
            if self.next_byte() != Some(b':') {
                return Err(invalid_json("expected ':' after JSON object key"));
            }
            self.validate_value()?;
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b'}') => {
                    self.depth -= 1;
                    return Ok(());
                }
                _ => return Err(invalid_json("expected ',' or '}' in JSON object")),
            }
        }
    }

    fn validate_array(&mut self) -> Result<(), ProtocolError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(ProtocolError::new(
                ErrorCode::ProtocolTooLarge,
                "JSON nesting depth exceeded",
            ));
        }
        self.pos += 1; // '['
        self.skip_ws();

        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(());
        }

        loop {
            self.validate_value()?;
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b']') => {
                    self.depth -= 1;
                    return Ok(());
                }
                _ => return Err(invalid_json("expected ',' or ']' in JSON array")),
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, ProtocolError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(invalid_json("incomplete \\u escape"));
        }
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self.bytes[self.pos];
            self.pos += 1;
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(invalid_json("invalid hex digit in \\u escape")),
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, ProtocolError> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self
                        .next_byte()
                        .ok_or_else(|| invalid_json("unterminated escape sequence"))?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.next_byte() != Some(b'\\') || self.next_byte() != Some(b'u')
                                {
                                    return Err(invalid_json(
                                        "unpaired high surrogate in JSON string",
                                    ));
                                }
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(invalid_json(
                                        "invalid low surrogate in JSON string",
                                    ));
                                }
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(cp)
                                    .ok_or_else(|| invalid_json("invalid surrogate scalar"))?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(invalid_json("unpaired low surrogate in JSON string"));
                            } else {
                                let ch = char::from_u32(code as u32)
                                    .ok_or_else(|| invalid_json("invalid unicode scalar"))?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(invalid_json("invalid JSON escape character")),
                    }
                }
                0x00..=0x1F => {
                    return Err(invalid_json("unescaped control character in JSON string"));
                }
                _ => {
                    // Scan each unescaped run once, not the entire remaining document per character.
                    let start = self.pos;
                    while matches!(self.peek(), Some(b) if b >= 0x20 && b != b'"' && b != b'\\') {
                        self.pos += 1;
                    }
                    let s = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| invalid_json("invalid UTF-8 in JSON string"))?;
                    out.push_str(s);
                }
            }
        }
        Err(invalid_json("unterminated JSON string"))
    }

    fn validate_number(&mut self) -> Result<(), ProtocolError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(invalid_json("invalid JSON number")),
        }

        let mut is_float_syntax = false;
        if self.peek() == Some(b'.') {
            is_float_syntax = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(invalid_json("missing fractional digits in JSON number"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float_syntax = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(invalid_json("missing exponent digits in JSON number"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let num_str = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| invalid_json("invalid UTF-8 in number"))?;

        if !is_float_syntax {
            let v: i64 = num_str
                .parse()
                .map_err(|_| invalid_json("JSON integer outside safe range"))?;
            if !(-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&v) {
                return Err(invalid_json("JSON integer outside safe range"));
            }
            return Ok(());
        }

        let f: f64 = num_str
            .parse()
            .map_err(|_| invalid_json("invalid JSON float"))?;
        if !f.is_finite() {
            return Err(invalid_json("non-finite JSON number"));
        }
        if f.fract() == 0.0 {
            if f.abs() > MAX_SAFE_INTEGER as f64 {
                return Err(invalid_json("JSON integer value outside safe range"));
            }
            // Reject a fractional decimal rounded to an integer (including underflow)
            // before serde can pass the rounded value to a UInt visitor.
            let (mantissa, exponent) = num_str.split_once(['e', 'E']).unwrap_or((num_str, "0"));
            let places = mantissa.split_once('.').map_or(0, |(_, frac)| frac.len());
            let digits = mantissa.bytes().rev().filter(u8::is_ascii_digit);
            let zeros = digits.clone().take_while(|&b| b == b'0').count();
            if zeros < digits.count()
                && exponent.parse::<i64>().unwrap_or(i64::MIN) < places as i64 - zeros as i64
            {
                return Err(invalid_json("fraction loses precision as a JSON integer"));
            }
        }
        Ok(())
    }
}

/// Validate raw UTF-8 JSON bytes against ABI §3 strict JSON rules:
/// - No UTF-8 BOM
/// - Valid UTF-8 & Unicode scalar values (no unpaired UTF-16 surrogates)
/// - Single complete JSON value (no trailing garbage / concatenated values / comments)
/// - No duplicate object keys at any nesting depth (after escape decoding)
/// - No non-finite numbers and no unsafe integers outside `[-9007199254740991, 9007199254740991]`
pub fn validate_strict_json(bytes: &[u8]) -> Result<(), ProtocolError> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(invalid_json("UTF-8 BOM is forbidden"));
    }
    if std::str::from_utf8(bytes).is_err() {
        return Err(invalid_json("invalid UTF-8"));
    }
    let mut validator = StrictJsonValidator::new(bytes);
    validator.validate_value()?;
    validator.skip_ws();
    if validator.pos != bytes.len() {
        return Err(invalid_json("trailing content after JSON value"));
    }
    Ok(())
}

/// Strictly validate and deserialize a JSON byte slice into `T`.
pub fn from_slice_strict<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ProtocolError> {
    validate_strict_json(bytes)?;
    serde_json::from_slice(bytes).map_err(|e| {
        invalid_json(format!(
            "invalid wire value at line {} column {}",
            e.line(),
            e.column()
        ))
    })
}

/// Strictly validate and deserialize a JSON `&str` into `T`.
pub fn from_str_strict<T: DeserializeOwned>(s: &str) -> Result<T, ProtocolError> {
    from_slice_strict(s.as_bytes())
}

/// Serialize `T` into compact UTF-8 JSON (not RFC 8785 JCS).
pub fn to_string_canonical<T: Serialize>(value: &T) -> Result<String, ProtocolError> {
    serde_json::to_string(value)
        .map_err(|e| ProtocolError::new(ErrorCode::KernelInternalError, e.to_string()))
}
