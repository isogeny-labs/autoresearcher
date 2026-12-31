//! Zero-dependency RFC 8259 JSON parser, canonical serializer, and agent-reply extractor.
//!
//! Designed to match Python's `json.dumps(..., ensure_ascii=False)` byte-for-byte across:
//! - `canon`: `sort_keys=True, separators=(",", ":"), ensure_ascii=False`
//! - `sorted_spaced`: `sort_keys=True, separators=(", ", ": "), ensure_ascii=False`
//! - `pretty_indent1`: `indent=1, ensure_ascii=False` (preserving insertion order)

use crate::sha256::sha256_str;
use std::fmt::Write as _;

#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    pub fn object() -> Self {
        JsonValue::Object(Vec::new())
    }

    pub fn is_null(&self) -> bool {
        matches!(self, JsonValue::Null)
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            JsonValue::Float(f) => Some(*f),
            JsonValue::Int(n) => Some(*n as f64),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            JsonValue::Object(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    pub fn as_object_mut(&mut self) -> Option<&mut Vec<(String, JsonValue)>> {
        match self {
            JsonValue::Object(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(JsonValue::as_str)
    }

    pub fn get_i64(&self, key: &str) -> Option<i64> {
        self.get(key).and_then(JsonValue::as_i64)
    }

    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(JsonValue::as_bool)
    }

    pub fn insert(&mut self, key: impl Into<String>, val: JsonValue) {
        let key = key.into();
        if let JsonValue::Object(entries) = self {
            if let Some(slot) = entries.iter_mut().find(|(k, _)| *k == key) {
                slot.1 = val;
            } else {
                entries.push((key, val));
            }
        }
    }

    pub fn remove(&mut self, key: &str) -> Option<JsonValue> {
        if let JsonValue::Object(entries) = self {
            if let Some(pos) = entries.iter().position(|(k, _)| k == key) {
                return Some(entries.remove(pos).1);
            }
        }
        None
    }

    /// Canonical compact JSON: `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
    pub fn to_canon(&self) -> String {
        let mut out = String::with_capacity(256);
        self.write_compact(&mut out, true, ",", ":");
        out
    }

    /// Sorted single-line JSON with default Python separators:
    /// `json.dumps(obj, sort_keys=True, ensure_ascii=False)`.
    pub fn to_sorted_spaced(&self) -> String {
        let mut out = String::with_capacity(256);
        self.write_compact(&mut out, true, ", ", ": ");
        out
    }

    /// Compact single-line JSON preserving key order with default Python separators:
    /// `json.dumps(obj, ensure_ascii=False)`.
    pub fn to_spaced(&self) -> String {
        let mut out = String::with_capacity(128);
        self.write_compact(&mut out, false, ", ", ": ");
        out
    }

    /// Pretty JSON matching `json.dumps(obj, indent=1, ensure_ascii=False)`.
    pub fn to_pretty_indent1(&self) -> String {
        let mut out = String::with_capacity(512);
        self.write_pretty(&mut out, 0, 1);
        out
    }

    fn write_compact(&self, out: &mut String, sort_keys: bool, item_sep: &str, kv_sep: &str) {
        match self {
            JsonValue::Null => out.push_str("null"),
            JsonValue::Bool(true) => out.push_str("true"),
            JsonValue::Bool(false) => out.push_str("false"),
            JsonValue::Int(n) => {
                let _ = write!(out, "{n}");
            }
            JsonValue::Float(f) => write_float(out, *f),
            JsonValue::Str(s) => write_escaped_str(out, s),
            JsonValue::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(item_sep);
                    }
                    item.write_compact(out, sort_keys, item_sep, kv_sep);
                }
                out.push(']');
            }
            JsonValue::Object(entries) => {
                out.push('{');
                if sort_keys {
                    let mut refs: Vec<&(String, JsonValue)> = entries.iter().collect();
                    refs.sort_by(|a, b| a.0.cmp(&b.0));
                    for (i, (k, v)) in refs.iter().enumerate() {
                        if i > 0 {
                            out.push_str(item_sep);
                        }
                        write_escaped_str(out, k);
                        out.push_str(kv_sep);
                        v.write_compact(out, sort_keys, item_sep, kv_sep);
                    }
                } else {
                    for (i, (k, v)) in entries.iter().enumerate() {
                        if i > 0 {
                            out.push_str(item_sep);
                        }
                        write_escaped_str(out, k);
                        out.push_str(kv_sep);
                        v.write_compact(out, sort_keys, item_sep, kv_sep);
                    }
                }
                out.push('}');
            }
        }
    }

    fn write_pretty(&self, out: &mut String, level: usize, indent: usize) {
        match self {
            JsonValue::Null
            | JsonValue::Bool(_)
            | JsonValue::Int(_)
            | JsonValue::Float(_)
            | JsonValue::Str(_) => self.write_compact(out, false, ", ", ": "),
            JsonValue::Array(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                let child_pad = (level + 1) * indent;
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    for _ in 0..child_pad {
                        out.push(' ');
                    }
                    item.write_pretty(out, level + 1, indent);
                }
                out.push('\n');
                let pad = level * indent;
                for _ in 0..pad {
                    out.push(' ');
                }
                out.push(']');
            }
            JsonValue::Object(entries) => {
                if entries.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                let child_pad = (level + 1) * indent;
                for (i, (k, v)) in entries.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    for _ in 0..child_pad {
                        out.push(' ');
                    }
                    write_escaped_str(out, k);
                    out.push_str(": ");
                    v.write_pretty(out, level + 1, indent);
                }
                out.push('\n');
                let pad = level * indent;
                for _ in 0..pad {
                    out.push(' ');
                }
                out.push('}');
            }
        }
    }
}

fn write_float(out: &mut String, f: f64) {
    if !f.is_finite() {
        out.push_str("null");
        return;
    }
    let start = out.len();
    let _ = write!(out, "{f}");
    let slice = &out[start..];
    if !slice.contains('.') && !slice.contains('e') && !slice.contains('E') {
        out.push_str(".0");
    }
}

pub fn write_escaped_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn content_hash(obj: &JsonValue) -> Result<String, String> {
    let entries = obj
        .as_object()
        .ok_or_else(|| "expected JSON object for content_hash".to_string())?;
    let filtered: Vec<(String, JsonValue)> = entries
        .iter()
        .filter(|(k, _)| k != "content_sha256")
        .cloned()
        .collect();
    Ok(sha256_str(&JsonValue::Object(filtered).to_canon()))
}

pub fn seal(mut obj: JsonValue) -> Result<JsonValue, String> {
    obj.remove("content_sha256");
    let digest = content_hash(&obj)?;
    obj.insert("content_sha256", JsonValue::Str(digest));
    Ok(obj)
}

pub fn check_seal(obj: &JsonValue, what: &str) -> Result<(), String> {
    let recorded = match obj.get_str("content_sha256") {
        Some(s) if !s.is_empty() => s,
        _ => return Err(format!("{what}: no content_sha256 (not frozen)")),
    };
    let actual = content_hash(obj)?;
    if actual != recorded {
        return Err(format!(
            "{what}: content does not match its content_sha256 (edited after it was frozen)"
        ));
    }
    Ok(())
}

// --------------------------------------------------------------------------- //
// Parser

#[derive(Debug, Clone)]
pub struct ParseError {
    pub msg: String,
    pub offset: usize,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} at byte {}", self.msg, self.offset)
    }
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn err(&self, msg: impl Into<String>) -> ParseError {
        ParseError {
            msg: msg.into(),
            offset: self.pos,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, ParseError> {
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| self.err("unexpected end of JSON"))?;
        match b {
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::Str),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(self.err(format!("unexpected byte {:?}", b as char))),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, ParseError> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(self.err("invalid literal"))
        }
    }

    fn parse_string(&mut self) -> Result<String, ParseError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("expected '\"'"));
        }
        self.pos += 1;
        let mut out = String::new();
        let mut chunk_start = self.pos;

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                if chunk_start < self.pos {
                    out.push_str(&self.src[chunk_start..self.pos]);
                }
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                if chunk_start < self.pos {
                    out.push_str(&self.src[chunk_start..self.pos]);
                }
                self.pos += 1;
                let esc = self.peek().ok_or_else(|| self.err("unterminated escape"))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hi = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&hi) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err(self.err("unpaired high surrogate"));
                            }
                            self.pos += 2;
                            let lo = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&lo) {
                                return Err(self.err("invalid low surrogate"));
                            }
                            let cp =
                                0x10000 + (((hi as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00));
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| self.err("invalid unicode scalar"))?;
                            out.push(ch);
                        } else {
                            let ch = char::from_u32(hi as u32)
                                .ok_or_else(|| self.err("invalid unicode scalar"))?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(self.err("invalid string escape")),
                }
                chunk_start = self.pos;
            } else if b < 0x20 {
                return Err(self.err("unescaped control character in string"));
            } else {
                // Advance cleanly by UTF-8 character width.
                let ch = self.src[self.pos..].chars().next().unwrap();
                self.pos += ch.len_utf8();
            }
        }
        Err(self.err("unterminated string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, ParseError> {
        let slice = self
            .src
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| self.err("incomplete \\uXXXX escape"))?;
        let val = u16::from_str_radix(slice, 16)
            .map_err(|_| self.err("invalid hex in \\uXXXX escape"))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_array(&mut self) -> Result<JsonValue, ParseError> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, ParseError> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries: Vec<(String, JsonValue)> = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected ':' after object key"));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if let Some(slot) = entries.iter_mut().find(|(k, _)| *k == key) {
                slot.1 = val;
            } else {
                entries.push((key, val));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(entries));
                }
                _ => return Err(self.err("expected ',' or '}' in object")),
            }
        }
    }

    fn parse_number(&mut self) -> Result<JsonValue, ParseError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.err("leading zero in number"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("invalid number")),
        }

        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit after decimal point"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit in exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let token = &self.src[start..self.pos];
        if !is_float {
            if let Ok(n) = token.parse::<i64>() {
                return Ok(JsonValue::Int(n));
            }
        }
        let f = token
            .parse::<f64>()
            .map_err(|_| self.err("invalid float literal"))?;
        Ok(JsonValue::Float(f))
    }
}

pub fn parse_json(src: &str) -> Result<JsonValue, ParseError> {
    let mut parser = Parser::new(src);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(parser.err("trailing data after JSON value"));
    }
    Ok(val)
}

pub fn raw_decode_object(src: &str) -> Result<(JsonValue, usize), ParseError> {
    let mut parser = Parser::new(src);
    let val = parser.parse_value()?;
    Ok((val, parser.pos))
}

/// Extract the first JSON object in an agent reply (tolerating prose and markdown fences),
/// matching `adherence_audit.extract_json`.
pub fn extract_json(text: &str) -> Result<JsonValue, String> {
    let trimmed = text.trim();
    if let Ok(val) = parse_json(trimmed) {
        return Ok(val);
    }

    // Check ```json { ... } ``` or ``` { ... } ``` fences (non-greedy).
    if let Some(fence_obj) = extract_fenced_json(trimmed) {
        return Ok(fence_obj);
    }

    for (idx, ch) in trimmed.char_indices() {
        if ch == '{' {
            if let Ok((val, _)) = raw_decode_object(&trimmed[idx..]) {
                if matches!(val, JsonValue::Object(_)) {
                    return Ok(val);
                }
            }
        }
    }
    Err("reply contains no JSON object".to_string())
}

fn extract_fenced_json(text: &str) -> Option<JsonValue> {
    let mut rest = text;
    while let Some(open) = rest.find("```") {
        let after_ticks = &rest[open + 3..];
        let body = if let Some(stripped) = after_ticks.strip_prefix("json") {
            stripped
        } else {
            after_ticks
        };
        if let Some(close) = body.find("```") {
            let candidate = body[..close].trim();
            if candidate.starts_with('{') && candidate.ends_with('}') {
                if let Ok(val) = parse_json(candidate) {
                    return Some(val);
                }
            }
        }
        rest = after_ticks;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn extract_json_variants_match_python() {
        assert_eq!(
            extract_json(r#"{"a": 1}"#).unwrap().to_canon(),
            r#"{"a":1}"#
        );
        assert_eq!(
            extract_json("Sure.\n```json\n{\"a\": {\"b\": 2}}\n```\nDone")
                .unwrap()
                .to_canon(),
            r#"{"a":{"b":2}}"#
        );
        assert_eq!(
            extract_json(r#"prefix {"a": [1, {"c": 3}]} suffix"#)
                .unwrap()
                .to_canon(),
            r#"{"a":[1,{"c":3}]}"#
        );
        assert!(extract_json("no json here").is_err());
    }

    #[test]
    fn frozen_ecdlp_taxonomy_seal_matches_python_sha256() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("docs")
            .join("adherence")
            .join("taxonomy-ecdlp-v1.json");
        let raw = std::fs::read_to_string(&path).expect("read taxonomy-ecdlp-v1.json");
        let doc = parse_json(&raw).expect("parse taxonomy-ecdlp-v1.json");
        check_seal(&doc, "taxonomy-ecdlp-v1.json").expect("seal matches Python canon SHA-256");
    }
}
