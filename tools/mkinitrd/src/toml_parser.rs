//! Zero-dependency, `#![forbid(unsafe_code)]` strict TOML subset parser for
//! `deploy/topologies/*.toml` (`BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §1.2`,
//! `ARCH-QA-LOG QA-022 §4`).
//!
//! Supports:
//! - `#` comments outside quoted strings
//! - `[table]` headers and `[[array_of_tables]]` headers
//! - `key = value` assignments with:
//!   - `"..."` basic strings (`\"`, `\\`, `\n`, `\r`, `\t`)
//!   - booleans (`true`, `false`)
//!   - unsigned 64-bit integers (decimal with `_` separators, `0x`/`0X` hex)
//!   - single-line and multi-line arrays `[v1, v2, ...]` (trailing comma allowed)
//!   - inline tables `{ k1 = v1, k2 = v2 }` (trailing comma forbidden per TOML 1.0)
//!
//! Rejects duplicate keys, unknown tokens, unterminated delimiters, and trailing
//! garbage with line-numbered diagnostics.

use std::collections::BTreeMap;

/// Parsed TOML value.
#[derive(Clone, Eq, PartialEq, Debug)]
pub enum TomlValue {
    Str(String),
    Int(u64),
    Bool(bool),
    Array(Vec<TomlValue>),
    Table(TomlTable),
}

/// Ordered key -> value map for a TOML table.
pub type TomlTable = BTreeMap<String, TomlValue>;

/// Top-level parsed TOML document.
#[derive(Clone, Eq, PartialEq, Debug, Default)]
pub struct TomlDoc {
    pub root: TomlTable,
    pub tables: BTreeMap<String, TomlTable>,
    pub arrays: BTreeMap<String, Vec<TomlTable>>,
}

impl TomlValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[TomlValue]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_table(&self) -> Option<&TomlTable> {
        match self {
            Self::Table(t) => Some(t),
            _ => None,
        }
    }
}

enum Section {
    Root,
    Table(String),
    ArrayItem(String, usize),
}

/// Parse a HALOS topology TOML document strictly.
pub fn parse_toml(src: &str) -> Result<TomlDoc, String> {
    let mut p = Parser::new(src);
    let mut doc = TomlDoc::default();
    let mut section = Section::Root;

    loop {
        p.skip_ws_and_comments(true);
        if p.eof() {
            break;
        }
        if p.peek() == Some(b'[') {
            if p.peek_at(1) == Some(b'[') {
                p.pos += 2;
                p.skip_inline_ws();
                let name = p.parse_ident()?;
                p.skip_inline_ws();
                if p.peek() != Some(b']') || p.peek_at(1) != Some(b']') {
                    return Err(p.err("expected ']]' closing array-of-tables header"));
                }
                p.pos += 2;
                p.expect_eol()?;
                if doc.tables.contains_key(&name) {
                    return Err(p.err(&format!("'{name}' already defined as a [table]")));
                }
                let list = doc.arrays.entry(name.clone()).or_default();
                let idx = list.len();
                list.push(TomlTable::new());
                section = Section::ArrayItem(name, idx);
            } else {
                p.pos += 1;
                p.skip_inline_ws();
                let name = p.parse_ident()?;
                p.skip_inline_ws();
                if p.peek() != Some(b']') {
                    return Err(p.err("expected ']' closing table header"));
                }
                p.pos += 1;
                p.expect_eol()?;
                if doc.arrays.contains_key(&name) {
                    return Err(p.err(&format!("'{name}' already defined as [[array]]")));
                }
                if doc.tables.contains_key(&name) {
                    return Err(p.err(&format!("duplicate table header '[{name}]'")));
                }
                doc.tables.insert(name.clone(), TomlTable::new());
                section = Section::Table(name);
            }
            continue;
        }

        let key = p.parse_ident()?;
        p.skip_inline_ws();
        if p.peek() != Some(b'=') {
            return Err(p.err(&format!("expected '=' after key '{key}'")));
        }
        p.pos += 1;
        p.skip_inline_ws();
        let val = p.parse_value()?;
        p.expect_eol()?;

        let target = match &section {
            Section::Root => &mut doc.root,
            Section::Table(name) => doc
                .tables
                .get_mut(name)
                .ok_or_else(|| p.err("internal error: missing table"))?,
            Section::ArrayItem(name, idx) => doc
                .arrays
                .get_mut(name)
                .and_then(|v| v.get_mut(*idx))
                .ok_or_else(|| p.err("internal error: missing array table"))?,
        };
        if target.contains_key(&key) {
            return Err(p.err(&format!("duplicate key '{key}' in section")));
        }
        target.insert(key, val);
    }

    Ok(doc)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
        }
    }

    fn eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
        }
        Some(b)
    }

    fn err(&self, msg: &str) -> String {
        format!("TOML line {}: {msg}", self.line)
    }

    fn skip_inline_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn skip_ws_and_comments(&mut self, allow_newlines: bool) {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\r') => {
                    self.pos += 1;
                }
                Some(b'\n') if allow_newlines => {
                    self.bump();
                }
                Some(b'#') => {
                    while let Some(b) = self.peek() {
                        if b == b'\n' {
                            break;
                        }
                        self.pos += 1;
                    }
                    if allow_newlines && self.peek() == Some(b'\n') {
                        self.bump();
                    } else {
                        break;
                    }
                }
                _ => break,
            }
        }
    }

    fn expect_eol(&mut self) -> Result<(), String> {
        self.skip_inline_ws();
        match self.peek() {
            None => Ok(()),
            Some(b'\n') => {
                self.bump();
                Ok(())
            }
            Some(b'\r') => {
                self.pos += 1;
                if self.peek() == Some(b'\n') {
                    self.bump();
                }
                Ok(())
            }
            Some(b'#') => {
                while let Some(b) = self.peek() {
                    if b == b'\n' {
                        self.bump();
                        break;
                    }
                    self.pos += 1;
                }
                Ok(())
            }
            Some(other) => Err(self.err(&format!(
                "unexpected trailing character '{}' after statement",
                other as char
            ))),
        }
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err("expected identifier"));
        }
        String::from_utf8(self.bytes[start..self.pos].to_vec())
            .map_err(|_| self.err("non-UTF-8 identifier"))
    }

    fn parse_value(&mut self) -> Result<TomlValue, String> {
        match self.peek() {
            Some(b'"') => Ok(TomlValue::Str(self.parse_string()?)),
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_inline_table(),
            Some(b'0'..=b'9') => Ok(TomlValue::Int(self.parse_uint()?)),
            Some(b't' | b'f') => Ok(TomlValue::Bool(self.parse_bool()?)),
            Some(other) => Err(self.err(&format!("unexpected value start '{}'", other as char))),
            None => Err(self.err("unexpected EOF while parsing value")),
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.bump() != Some(b'"') {
            return Err(self.err("expected '\"'"));
        }
        let mut out = Vec::new();
        while let Some(b) = self.bump() {
            match b {
                b'"' => {
                    return String::from_utf8(out)
                        .map_err(|_| self.err("invalid UTF-8 in string literal"));
                }
                b'\\' => match self.bump() {
                    Some(b'"') => out.push(b'"'),
                    Some(b'\\') => out.push(b'\\'),
                    Some(b'n') => out.push(b'\n'),
                    Some(b'r') => out.push(b'\r'),
                    Some(b't') => out.push(b'\t'),
                    Some(other) => {
                        return Err(self.err(&format!("unsupported escape '\\{}'", other as char)));
                    }
                    None => return Err(self.err("unterminated escape sequence")),
                },
                b'\n' | b'\r' => return Err(self.err("unterminated string literal on line")),
                raw => out.push(raw),
            }
        }
        Err(self.err("unterminated string literal at EOF"))
    }

    fn parse_uint(&mut self) -> Result<u64, String> {
        let start = self.pos;
        if self.peek() == Some(b'0') && matches!(self.peek_at(1), Some(b'x' | b'X')) {
            self.pos += 2;
            let hex_start = self.pos;
            while matches!(
                self.peek(),
                Some(b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' | b'_')
            ) {
                self.pos += 1;
            }
            let raw = std::str::from_utf8(&self.bytes[hex_start..self.pos])
                .map_err(|_| self.err("invalid hex literal"))?;
            let cleaned: String = raw.chars().filter(|&c| c != '_').collect();
            if cleaned.is_empty() {
                return Err(self.err("empty hex integer literal"));
            }
            return u64::from_str_radix(&cleaned, 16)
                .map_err(|_| self.err(&format!("invalid hex integer '0x{raw}'")));
        }
        while matches!(self.peek(), Some(b'0'..=b'9' | b'_')) {
            self.pos += 1;
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid integer literal"))?;
        let cleaned: String = raw.chars().filter(|&c| c != '_').collect();
        if cleaned.is_empty() {
            return Err(self.err("empty integer literal"));
        }
        cleaned
            .parse::<u64>()
            .map_err(|_| self.err(&format!("invalid u64 integer '{raw}'")))
    }

    fn parse_bool(&mut self) -> Result<bool, String> {
        let ident = self.parse_ident()?;
        match ident.as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => Err(self.err(&format!("unexpected bare token '{ident}'"))),
        }
    }

    fn parse_array(&mut self) -> Result<TomlValue, String> {
        if self.bump() != Some(b'[') {
            return Err(self.err("expected '['"));
        }
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments(true);
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(TomlValue::Array(items));
            }
            let val = self.parse_value()?;
            items.push(val);
            self.skip_ws_and_comments(true);
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(TomlValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_inline_table(&mut self) -> Result<TomlValue, String> {
        if self.bump() != Some(b'{') {
            return Err(self.err("expected '{'"));
        }
        let mut table = TomlTable::new();
        self.skip_inline_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(TomlValue::Table(table));
        }
        loop {
            self.skip_inline_ws();
            let key = self.parse_ident()?;
            self.skip_inline_ws();
            if self.peek() != Some(b'=') {
                return Err(self.err(&format!("expected '=' after inline key '{key}'")));
            }
            self.pos += 1;
            self.skip_inline_ws();
            let val = self.parse_value()?;
            if table.contains_key(&key) {
                return Err(self.err(&format!("duplicate key '{key}' in inline table")));
            }
            table.insert(key, val);
            self.skip_inline_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(TomlValue::Table(table));
                }
                _ => return Err(self.err("expected ',' or '}' in inline table")),
            }
        }
    }
}
