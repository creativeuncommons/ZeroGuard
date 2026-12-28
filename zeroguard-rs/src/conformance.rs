//! ZeroStack v2.0 Gate G1 Python/Rust Shared Conformance Module (Hardened)
//!
//! Zero new Cargo dependencies: built exclusively on std + existing serde_json + sha2.
//! Enforces bit-for-bit parity with `zeromcp_jcs.py`, `zeromcp_identity.py`,
//! `zeromcp_registry.py`, and `zerostack/byok.py` against `v2_core_vectors.json`.

use std::collections::HashSet;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::shell::glob_match;

pub const SAFE_INT_MAX: u64 = (1_u64 << 53) - 1; // 9007199254740991
pub const MAX_JSON_DEPTH: usize = 64;
pub const MAX_JSON_NODES: usize = 100_000;
pub const MAX_JSON_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_JSON_NUMBER_LEN: usize = 1024;
pub const MIN_HMAC_KEY_BYTES: usize = 32;
pub const APPROVAL_MAC_DOMAIN: &str = "zerostack.approval.v1";

// ---------------------------------------------------------------------------
// Minimal Pure-Rust JSON Value for Strict Pre-Validation
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, PartialEq)]
pub enum StrictJson {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<StrictJson>),
    Obj(Vec<(String, StrictJson)>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JcsError {
    pub code: &'static str,
    pub message: String,
}

impl JcsError {
    fn new(code: &'static str, msg: impl Into<String>) -> Self {
        Self {
            code,
            message: msg.into(),
        }
    }
}

struct StrictParser<'a> {
    src: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl<'a> StrictParser<'a> {
    fn new(input: &'a str) -> Self {
        // `input: &str` guarantees valid UTF-8 for the entire slice (O(1) per char).
        Self {
            src: input.as_bytes(),
            pos: 0,
            nodes: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len() {
            match self.src[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn parse(&mut self) -> Result<StrictJson, JcsError> {
        if self.src.len() > MAX_JSON_BYTES {
            return Err(JcsError::new("INVALID_JSON", "Raw JSON exceeds maximum byte limit"));
        }
        self.skip_ws();
        let val = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.src.len() {
            return Err(JcsError::new("INVALID_JSON", "Trailing content after JSON value"));
        }
        Ok(val)
    }

    fn parse_value(&mut self, depth: usize) -> Result<StrictJson, JcsError> {
        self.nodes += 1;
        if self.nodes > MAX_JSON_NODES {
            return Err(JcsError::new("INVALID_JSON", "JSON node budget exceeded"));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth),
            Some(b'[') => self.parse_array(depth),
            Some(b'"') => self.parse_string().map(StrictJson::Str),
            Some(b't') => self.expect_lit(b"true", StrictJson::Bool(true)),
            Some(b'f') => self.expect_lit(b"false", StrictJson::Bool(false)),
            Some(b'n') => self.expect_lit(b"null", StrictJson::Null),
            Some(b'N') => {
                if self.src[self.pos..].starts_with(b"NaN") {
                    Err(JcsError::new("INVALID_JSON_NON_FINITE", "NaN forbidden"))
                } else {
                    Err(JcsError::new("INVALID_JSON", "Unexpected token"))
                }
            }
            Some(b'I') => {
                if self.src[self.pos..].starts_with(b"Infinity") {
                    Err(JcsError::new("INVALID_JSON_NON_FINITE", "Infinity forbidden"))
                } else {
                    Err(JcsError::new("INVALID_JSON", "Unexpected token"))
                }
            }
            Some(b'-') => {
                if self.src[self.pos..].starts_with(b"-Infinity") {
                    Err(JcsError::new("INVALID_JSON_NON_FINITE", "-Infinity forbidden"))
                } else {
                    self.parse_number()
                }
            }
            Some(b'0'..=b'9') => self.parse_number(),
            _ => Err(JcsError::new("INVALID_JSON", "Unexpected byte in JSON")),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], out: StrictJson) -> Result<StrictJson, JcsError> {
        if self.src[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(out)
        } else {
            Err(JcsError::new("INVALID_JSON", "Invalid JSON literal"))
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, JcsError> {
        if self.pos + 4 > self.src.len() {
            return Err(JcsError::new("INVALID_JSON_LONE_SURROGATE", "Truncated \\u escape"));
        }
        let mut val: u16 = 0;
        for &b in &self.src[self.pos..self.pos + 4] {
            let nibble = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(JcsError::new("INVALID_JSON_LONE_SURROGATE", "Non-hex digit in \\u escape")),
            };
            val = (val << 4) | nibble;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, JcsError> {
        self.pos += 1; // skip '"'
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(JcsError::new("INVALID_JSON", "Unescaped control character in string"));
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self
                    .peek()
                    .ok_or_else(|| JcsError::new("INVALID_JSON", "Truncated escape"))?;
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
                            if self.pos + 2 > self.src.len()
                                || self.src[self.pos] != b'\\'
                                || self.src[self.pos + 1] != b'u'
                            {
                                return Err(JcsError::new(
                                    "INVALID_JSON_LONE_SURROGATE",
                                    "Unpaired high surrogate",
                                ));
                            }
                            self.pos += 2;
                            let lo = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&lo) {
                                return Err(JcsError::new(
                                    "INVALID_JSON_LONE_SURROGATE",
                                    "Invalid low surrogate",
                                ));
                            }
                            let cp =
                                0x10000 + (((hi as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00));
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| JcsError::new("INVALID_JSON_LONE_SURROGATE", "Invalid codepoint"))?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&hi) {
                            return Err(JcsError::new(
                                "INVALID_JSON_LONE_SURROGATE",
                                "Unpaired low surrogate",
                            ));
                        } else {
                            let ch = char::from_u32(hi as u32)
                                .ok_or_else(|| JcsError::new("INVALID_JSON_LONE_SURROGATE", "Invalid codepoint"))?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(JcsError::new("INVALID_JSON", "Invalid escape sequence")),
                }
            } else if b < 0x80 {
                out.push(b as char);
                self.pos += 1;
            } else {
                // O(1) UTF-8 sequence length from leading byte (slice already verified UTF-8)
                let width = if (b & 0xE0) == 0xC0 {
                    2
                } else if (b & 0xF0) == 0xE0 {
                    3
                } else if (b & 0xF8) == 0xF0 {
                    4
                } else {
                    return Err(JcsError::new("INVALID_JSON", "Invalid UTF-8 lead byte"));
                };
                if self.pos + width > self.src.len() {
                    return Err(JcsError::new("INVALID_JSON", "Truncated UTF-8 sequence"));
                }
                let ch_str = std::str::from_utf8(&self.src[self.pos..self.pos + width])
                    .map_err(|_| JcsError::new("INVALID_JSON", "Invalid UTF-8"))?;
                out.push_str(ch_str);
                self.pos += width;
            }
        }
        Err(JcsError::new("INVALID_JSON", "Unterminated string"))
    }

    /// Validates strict RFC 8259 Sec 6 number grammar before parsing.
    fn parse_number(&mut self) -> Result<StrictJson, JcsError> {
        let start = self.pos;
        let mut is_float = false;

        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(JcsError::new("INVALID_JSON", "Leading zeros forbidden in JSON numbers"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(JcsError::new("INVALID_JSON", "Expected digit in JSON number")),
        }
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(JcsError::new("INVALID_JSON", "Fraction part requires at least one digit"));
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(JcsError::new("INVALID_JSON", "Exponent part requires at least one digit"));
            }
        }
        if self.pos - start > MAX_JSON_NUMBER_LEN {
            return Err(JcsError::new(
                "INVALID_JSON",
                "JSON number token exceeds maximum lexical length",
            ));
        }
        let tok = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| JcsError::new("INVALID_JSON", "Invalid number UTF-8"))?;
        if is_float {
            let f: f64 = tok
                .parse()
                .map_err(|_| JcsError::new("INVALID_JSON", "Invalid float literal"))?;
            if !f.is_finite() {
                return Err(JcsError::new("INVALID_JSON_NON_FINITE", "Non-finite float"));
            }
            Ok(StrictJson::Float(f))
        } else {
            // Use unsigned_abs() so i128::MIN / i64::MIN can NEVER overflow or wrap!
            let n: i128 = tok
                .parse()
                .map_err(|_| JcsError::new("INVALID_JSON_UNSAFE_INTEGER", "Integer overflow"))?;
            if n.unsigned_abs() > SAFE_INT_MAX as u128 {
                return Err(JcsError::new(
                    "INVALID_JSON_UNSAFE_INTEGER",
                    "Raw integer exceeds +/- (2^53 - 1)",
                ));
            }
            Ok(StrictJson::Int(n as i64))
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<StrictJson, JcsError> {
        if depth >= MAX_JSON_DEPTH {
            return Err(JcsError::new("INVALID_JSON", "JSON nesting depth exceeded"));
        }
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(StrictJson::Arr(items));
        }
        loop {
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(StrictJson::Arr(items));
                }
                _ => return Err(JcsError::new("INVALID_JSON", "Expected ',' or ']'")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<StrictJson, JcsError> {
        if depth >= MAX_JSON_DEPTH {
            return Err(JcsError::new("INVALID_JSON", "JSON nesting depth exceeded"));
        }
        self.pos += 1;
        let mut pairs = Vec::new();
        let mut seen = HashSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(StrictJson::Obj(pairs));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(JcsError::new("INVALID_JSON", "Expected object key string"));
            }
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err(JcsError::new(
                    "INVALID_JSON_DUPLICATE_KEY",
                    format!("Duplicate object key '{}'", key),
                ));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(JcsError::new("INVALID_JSON", "Expected ':'"));
            }
            self.pos += 1;
            let val = self.parse_value(depth + 1)?;
            pairs.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(StrictJson::Obj(pairs));
                }
                _ => return Err(JcsError::new("INVALID_JSON", "Expected ',' or '}'")),
            }
        }
    }
}

pub fn parse_json_strict(raw: &str) -> Result<StrictJson, JcsError> {
    StrictParser::new(raw).parse()
}

pub fn strict_from_serde(v: &Value) -> Result<StrictJson, JcsError> {
    let mut nodes = 0usize;
    strict_from_serde_depth(v, 0, &mut nodes)
}

fn strict_from_serde_depth(v: &Value, depth: usize, nodes: &mut usize) -> Result<StrictJson, JcsError> {
    *nodes += 1;
    if *nodes > MAX_JSON_NODES {
        return Err(JcsError::new("INVALID_JSON", "JSON node budget exceeded"));
    }
    match v {
        Value::Null => Ok(StrictJson::Null),
        Value::Bool(b) => Ok(StrictJson::Bool(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if i.unsigned_abs() > SAFE_INT_MAX {
                    return Err(JcsError::new(
                        "INVALID_JSON_UNSAFE_INTEGER",
                        "Integer exceeds +/- (2^53 - 1)",
                    ));
                }
                Ok(StrictJson::Int(i))
            } else if let Some(u) = n.as_u64() {
                if u > SAFE_INT_MAX {
                    return Err(JcsError::new(
                        "INVALID_JSON_UNSAFE_INTEGER",
                        "Unsigned integer exceeds 2^53 - 1",
                    ));
                }
                Ok(StrictJson::Int(u as i64))
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(JcsError::new("INVALID_JSON_NON_FINITE", "Non-finite float"));
                }
                Ok(StrictJson::Float(f))
            } else {
                Err(JcsError::new("INVALID_JSON", "Unsupported number"))
            }
        }
        Value::String(s) => Ok(StrictJson::Str(s.clone())),
        Value::Array(arr) => {
            if depth >= MAX_JSON_DEPTH {
                return Err(JcsError::new("INVALID_JSON", "JSON nesting depth exceeded"));
            }
            if arr.len() > MAX_JSON_NODES.saturating_sub(*nodes) {
                return Err(JcsError::new("INVALID_JSON", "JSON node budget exceeded"));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(strict_from_serde_depth(item, depth + 1, nodes)?);
            }
            Ok(StrictJson::Arr(out))
        }
        Value::Object(map) => {
            if depth >= MAX_JSON_DEPTH {
                return Err(JcsError::new("INVALID_JSON", "JSON nesting depth exceeded"));
            }
            if map.len() > MAX_JSON_NODES.saturating_sub(*nodes) {
                return Err(JcsError::new("INVALID_JSON", "JSON node budget exceeded"));
            }
            let mut out = Vec::with_capacity(map.len());
            for (k, val) in map {
                out.push((k.clone(), strict_from_serde_depth(val, depth + 1, nodes)?));
            }
            Ok(StrictJson::Obj(out))
        }
    }
}

// ---------------------------------------------------------------------------
// Exact BigUint + Dragon4 Shortest-Roundtrip Ties-to-Even f64 Formatter
// (RFC 8785 Sec 3.2.2.3 / ECMAScript Number.toString(), zero new crates)
// ---------------------------------------------------------------------------
#[derive(Clone, PartialEq, Eq)]
struct BigUint {
    // Little-endian base-2^32 limbs; normalized (no trailing zero limbs).
    limbs: Vec<u32>,
}

impl BigUint {
    fn from_u64(v: u64) -> Self {
        if v == 0 {
            Self { limbs: Vec::new() }
        } else if v <= u32::MAX as u64 {
            Self {
                limbs: vec![v as u32],
            }
        } else {
            Self {
                limbs: vec![v as u32, (v >> 32) as u32],
            }
        }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn trim(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    fn shl_bits(&self, bits: usize) -> Self {
        if self.is_zero() || bits == 0 {
            return self.clone();
        }
        let word_shift = bits / 32;
        let bit_shift = bits % 32;
        let mut out = vec![0u32; self.limbs.len() + word_shift + usize::from(bit_shift != 0)];
        if bit_shift == 0 {
            out[word_shift..word_shift + self.limbs.len()].copy_from_slice(&self.limbs);
        } else {
            let mut carry = 0u64;
            for (i, &w) in self.limbs.iter().enumerate() {
                let v = ((w as u64) << bit_shift) | carry;
                out[i + word_shift] = v as u32;
                carry = v >> 32;
            }
            if carry != 0 {
                out[self.limbs.len() + word_shift] = carry as u32;
            }
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    fn mul_small(&mut self, m: u32) {
        if self.is_zero() || m == 1 {
            return;
        }
        if m == 0 {
            self.limbs.clear();
            return;
        }
        let mut carry = 0u64;
        for w in &mut self.limbs {
            let prod = (*w as u64) * (m as u64) + carry;
            *w = prod as u32;
            carry = prod >> 32;
        }
        if carry != 0 {
            self.limbs.push(carry as u32);
        }
    }

    fn mul_pow10(&mut self, exp: u32) {
        let mut rem = exp;
        while rem >= 9 {
            self.mul_small(1_000_000_000);
            rem -= 9;
        }
        if rem > 0 {
            self.mul_small(10u32.pow(rem));
        }
    }

    fn add(&self, other: &Self) -> Self {
        let len = self.limbs.len().max(other.limbs.len());
        let mut out = Vec::with_capacity(len + 1);
        let mut carry = 0u64;
        for i in 0..len {
            let a = self.limbs.get(i).copied().unwrap_or(0) as u64;
            let b = other.limbs.get(i).copied().unwrap_or(0) as u64;
            let sum = a + b + carry;
            out.push(sum as u32);
            carry = sum >> 32;
        }
        if carry != 0 {
            out.push(carry as u32);
        }
        Self { limbs: out }
    }

    fn sub_in_place(&mut self, other: &Self) {
        let mut borrow = 0i64;
        for i in 0..self.limbs.len() {
            let a = self.limbs[i] as i64;
            let b = other.limbs.get(i).copied().unwrap_or(0) as i64;
            let mut diff = a - b - borrow;
            if diff < 0 {
                diff += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            self.limbs[i] = diff as u32;
        }
        self.trim();
    }

    fn cmp_mag(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        match self.limbs.len().cmp(&other.limbs.len()) {
            Ordering::Equal => {
                for i in (0..self.limbs.len()).rev() {
                    let c = self.limbs[i].cmp(&other.limbs[i]);
                    if c != Ordering::Equal {
                        return c;
                    }
                }
                Ordering::Equal
            }
            ord => ord,
        }
    }
}

/// Returns (digits_without_dot, n) where value = 0.<digits> * 10^n (ECMAScript semantics).
fn dragon4_shortest_digits(val: f64) -> (String, i32) {
    use std::cmp::Ordering;
    let bits = val.to_bits();
    let raw_exp = ((bits >> 52) & 0x7ff) as i32;
    let raw_mant = bits & ((1u64 << 52) - 1);

    let (mant, exp, has_unequal_margins) = if raw_exp == 0 {
        (raw_mant, 1 - 1023 - 52, false)
    } else {
        (
            (1u64 << 52) | raw_mant,
            raw_exp - 1023 - 52,
            raw_mant == 0 && raw_exp > 1,
        )
    };
    let accept_bounds = (mant & 1) == 0; // IEEE-754 ties-to-even

    // Build exact (r, s, mp, mm) such that value = r/s, upper margin = mp/s, lower margin = mm/s.
    let (mut r, mut s, mut mp, mut mm) = if exp >= 0 {
        let e = exp as usize;
        if has_unequal_margins {
            (
                BigUint::from_u64(mant).shl_bits(e + 2),
                BigUint::from_u64(4),
                BigUint::from_u64(1).shl_bits(e + 1),
                BigUint::from_u64(1).shl_bits(e),
            )
        } else {
            (
                BigUint::from_u64(mant).shl_bits(e + 1),
                BigUint::from_u64(2),
                BigUint::from_u64(1).shl_bits(e),
                BigUint::from_u64(1).shl_bits(e),
            )
        }
    } else {
        let ne = (-exp) as usize;
        if has_unequal_margins {
            (
                BigUint::from_u64(mant).shl_bits(2),
                BigUint::from_u64(4).shl_bits(ne),
                BigUint::from_u64(2),
                BigUint::from_u64(1),
            )
        } else {
            (
                BigUint::from_u64(mant).shl_bits(1),
                BigUint::from_u64(2).shl_bits(ne),
                BigUint::from_u64(1),
                BigUint::from_u64(1),
            )
        }
    };

    // Initial decimal exponent estimate: log10(2) = 0.3010299956639812
    let bin_exp = if raw_exp == 0 {
        let lz = raw_mant.leading_zeros() as i32; // >= 12
        1 - 1023 - (lz - 11)
    } else {
        raw_exp - 1023
    };
    let mut k = ((bin_exp as f64) * 0.3010299956639812_f64).floor() as i32;
    if k >= 0 {
        s.mul_pow10(k as u32);
    } else {
        let pk = (-k) as u32;
        r.mul_pow10(pk);
        mp.mul_pow10(pk);
        mm.mul_pow10(pk);
    }

    // Burger & Dybvig exact fixup so k is exact leading-digit exponent:
    // Loop 1: while (accept_bounds ? r+mp >= s : r+mp > s) { s *= 10; k += 1; }
    loop {
        let r_hi = r.add(&mp);
        let ord = r_hi.cmp_mag(&s);
        let too_big = if accept_bounds {
            ord != Ordering::Less
        } else {
            ord == Ordering::Greater
        };
        if too_big {
            s.mul_small(10);
            k += 1;
        } else {
            break;
        }
    }
    // Loop 2: while (accept_bounds ? (r+mp)*10 < s : (r+mp)*10 <= s) { scale r,mp,mm by 10; k -= 1; }
    loop {
        let mut r_hi10 = r.add(&mp);
        r_hi10.mul_small(10);
        let ord = r_hi10.cmp_mag(&s);
        let too_small = if accept_bounds {
            ord == Ordering::Less
        } else {
            ord != Ordering::Greater
        };
        if too_small {
            r.mul_small(10);
            mp.mul_small(10);
            mm.mul_small(10);
            k -= 1;
        } else {
            break;
        }
    }

    let mut digits = String::with_capacity(20);
    loop {
        r.mul_small(10);
        mp.mul_small(10);
        mm.mul_small(10);

        let mut d: u8 = 0;
        while r.cmp_mag(&s) != Ordering::Less {
            r.sub_in_place(&s);
            d += 1;
        }

        let low_ord = r.cmp_mag(&mm);
        let low = if accept_bounds {
            low_ord != Ordering::Greater
        } else {
            low_ord == Ordering::Less
        };
        let hi_ord = r.add(&mp).cmp_mag(&s);
        let high = if accept_bounds {
            hi_ord != Ordering::Less
        } else {
            hi_ord == Ordering::Greater
        };

        if !low && !high {
            digits.push((b'0' + d) as char);
        } else if low && !high {
            digits.push((b'0' + d) as char);
            break;
        } else if !low && high {
            digits.push((b'0' + d + 1) as char);
            break;
        } else {
            // Both d and d+1 round to val; pick closer, ties to even digit.
            let two_r = r.shl_bits(1);
            let chosen = match two_r.cmp_mag(&s) {
                Ordering::Less => d,
                Ordering::Greater => d + 1,
                Ordering::Equal => {
                    if d % 2 == 0 {
                        d
                    } else {
                        d + 1
                    }
                }
            };
            digits.push((b'0' + chosen) as char);
            break;
        }
    }
    (digits, k)
}

/// Formats IEEE-754 binary64 per RFC 8785 Sec 3.2.2.3 (ECMAScript shortest-roundtrip ties-to-even).
pub fn format_jcs_float(val: f64) -> Result<String, JcsError> {
    if !val.is_finite() {
        return Err(JcsError::new("INVALID_JSON_NON_FINITE", "Non-finite float"));
    }
    if val == 0.0 {
        return Ok("0".to_string());
    }
    let sign = if val < 0.0 { "-" } else { "" };
    let (digits_raw, n) = dragon4_shortest_digits(val.abs());
    let digits = digits_raw.trim_end_matches('0');
    let digits = if digits.is_empty() { "0" } else { digits };
    let k = digits.len() as i32;
    if k <= n && n <= 21 {
        Ok(format!("{}{}{}", sign, digits, "0".repeat((n - k) as usize)))
    } else if 0 < n && n <= 21 {
        let split = n as usize;
        Ok(format!("{}{}.{}", sign, &digits[..split], &digits[split..]))
    } else if -6 < n && n <= 0 {
        Ok(format!("{}0.{}{}", sign, "0".repeat((-n) as usize), digits))
    } else {
        let e_val = n - 1;
        let e_str = if e_val >= 0 {
            format!("e+{}", e_val)
        } else {
            format!("e{}", e_val)
        };
        if k == 1 {
            Ok(format!("{}{}{}", sign, digits, e_str))
        } else {
            Ok(format!("{}{}.{}{}", sign, &digits[..1], &digits[1..], e_str))
        }
    }
}

fn format_jcs_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        let cp = ch as u32;
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ if cp < 0x20 => out.push_str(&format!("\\u{:04x}", cp)),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

pub fn jcs_dumps_strict(v: &StrictJson) -> Result<String, JcsError> {
    let mut nodes = 0usize;
    jcs_dumps_strict_depth(v, 0, &mut nodes)
}

fn jcs_dumps_strict_depth(v: &StrictJson, depth: usize, nodes: &mut usize) -> Result<String, JcsError> {
    *nodes += 1;
    if *nodes > MAX_JSON_NODES {
        return Err(JcsError::new("INVALID_JSON", "JSON node budget exceeded"));
    }
    match v {
        StrictJson::Null => Ok("null".to_string()),
        StrictJson::Bool(b) => Ok(if *b { "true" } else { "false" }.to_string()),
        StrictJson::Int(i) => {
            if i.unsigned_abs() > SAFE_INT_MAX {
                return Err(JcsError::new(
                    "INVALID_JSON_UNSAFE_INTEGER",
                    "Integer exceeds +/- (2^53 - 1)",
                ));
            }
            Ok(i.to_string())
        }
        StrictJson::Float(f) => format_jcs_float(*f),
        StrictJson::Str(s) => Ok(format_jcs_string(s)),
        StrictJson::Arr(items) => {
            if depth >= MAX_JSON_DEPTH {
                return Err(JcsError::new("INVALID_JSON", "JSON nesting depth exceeded"));
            }
            if items.len() > MAX_JSON_NODES.saturating_sub(*nodes) {
                return Err(JcsError::new("INVALID_JSON", "JSON node budget exceeded"));
            }
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                parts.push(jcs_dumps_strict_depth(item, depth + 1, nodes)?);
            }
            Ok(format!("[{}]", parts.join(",")))
        }
        StrictJson::Obj(pairs) => {
            if depth >= MAX_JSON_DEPTH {
                return Err(JcsError::new("INVALID_JSON", "JSON nesting depth exceeded"));
            }
            if pairs.len() > MAX_JSON_NODES.saturating_sub(*nodes) {
                return Err(JcsError::new("INVALID_JSON", "JSON node budget exceeded"));
            }
            let mut seen = HashSet::with_capacity(pairs.len());
            for (k, _) in pairs {
                if !seen.insert(k.as_str()) {
                    return Err(JcsError::new(
                        "INVALID_JSON_DUPLICATE_KEY",
                        format!("Duplicate object key '{}'", k),
                    ));
                }
            }
            let mut sorted: Vec<(Vec<u16>, &String, &StrictJson)> = pairs
                .iter()
                .map(|(k, val)| (k.encode_utf16().collect::<Vec<u16>>(), k, val))
                .collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            let mut parts = Vec::with_capacity(sorted.len());
            for (_, k, val) in sorted {
                parts.push(format!("{}:{}", format_jcs_string(k), jcs_dumps_strict_depth(val, depth + 1, nodes)?));
            }
            Ok(format!("{{{}}}", parts.join(",")))
        }
    }
}

pub fn jcs_dumps_value(v: &Value) -> Result<String, JcsError> {
    jcs_dumps_strict(&strict_from_serde(v)?)
}

pub fn jcs_dumps_raw(raw_json: &str) -> Result<String, JcsError> {
    jcs_dumps_strict(&parse_json_strict(raw_json)?)
}

pub fn strict_to_serde(s: &StrictJson) -> Result<Value, JcsError> {
    match s {
        StrictJson::Null => Ok(Value::Null),
        StrictJson::Bool(b) => Ok(Value::Bool(*b)),
        StrictJson::Int(i) => Ok(Value::Number(serde_json::Number::from(*i))),
        StrictJson::Float(f) => serde_json::Number::from_f64(*f)
            .map(Value::Number)
            .ok_or_else(|| JcsError::new("INVALID_JSON_NON_FINITE", "Non-finite float")),
        StrictJson::Str(st) => Ok(Value::String(st.clone())),
        StrictJson::Arr(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(strict_to_serde(item)?);
            }
            Ok(Value::Array(out))
        }
        StrictJson::Obj(pairs) => {
            let mut map = serde_json::Map::with_capacity(pairs.len());
            for (k, val) in pairs {
                map.insert(k.clone(), strict_to_serde(val)?);
            }
            Ok(Value::Object(map))
        }
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn jcs_sha256_value(v: &Value) -> Result<String, JcsError> {
    Ok(sha256_hex(jcs_dumps_value(v)?.as_bytes()))
}

pub fn jcs_sha256_raw(raw_json: &str) -> Result<String, JcsError> {
    Ok(sha256_hex(jcs_dumps_raw(raw_json)?.as_bytes()))
}

// ---------------------------------------------------------------------------
// Pure-Rust HMAC-SHA256 & Strict Unpadded Base64url (Zero Extra Crates)
// ---------------------------------------------------------------------------
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let mut kh = Sha256::new();
        kh.update(key);
        let d = kh.finalize();
        key_block[..32].copy_from_slice(&d);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let outer_hash = outer.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_hash);
    out
}

pub fn base64url_encode_nopad(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((data.len() * 4 + 2) / 3);
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | (data[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = data.len() - i;
    if rem == 1 {
        let n = (data[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
    } else if rem == 2 {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
    }
    out
}

pub fn is_valid_b64url_nopad(s: &str) -> bool {
    !s.is_empty()
        && (s.len() % 4) != 1
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Canonical Principal ID Normalization (Matches Python Byte-For-Byte)
// ---------------------------------------------------------------------------
fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &ch) in b.iter().enumerate() {
        if i == 8 || i == 13 || i == 18 || i == 23 {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn has_control_char(s: &str) -> bool {
    s.chars().any(char::is_control)
}

pub fn is_valid_ascii_scheme(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || !b[0].is_ascii_lowercase() {
        return false;
    }
    b.iter()
        .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'.' || c == b'-')
}

pub fn is_valid_ascii_tenant(s: &str) -> bool {
    if has_control_char(s) {
        return false;
    }
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 128 || !b[0].is_ascii_alphanumeric() {
        return false;
    }
    b.iter()
        .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'.' || c == b'-')
}

pub fn is_valid_principal_id(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'~' | b'@' | b'-') {
            i += 1;
        } else if c == b'%'
            && i + 2 < b.len()
            && matches!(b[i + 1], b'0'..=b'9' | b'A'..=b'F')
            && matches!(b[i + 2], b'0'..=b'9' | b'A'..=b'F')
        {
            let hi = if b[i + 1] <= b'9' { b[i + 1] - b'0' } else { b[i + 1] - b'A' + 10 };
            let lo = if b[i + 2] <= b'9' { b[i + 2] - b'0' } else { b[i + 2] - b'A' + 10 };
            let decoded = (hi << 4) | lo;
            if decoded.is_ascii_alphanumeric() || matches!(decoded, b'.' | b'_' | b'~' | b'@' | b'-') {
                return false;
            }
            i += 3;
        } else {
            return false;
        }
    }
    true
}

pub fn is_valid_oauth_scope_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b == 0x21 || (0x23..=0x5B).contains(&b) || (0x5D..=0x7E).contains(&b))
}

pub fn is_valid_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn is_valid_semver_num(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
}

fn is_valid_semver_alnum(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub fn is_valid_semver(version: &str) -> bool {
    let (without_build, build_opt) = match version.split_once('+') {
        Some((a, b)) => {
            if b.contains('+') || b.is_empty() {
                return false;
            }
            (a, Some(b))
        }
        None => (version, None),
    };
    let (core, pre_opt) = match without_build.split_once('-') {
        Some((a, b)) => {
            if b.is_empty() {
                return false;
            }
            (a, Some(b))
        }
        None => (without_build, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 || !parts.iter().all(|p| is_valid_semver_num(p)) {
        return false;
    }
    if let Some(pre) = pre_opt {
        for ident in pre.split('.') {
            if !is_valid_semver_alnum(ident) {
                return false;
            }
            if ident.bytes().all(|b| b.is_ascii_digit()) && !is_valid_semver_num(ident) {
                return false;
            }
        }
    }
    if let Some(build) = build_opt {
        for ident in build.split('.') {
            if !is_valid_semver_alnum(ident) {
                return false;
            }
        }
    }
    true
}

pub fn is_valid_tool_pattern(pat: &str) -> bool {
    !pat.is_empty()
        && pat.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'*' | b'@' | b'?' | b'+' | b'-')
        })
}

pub fn is_valid_sha256_hex_lower(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn canonicalize_existing_principal(raw: &str) -> Result<String, &'static str> {
    if has_control_char(raw) {
        return Err("APPROVAL_SOD_VIOLATION");
    }
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 3 {
        return Err("APPROVAL_SOD_VIOLATION");
    }
    let raw_scheme = parts[0].trim_matches(' ');
    let tid = parts[1].trim_matches(' ');
    let pid = parts[2].trim_matches(' ');
    if raw_scheme.is_empty() || !raw_scheme.is_ascii() {
        return Err("APPROVAL_SOD_VIOLATION");
    }
    let scheme = raw_scheme.to_ascii_lowercase();
    if !is_valid_ascii_scheme(&scheme) || !is_valid_ascii_tenant(tid) || !is_valid_principal_id(pid) {
        return Err("APPROVAL_SOD_VIOLATION");
    }
    let norm_tid = tid.to_ascii_lowercase();
    let norm_pid = if is_uuid(pid) { pid.to_ascii_lowercase() } else { pid.to_string() };
    Ok(format!("{}:{}:{}", scheme, norm_tid, norm_pid))
}

fn is_human_scheme(canonical_principal: &str) -> bool {
    matches!(
        canonical_principal.split(':').next(),
        Some("human") | Some("entra") | Some("user")
    )
}

fn principal_tenant(canonical_principal: &str) -> Option<&str> {
    canonical_principal.split(':').nth(1)
}

fn same_human_identity(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let mut pa = a.split(':');
    let mut pb = b.split(':');
    match (pa.next(), pa.next(), pa.next(), pb.next(), pb.next(), pb.next()) {
        (Some(sa), Some(ta), Some(ida), Some(sb), Some(tb), Some(idb)) => {
            matches!(sa, "human" | "entra" | "user")
                && matches!(sb, "human" | "entra" | "user")
                && ta == tb
                && ida == idb
        }
        _ => false,
    }
}

fn parse_canonical_int64(s: &str, allow_negative: bool) -> Option<i64> {
    if s.is_empty() || s.len() > 20 {
        return None;
    }
    let digits = if let Some(rest) = s.strip_prefix('-') {
        if !allow_negative || rest.is_empty() || rest.starts_with('0') {
            return None;
        }
        rest
    } else {
        if s.len() > 1 && s.starts_with('0') {
            return None;
        }
        s
    };
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok()
}

// ---------------------------------------------------------------------------
// Checked Monetary Arithmetic (i128 intermediate -> i64 narrowing)
// ---------------------------------------------------------------------------
pub fn ceil_micro_usd(tokens: i64, price_per_1m_micro_usd: i64) -> Result<i64, &'static str> {
    if tokens < 0 || price_per_1m_micro_usd < 0 {
        return Err("BUDGET_ARITHMETIC_OVERFLOW");
    }
    let prod = (tokens as i128)
        .checked_mul(price_per_1m_micro_usd as i128)
        .ok_or("BUDGET_ARITHMETIC_OVERFLOW")?;
    let rounded = prod.checked_add(999_999).ok_or("BUDGET_ARITHMETIC_OVERFLOW")?;
    let res = rounded / 1_000_000;
    if res > i64::MAX as i128 {
        return Err("BUDGET_ARITHMETIC_OVERFLOW");
    }
    Ok(res as i64)
}

// ---------------------------------------------------------------------------
// Identity, Scope Parsing & Group Overage Parity
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupsState {
    Known,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustDomain {
    InternalZerocmp,
    ExternalIdp,
}

/// Extracts delegated Entra/OAuth user scopes STRICTLY from top-level string `scp`,
/// validating single ASCII space delimiters and RFC 6749 Sec 3.3 nqchar grammar.
pub fn parse_delegated_scp(claims: &Value) -> HashSet<String> {
    if let Some(idtyp_val) = claims.get("idtyp") {
        if !idtyp_val.is_null() && idtyp_val.as_str() != Some("user") {
            return HashSet::new();
        }
    }
    let mut out = HashSet::new();
    if let Some(s) = claims.get("scp").and_then(|v| v.as_str()) {
        if s.is_empty() {
            return HashSet::new();
        }
        let parts: Vec<&str> = s.split(' ').collect();
        if !parts.iter().all(|t| is_valid_oauth_scope_token(t)) {
            return HashSet::new();
        }
        for tok in parts {
            out.insert(tok.to_string());
        }
    } else if let Some(arr) = claims.get("scp").and_then(|v| v.as_array()) {
        if arr.is_empty()
            || !arr
                .iter()
                .all(|x| x.as_str().map_or(false, is_valid_oauth_scope_token))
        {
            return HashSet::new();
        }
        for x in arr {
            out.insert(x.as_str().unwrap().to_string());
        }
    }
    out
}

fn is_id_token(claims: &Value, delegated_scp: &HashSet<String>) -> bool {
    if claims.get("idtyp").and_then(|v| v.as_str()) == Some("id") {
        return true;
    }
    claims.get("nonce").is_some() && delegated_scp.is_empty()
}

fn is_delegated_user_access_token(claims: &Value, delegated_scp: &HashSet<String>) -> bool {
    if let Some(idtyp_val) = claims.get("idtyp") {
        if !idtyp_val.is_null() && idtyp_val.as_str() != Some("user") {
            return false;
        }
    }
    if claims.get("nonce").is_some() && delegated_scp.is_empty() {
        return false;
    }
    if delegated_scp.is_empty() {
        return false;
    }
    let has_oid = claims
        .get("oid")
        .and_then(|v| v.as_str())
        .map_or(false, |s| !s.trim_matches(' ').is_empty());
    let has_sub = claims
        .get("sub")
        .and_then(|v| v.as_str())
        .map_or(false, |s| !s.trim_matches(' ').is_empty());
    has_oid || has_sub
}

pub fn parse_exact_scopes_for_domain(claims: &Value, trust_domain: TrustDomain) -> HashSet<String> {
    // Non-`user` explicit `idtyp` (including `app`, `id`, and malformed values) yields empty delegated scopes.
    if let Some(idtyp_val) = claims.get("idtyp") {
        if !idtyp_val.is_null() && idtyp_val.as_str() != Some("user") {
            return HashSet::new();
        }
    }
    if trust_domain == TrustDomain::ExternalIdp {
        return parse_delegated_scp(claims);
    }
    let mut out = parse_delegated_scp(claims);
    if let Some(s) = claims.get("scope").and_then(|v| v.as_str()) {
        if !s.is_empty() {
            let parts: Vec<&str> = s.split(' ').collect();
            if parts.iter().all(|t| is_valid_oauth_scope_token(t)) {
                for tok in parts {
                    out.insert(tok.to_string());
                }
            }
        }
    }
    if let Some(arr) = claims.get("scopes").and_then(|v| v.as_array()) {
        if !arr.is_empty()
            && arr
                .iter()
                .all(|x| x.as_str().map_or(false, is_valid_oauth_scope_token))
        {
            for x in arr {
                out.insert(x.as_str().unwrap().to_string());
            }
        }
    }
    out
}

pub fn parse_exact_scopes(claims: &Value) -> HashSet<String> {
    parse_exact_scopes_for_domain(claims, TrustDomain::ExternalIdp)
}

pub fn parse_exact_roles(claims: &Value) -> HashSet<String> {
    let mut out = HashSet::new();
    if let Some(arr) = claims.get("roles").and_then(|v| v.as_array()) {
        if arr.iter().all(|x| x.is_string()) {
            for x in arr {
                let t = x.as_str().unwrap();
                if !t.is_empty() {
                    out.insert(t.to_string());
                }
            }
        }
    }
    out
}

pub fn resolve_groups_state(claims: &Value, absent_groups_means_empty: bool) -> (GroupsState, HashSet<String>) {
    if let Some(hg) = claims.get("hasgroups") {
        if hg.as_bool() != Some(false) {
            return (GroupsState::Unknown, HashSet::new());
        }
    }
    if let Some(cn) = claims.get("_claim_names") {
        match cn.as_object() {
            Some(obj) if !obj.contains_key("groups") => {}
            _ => return (GroupsState::Unknown, HashSet::new()),
        }
    }
    match claims.get("groups") {
        None => {
            if absent_groups_means_empty {
                (GroupsState::Known, HashSet::new())
            } else {
                (GroupsState::Unknown, HashSet::new())
            }
        }
        Some(Value::Array(arr)) if arr.iter().all(|x| x.is_string()) => {
            let set = arr
                .iter()
                .filter_map(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect();
            (GroupsState::Known, set)
        }
        Some(_) => (GroupsState::Unknown, HashSet::new()),
    }
}

#[derive(Debug, Clone)]
pub struct TokenValidationProfile<'a> {
    pub token_domain: &'a str,
    pub now_s: i64,
    pub clock_skew_s: i64,
    pub trusted_iss: &'a str,
    pub trusted_aud: &'a str,
    pub trusted_tenant: &'a str,
    pub expected_token_purpose: Option<&'a str>,
    pub require_delegated_user: bool,
    pub require_oid: bool,
    pub pinned_algs: Option<&'a [&'a str]>,
    pub supported_crit: &'a [&'a str],
}

pub fn evaluate_token_validation(
    profile: &TokenValidationProfile<'_>,
    header: &Value,
    claims: &Value,
    signature_valid: bool,
) -> (&'static str, Option<&'static str>) {
    if !header.is_object() || !claims.is_object() {
        return ("DENY", Some("MISSING_CLAIM"));
    }
    if has_control_char(profile.trusted_iss) || profile.trusted_iss.trim_matches(' ').is_empty() {
        return ("DENY", Some("TOKEN_ISS_TENANT_MISMATCH"));
    }
    if has_control_char(profile.trusted_aud) || profile.trusted_aud.trim_matches(' ').is_empty() {
        return ("DENY", Some("TOKEN_AUD_INVALID"));
    }
    if !profile.supported_crit.is_empty() {
        return ("DENY", Some("UNKNOWN_CRIT"));
    }
    let trusted_tenant_trimmed = profile.trusted_tenant.trim_matches(' ');
    if !is_valid_ascii_tenant(trusted_tenant_trimmed) || !(0..=60).contains(&profile.clock_skew_s) {
        return ("DENY", Some("TOKEN_ISS_TENANT_MISMATCH"));
    }
    let tid_out = trusted_tenant_trimmed.to_ascii_lowercase();
    let domain = match profile.token_domain {
        "internal_zeromcp" => TrustDomain::InternalZerocmp,
        "external_idp" => TrustDomain::ExternalIdp,
        _ => return ("DENY", Some("ALG_CONFUSION_DENIED")),
    };

    // 1. Trusted-config domain & strict alg allowlist
    let alg = header.get("alg").and_then(|v| v.as_str()).unwrap_or("");
    if alg.is_empty() || alg.eq_ignore_ascii_case("none") {
        return ("DENY", Some("ALG_CONFUSION_DENIED"));
    }
    if domain == TrustDomain::ExternalIdp && alg != "RS256" && alg != "ES256" {
        return ("DENY", Some("ALG_CONFUSION_DENIED"));
    }
    if domain == TrustDomain::InternalZerocmp && alg != "HS256" {
        return ("DENY", Some("ALG_CONFUSION_DENIED"));
    }
    if let Some(pinned) = profile.pinned_algs {
        if pinned.is_empty() {
            return ("DENY", Some("ALG_CONFUSION_DENIED"));
        }
        let allowlist_valid = match domain {
            TrustDomain::InternalZerocmp => pinned.iter().all(|&a| a == "HS256"),
            TrustDomain::ExternalIdp => pinned.iter().all(|&a| a == "RS256" || a == "ES256"),
        };
        if !allowlist_valid || !pinned.iter().any(|&a| a == alg) {
            return ("DENY", Some("ALG_CONFUSION_DENIED"));
        }
    }

    // 2. Reject unencoded JWT payload (`b64`) and all `crit` extensions (no handlers in Gate G1)
    if let Some(b64_val) = header.get("b64") {
        if b64_val.as_bool() != Some(true) {
            return ("DENY", Some("UNKNOWN_CRIT"));
        }
    }
    if header.get("crit").is_some() {
        return ("DENY", Some("UNKNOWN_CRIT"));
    }

    // 3. Signature
    if !signature_valid {
        return ("DENY", Some("INVALID_SIGNATURE"));
    }

    // 4. Required claims & strict types
    let req: &[&str] = if domain == TrustDomain::InternalZerocmp {
        &["iss", "aud", "exp", "token_purpose", "sub", "tenant_id"]
    } else {
        &["iss", "aud", "exp", "sub"]
    };
    for k in req {
        match claims.get(*k) {
            None | Some(Value::Null) => return ("DENY", Some("MISSING_CLAIM")),
            Some(Value::String(s)) if s.trim_matches(' ').is_empty() => return ("DENY", Some("MISSING_CLAIM")),
            _ => {}
        }
    }
    if !claims["sub"].is_string()
        || has_control_char(claims["sub"].as_str().unwrap())
        || !claims["iss"].is_string()
        || has_control_char(claims["iss"].as_str().unwrap())
    {
        return ("DENY", Some("MISSING_CLAIM"));
    }
    if domain == TrustDomain::InternalZerocmp {
        if !claims["token_purpose"].is_string()
            || has_control_char(claims["token_purpose"].as_str().unwrap())
        {
            return ("DENY", Some("MISSING_CLAIM"));
        }
    }
    let exp = match claims.get("exp").and_then(|v| v.as_i64()) {
        Some(v) if v.unsigned_abs() <= SAFE_INT_MAX => v,
        _ => return ("DENY", Some("MISSING_CLAIM")),
    };
    if let Some(nbf_val) = claims.get("nbf") {
        match nbf_val.as_i64() {
            Some(v) if v.unsigned_abs() <= SAFE_INT_MAX => {}
            _ => return ("DENY", Some("MISSING_CLAIM")),
        }
    }

    // 5. Issuer & strict ASCII tenant binding
    let iss = claims["iss"].as_str().unwrap_or("");
    if !constant_time_eq(iss.as_bytes(), profile.trusted_iss.as_bytes()) {
        return ("DENY", Some("TOKEN_ISS_TENANT_MISMATCH"));
    }
    let claim_tid = if domain == TrustDomain::ExternalIdp {
        claims.get("tid").and_then(|v| v.as_str()).unwrap_or("")
    } else {
        claims.get("tenant_id").and_then(|v| v.as_str()).unwrap_or("")
    };
    let claim_tid_trimmed = claim_tid.trim_matches(' ');
    if !is_valid_ascii_tenant(claim_tid_trimmed)
        || !constant_time_eq(claim_tid_trimmed.to_ascii_lowercase().as_bytes(), tid_out.as_bytes())
    {
        return ("DENY", Some("TOKEN_ISS_TENANT_MISMATCH"));
    }

    // 6. Audience (reject mixed-type arrays and any control characters in any member)
    let aud_ok = match claims.get("aud") {
        Some(Value::String(s)) if !has_control_char(s) => {
            constant_time_eq(s.as_bytes(), profile.trusted_aud.as_bytes())
        }
        Some(Value::Array(arr))
            if arr
                .iter()
                .all(|x| x.as_str().map_or(false, |s| !has_control_char(s))) =>
        {
            arr.iter()
                .filter_map(|x| x.as_str())
                .any(|s| constant_time_eq(s.as_bytes(), profile.trusted_aud.as_bytes()))
        }
        _ => false,
    };
    if !aud_ok {
        return ("DENY", Some("TOKEN_AUD_INVALID"));
    }

    // 7. Temporal bounds (strict integer NumericDate)
    if profile.now_s >= exp.saturating_add(profile.clock_skew_s) {
        return ("DENY", Some("TOKEN_EXPIRED"));
    }
    if let Some(nbf) = claims.get("nbf").and_then(|v| v.as_i64()) {
        if profile.now_s < nbf.saturating_sub(profile.clock_skew_s) {
            return ("DENY", Some("TOKEN_NOT_YET_VALID"));
        }
    }

    // 8. Common token-type consistency checks, then domain-specific predicates
    if let Some(nonce_val) = claims.get("nonce") {
        if !nonce_val.as_str().map_or(false, |s| !has_control_char(s)) {
            return ("DENY", Some("MISSING_CLAIM"));
        }
    }
    if let Some(act_val) = claims.get("act") {
        if !act_val.is_null() {
            let act_obj = match act_val.as_object() {
                Some(o) => o,
                None => return ("DENY", Some("MISSING_CLAIM")),
            };
            if let Some(sub_val) = act_obj.get("sub") {
                if !sub_val.is_null()
                    && !sub_val
                        .as_str()
                        .map_or(false, |s| !has_control_char(s) && !s.trim_matches(' ').is_empty())
                {
                    return ("DENY", Some("MISSING_CLAIM"));
                }
            }
        }
    }
    if let Some(tp_val) = claims.get("token_purpose") {
        if !tp_val.is_null() && !tp_val.as_str().map_or(false, |s| !has_control_char(s)) {
            return ("DENY", Some("MISSING_CLAIM"));
        }
    }
    if let Some(jti_val) = claims.get("jti") {
        if !jti_val.is_null() && !jti_val.as_str().map_or(false, |s| !has_control_char(s)) {
            return ("DENY", Some("MISSING_CLAIM"));
        }
    }
    if let Some(oid_val) = claims.get("oid") {
        if !oid_val.as_str().map_or(false, |s| !has_control_char(s)) {
            return ("DENY", Some("MISSING_CLAIM"));
        }
    }
    let delegated_scp = parse_delegated_scp(claims);
    let is_app_only = match claims.get("idtyp") {
        None | Some(Value::Null) => false,
        Some(idtyp_val) => {
            let idtyp_s = match idtyp_val.as_str() {
                Some(s) if !has_control_char(s) => s,
                _ => return ("DENY", Some("MISSING_CLAIM")),
            };
            match idtyp_s {
                "id" => return ("DENY", Some("INVALID_TOKEN_TYPE")),
                "app" => true,
                "user" => false,
                _ => return ("DENY", Some("INVALID_TOKEN_TYPE")),
            }
        }
    };
    if is_id_token(claims, &delegated_scp) {
        return ("DENY", Some("INVALID_TOKEN_TYPE"));
    }
    if is_app_only && claims.get("scp").is_some() {
        return ("DENY", Some("INVALID_TOKEN_TYPE"));
    }

    if domain == TrustDomain::InternalZerocmp {
        let expected_purpose = match profile
            .expected_token_purpose
            .filter(|s| !has_control_char(s) && !s.trim_matches(' ').is_empty())
        {
            Some(p) => p,
            None => return ("DENY", Some("MISSING_CLAIM")),
        };
        let actual_purpose = match claims.get("token_purpose").and_then(|v| v.as_str()) {
            Some(p) => p,
            None => return ("DENY", Some("INVALID_TOKEN_TYPE")),
        };
        if !constant_time_eq(actual_purpose.as_bytes(), expected_purpose.as_bytes()) {
            return ("DENY", Some("INVALID_TOKEN_TYPE"));
        }

        let sub = claims["sub"].as_str().unwrap_or("").trim_matches(' ');
        if has_control_char(sub) {
            return ("DENY", Some("MISSING_CLAIM"));
        }
        let parts: Vec<&str> = sub.split(':').collect();
        let mut is_human_subject = false;
        let mut human_pid: Option<String> = None;
        if parts.len() == 3 && parts[0].trim_matches(' ').is_ascii() {
            let s0 = parts[0].trim_matches(' ').to_ascii_lowercase();
            if matches!(s0.as_str(), "agent" | "service" | "human") {
                let s1_raw = parts[1].trim_matches(' ');
                if !is_valid_ascii_tenant(s1_raw) || s1_raw.to_ascii_lowercase() != tid_out {
                    return ("DENY", Some("TOKEN_ISS_TENANT_MISMATCH"));
                }
                let s2 = parts[2].trim_matches(' ');
                match canonicalize_existing_principal(&format!("{}:{}:{}", s0, tid_out, s2)) {
                    Ok(cp) => {
                        if s0 == "human" {
                            is_human_subject = true;
                            human_pid = Some(cp);
                        }
                    }
                    Err(_) => return ("DENY", Some("MISSING_CLAIM")),
                }
            }
        }
        if is_app_only && is_human_subject {
            return ("DENY", Some("INVALID_TOKEN_TYPE"));
        }
        if let Some(raw_ih_val) = claims.get("initiating_human") {
            if !raw_ih_val.is_null() {
                let raw_ih = match raw_ih_val.as_str() {
                    Some(s) if !has_control_char(s) && !s.trim_matches(' ').is_empty() => s,
                    _ => return ("DENY", Some("MISSING_CLAIM")),
                };
                let init_human = match canonicalize_existing_principal(raw_ih) {
                    Ok(p) => p,
                    Err(_) => return ("DENY", Some("MISSING_CLAIM")),
                };
                if !is_human_scheme(&init_human) {
                    return ("DENY", Some("MISSING_CLAIM"));
                }
                if principal_tenant(&init_human) != Some(tid_out.as_str()) {
                    return ("DENY", Some("TOKEN_ISS_TENANT_MISMATCH"));
                }
                if is_human_subject {
                    if let Some(hp) = human_pid.as_deref() {
                        if !same_human_identity(&init_human, hp) {
                            return ("DENY", Some("TOKEN_ISS_TENANT_MISMATCH"));
                        }
                    }
                }
            }
        }
    } else {
        if profile.require_delegated_user {
            if !is_delegated_user_access_token(claims, &delegated_scp) {
                return ("DENY", Some("INVALID_TOKEN_TYPE"));
            }
        } else if !is_app_only && !is_delegated_user_access_token(claims, &delegated_scp) {
            return ("DENY", Some("INVALID_TOKEN_TYPE"));
        }
        if let Some(oid_str) = claims.get("oid").and_then(|v| v.as_str()) {
            let oid_trimmed = oid_str.trim_matches(' ');
            if oid_trimmed.is_empty()
                || canonicalize_existing_principal(&format!("entra:{}:{}", tid_out, oid_trimmed)).is_err()
            {
                return ("DENY", Some("MISSING_CLAIM"));
            }
        } else if !is_app_only && profile.require_oid {
            return ("DENY", Some("MISSING_CLAIM"));
        }
    }

    ("ALLOW", None)
}

/// Strict raw-JSON entry point preventing serde_json duplicate-key/large-int/1-ULP loss.
pub fn evaluate_token_validation_raw(
    profile: &TokenValidationProfile<'_>,
    raw_header: &str,
    raw_claims: &str,
    signature_valid: bool,
) -> (&'static str, Option<&'static str>) {
    let header_s = match parse_json_strict(raw_header) {
        Ok(s) => s,
        Err(_) => return ("DENY", Some("MISSING_CLAIM")),
    };
    let claims_s = match parse_json_strict(raw_claims) {
        Ok(s) => s,
        Err(_) => return ("DENY", Some("MISSING_CLAIM")),
    };
    if !matches!(header_s, StrictJson::Obj(_)) || !matches!(claims_s, StrictJson::Obj(_)) {
        return ("DENY", Some("MISSING_CLAIM"));
    }
    let header_v = match strict_to_serde(&header_s) {
        Ok(v) => v,
        Err(_) => return ("DENY", Some("MISSING_CLAIM")),
    };
    let claims_v = match strict_to_serde(&claims_s) {
        Ok(v) => v,
        Err(_) => return ("DENY", Some("MISSING_CLAIM")),
    };
    evaluate_token_validation(profile, &header_v, &claims_v, signature_valid)
}

pub fn evaluate_claim_policy_for_domain(
    claims: &Value,
    trust_domain: TrustDomain,
    required_scopes: &[String],
    required_roles: &[String],
    required_groups: &[String],
    denied_groups: &[String],
    absent_groups_means_empty: bool,
) -> (GroupsState, &'static str, Option<&'static str>) {
    let (gs, groups) = resolve_groups_state(claims, absent_groups_means_empty);
    let scopes = parse_exact_scopes_for_domain(claims, trust_domain);
    let roles = parse_exact_roles(claims);

    if (!required_groups.is_empty() || !denied_groups.is_empty()) && gs == GroupsState::Unknown {
        return (gs, "DENY", Some("GROUP_OVERAGE_UNKNOWN"));
    }
    if denied_groups.iter().any(|g| groups.contains(g)) {
        return (gs, "DENY", Some("GROUP_DENIED"));
    }
    if !required_groups.iter().all(|g| groups.contains(g)) {
        return (gs, "DENY", Some("SCOPE_DENIED"));
    }
    if !required_roles.iter().all(|r| roles.contains(r)) {
        return (gs, "DENY", Some("SCOPE_DENIED"));
    }
    if !required_scopes.iter().all(|s| scopes.contains(s)) {
        return (gs, "DENY", Some("SCOPE_DENIED"));
    }
    (gs, "ALLOW", None)
}

pub fn evaluate_claim_policy(
    claims: &Value,
    required_scopes: &[String],
    required_roles: &[String],
    required_groups: &[String],
    denied_groups: &[String],
    absent_groups_means_empty: bool,
) -> (GroupsState, &'static str, Option<&'static str>) {
    evaluate_claim_policy_for_domain(
        claims,
        TrustDomain::ExternalIdp,
        required_scopes,
        required_roles,
        required_groups,
        denied_groups,
        absent_groups_means_empty,
    )
}

// ---------------------------------------------------------------------------
// 12-Step ToolRegistry Decision Ladder Parity
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Default)]
pub struct ToolLadderInput {
    pub tool_name: String,
    pub tool_version: Option<String>,
    pub registered: bool,
    pub revoked: bool,
    pub blocked_deprecated: bool,
    pub admin_access_mode: Option<String>,
    pub expected_sha256: Option<String>,
    pub actual_sha256: Option<String>,
    pub expected_artifact_sha256: Option<String>,
    pub actual_artifact_sha256: Option<String>,
    pub expected_server_identity: Option<String>,
    pub actual_server_identity: Option<String>,
    pub deny_tools: Vec<String>,
    pub deny_access_modes: Vec<String>,
    pub allow_tools: Option<Vec<String>>,
    pub required_scopes: Vec<String>,
    pub required_roles: Vec<String>,
    pub required_groups: Vec<String>,
    pub denied_groups: Vec<String>,
    pub caller_scopes: Vec<String>,
    pub caller_roles: Vec<String>,
    pub caller_groups: Vec<String>,
    pub groups_state: Option<GroupsState>,
    pub has_data_access_policy: bool,
    pub has_privileged_grant: bool,
    pub requires_hitl: bool,
    pub dry_run: bool,
}

fn parse_strict_access_mode(raw: &str) -> Option<&'static str> {
    if !raw.is_ascii() {
        return None;
    }
    match raw.trim_matches(' ').to_ascii_uppercase().as_str() {
        "UNCLASSIFIED" => Some("UNCLASSIFIED"),
        "VERIFIED_READ" => Some("VERIFIED_READ"),
        "SENSITIVE_READ" => Some("SENSITIVE_READ"),
        "MUTATING" => Some("MUTATING"),
        "EXTERNAL_EFFECT" => Some("EXTERNAL_EFFECT"),
        "PRIVILEGED" => Some("PRIVILEGED"),
        _ => None,
    }
}

fn normalize_access_mode(raw: Option<&str>) -> &'static str {
    raw.and_then(parse_strict_access_mode).unwrap_or("UNCLASSIFIED")
}

fn matches_any_tool_pattern(tool_name: &str, qualified_id: &str, patterns: &[String]) -> bool {
    patterns
        .iter()
        .any(|p| glob_match(p, tool_name) || glob_match(p, qualified_id))
}

fn matches_allow_tool_pattern(tool_name: &str, qualified_id: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| {
        if p.contains('@') {
            glob_match(p, qualified_id)
        } else {
            glob_match(p, tool_name)
        }
    })
}

pub fn evaluate_tool_ladder(inp: &ToolLadderInput) -> (&'static str, &'static str, Option<&'static str>) {
    let mode = normalize_access_mode(inp.admin_access_mode.as_deref());
    let ver = inp.tool_version.as_deref().unwrap_or("0.0.0");

    // 1. Revoked / blocked-deprecated
    if inp.revoked || inp.blocked_deprecated {
        return (mode, "DENY", Some("TOOL_REVOKED_DENIED"));
    }
    // 2. Metadata / artifact / server-identity drift (strict 64 lower-hex SHA-256)
    if let Some(exp) = inp.expected_sha256.as_deref() {
        let act = inp.actual_sha256.as_deref().unwrap_or("");
        if !is_valid_sha256_hex_lower(exp)
            || !is_valid_sha256_hex_lower(act)
            || !constant_time_eq(exp.as_bytes(), act.as_bytes())
        {
            return (mode, "DENY", Some("TOOL_DRIFT_DENIED"));
        }
    }
    if let Some(exp) = inp.expected_artifact_sha256.as_deref() {
        let act = inp.actual_artifact_sha256.as_deref().unwrap_or("");
        if !is_valid_sha256_hex_lower(exp)
            || !is_valid_sha256_hex_lower(act)
            || !constant_time_eq(exp.as_bytes(), act.as_bytes())
        {
            return (mode, "DENY", Some("TOOL_DRIFT_DENIED"));
        }
    }
    if let Some(act) = inp.actual_server_identity.as_deref() {
        if act.is_empty() {
            return (mode, "DENY", Some("TOOL_DRIFT_DENIED"));
        }
    }
    if let Some(exp) = inp.expected_server_identity.as_deref() {
        let act = inp.actual_server_identity.as_deref().unwrap_or("");
        if exp.is_empty() || act.is_empty() || !constant_time_eq(exp.as_bytes(), act.as_bytes()) {
            return (mode, "DENY", Some("TOOL_DRIFT_DENIED"));
        }
    }
    // 3. Unregistered, invalid tool name or SemVer version, or UNCLASSIFIED
    if !inp.registered || !is_valid_tool_name(&inp.tool_name) || !is_valid_semver(ver) || mode == "UNCLASSIFIED" {
        return ("UNCLASSIFIED", "DENY", Some("UNCLASSIFIED_DENY"));
    }
    let qid = format!("{}@{}", inp.tool_name, ver);
    // 4. Explicit deny_tools (fail closed on unsupported pattern syntax) / deny_access_modes
    if inp.deny_tools.iter().any(|p| !is_valid_tool_pattern(p)) {
        return (mode, "DENY", Some("ACCESS_MODE_DENIED"));
    }
    if matches_any_tool_pattern(&inp.tool_name, &qid, &inp.deny_tools) {
        return (mode, "DENY", Some("ACCESS_MODE_DENIED"));
    }
    for m in &inp.deny_access_modes {
        match parse_strict_access_mode(m) {
            None => return (mode, "DENY", Some("ACCESS_MODE_DENIED")),
            Some(canon) if canon == mode => return (mode, "DENY", Some("ACCESS_MODE_DENIED")),
            Some(_) => {}
        }
    }
    // 5. allow_tools present (None = unset; Some([]) = deny ALL; invalid pattern fails closed)
    if let Some(allow) = inp.allow_tools.as_ref() {
        if allow.iter().any(|p| !is_valid_tool_pattern(p)) {
            return (mode, "DENY", Some("ALLOWLIST_DENIED"));
        }
        if !matches_allow_tool_pattern(&inp.tool_name, &qid, allow) {
            return (mode, "DENY", Some("ALLOWLIST_DENIED"));
        }
    }
    // 6. Unknown groups on group-gated rule
    let gs = inp.groups_state.unwrap_or(GroupsState::Unknown);
    if (!inp.required_groups.is_empty() || !inp.denied_groups.is_empty()) && gs == GroupsState::Unknown {
        return (mode, "DENY", Some("GROUP_OVERAGE_UNKNOWN"));
    }
    // 7. denied_groups match
    if inp.denied_groups.iter().any(|g| inp.caller_groups.contains(g)) {
        return (mode, "DENY", Some("GROUP_DENIED"));
    }
    // 8. Scopes/roles/groups (MUTATING & EXTERNAL_EFFECT with no configured scope MUST DENY)
    if (mode == "MUTATING" || mode == "EXTERNAL_EFFECT") && inp.required_scopes.is_empty() {
        return (mode, "DENY", Some("SCOPE_DENIED"));
    }
    if !inp.required_scopes.iter().all(|s| inp.caller_scopes.contains(s))
        || !inp.required_roles.iter().all(|r| inp.caller_roles.contains(r))
        || !inp.required_groups.iter().all(|g| inp.caller_groups.contains(g))
    {
        return (mode, "DENY", Some("SCOPE_DENIED"));
    }
    // 9. SENSITIVE_READ affirmative data access policy
    if mode == "SENSITIVE_READ" && !inp.has_data_access_policy {
        return (mode, "DENY", Some("DATA_ACCESS_DENIED"));
    }
    // 10. PRIVILEGED explicit grant
    if mode == "PRIVILEGED" && !inp.has_privileged_grant {
        return (mode, "DENY", Some("ACCESS_MODE_DENIED"));
    }
    // 11. Mode disposition
    match mode {
        "VERIFIED_READ" | "SENSITIVE_READ" => {
            if inp.requires_hitl {
                if inp.dry_run {
                    (mode, "INTERCEPT_SHADOW", None)
                } else {
                    (mode, "REQUIRE_APPROVAL", None)
                }
            } else {
                (mode, "ALLOW_LIVE", None)
            }
        }
        "MUTATING" | "EXTERNAL_EFFECT" | "PRIVILEGED" => {
            if inp.dry_run {
                (mode, "INTERCEPT_SHADOW", None)
            } else if inp.requires_hitl {
                (mode, "REQUIRE_APPROVAL", None)
            } else {
                (mode, "ALLOW_LIVE", None)
            }
        }
        _ => (mode, "DENY", Some("DEFAULT_DENY")),
    }
}

// ---------------------------------------------------------------------------
// Authenticated Approval Envelope & SoD Parity (Hardened)
// ---------------------------------------------------------------------------
pub fn verify_approval_envelope(envelope: &Value, secret: &[u8], expected_kid: &str) -> bool {
    if secret.len() < MIN_HMAC_KEY_BYTES || expected_kid.is_empty() {
        return false;
    }
    let obj = match envelope.as_object() {
        Some(o) => o,
        None => return false,
    };
    // Exact 5-key schema (no unauthenticated extra top-level keys)
    if obj.len() != 5
        || !obj.contains_key("envelope_version")
        || !obj.contains_key("alg")
        || !obj.contains_key("kid")
        || !obj.contains_key("payload")
        || !obj.contains_key("sig")
    {
        return false;
    }
    let ver = match obj.get("envelope_version").and_then(|v| v.as_i64()) {
        Some(1) => 1,
        _ => return false,
    };
    let alg = match obj.get("alg").and_then(|v| v.as_str()) {
        Some("HS256") => "HS256",
        _ => return false,
    };
    let kid = match obj.get("kid").and_then(|v| v.as_str()) {
        Some(k) if constant_time_eq(k.as_bytes(), expected_kid.as_bytes()) => k,
        _ => return false,
    };
    let payload = match obj.get("payload") {
        Some(p) if p.is_object() => p,
        _ => return false,
    };
    let sig_actual = match obj.get("sig").and_then(|v| v.as_str()) {
        Some(s) if is_valid_b64url_nopad(s) => s,
        _ => return false,
    };
    let mut parse_nodes = 5usize; // root + alg + domain + envelope_version + kid
    let strict_payload = match strict_from_serde_depth(payload, 1, &mut parse_nodes) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let mut dump_nodes = 5usize;
    let payload_jcs = match jcs_dumps_strict_depth(&strict_payload, 1, &mut dump_nodes) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let canonical = format!(
        "{{\"alg\":{},\"domain\":{},\"envelope_version\":{},\"kid\":{},\"payload\":{}}}",
        format_jcs_string(alg),
        format_jcs_string(APPROVAL_MAC_DOMAIN),
        ver,
        format_jcs_string(kid),
        payload_jcs,
    );
    let sig_expected = base64url_encode_nopad(&hmac_sha256(secret, canonical.as_bytes()));
    constant_time_eq(sig_expected.as_bytes(), sig_actual.as_bytes())
}

/// Strict raw-JSON approval envelope verifier (never routes untrusted JSON through serde_json::Value).
pub fn verify_approval_envelope_raw(raw_envelope: &str, secret: &[u8], expected_kid: &str) -> bool {
    if secret.len() < MIN_HMAC_KEY_BYTES || expected_kid.is_empty() {
        return false;
    }
    let parsed = match parse_json_strict(raw_envelope) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let pairs = match parsed {
        StrictJson::Obj(p) => p,
        _ => return false,
    };
    if pairs.len() != 5 {
        return false;
    }
    let find = |key: &str| pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v);
    let ver = match find("envelope_version") {
        Some(StrictJson::Int(1)) => 1_i64,
        _ => return false,
    };
    let alg = match find("alg") {
        Some(StrictJson::Str(s)) if s == "HS256" => s.as_str(),
        _ => return false,
    };
    let kid = match find("kid") {
        Some(StrictJson::Str(s)) if constant_time_eq(s.as_bytes(), expected_kid.as_bytes()) => s.as_str(),
        _ => return false,
    };
    let payload = match find("payload") {
        Some(p @ StrictJson::Obj(_)) => p,
        _ => return false,
    };
    let sig_actual = match find("sig") {
        Some(StrictJson::Str(s)) if is_valid_b64url_nopad(s) => s.as_str(),
        _ => return false,
    };
    let mut dump_nodes = 5usize; // root + alg + domain + envelope_version + kid
    let payload_jcs = match jcs_dumps_strict_depth(payload, 1, &mut dump_nodes) {
        Ok(c) => c,
        Err(_) => return false,
    };
    let canonical = format!(
        "{{\"alg\":{},\"domain\":{},\"envelope_version\":{},\"kid\":{},\"payload\":{}}}",
        format_jcs_string(alg),
        format_jcs_string(APPROVAL_MAC_DOMAIN),
        ver,
        format_jcs_string(kid),
        payload_jcs,
    );
    let sig_expected = base64url_encode_nopad(&hmac_sha256(secret, canonical.as_bytes()));
    constant_time_eq(sig_expected.as_bytes(), sig_actual.as_bytes())
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_approval_raw<F, E>(
    raw_envelope: &str,
    secret: &[u8],
    expected_kid: &str,
    computed_action_sha256: &str,
    now_ms: i64,
    requester_principal: &str,
    initiating_human: Option<&str>,
    autonomous_owner: Option<&str>,
    nonce_already_used: bool,
    consume_nonce: F,
    deployment_profile: &str,
    allow_local_self_approval: bool,
    approver_entitled: bool,
) -> (&'static str, Option<&'static str>, bool)
where
    F: FnMut(&str) -> Result<bool, E>,
{
    if !verify_approval_envelope_raw(raw_envelope, secret, expected_kid) {
        return ("DENY", Some("APPROVAL_ENVELOPE_INVALID"), false);
    }
    let env_val = match parse_json_strict(raw_envelope).and_then(|s| strict_to_serde(&s)) {
        Ok(v) => v,
        Err(_) => return ("DENY", Some("APPROVAL_ENVELOPE_INVALID"), false),
    };
    evaluate_approval(
        &env_val,
        secret,
        expected_kid,
        computed_action_sha256,
        now_ms,
        requester_principal,
        initiating_human,
        autonomous_owner,
        nonce_already_used,
        consume_nonce,
        deployment_profile,
        allow_local_self_approval,
        approver_entitled,
    )
}

pub fn evaluate_approval<F, E>(
    envelope: &Value,
    secret: &[u8],
    expected_kid: &str,
    computed_action_sha256: &str,
    now_ms: i64,
    requester_principal: &str,
    initiating_human: Option<&str>,
    autonomous_owner: Option<&str>,
    nonce_already_used: bool,
    mut consume_nonce: F,
    deployment_profile: &str,
    allow_local_self_approval: bool,
    approver_entitled: bool,
) -> (&'static str, Option<&'static str>, bool)
where
    F: FnMut(&str) -> Result<bool, E>,
{
    if !verify_approval_envelope(envelope, secret, expected_kid) {
        return ("DENY", Some("APPROVAL_ENVELOPE_INVALID"), false);
    }
    let payload = &envelope["payload"];
    let approved_sha = match payload.get("action_sha256").and_then(|v| v.as_str()) {
        Some(s) if is_valid_sha256_hex_lower(s) => s,
        _ => return ("DENY", Some("APPROVAL_DIGEST_MISMATCH"), false),
    };
    if !is_valid_sha256_hex_lower(computed_action_sha256)
        || !constant_time_eq(approved_sha.as_bytes(), computed_action_sha256.as_bytes())
    {
        return ("DENY", Some("APPROVAL_DIGEST_MISMATCH"), false);
    }
    if now_ms < 0 {
        return ("DENY", Some("APPROVAL_ENVELOPE_INVALID"), false);
    }
    let exp_ms = match payload
        .get("expires_at_ms")
        .and_then(|v| v.as_str())
        .and_then(|s| parse_canonical_int64(s, false))
    {
        Some(v) => v,
        None => return ("DENY", Some("APPROVAL_ENVELOPE_INVALID"), false),
    };
    if now_ms >= exp_ms {
        return ("DENY", Some("APPROVAL_EXPIRED"), false);
    }
    // Require non-empty control-free nonce (ASCII space trim only)
    let nonce = match payload.get("nonce").and_then(|v| v.as_str()) {
        Some(n) if !has_control_char(n) && !n.trim_matches(' ').is_empty() => n,
        _ => return ("DENY", Some("APPROVAL_ENVELOPE_INVALID"), false),
    };
    if nonce_already_used {
        return ("DENY", Some("APPROVAL_REPLAYED"), false);
    }
    let raw_payload_tid = match payload.get("tenant_id").and_then(|v| v.as_str()) {
        Some(t) if !has_control_char(t) && is_valid_ascii_tenant(t.trim_matches(' ')) => {
            t.trim_matches(' ').to_ascii_lowercase()
        }
        _ => return ("DENY", Some("APPROVAL_ENVELOPE_INVALID"), false),
    };
    // Require non-empty approver_id and canonicalize ALL principals (only None means absent!)
    let raw_approver = match payload.get("approver_id").and_then(|v| v.as_str()) {
        Some(a) if !has_control_char(a) && !a.trim_matches(' ').is_empty() => a,
        _ => return ("DENY", Some("APPROVAL_ENVELOPE_INVALID"), false),
    };
    let approver_id = match canonicalize_existing_principal(raw_approver) {
        Ok(p) => p,
        Err(code) => return ("DENY", Some(code), false),
    };
    let req_id = match canonicalize_existing_principal(requester_principal) {
        Ok(p) => p,
        Err(code) => return ("DENY", Some(code), false),
    };
    let init_h = match initiating_human {
        Some(s) => match canonicalize_existing_principal(s) {
            Ok(p) => Some(p),
            Err(code) => return ("DENY", Some(code), false),
        },
        None => None,
    };
    let owner_p = match autonomous_owner {
        Some(s) => match canonicalize_existing_principal(s) {
            Ok(p) => Some(p),
            Err(code) => return ("DENY", Some(code), false),
        },
        None => None,
    };

    let req_tenant = match principal_tenant(&req_id) {
        Some(t) => t,
        None => return ("DENY", Some("APPROVAL_SOD_VIOLATION"), false),
    };
    if raw_payload_tid != req_tenant {
        return ("DENY", Some("APPROVAL_ENVELOPE_INVALID"), false);
    }
    if !is_human_scheme(&approver_id) || principal_tenant(&approver_id) != Some(req_tenant) {
        return ("DENY", Some("APPROVAL_SOD_VIOLATION"), false);
    }
    if let Some(ih) = init_h.as_deref() {
        if !is_human_scheme(ih) || principal_tenant(ih) != Some(req_tenant) {
            return ("DENY", Some("APPROVAL_SOD_VIOLATION"), false);
        }
    }
    if let Some(op) = owner_p.as_deref() {
        if !is_human_scheme(op) || principal_tenant(op) != Some(req_tenant) {
            return ("DENY", Some("APPROVAL_SOD_VIOLATION"), false);
        }
    }

    let is_solo = deployment_profile == "Solo/Local";
    let nonhuman = !is_human_scheme(&req_id);
    if !is_solo && nonhuman && init_h.is_none() && owner_p.is_none() {
        return ("DENY", Some("APPROVAL_SOD_VIOLATION"), false);
    }
    let conflict = same_human_identity(&approver_id, &req_id)
        || init_h.as_deref().map_or(false, |h| same_human_identity(&approver_id, h))
        || owner_p.as_deref().map_or(false, |o| same_human_identity(&approver_id, o));
    let mut sod_override = false;
    if conflict {
        if is_solo && allow_local_self_approval {
            sod_override = true;
        } else {
            return ("DENY", Some("APPROVAL_SOD_VIOLATION"), false);
        }
    }
    if !approver_entitled {
        return ("DENY", Some("APPROVER_UNENTITLED"), false);
    }
    let kid_part = envelope.get("kid").and_then(|v| v.as_str()).unwrap_or("");
    let norm_nonce = nonce.trim_matches(' ');
    let scoped_nonce = match jcs_dumps_value(&serde_json::json!([raw_payload_tid, kid_part, norm_nonce])) {
        Ok(s) => s,
        Err(_) => return ("DENY", Some("APPROVAL_ENVELOPE_INVALID"), false),
    };
    match consume_nonce(&scoped_nonce) {
        Ok(true) => ("ALLOW", None, sod_override),
        Ok(false) | Err(_) => ("DENY", Some("APPROVAL_REPLAYED"), false),
    }
}
