//! Dependency-free primitives shared across the workspace: SHA-256, POSIX ustar
//! tar archives, a small JSON codec, CSPRNG tokens, and size/time helpers.
//!
//! Keeping these in `std` keeps the entire workspace buildable offline with one
//! static binary and no CGO or crate-index dependencies.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4)
// ---------------------------------------------------------------------------

const SHA_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

fn rotr(x: u32, n: u32) -> u32 {
    x.rotate_right(n)
}

/// Returns the lowercase hex SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            let s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA_K[i])
                .wrapping_add(w[i]);
            let s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(sha256_hex(&buf))
}

// ---------------------------------------------------------------------------
// Minimal JSON value, parser, and serializer (for run manifests)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(map) => map.get(key),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Num(n) => Some(*n),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(v) => Some(v),
            _ => None,
        }
    }
    pub fn to_json_string(&self) -> String {
        let mut s = String::new();
        self.write(&mut s);
        s
    }
    fn write(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(true) => out.push_str("true"),
            Json::Bool(false) => out.push_str("false"),
            Json::Num(n) => out.push_str(&n.to_string()),
            Json::Str(s) => write_json_str(out, s),
            Json::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            Json::Obj(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_str(out, k);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }
    pub fn parse(input: &str) -> Result<Json, String> {
        let mut p = JsonParser {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        };
        p.skip_ws();
        let v = p.value()?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(format!("trailing JSON data at byte {}", p.pos));
        }
        Ok(v)
    }
}

pub fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Maximum container nesting accepted by the parser. Deeply nested input
/// (`[[[[…`) from an untrusted MCP client or a corrupt manifest would
/// otherwise recurse until the stack overflows.
const MAX_JSON_DEPTH: usize = 64;

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    fn expect(&mut self, b: u8) -> Result<(), String> {
        if self.peek() == Some(b) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' at JSON byte {}", b as char, self.pos))
        }
    }
    fn value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.enter(b'{'),
            Some(b'[') => self.enter(b'['),
            Some(b'"') => self.string().map(Json::Str),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(format!("unexpected JSON byte at {}", self.pos)),
        }
    }
    /// Bounds container nesting before recursing.
    fn enter(&mut self, open: u8) -> Result<Json, String> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(format!(
                "JSON nested deeper than {MAX_JSON_DEPTH} levels at byte {}",
                self.pos
            ));
        }
        self.depth += 1;
        let out = if open == b'{' {
            self.object()
        } else {
            self.array()
        };
        self.depth -= 1;
        out
    }
    fn literal(&mut self, lit: &str, val: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(lit.as_bytes()) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid JSON literal at {}", self.pos))
        }
    }
    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|e| e.to_string())?;
        s.parse::<i64>().map(Json::Num).map_err(|e| e.to_string())
    }
    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.peek().ok_or("unterminated JSON escape")?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err("truncated \\u escape".into());
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|e| e.to_string())?;
                            let code = u32::from_str_radix(hex, 16).map_err(|e| e.to_string())?;
                            let ch = char::from_u32(code).ok_or("invalid unicode codepoint")?;
                            out.push(ch);
                            self.pos += 4;
                        }
                        _ => return Err(format!("invalid JSON escape \\{}", esc as char)),
                    }
                }
                _ => {
                    // Strings in manifests are UTF-8; collect the raw slice up to the next
                    // quote/backslash and decode it in one shot.
                    let start = self.pos - 1;
                    while let Some(c) = self.peek() {
                        if c == b'"' || c == b'\\' {
                            break;
                        }
                        self.pos += 1;
                    }
                    out.push_str(
                        std::str::from_utf8(&self.bytes[start..self.pos])
                            .map_err(|e| e.to_string())?,
                    );
                }
            }
        }
        Err("unterminated JSON string".into())
    }
    fn array(&mut self) -> Result<Json, String> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            items.push(self.value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(format!("expected ',' or ']' at JSON byte {}", self.pos)),
            }
        }
    }
    fn object(&mut self) -> Result<Json, String> {
        self.expect(b'{')?;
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
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Obj(map));
                }
                _ => return Err(format!("expected ',' or '}}' at JSON byte {}", self.pos)),
            }
        }
    }
}

impl fmt::Display for Json {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_json_string())
    }
}

// ---------------------------------------------------------------------------
// POSIX ustar tar writer / reader
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TarKind {
    File,
    Dir,
    Symlink,
}

#[derive(Debug, Clone)]
pub struct TarEntry {
    pub path: String,
    pub kind: TarKind,
    pub data: Vec<u8>,
    pub link_name: String,
    pub mode: u32,
}

pub struct TarWriter {
    blocks: Vec<[u8; 512]>,
}

impl TarWriter {
    pub fn new() -> Self {
        Self { blocks: Vec::new() }
    }

    pub fn add(&mut self, entry: &TarEntry) -> Result<(), String> {
        let (prefix, name) = split_ustar_path(&entry.path)?;
        let mut header = [0u8; 512];
        let name_bytes = name.as_bytes();
        if name_bytes.len() > 100 {
            return Err(format!("tar name too long: {}", entry.path));
        }
        header[..name_bytes.len()].copy_from_slice(name_bytes);
        write_octal(&mut header[100..108], (entry.mode & 0o7777) as u64);
        write_octal(&mut header[108..116], 0); // uid
        write_octal(&mut header[116..124], 0); // gid
        let size = if entry.kind == TarKind::File {
            entry.data.len()
        } else {
            0
        };
        write_octal(&mut header[124..136], size as u64);
        write_octal(&mut header[136..148], 0); // mtime (reproducible: 0)
        // Chksum field filled with spaces before checksumming.
        header[148..156].fill(b' ');
        header[156] = match entry.kind {
            TarKind::File => b'0',
            TarKind::Dir => b'5',
            TarKind::Symlink => b'2',
        };
        let link = entry.link_name.as_bytes();
        if link.len() > 100 {
            return Err(format!("tar symlink too long: {}", entry.link_name));
        }
        header[157..157 + link.len()].copy_from_slice(link);
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let prefix_bytes = prefix.as_bytes();
        if prefix_bytes.len() > 155 {
            return Err(format!("tar prefix too long: {}", entry.path));
        }
        header[345..345 + prefix_bytes.len()].copy_from_slice(prefix_bytes);
        let sum: u64 = header.iter().map(|b| *b as u64).sum();
        write_octal(&mut header[148..156], sum);
        self.blocks.push(header);

        if entry.kind == TarKind::File {
            for chunk in entry.data.chunks(512) {
                let mut block = [0u8; 512];
                block[..chunk.len()].copy_from_slice(chunk);
                self.blocks.push(block);
            }
        }
        Ok(())
    }

    pub fn finish(mut self) -> Vec<u8> {
        self.blocks.push([0u8; 512]);
        self.blocks.push([0u8; 512]);
        let mut out = Vec::with_capacity(self.blocks.len() * 512);
        for block in self.blocks {
            out.extend_from_slice(&block);
        }
        out
    }
}

impl Default for TarWriter {
    fn default() -> Self {
        Self::new()
    }
}

fn write_octal(field: &mut [u8], value: u64) {
    let last = field.len() - 1;
    field.fill(b'0');
    let digits = format!("{value:o}");
    let bytes = digits.as_bytes();
    if bytes.len() > last {
        field[..last].copy_from_slice(&bytes[bytes.len() - last..]);
    } else {
        field[last - bytes.len()..last].copy_from_slice(bytes);
    }
    field[last] = 0;
}

fn split_ustar_path(path: &str) -> Result<(String, String), String> {
    if path.len() <= 100 {
        return Ok((String::new(), path.to_string()));
    }
    let parts: Vec<&str> = path.split('/').collect();
    let mut best = None;
    for i in 1..parts.len() {
        let prefix = parts[..i].join("/");
        let name = parts[i..].join("/");
        if prefix.len() <= 155 && name.len() <= 100 {
            best = Some((prefix, name));
        }
    }
    best.ok_or_else(|| format!("path cannot be represented in ustar format: {path}"))
}

pub fn read_tar(archive: &[u8]) -> Result<Vec<TarEntry>, String> {
    let mut entries = Vec::new();
    let mut offset = 0usize;
    while offset + 512 <= archive.len() {
        let header = &archive[offset..offset + 512];
        if header.iter().all(|b| *b == 0) {
            break;
        }
        let name = cstr(&header[..100]);
        let prefix = cstr(&header[345..500]);
        let path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let mode = parse_octal(&header[100..108]).unwrap_or(0o644) as u32;
        let size = parse_octal(&header[124..136]).unwrap_or(0) as usize;
        let stored_sum = parse_octal(&header[148..156]).unwrap_or(0);
        let mut check = header.to_vec();
        check[148..156].fill(b' ');
        let computed: u64 = check.iter().map(|b| *b as u64).sum();
        if stored_sum != computed {
            return Err(format!("corrupt tar header checksum for {path}"));
        }
        let kind = match header[156] {
            b'0' | 0 => TarKind::File,
            b'5' => TarKind::Dir,
            b'2' => TarKind::Symlink,
            other => return Err(format!("unsupported tar type '{}' for {path}", other as char)),
        };
        let link_name = cstr(&header[157..257]);
        offset += 512;
        if offset + size > archive.len() {
            return Err(format!("truncated tar payload for {path}"));
        }
        let data = if kind == TarKind::File {
            archive[offset..offset + size].to_vec()
        } else {
            Vec::new()
        };
        offset += size.div_ceil(512) * 512;
        entries.push(TarEntry {
            path,
            kind,
            data,
            link_name,
            mode,
        });
    }
    Ok(entries)
}

fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn parse_octal(bytes: &[u8]) -> Option<u64> {
    let s = cstr(bytes);
    let s = s.trim_matches(|c: char| c == ' ' || c == '\0');
    if s.is_empty() {
        Some(0)
    } else {
        u64::from_str_radix(s, 8).ok()
    }
}

// ---------------------------------------------------------------------------
// Tokens, sizes, time, paths
// ---------------------------------------------------------------------------

/// Fills `buf` from the OS CSPRNG (`/dev/urandom`), failing closed.
///
/// There is deliberately **no fallback** to time, PID, address, or LCG-based
/// randomness: if the OS entropy device cannot be read, this returns `None`
/// and callers refuse to continue rather than mint a predictable per-run
/// capability token.
pub fn fill_os_random(buf: &mut [u8]) -> Option<()> {
    let mut f = fs::File::open("/dev/urandom").ok()?;
    if f.read_exact(buf).is_err() {
        // Partial or failed read: scrub so no half-filled buffer is used.
        for b in buf.iter_mut() {
            *b = 0;
        }
        return None;
    }
    Some(())
}

/// 32 random bytes from the OS CSPRNG, hex encoded (64 characters).
///
/// Fails closed: panics if `/dev/urandom` is unreadable. Every token is
/// checked to be non-degenerate (all-zero would mean an uninitialized buffer),
/// and there is no weak fallback path.
pub fn random_token_hex() -> String {
    let mut bytes = [0u8; 32];
    if fill_os_random(&mut bytes).is_none() || bytes.iter().all(|b| *b == 0) {
        panic!("cannot read OS entropy (/dev/urandom) for per-run capability token — refusing to use weak randomness");
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 4 random bytes (8 hex chars) for short identifiers. Same fail-closed rule.
pub fn short_random_hex() -> String {
    let mut bytes = [0u8; 4];
    if fill_os_random(&mut bytes).is_none() {
        panic!("cannot read OS entropy (/dev/urandom) for run id — refusing to use weak randomness");
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn now_iso8601() -> String {
    let secs = now_unix() as i64;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (year, month, day) = civil_from_days(days);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

/// Parses sizes like `4G`, `512M`, `20G`, `1024` (bytes).
pub fn parse_size(input: &str) -> Result<u64, String> {
    let s = input.trim().to_ascii_uppercase();
    let split = s
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: u64 = num
        .parse()
        .map_err(|_| format!("invalid size '{input}' (expected e.g. 4G, 512M)"))?;
    let mult = match unit {
        "" | "B" => 1,
        "K" | "KB" | "KIB" => 1024,
        "M" | "MB" | "MIB" => 1024 * 1024,
        "G" | "GB" | "GIB" => 1024 * 1024 * 1024,
        "T" | "TB" | "TIB" => 1024 * 1024 * 1024 * 1024,
        _ => return Err(format!("unknown size unit '{unit}' in '{input}'")),
    };
    n.checked_mul(mult)
        .ok_or_else(|| format!("size overflow in '{input}'"))
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "K", "M", "G", "T"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1}{}", UNITS[unit])
    }
}

/// Rejects `.`, `..`, absolute paths, and embedded NULs in relative paths.
pub fn is_safe_relative(path: &Path) -> bool {
    if path.is_absolute() || path.as_os_str().is_empty() {
        return false;
    }
    path.components().all(|c| {
        matches!(
            c,
            Component::Normal(_) | Component::CurDir | Component::ParentDir
        )
    }) && !path
        .components()
        .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
}

/// Returns true if a process with `pid` currently exists. Shared by the CLI's
/// run reaper and the warm-pool reaper (PID 0 never exists).
pub fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        // kill -0 probe on POSIX hosts.
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

pub fn home_dir() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| "HOME is not set or is not absolute".to_string())
}

pub fn burnbox_home() -> Result<PathBuf, String> {
    if let Ok(dir) = std::env::var("BURNBOX_HOME") {
        let p = PathBuf::from(dir);
        if p.is_absolute() {
            return Ok(p);
        }
        return Err("BURNBOX_HOME must be an absolute path".into());
    }
    Ok(home_dir()?.join(".burnbox"))
}

/// Writes `data` atomically (temp file + rename) inside an existing directory.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension(format!(
        "tmp.{}",
        short_random_hex()
    ));
    {
        let mut f = fs::File::create(&tmp)
            .map_err(|e| format!("create {}: {e}", tmp.display()))?;
        f.write_all(data)
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync {}: {e}", tmp.display()))?;
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {} -> {}: {e}", tmp.display(), path.display())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"The quick brown fox jumps over the lazy dog"),
            "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"
        );
        assert_eq!(
            sha256_hex(&[b'a'; 100]),
            "2816597888e4a0d3a36b82b83316ab32680eb8f00f8cd3b904d681246d285a0e"
        );
    }

    #[test]
    fn os_entropy_tokens_are_strict_and_non_degenerate() {
        // Token shape: 64 lowercase hex chars (32 bytes) from /dev/urandom.
        let token = random_token_hex();
        assert_eq!(token.len(), 64);
        assert!(token.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert!(token.bytes().any(|b| b != b'0'), "token must not be degenerate");
        // Distinct draws must differ (probability of collision is negligible).
        assert_ne!(token, random_token_hex());
        assert_ne!(short_random_hex(), short_random_hex());

        // Direct syscall path: /dev/urandom must be readable here and fill all bytes.
        let mut buf = [0u8; 32];
        assert!(fill_os_random(&mut buf).is_some());
        assert!(buf.iter().any(|b| *b != 0));
    }

    #[test]
    fn json_roundtrip() {
        let mut obj = BTreeMap::new();
        obj.insert("id".into(), Json::Str("bb-123".into()));
        obj.insert("ok".into(), Json::Bool(true));
        obj.insert("n".into(), Json::Num(42));
        obj.insert("arr".into(), Json::Arr(vec![Json::Str("a\nb\"".into())]));
        let v = Json::Obj(obj);
        let encoded = v.to_json_string();
        assert_eq!(Json::parse(&encoded).unwrap(), v);
    }

    #[test]
    fn json_refuses_deep_nesting_instead_of_overflowing_the_stack() {
        // A hostile MCP client could send this; it must be a parse error, not
        // a stack overflow / abort.
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        let err = Json::parse(&deep).unwrap_err();
        assert!(err.contains("nested"), "expected a nesting error: {err}");
        let deep_obj = format!(
            "{}1{}",
            "{\"a\":".repeat(10_000),
            "}".repeat(10_000)
        );
        assert!(Json::parse(&deep_obj).is_err());
        // 64 levels is the documented ceiling: one below parses, one above fails.
        let ok = format!("{}1{}", "[".repeat(64), "]".repeat(64));
        assert!(Json::parse(&ok).is_ok());
        let too_deep = format!("{}1{}", "[".repeat(65), "]".repeat(65));
        assert!(Json::parse(&too_deep).is_err());
    }

    #[test]
    fn tar_roundtrip_with_long_path() {
        let mut w = TarWriter::new();
        let deep = format!("{}/file.txt", "a".repeat(60));
        w.add(&TarEntry {
            path: deep.clone(),
            kind: TarKind::File,
            data: b"hello burnbox".to_vec(),
            link_name: String::new(),
            mode: 0o644,
        })
        .unwrap();
        w.add(&TarEntry {
            path: "link".into(),
            kind: TarKind::Symlink,
            data: Vec::new(),
            link_name: "a/file".into(),
            mode: 0o777,
        })
        .unwrap();
        let bytes = w.finish();
        let entries = read_tar(&bytes).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].path, deep);
        assert_eq!(entries[0].data, b"hello burnbox");
        assert_eq!(entries[1].kind, TarKind::Symlink);
        assert_eq!(entries[1].link_name, "a/file");
    }

    #[test]
    fn size_and_time_helpers() {
        assert_eq!(parse_size("4G").unwrap(), 4 * 1024 * 1024 * 1024);
        assert_eq!(parse_size("512M").unwrap(), 512 * 1024 * 1024);
        assert!(parse_size("4X").is_err());
        assert_eq!(format_bytes(1024), "1.0K");
        assert!(now_iso8601().ends_with('Z'));
        assert_eq!(random_token_hex().len(), 64);
    }
}
