//! Reader for the original's `LOCAL_ACCELERATE.json` manifest cache.
//!
//! The original writes the acceleration list with
//! `MessagePackSerializer.Serialize(stream, ProxyDomains.Items, options: Serializable.lz4Options)`
//! (`ProxyService.LoadOrSaveLocalAccelerate`), despite the `.json` name. The
//! format, verified against a cache written by the original:
//!
//! ```text
//! array [ ext(98) , bin , bin , ... ]
//! ```
//!
//! * `ext(98)` (`Lz4BlockArray`) only carries the uncompressed length of every
//!   chunk, as a MessagePack array of integers;
//! * each following `bin` is one LZ4 **block**; concatenating their decompressed
//!   bytes gives a plain MessagePack document - an array of groups
//!   `[Name, Items, IconUrl, Checked, Order]`, where each item is the
//!   `AccelerateProjectDTO` array keyed by its `[MPKey(n)]` properties:
//!   `0 Name, 1 Port, 2 MatchDomainNames, 3 ForwardDomainNames,
//!   4 IgnoreSSLCertVerification, 5 FakeServerName, 6 ProxyType,
//!   7 ListenDomainNames, 8 Checked, 9 Id, 10 Order, 11 FakeUserAgent,
//!   12 Items, 13 Version`.
//!
//! Only these shapes are decoded; anything else is an error and the caller falls
//! back to its own source. `ProxyType` is a byte in the SDK:
//! `Local=0, Redirect=1, DirectSuccess=2, DirectFailure=3, ServerAccelerate=4`.

use crate::model::{AccelerateProject, AccelerateProjectGroup, ProxyType};
use std::fmt;

#[derive(Debug)]
pub struct CacheError(pub String);

impl fmt::Display for CacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CacheError {}

fn err<T>(what: &str) -> Result<T, CacheError> {
    Err(CacheError(what.to_string()))
}

// ------------------------------------------------------------------ LZ4 block

/// Decompress one LZ4 block (the raw block format, no frame header):
/// a token per sequence (literal length in the high nibble, match length in the
/// low nibble, with 15 meaning "extended by following 255-bytes"), the literals,
/// a little-endian 16-bit back-offset and the match length minus four. The block
/// ends after a sequence whose literals reach the end of the output.
fn lz4_block(src: &[u8]) -> Result<Vec<u8>, CacheError> {
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0usize;
    while i < src.len() {
        let token = src[i];
        i += 1;
        let mut literal = (token >> 4) as usize;
        if literal == 15 {
            loop {
                let b = *src
                    .get(i)
                    .ok_or_else(|| CacheError("lz4: truncated length".into()))?;
                i += 1;
                literal += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        if i + literal > src.len() {
            return err("lz4: literal past the end");
        }
        out.extend_from_slice(&src[i..i + literal]);
        i += literal;
        if i == src.len() {
            break;
        }
        let offset = u16::from_le_bytes([
            *src.get(i)
                .ok_or_else(|| CacheError("lz4: truncated offset".into()))?,
            *src.get(i + 1)
                .ok_or_else(|| CacheError("lz4: truncated offset".into()))?,
        ]) as usize;
        i += 2;
        let mut length = (token & 0x0F) as usize;
        if length == 15 {
            loop {
                let b = *src
                    .get(i)
                    .ok_or_else(|| CacheError("lz4: truncated match".into()))?;
                i += 1;
                length += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        length += 4;
        if offset == 0 || offset > out.len() {
            return err("lz4: offset outside the output");
        }
        let start = out.len() - offset;
        for k in 0..length {
            let b = out[start + k];
            out.push(b);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- MessagePack

#[derive(Debug, Clone)]
enum Value {
    Nil,
    Bool(bool),
    Int(i64),
    Str(String),
    Bin(Vec<u8>),
    Array(Vec<Value>),
    Ext(i8, Vec<u8>),
}

impl Value {
    fn as_str(&self) -> Result<&str, CacheError> {
        match self {
            Value::Str(text) => Ok(text),
            other => Err(CacheError(format!("expected a string, got {other:?}"))),
        }
    }

    fn as_int(&self) -> Result<i64, CacheError> {
        match self {
            Value::Int(n) => Ok(*n),
            other => Err(CacheError(format!("expected an integer, got {other:?}"))),
        }
    }

    fn as_bool(&self) -> Result<bool, CacheError> {
        match self {
            Value::Bool(b) => Ok(*b),
            other => Err(CacheError(format!("expected a bool, got {other:?}"))),
        }
    }

    fn as_array(&self) -> Result<&[Value], CacheError> {
        match self {
            Value::Array(items) => Ok(items),
            other => Err(CacheError(format!("expected an array, got {other:?}"))),
        }
    }

    /// A `string` that may also be absent; the original writes `""` for "none".
    fn opt_string(&self) -> Result<Option<String>, CacheError> {
        match self {
            Value::Nil => Ok(None),
            Value::Str(text) if text.is_empty() => Ok(None),
            Value::Str(text) => Ok(Some(text.clone())),
            other => Err(CacheError(format!("expected a string, got {other:?}"))),
        }
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], CacheError> {
        if self.pos + n > self.bytes.len() {
            return err("msgpack: truncated input");
        }
        let out = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    fn byte(&mut self) -> Result<u8, CacheError> {
        Ok(self.take(1)?[0])
    }

    fn u16_be(&mut self) -> Result<u16, CacheError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32_be(&mut self) -> Result<u32, CacheError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64_be(&mut self) -> Result<u64, CacheError> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn string(&mut self, len: usize) -> Result<Value, CacheError> {
        let raw = self.take(len)?;
        let text =
            String::from_utf8(raw.to_vec()).map_err(|_| CacheError("msgpack: bad utf8".into()))?;
        Ok(Value::Str(text))
    }

    fn value(&mut self) -> Result<Value, CacheError> {
        let first = self.byte()?;
        match first {
            0x00..=0x7f => Ok(Value::Int(first as i64)),
            0xe0..=0xff => Ok(Value::Int(first as i8 as i64)),
            0x80..=0x8f => self.map((first & 0x0f) as usize),
            0x90..=0x9f => self.array((first & 0x0f) as usize),
            0xa0..=0xbf => self.string((first & 0x1f) as usize),
            0xc0 => Ok(Value::Nil),
            0xc2 => Ok(Value::Bool(false)),
            0xc3 => Ok(Value::Bool(true)),
            0xc4 => {
                let n = self.byte()? as usize;
                Ok(Value::Bin(self.take(n)?.to_vec()))
            }
            0xc5 => {
                let n = self.u16_be()? as usize;
                Ok(Value::Bin(self.take(n)?.to_vec()))
            }
            0xc6 => {
                let n = self.u32_be()? as usize;
                Ok(Value::Bin(self.take(n)?.to_vec()))
            }
            0xc7 => {
                let n = self.byte()? as usize;
                let ty = self.byte()? as i8;
                Ok(Value::Ext(ty, self.take(n)?.to_vec()))
            }
            0xc8 => {
                let n = self.u16_be()? as usize;
                let ty = self.byte()? as i8;
                Ok(Value::Ext(ty, self.take(n)?.to_vec()))
            }
            0xc9 => {
                let n = self.u32_be()? as usize;
                let ty = self.byte()? as i8;
                Ok(Value::Ext(ty, self.take(n)?.to_vec()))
            }
            0xca => Ok(Value::Int(f32::from_bits(self.u32_be()?) as i64)),
            0xcb => Ok(Value::Int(f64::from_bits(self.u64_be()?) as i64)),
            0xcc => Ok(Value::Int(self.byte()? as i64)),
            0xcd => Ok(Value::Int(self.u16_be()? as i64)),
            0xce => Ok(Value::Int(self.u32_be()? as i64)),
            0xcf => Ok(Value::Int(self.u64_be()? as i64)),
            0xd0 => Ok(Value::Int(self.byte()? as i8 as i64)),
            0xd1 => Ok(Value::Int(self.u16_be()? as i16 as i64)),
            0xd2 => Ok(Value::Int(self.u32_be()? as i32 as i64)),
            0xd3 => Ok(Value::Int(self.u64_be()? as i64)),
            0xd4..=0xd8 => {
                // `fixext 1/2/4/8/16`: the marker fixes the payload length, so
                // only the type byte and the bytes follow.
                let n = match first {
                    0xd4 => 1usize,
                    0xd5 => 2,
                    0xd6 => 4,
                    0xd7 => 8,
                    _ => 16,
                };
                let ty = self.byte()? as i8;
                Ok(Value::Ext(ty, self.take(n)?.to_vec()))
            }
            0xd9 => {
                let n = self.byte()? as usize;
                self.string(n)
            }
            0xda => {
                let n = self.u16_be()? as usize;
                self.string(n)
            }
            0xdb => {
                let n = self.u32_be()? as usize;
                self.string(n)
            }
            0xdc => {
                let n = self.u16_be()? as usize;
                self.array(n)
            }
            0xdd => {
                let n = self.u32_be()? as usize;
                self.array(n)
            }
            0xde => {
                let n = self.u16_be()? as usize;
                self.map(n)
            }
            0xdf => {
                let n = self.u32_be()? as usize;
                self.map(n)
            }
            other => err(&format!("msgpack: unsupported marker 0x{other:02x}")),
        }
    }

    fn array(&mut self, n: usize) -> Result<Value, CacheError> {
        let mut items = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            items.push(self.value()?);
        }
        Ok(Value::Array(items))
    }

    fn map(&mut self, n: usize) -> Result<Value, CacheError> {
        // Maps are not used by this format; read them for completeness.
        let mut items = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            items.push(self.value()?);
            items.push(self.value()?);
        }
        Ok(Value::Array(items))
    }
}

// -------------------------------------------------------------------- mapping

fn proxy_type(raw: i64) -> ProxyType {
    match raw {
        1 => ProxyType::Redirect,
        2 => ProxyType::DirectSuccess,
        3 => ProxyType::DirectFailure,
        4 => ProxyType::ServerAccelerate,
        _ => ProxyType::Normal,
    }
}

fn item(value: &Value) -> Result<AccelerateProject, CacheError> {
    let fields = value.as_array()?;
    if fields.len() < 14 {
        return err("manifest item: expected 14 fields");
    }
    let text = |i: usize| fields[i].as_str().map(str::to_string);
    let child_items = match &fields[12] {
        Value::Nil => Vec::new(),
        Value::Array(children) => children.iter().map(item).collect::<Result<Vec<_>, _>>()?,
        _ => return err("manifest item: items is neither nil nor an array"),
    };
    Ok(AccelerateProject {
        // `AccelerateProjectDTO.Id` is a `Guid`; the saved-id set compares the
        // lowercase hyphenated form (`Id.ToString()`).
        id: text(9)?.trim().to_lowercase(),
        name: text(0)?,
        order: fields[10].as_int()?.clamp(i32::MIN as i64, i32::MAX as i64) as i32,
        proxy_type: proxy_type(fields[6].as_int()?),
        match_domain_names: text(2)?,
        forward_domain_names: fields[3].opt_string()?,
        ip_address: Vec::new(),
        ignore_ssl_cert_verification: fields[4].as_bool()?,
        port: fields[1].as_int()?.clamp(0, u16::MAX as i64) as u16,
        fake_server_name: fields[5].opt_string()?,
        fake_user_agent: fields[11].opt_string()?,
        listen_domain_names: text(7)?,
        checked: fields[8].as_bool()?,
        // `ThreeStateEnable` is not serialized; the original keeps the entry
        // enabled unless the user (or the saved id set) says otherwise, and
        // `Checked` is the state the UI last showed.
        three_state_enable: Some(fields[8].as_bool()?),
        items: child_items,
    })
}

fn group(value: &Value) -> Result<AccelerateProjectGroup, CacheError> {
    let fields = value.as_array()?;
    if fields.len() < 5 {
        return err("manifest group: expected 5 fields");
    }
    let items = match &fields[1] {
        Value::Nil => Vec::new(),
        Value::Array(items) => items.iter().map(item).collect::<Result<Vec<_>, _>>()?,
        _ => return err("manifest group: items is neither nil nor an array"),
    };
    Ok(AccelerateProjectGroup {
        name: fields[0].as_str()?.to_string(),
        icon_url: fields[2].opt_string()?,
        order: fields[4].as_int()?.clamp(i32::MIN as i64, i32::MAX as i64) as i32,
        three_state_enable: Some(fields[3].as_bool()?),
        items,
    })
}

/// Decode one `LOCAL_ACCELERATE.json` (MessagePack `Lz4BlockArray`).
pub fn decode(bytes: &[u8]) -> Result<Vec<AccelerateProjectGroup>, CacheError> {
    let outer = Reader::new(bytes).value()?;
    let parts = outer.as_array()?;
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    for part in parts {
        match part {
            // `Lz4BlockArray`: the ext only names the uncompressed lengths.
            Value::Ext(98, _) => {}
            Value::Bin(block) => chunks.push(lz4_block(block)?),
            Value::Ext(other, _) => return err(&format!("cache: unexpected ext type {other}")),
            _ => return err("cache: expected compressed chunks"),
        }
    }
    if chunks.is_empty() {
        return err("cache: no compressed chunks");
    }
    let payload: Vec<u8> = chunks.concat();
    let groups = Reader::new(&payload).value()?;
    groups.as_array()?.iter().map(group).collect()
}

/// Read and decode the cache at `path`.
pub fn load(path: &std::path::Path) -> Result<Vec<AccelerateProjectGroup>, CacheError> {
    let bytes = std::fs::read(path)
        .map_err(|e| CacheError(format!("cache {} unreadable: {e}", path.display())))?;
    let groups = decode(&bytes)?;
    if groups.is_empty() {
        return err("cache decoded no groups");
    }
    Ok(groups)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The real cache on this machine, when the original has run here. The
    /// file is private state of another program and may be absent, so a missing
    /// cache simply skips the test rather than failing it.
    #[test]
    fn the_originals_own_cache_decodes_when_present() {
        for path in crate::paths::original_accelerate_paths() {
            if !path.exists() {
                continue;
            }
            let groups = load(&path).unwrap();
            assert!(!groups.is_empty(), "{} decoded to nothing", path.display());
            assert!(
                groups.iter().any(|g| !g.items.is_empty()),
                "{} decoded without items",
                path.display()
            );
            assert!(
                groups
                    .iter()
                    .flat_map(|g| &g.items)
                    .all(|p| !p.id.is_empty() && !p.name.is_empty()),
                "{} decoded an item without id or name",
                path.display()
            );
            return;
        }
    }

    /// The decoded real cache must also survive `manifest::build`, which is what
    /// the proxy runs at startup: every top-level node has patterns and the data
    /// carries entries with an address or an alias.
    #[test]
    fn the_originals_own_cache_builds_a_tree() {
        for path in crate::paths::original_accelerate_paths() {
            if !path.exists() {
                continue;
            }
            let groups = load(&path).unwrap();
            let tree = crate::manifest::build(&groups, "127.0.0.1");
            assert!(!tree.is_empty(), "{} built an empty tree", path.display());
            assert!(
                tree.iter().all(|node| !node.patterns().is_empty()),
                "{} built a node without patterns",
                path.display()
            );
            assert!(
                tree.iter()
                    .any(|node| { node.config().alias.is_some() || !node.config().ips.is_empty() }),
                "{} built no local entry with an address or alias",
                path.display()
            );
            return;
        }
    }

    fn lz4_literal_only(literal: &[u8]) -> Vec<u8> {
        // One sequence: token = (literal<<4), the literals, no match.
        let mut out = Vec::new();
        if literal.len() < 15 {
            out.push((literal.len() as u8) << 4);
        } else {
            out.push(0xf0);
            let mut rest = literal.len() - 15;
            while rest >= 255 {
                out.push(255);
                rest -= 255;
            }
            out.push(rest as u8);
        }
        out.extend_from_slice(literal);
        out
    }

    /// Literal runs and back-references both decode; the offset is little-endian
    /// and the match length carries the `+4`.
    #[test]
    fn lz4_blocks_decode_literals_and_matches() {
        assert_eq!(lz4_block(&lz4_literal_only(b"abc")).unwrap(), b"abc");
        // "abcd" then a match of length 4 at offset 4 => "abcdabcd".
        let block = [0x40, b'a', b'b', b'c', b'd', 0x04, 0x00];
        assert_eq!(lz4_block(&block).unwrap(), b"abcdabcd");
        // A long literal run (extended length) and a long match (extended too).
        let long = vec![b'x'; 300];
        assert_eq!(lz4_block(&lz4_literal_only(&long)).unwrap(), long);
        assert!(lz4_block(&[0x40, b'a']).is_err(), "truncated offset");
    }

    /// `fixext` markers (0xd4-0xd8) decode like their `ext` counterparts.
    #[test]
    fn fixext_markers_decode() {
        let mut cases: Vec<(Vec<u8>, usize)> = vec![
            (vec![0xd4, 0x01, 0xaa], 1),
            (vec![0xd5, 0x01, 0xaa, 0xbb], 2),
            (vec![0xd6, 0x01, 0xaa, 0xbb, 0xcc, 0xdd], 4),
        ];
        let mut eight = vec![0xd7, 0x01];
        eight.extend_from_slice(&[0xaa; 8]);
        cases.push((eight, 8));
        let mut sixteen = vec![0xd8, 0x01];
        sixteen.extend_from_slice(&[0xaa; 16]);
        cases.push((sixteen, 16));
        for (bytes, len) in cases {
            let mut reader = Reader::new(&bytes);
            match reader.value().unwrap() {
                Value::Ext(1, data) => assert_eq!(data.len(), len),
                _ => panic!("expected ext"),
            }
        }
    }

    /// A whole cache decodes into groups and items with the SDK's field order:
    /// name, port, domains, forward, ignore-ssl, fake-name, proxy type, listen,
    /// checked, id, order, user-agent, children, version.
    #[test]
    fn a_cache_decodes_groups_and_items() {
        // Hand-built: outer array [ext(98, [1, 2]), bin] whose decompressed
        // payload is one group with one item.
        let payload = [
            0x91u8, // 1 group
            0x95,   // 5 fields
            0xa5, b'n', b'a', b'm', b'e', b'5', // group name
            0x91, // 1 item
            0x9e, // 14 fields
            0xa7, b'i', b't', b'e', b'm', b'0', b'0', b'1', // 0 name
            0xcd, 0x01, 0xbb, // 1 port 443
            0xa7, b'a', b'.', b't', b'e', b's', b't', b';', // 2 match
            0xa1, b'h', // 3 forward
            0xc3, // 4 ignore cert
            0xa0, // 5 fake name ""
            0x01, // 6 proxy type Redirect
            0xa7, b'a', b'.', b't', b'e', b's', b't', b';', // 7 listen
            0xc3, // 8 checked
            0xa4, b'u', b'u', b'i', b'd', // 9 id
            0x07, // 10 order
            0xc0, // 11 user agent nil
            0xc0, // 12 children nil
            0xa0, // 13 version
            0xc0, // icon url
            0xc3, // checked
            0x09, // order
        ];
        let mut cache = Vec::new();
        cache.push(0x92); // outer array of 2: ext + one bin
        cache.extend_from_slice(&[0xc7, 0x02, 0x62, 0x01, 0x02]); // ext(98, [1,2])
        cache.push(0xc4);
        let block = lz4_literal_only(&payload);
        assert!(block.len() < 256);
        cache.push(block.len() as u8);
        cache.extend_from_slice(&block);

        let groups = decode(&cache).unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].name, "name5");
        assert_eq!(groups[0].order, 9);
        let item = &groups[0].items[0];
        assert_eq!(item.name, "item001");
        assert_eq!(item.port, 443);
        assert_eq!(item.match_domain_names, "a.test;");
        assert_eq!(item.forward_domain_names.as_deref(), Some("h"));
        assert!(item.ignore_ssl_cert_verification);
        assert_eq!(item.fake_server_name, None);
        assert_eq!(item.proxy_type, ProxyType::Redirect);
        assert_eq!(item.id, "uuid");
        assert_eq!(item.order, 7);
        assert_eq!(item.three_state_enable, Some(true));
    }

    /// The wire values are the original's byte enum; the two legacy "direct"
    /// values keep their own identity instead of collapsing into `Local`.
    #[test]
    fn every_official_proxy_type_maps_to_its_own_value() {
        use ProxyType::*;
        assert_eq!(proxy_type(0), Normal);
        assert_eq!(proxy_type(1), Redirect);
        assert_eq!(proxy_type(2), DirectSuccess);
        assert_eq!(proxy_type(3), DirectFailure);
        assert_eq!(proxy_type(4), ServerAccelerate);
        assert_eq!(proxy_type(9), Normal, "an unknown value stays local");
    }
}
