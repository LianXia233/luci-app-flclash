//! Domain/IP matchers and rule-list loaders.
//!
//! Supported inputs, matching the formats AtomDNS accepts for its rule
//! sources:
//!   * sing-box binary rule sets (`.srs`, versions 1–5, domain/IP rules),
//!   * Clash rule lists (`payload:`, `DOMAIN-SUFFIX,x,DIRECT`, …),
//!   * plain domain lists (`domain:` / `full:` / `keyword:` / `regexp:`),
//!   * hosts lines (`0.0.0.0 ads.example`) and AdGuard `||ads.example^`.
//!
//! The `.srs` reader decodes the little-endian succinct set used for domain
//! rules; it is self-contained so the router never needs `sing-box` at run
//! time to use the bundled CN rule sets.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use flate2::read::ZlibDecoder;
use regex::Regex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleKind {
    Exact,
    Suffix,
    Keyword,
    Regex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// Resolve through the domestic group.
    Domestic,
    /// Resolve through the foreign group (core / proxy).
    Foreign,
    /// Answer NXDOMAIN.
    Reject,
    /// Answer NXDOMAIN and count as ad blocking.
    Adblock,
}

pub fn normalize_domain(name: &str) -> String {
    name.trim()
        .trim_end_matches('.')
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .to_ascii_lowercase()
}

/// Domain matcher: exact set + suffix set (one hash probe per label) +
/// keyword/regex lists + decoded SRS sets.
#[derive(Debug, Default)]
pub struct DomainMatcher {
    exact: HashSet<String>,
    suffix: HashSet<String>,
    keywords: Vec<String>,
    regexes: Vec<Regex>,
    sets: Vec<SrsDomainSet>,
}

impl DomainMatcher {
    pub fn insert(&mut self, kind: RuleKind, value: &str) -> bool {
        // Regex/keyword patterns are significant as written: normalizing a
        // regex strips its trailing `\.` and turns a valid pattern invalid.
        match kind {
            RuleKind::Exact | RuleKind::Suffix => {
                let value = normalize_domain(value);
                if value.is_empty() {
                    return false;
                }
                if kind == RuleKind::Exact {
                    self.exact.insert(value);
                } else {
                    self.suffix.insert(value);
                }
            }
            RuleKind::Keyword => {
                let value = value.trim().to_ascii_lowercase();
                if value.is_empty() {
                    return false;
                }
                if !self.keywords.contains(&value) {
                    self.keywords.push(value);
                }
            }
            RuleKind::Regex => match Regex::new(value.trim()) {
                Ok(regex) => self.regexes.push(regex),
                Err(_) => return false,
            },
        }
        true
    }

    pub fn merge(&mut self, other: DomainMatcher) {
        self.exact.extend(other.exact);
        self.suffix.extend(other.suffix);
        for keyword in other.keywords {
            if !self.keywords.contains(&keyword) {
                self.keywords.push(keyword);
            }
        }
        self.regexes.extend(other.regexes);
        self.sets.extend(other.sets);
    }

    pub fn matches(&self, name: &str) -> bool {
        let name = normalize_domain(name);
        if name.is_empty() {
            return false;
        }
        if self.exact.contains(&name) {
            return true;
        }
        // Suffix: "a.b.example.com" probes a.b.example.com, b.example.com,
        // example.com, com.
        let mut cursor = name.as_str();
        loop {
            if self.suffix.contains(cursor) {
                return true;
            }
            match cursor.find('.') {
                Some(index) => cursor = &cursor[index + 1..],
                None => break,
            }
        }
        if self.keywords.iter().any(|keyword| {
            name.as_bytes()
                .windows(keyword.len())
                .any(|w| w == keyword.as_bytes())
        }) {
            return true;
        }
        if self.regexes.iter().any(|regex| regex.is_match(&name)) {
            return true;
        }
        self.sets.iter().any(|set| set.matches(&name))
    }

    pub fn len(&self) -> usize {
        self.exact.len()
            + self.suffix.len()
            + self.keywords.len()
            + self.regexes.len()
            + self.sets.iter().map(SrsDomainSet::key_count).sum::<usize>()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ------------------------------------------------------------------- SRS

/// The succinct trie sing-box writes for `domain` / `domain_suffix` items.
/// Matching mirrors `sing/common/domain.Matcher.has()`.
#[derive(Debug, Clone, Default)]
pub struct SrsDomainSet {
    leaves: Vec<u64>,
    bitmap: Vec<u64>,
    labels: Vec<u8>,
    ones: Vec<u32>,
}

const PREFIX_LABEL: u8 = b'\r';
const ROOT_LABEL: u8 = b'\n';

impl SrsDomainSet {
    fn build(leaves: Vec<u64>, bitmap: Vec<u64>, labels: Vec<u8>) -> Option<SrsDomainSet> {
        // onesCount must equal zerosCount + 1 for a well-formed trie.
        let mut ones = Vec::new();
        for (word_index, word) in bitmap.iter().enumerate() {
            let mut word = *word;
            while word != 0 {
                let bit = word.trailing_zeros() as usize;
                ones.push((word_index * 64 + bit) as u32);
                word &= word - 1;
            }
        }
        if labels.len() > ones.len() {
            return None;
        }
        Some(SrsDomainSet {
            leaves,
            bitmap,
            labels,
            ones,
        })
    }

    pub fn key_count(&self) -> usize {
        self.labels.len()
    }

    fn bit(&self, bits: &[u64], index: usize) -> bool {
        match bits.get(index / 64) {
            Some(word) => (word >> (index % 64)) & 1 != 0,
            None => false,
        }
    }

    fn count_zeros(&self, upto: usize) -> usize {
        let mut count = 0usize;
        let words = upto / 64;
        for word in self.bitmap.iter().take(words) {
            count += 64 - word.count_ones() as usize;
        }
        let rem = upto % 64;
        if rem > 0 {
            if let Some(word) = self.bitmap.get(words) {
                let mask = (1u64 << rem) - 1;
                count += rem - (word & mask).count_ones() as usize;
            }
        }
        count
    }

    fn select_ith_one(&self, i: usize) -> Option<usize> {
        self.ones.get(i).map(|value| *value as usize)
    }

    fn has(&self, reversed: &[u8]) -> bool {
        if self.labels.is_empty() {
            return false;
        }
        let mut node_id = 0usize;
        let mut bm_idx = 0usize;
        let mut steps = 0usize;
        for &current in reversed {
            loop {
                steps += 1;
                if steps > self.labels.len().saturating_mul(4) + 64 {
                    return false;
                }
                if self.bit(&self.bitmap, bm_idx) {
                    return false;
                }
                let Some(label_offset) = bm_idx.checked_sub(node_id) else {
                    return false;
                };
                let Some(&next_label) = self.labels.get(label_offset) else {
                    return false;
                };
                if next_label == PREFIX_LABEL {
                    return true;
                }
                if next_label == ROOT_LABEL {
                    let next_node = self.count_zeros(bm_idx + 1);
                    if current == b'.' && self.bit(&self.leaves, next_node) {
                        return true;
                    }
                }
                if next_label == current {
                    break;
                }
                bm_idx += 1;
            }
            node_id = self.count_zeros(bm_idx + 1);
            if node_id == 0 {
                return false;
            }
            let Some(selected) = self.select_ith_one(node_id - 1) else {
                return false;
            };
            bm_idx = selected + 1;
        }
        if self.bit(&self.leaves, node_id) {
            return true;
        }
        let mut guard = 0usize;
        loop {
            guard += 1;
            if guard > self.labels.len() + 64 {
                return false;
            }
            if self.bit(&self.bitmap, bm_idx) {
                return false;
            }
            let Some(label_offset) = bm_idx.checked_sub(node_id) else {
                return false;
            };
            let Some(&next_label) = self.labels.get(label_offset) else {
                return false;
            };
            if next_label == PREFIX_LABEL || next_label == ROOT_LABEL {
                return true;
            }
            bm_idx += 1;
        }
    }

    pub fn matches(&self, name: &str) -> bool {
        let reversed: Vec<u8> = name.chars().rev().collect::<String>().into_bytes();
        self.has(&reversed)
    }
}

/// CIDR ranges as decoded from an SRS `ipcidr` item.
#[derive(Debug, Clone, Default)]
pub struct IpSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<([u8; 16], [u8; 16])>,
}

impl IpSet {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => {
                let value = u32::from(ip);
                let index = self.v4.partition_point(|(from, _)| *from <= value);
                index > 0 && self.v4[index - 1].1 >= value
            }
            IpAddr::V6(ip) => {
                let value = ip.octets();
                // Ranges are few; a linear scan beats keeping a sorted index.
                self.v6.iter().any(|(from, to)| {
                    from.as_slice() <= value.as_slice() && value.as_slice() <= to.as_slice()
                })
            }
        }
    }

    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn merge(&mut self, other: IpSet) {
        self.v4.extend(other.v4);
        self.v6.extend(other.v6);
        self.finish();
    }

    fn finish(&mut self) {
        self.v4.sort_unstable();
        self.v4.dedup();
    }
}

/// Everything a `.srs` file contributes.
#[derive(Debug, Default)]
pub struct SrsData {
    pub domains: DomainMatcher,
    pub ips: IpSet,
    pub rules: usize,
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn u8(&mut self) -> Option<u8> {
        let value = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(value)
    }

    fn bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        if len > self.data.len().saturating_sub(self.pos) {
            return None;
        }
        let slice = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Some(slice)
    }

    fn uvarint(&mut self) -> Option<u64> {
        let mut value = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = self.u8()?;
            value |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
            shift += 7;
            if shift >= 64 {
                return None;
            }
        }
    }

    fn u16_slice(&mut self) -> Option<Vec<u16>> {
        let count = self.uvarint()?;
        if count > 1_000_000 {
            return None;
        }
        let count = count as usize;
        let raw = self.bytes(count.checked_mul(2)?)?;
        Some(
            raw.chunks_exact(2)
                .map(|chunk| u16::from_be_bytes([chunk[0], chunk[1]]))
                .collect(),
        )
    }

    fn u64_be(&mut self) -> Option<u64> {
        let raw = self.bytes(8)?;
        Some(u64::from_be_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]))
    }

    fn u64_slice(&mut self) -> Option<Vec<u64>> {
        let count = self.uvarint()?;
        if count > 16_000_000 {
            return None;
        }
        let count = count as usize;
        let raw = self.bytes(count.checked_mul(8)?)?;
        Some(
            raw.chunks_exact(8)
                .map(|chunk| {
                    u64::from_be_bytes([
                        chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6],
                        chunk[7],
                    ])
                })
                .collect(),
        )
    }

    fn byte_slice(&mut self) -> Option<Vec<u8>> {
        let count = self.uvarint()?;
        if count > 64_000_000 {
            return None;
        }
        Some(self.bytes(count as usize)?.to_vec())
    }

    fn strings(&mut self) -> Option<Vec<String>> {
        let count = self.uvarint()?;
        if count > 1_000_000 {
            return None;
        }
        let mut out = Vec::with_capacity(count.min(4096) as usize);
        for _ in 0..count {
            let len = self.uvarint()? as usize;
            let raw = self.bytes(len)?;
            out.push(String::from_utf8_lossy(raw).into_owned());
        }
        Some(out)
    }

    fn skip_prefix(&mut self) -> Option<()> {
        let len = self.uvarint()? as usize;
        self.bytes(len)?;
        let _prefix_bits = self.u8()?;
        Some(())
    }

    fn ip_set(&mut self) -> Option<IpSet> {
        let version = self.u8()?;
        if version != 1 {
            return None;
        }
        // ip_set.go writes the range count as a fixed 8-byte big-endian
        // integer (the source calls this out as an oddity), not a uvarint.
        let count = self.u64_be()?;
        if count > 8_000_000 {
            return None;
        }
        let mut set = IpSet::default();
        for _ in 0..count {
            let from = self.ip_range_addr()?;
            let to = self.ip_range_addr()?;
            if from.len() != to.len() {
                return None;
            }
            if from.len() == 4 {
                set.v4.push((
                    u32::from_be_bytes([from[0], from[1], from[2], from[3]]),
                    u32::from_be_bytes([to[0], to[1], to[2], to[3]]),
                ));
            } else {
                let mut a = [0u8; 16];
                let mut b = [0u8; 16];
                a.copy_from_slice(&from);
                b.copy_from_slice(&to);
                set.v6.push((a, b));
            }
        }
        set.finish();
        Some(set)
    }

    fn ip_range_addr(&mut self) -> Option<Vec<u8>> {
        let len = self.uvarint()? as usize;
        if len != 4 && len != 16 {
            return None;
        }
        Some(self.bytes(len)?.to_vec())
    }
}

/// Decodes a sing-box `.srs` rule set. Only domain and IP items are consumed;
/// items the engine cannot use are skipped so a mixed rule set still yields
/// its domain rules.
pub fn parse_srs(bytes: &[u8]) -> Result<SrsData, String> {
    if bytes.len() < 4 || &bytes[..3] != b"SRS" {
        return Err("not an SRS file".into());
    }
    let version = bytes[3];
    if version == 0 || version > 5 {
        return Err(format!("unsupported SRS version {version}"));
    }
    use std::io::Read;
    let decoder = ZlibDecoder::new(&bytes[4..]);
    let mut raw = Vec::new();
    decoder
        .take(64 * 1024 * 1024)
        .read_to_end(&mut raw)
        .map_err(|error| format!("SRS inflate failed: {error}"))?;
    let mut cursor = Cursor::new(&raw);
    let rules = cursor.uvarint().ok_or("SRS: missing rule count")? as usize;
    if rules > 100_000 {
        return Err("SRS: rule count too large".into());
    }
    let mut out = SrsData::default();
    for _ in 0..rules {
        if read_rule(&mut cursor, &mut out, 0).is_err() {
            // Keep whatever was decoded before the unsupported item; a
            // geoip-only tail must not discard the domain rules already read.
            break;
        }
        out.rules += 1;
    }
    Ok(out)
}

fn read_rule(cursor: &mut Cursor<'_>, out: &mut SrsData, depth: usize) -> Result<(), String> {
    if depth > 16 {
        return Err("SRS: logical rule nesting too deep".into());
    }
    match cursor.u8().ok_or("SRS: truncated rule")? {
        0 => {
            loop {
                let item = cursor.u8().ok_or("SRS: truncated rule item")?;
                match item {
                    0 => {
                        cursor.u16_slice();
                    }
                    1 => drop(cursor.strings()),
                    2 => {
                        // domain.Matcher.Write() prefixes the succinct set with
                        // a format-version byte (always 0 today).
                        let _set_version = cursor.u8().ok_or("SRS: domain set version")?;
                        let leaves = cursor.u64_slice().ok_or("SRS: domain leaves")?;
                        let bitmap = cursor.u64_slice().ok_or("SRS: domain bitmap")?;
                        let labels = cursor.byte_slice().ok_or("SRS: domain labels")?;
                        if let Some(set) = SrsDomainSet::build(leaves, bitmap, labels) {
                            out.domains.sets.push(set);
                        }
                    }
                    3 => {
                        if let Some(values) = cursor.strings() {
                            for value in values {
                                out.domains.insert(RuleKind::Keyword, &value);
                            }
                        }
                    }
                    4 => {
                        if let Some(values) = cursor.strings() {
                            for value in values {
                                out.domains.insert(RuleKind::Regex, &value);
                            }
                        }
                    }
                    5 | 6 => {
                        let set = cursor.ip_set().ok_or("SRS: ip set")?;
                        if item == 6 {
                            if set.v4.is_empty() && set.v6.is_empty() {
                                // nothing to merge
                            } else {
                                out.ips.v4.extend(set.v4);
                                out.ips.v6.extend(set.v6);
                                out.ips.finish();
                            }
                        }
                    }
                    7 | 9 => {
                        cursor.u16_slice();
                    }
                    8 | 10 | 11 | 12 | 13 | 14 | 15 | 17 | 23 => {
                        cursor.strings();
                    }
                    16 => return Err("SRS: AdGuard domain item is not supported".into()),
                    18 => {
                        let count = cursor.uvarint().ok_or("SRS: network type")? as usize;
                        cursor.bytes(count);
                    }
                    19 | 20 => {}
                    21 => return Err("SRS: network_interface_address is not supported".into()),
                    22 => {
                        let count = cursor.uvarint().ok_or("SRS: prefixes")? as usize;
                        if count > 1_000_000 {
                            return Err("SRS: prefix count".into());
                        }
                        for _ in 0..count {
                            cursor.skip_prefix();
                        }
                    }
                    0xff => {
                        let _invert = cursor.u8();
                        return Ok(());
                    }
                    other => return Err(format!("SRS: unknown rule item {other}")),
                }
            }
        }
        1 => {
            let _mode = cursor.u8().ok_or("SRS: logical mode")?;
            let count = cursor.uvarint().ok_or("SRS: logical count")? as usize;
            if count > 100_000 {
                return Err("SRS: logical count".into());
            }
            for _ in 0..count {
                read_rule(cursor, out, depth + 1)?;
            }
            let _invert = cursor.u8();
            Ok(())
        }
        other => Err(format!("SRS: unknown rule type {other}")),
    }
}

// ------------------------------------------------------------- text lists

/// Parses one Clash/v2ray/hosts/AdGuard line into a rule. `default` is the
/// category of the list; explicit policy tokens (`DIRECT`/`PROXY`/`REJECT`)
/// override it.
pub fn parse_rule_line(line: &str, default: Action) -> Option<(Action, RuleKind, String)> {
    let mut line = line.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with('!') || line.starts_with('[') {
        return None;
    }
    // Inline comments are common in hosts and plain lists.
    if let Some(index) = line.find(" #") {
        line = line[..index].trim_end();
    }
    if line.is_empty() {
        return None;
    }

    // AdGuard: ||example.com^ / @@||example.com^
    if let Some(rest) = line.strip_prefix("@@||") {
        let _ = rest; // allow list is not a block rule
        return None;
    }
    if let Some(rest) = line.strip_prefix("||") {
        let host = rest.trim_end_matches('^').trim_end_matches('|');
        if host.is_empty() || host.contains('/') || host.contains('*') {
            return None;
        }
        return Some((default, RuleKind::Suffix, host.to_string()));
    }

    // Clash payload / rules.
    if line.contains(',') {
        let parts: Vec<&str> = line.split(',').map(str::trim).collect();
        let kind = match parts[0].to_ascii_uppercase().as_str() {
            "DOMAIN" => Some(RuleKind::Exact),
            "DOMAIN-SUFFIX" => Some(RuleKind::Suffix),
            "DOMAIN-KEYWORD" => Some(RuleKind::Keyword),
            "DOMAIN-REGEX" | "DOMAIN-REGEXP" => Some(RuleKind::Regex),
            _ => None,
        };
        if let Some(kind) = kind {
            let value = parts.get(1).copied().unwrap_or_default();
            if value.is_empty() {
                return None;
            }
            let action = parts
                .last()
                .map(|token| match token.to_ascii_uppercase().as_str() {
                    "DIRECT" | "DOMESTIC" => Action::Domestic,
                    "REJECT" | "REJECT-DROP" => {
                        if default == Action::Adblock {
                            Action::Adblock
                        } else {
                            Action::Reject
                        }
                    }
                    "PROXY" | "FOREIGN" | "GLOBAL" => Action::Foreign,
                    _ => default,
                })
                .unwrap_or(default);
            return Some((action, kind, value.to_string()));
        }
        // GEOIP / IP-CIDR / RULE-SET / MATCH / FINAL: not a domain rule.
        return None;
    }

    // v2ray-style prefixes.
    for (prefix, kind) in [
        ("domain:", RuleKind::Suffix),
        ("full:", RuleKind::Exact),
        ("keyword:", RuleKind::Keyword),
        ("regexp:", RuleKind::Regex),
    ] {
        if let Some(value) = line.strip_prefix(prefix) {
            let value = value.trim();
            if !value.is_empty() {
                return Some((default, kind, value.to_string()));
            }
            return None;
        }
    }

    // hosts: "0.0.0.0 ads.example" / "127.0.0.1 tracker.example"
    if line.split_whitespace().count() >= 2 {
        let mut fields = line.split_whitespace();
        let address = fields.next().unwrap_or_default();
        let host = fields.next().unwrap_or_default();
        if address.parse::<Ipv4Addr>().is_ok() || address.parse::<Ipv6Addr>().is_ok() {
            if host.is_empty() || host == "localhost" {
                return None;
            }
            let action = if address.starts_with("0.") || address.starts_with("127.") {
                if default == Action::Adblock {
                    Action::Adblock
                } else {
                    Action::Reject
                }
            } else {
                default
            };
            return Some((action, RuleKind::Exact, host.to_string()));
        }
        return None;
    }

    // Bare domain: treat as suffix (a CN list entry covers subdomains).
    if line.contains(' ') || line.len() > 253 || !line.contains('.') {
        return None;
    }
    Some((default, RuleKind::Suffix, line.to_string()))
}

/// Parses a downloaded/subscription file in any supported text format.
#[cfg(test)]
pub fn parse_list_bytes(bytes: &[u8], default: Action) -> Result<DomainMatcher, String> {
    if bytes.len() >= 4 && &bytes[..3] == b"SRS" {
        return parse_srs(bytes).map(|data| data.domains);
    }
    let mut matcher = DomainMatcher::default();
    for (_action, kind, value) in parse_list_entries(bytes, default)? {
        matcher.insert(kind, &value);
    }
    Ok(matcher)
}

/// Same parser, but keeps the per-line action so a mixed Clash list can feed
/// several engine categories at once.
pub fn parse_list_entries(
    bytes: &[u8],
    default: Action,
) -> Result<Vec<(Action, RuleKind, String)>, String> {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim_start();
    let mut out = Vec::new();

    // Clash rule provider YAML / JSON with a payload array.
    if trimmed.starts_with("payload:")
        || trimmed.starts_with("rules:")
        || trimmed.starts_with('{')
        || trimmed.starts_with('[')
    {
        if let Ok(value) = serde_yaml::from_str::<serde_yaml::Value>(&text) {
            if let Some(items) = yaml_payload(&value) {
                for item in items {
                    if let Some(rule) = parse_rule_line(&item, default) {
                        out.push(rule);
                    }
                }
                return Ok(out);
            }
        }
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(items) = json_payload(&value) {
                for item in items {
                    if let Some(rule) = parse_rule_line(&item, default) {
                        out.push(rule);
                    }
                }
                return Ok(out);
            }
        }
    }

    for line in text.lines() {
        if let Some(rule) = parse_rule_line(line, default) {
            out.push(rule);
        }
    }
    Ok(out)
}

fn yaml_payload(value: &serde_yaml::Value) -> Option<Vec<String>> {
    let sequence = value
        .get("payload")
        .or_else(|| value.get("rules"))
        .and_then(|value| value.as_sequence())?;
    Some(
        sequence
            .iter()
            .filter_map(|item| match item {
                serde_yaml::Value::String(text) => Some(text.clone()),
                serde_yaml::Value::Mapping(map) => map
                    .get("domain_suffix")
                    .and_then(|value| value.as_str())
                    .map(|value| format!("DOMAIN-SUFFIX,{value},DIRECT"))
                    .or_else(|| {
                        map.get("domain")
                            .and_then(|value| value.as_str())
                            .map(|value| format!("DOMAIN,{value},DIRECT"))
                    }),
                _ => None,
            })
            .collect(),
    )
}

fn json_payload(value: &serde_json::Value) -> Option<Vec<String>> {
    let array = value
        .get("payload")
        .or_else(|| value.get("rules"))
        .and_then(|value| value.as_array())
        .or_else(|| value.as_array())?;
    Some(
        array
            .iter()
            .filter_map(|item| match item {
                serde_json::Value::String(text) => Some(text.clone()),
                serde_json::Value::Object(map) => map
                    .get("domain_suffix")
                    .and_then(|value| value.as_str())
                    .map(|value| format!("DOMAIN-SUFFIX,{value},DIRECT"))
                    .or_else(|| {
                        map.get("domain")
                            .and_then(|value| value.as_str())
                            .map(|value| format!("DOMAIN,{value},DIRECT"))
                    }),
                _ => None,
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_and_exact_matching() {
        let mut matcher = DomainMatcher::default();
        matcher.insert(RuleKind::Suffix, "example.com");
        matcher.insert(RuleKind::Exact, "only.test");
        matcher.insert(RuleKind::Keyword, "tracker");
        matcher.insert(RuleKind::Regex, r"^ads?\d+\.");
        assert!(matcher.matches("www.example.com"));
        assert!(matcher.matches("example.com"));
        assert!(!matcher.matches("badexample.com"));
        assert!(matcher.matches("only.test"));
        assert!(!matcher.matches("x.only.test"));
        assert!(matcher.matches("a-tracker-x.cn"));
        assert!(matcher.matches("ads12.example.org"));
        assert!(!matcher.matches("ad.example.org"));
    }

    #[test]
    fn parses_clash_v2ray_hosts_and_adguard() {
        assert_eq!(
            parse_rule_line("DOMAIN-SUFFIX,google.com,PROXY", Action::Domestic),
            Some((Action::Foreign, RuleKind::Suffix, "google.com".into()))
        );
        assert_eq!(
            parse_rule_line("DOMAIN,ads.test,REJECT", Action::Adblock),
            Some((Action::Adblock, RuleKind::Exact, "ads.test".into()))
        );
        assert_eq!(
            parse_rule_line("domain:baidu.com", Action::Domestic),
            Some((Action::Domestic, RuleKind::Suffix, "baidu.com".into()))
        );
        assert_eq!(
            parse_rule_line("0.0.0.0 ads.example", Action::Domestic),
            Some((Action::Reject, RuleKind::Exact, "ads.example".into()))
        );
        assert_eq!(
            parse_rule_line("||tracker.example^", Action::Adblock),
            Some((Action::Adblock, RuleKind::Suffix, "tracker.example".into()))
        );
        assert_eq!(parse_rule_line("GEOIP,CN,DIRECT", Action::Domestic), None);
        assert_eq!(parse_rule_line("@@||allow.example^", Action::Adblock), None);
    }

    #[test]
    fn parses_yaml_and_plain_payloads() {
        let yaml =
            b"payload:\n  - DOMAIN-SUFFIX,example.com,DIRECT\n  - DOMAIN-KEYWORD,ads,REJECT\n";
        let matcher = parse_list_bytes(yaml, Action::Domestic).unwrap();
        assert!(matcher.matches("a.example.com"));
        assert!(matcher.matches("my-ads-host.test"));
        let plain = b"# comment\nbaidu.com\nfull:exact.test\n";
        let matcher = parse_list_bytes(plain, Action::Domestic).unwrap();
        assert!(matcher.matches("tieba.baidu.com"));
        assert!(matcher.matches("exact.test"));
        assert!(!matcher.matches("x.exact.test"));
    }

    #[test]
    fn ip_set_contains_ranges() {
        let mut set = IpSet::default();
        set.v4.push((
            u32::from(Ipv4Addr::new(10, 0, 0, 0)),
            u32::from(Ipv4Addr::new(10, 0, 0, 255)),
        ));
        set.finish();
        assert!(set.contains("10.0.0.7".parse().unwrap()));
        assert!(!set.contains("10.0.1.7".parse().unwrap()));
    }

    #[test]
    fn decode_bundled_geoip_when_available() {
        let path =
            std::env::var("GEOIP_CN_SRS").unwrap_or_else(|_| "/etc/flclash/geoip-cn.srs".into());
        let Ok(bytes) = std::fs::read(&path) else {
            return;
        };
        let data = parse_srs(&bytes).expect("parse geoip-cn.srs");
        assert!(data.ips.len() > 100, "ranges={}", data.ips.len());
        assert!(data.ips.contains("223.5.5.5".parse().unwrap()));
        assert!(!data.ips.contains("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn decode_bundled_geosite_when_available() {
        let path = std::env::var("GEOSITE_CN_SRS")
            .unwrap_or_else(|_| "/etc/flclash/geosite-cn.srs".into());
        let Ok(bytes) = std::fs::read(&path) else {
            return; // fixture not present on this host
        };
        let data = parse_srs(&bytes).expect("parse geosite-cn.srs");
        assert!(data.domains.len() > 100, "domains={}", data.domains.len());
        assert!(data.domains.matches("www.baidu.com"));
        assert!(!data.domains.matches("www.example.com"));
    }
}
