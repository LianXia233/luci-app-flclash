//! DNS wire-format helpers for the native engine.
//!
//! The engine forwards raw messages, so this module only needs the parts it
//! actually reasons about: the question, response codes, answer records and
//! TTLs (for cache aging). Everything else stays opaque and is forwarded
//! byte-for-byte, exactly like the old guard did.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_REFUSED: u8 = 5;

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_MX: u16 = 15;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_SVCB: u16 = 64;
pub const TYPE_HTTPS: u16 = 65;

const FLAG_QR: u16 = 0x8000;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone)]
pub struct Query {
    pub id: u16,
    pub flags: u16,
    pub question: Question,
    /// Offset of the first byte after the question section.
    pub question_end: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Other,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct Record {
    pub name: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub ttl_offset: usize,
    pub data: RData,
}

impl Record {
    pub fn address(&self) -> Option<IpAddr> {
        match self.data {
            RData::A(ip) => Some(IpAddr::V4(ip)),
            RData::Aaaa(ip) => Some(IpAddr::V6(ip)),
            _ => None,
        }
    }
}

fn be16(packet: &[u8], offset: usize) -> Option<u16> {
    let bytes = packet.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn be32(packet: &[u8], offset: usize) -> Option<u32> {
    let bytes = packet.get(offset..offset + 4)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Reads a (possibly compressed) domain name. Returns the decoded name and
/// the offset of the first byte after the name in the original position.
pub fn read_name(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<&[u8]> = Vec::new();
    let mut offset = start;
    let mut next: Option<usize> = None;
    let mut jumps = 0usize;
    let mut wire_len = 0usize;
    loop {
        let len = *packet.get(offset)?;
        if len & 0xc0 == 0xc0 {
            let low = *packet.get(offset + 1)?;
            let pointer = (((len & 0x3f) as usize) << 8) | low as usize;
            next.get_or_insert(offset + 2);
            jumps += 1;
            if jumps > 32 || pointer >= packet.len() {
                return None;
            }
            offset = pointer;
            continue;
        }
        if len & 0xc0 != 0 {
            return None;
        }
        offset += 1;
        if len == 0 {
            break;
        }
        let end = offset.checked_add(len as usize)?;
        let label = packet.get(offset..end)?;
        wire_len += len as usize + 1;
        if wire_len > 255 {
            return None;
        }
        labels.push(label);
        offset = end;
    }
    let name = labels
        .iter()
        .map(|label| String::from_utf8_lossy(label).into_owned())
        .collect::<Vec<_>>()
        .join(".");
    Some((name, next.unwrap_or(offset)))
}

/// Parses the header and the first question. Queries with zero questions are
/// rejected: the engine only answers normal lookups.
pub fn parse_query(packet: &[u8]) -> Option<Query> {
    if packet.len() < 12 {
        return None;
    }
    let id = be16(packet, 0)?;
    let flags = be16(packet, 2)?;
    let qdcount = be16(packet, 4)?;
    if qdcount == 0 {
        return None;
    }
    // Queries must not already carry an answer section; anything else is
    // either a response or malformed.
    if flags & FLAG_QR != 0 {
        return None;
    }
    let (name, offset) = read_name(packet, 12)?;
    let qtype = be16(packet, offset)?;
    let qclass = be16(packet, offset + 2)?;
    Some(Query {
        id,
        flags,
        question: Question {
            name,
            qtype,
            qclass,
        },
        question_end: offset + 4,
    })
}

pub fn rcode(packet: &[u8]) -> u8 {
    if packet.len() < 4 {
        return RCODE_FORMERR;
    }
    packet[3] & 0x0f
}

pub fn set_id(packet: &mut [u8], id: u16) {
    if packet.len() >= 2 {
        packet[0..2].copy_from_slice(&id.to_be_bytes());
    }
}

/// A response is unusable when it is not a response at all or carries a
/// server-side failure. NXDOMAIN and NOERROR are valid answers.
pub fn is_bad_response(packet: &[u8]) -> bool {
    if packet.len() < 12 {
        return true;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & FLAG_QR == 0 {
        return true;
    }
    matches!(
        rcode(packet),
        RCODE_SERVFAIL | RCODE_REFUSED | RCODE_FORMERR
    )
}

/// Minimal reply that keeps the client's question and ID. Drops every other
/// section, including a client-supplied OPT record (we do not echo EDNS).
pub fn build_reply(query: &[u8], rcode: u8) -> Vec<u8> {
    let Some(parsed) = parse_query(query) else {
        return Vec::new();
    };
    let mut response = query[..parsed.question_end].to_vec();
    let flags = FLAG_QR | FLAG_RA | (parsed.flags & FLAG_RD) | (rcode as u16 & 0x0f);
    response[2..4].copy_from_slice(&flags.to_be_bytes());
    response[4..6].copy_from_slice(&1u16.to_be_bytes()); // qdcount
    for offset in [6usize, 8, 10] {
        response[offset..offset + 2].copy_from_slice(&0u16.to_be_bytes());
    }
    response
}

/// Negative reply carrying an SOA authority record (RFC 2308). Without SOA,
/// resolvers treat negative TTL as 0 and re-query every retry (observed in the
/// field: a blocked QQ domain queried every ~2.5 s from one client).
pub fn build_negative_reply(query: &[u8], rcode: u8, negative_ttl: u32) -> Vec<u8> {
    if parse_query(query).is_none() {
        return Vec::new();
    }
    let mut response = build_reply(query, rcode);
    // Authority SOA: owner "." (root zone), class IN, ttl = negative_ttl.
    response.extend_from_slice(&[0, 0, TYPE_SOA as u8, 0, 1]);
    response.extend_from_slice(&negative_ttl.to_be_bytes());
    let mut rdata = Vec::with_capacity(32);
    write_name(&mut rdata, "ns.local");
    write_name(&mut rdata, "hostmaster.local");
    rdata.extend_from_slice(&1u32.to_be_bytes()); // serial
    rdata.extend_from_slice(&3600u32.to_be_bytes()); // refresh
    rdata.extend_from_slice(&600u32.to_be_bytes()); // retry
    rdata.extend_from_slice(&86400u32.to_be_bytes()); // expire
    rdata.extend_from_slice(&negative_ttl.to_be_bytes()); // minimum
    response.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    response.extend_from_slice(&rdata);
    response[8..10].copy_from_slice(&1u16.to_be_bytes()); // nscount
    response
}

/// Walks every resource record in order. The closure receives the section
/// index (0=answer, 1=authority, 2=additional) and the record.
fn walk_records<F: FnMut(usize, Record)>(packet: &[u8], mut f: F) -> Option<()> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = be16(packet, 4)? as usize;
    let ancount = be16(packet, 6)? as usize;
    let nscount = be16(packet, 8)? as usize;
    let arcount = be16(packet, 10)? as usize;
    let mut offset = 12usize;
    for _ in 0..qdcount {
        let (_, next) = read_name(packet, offset)?;
        offset = next.checked_add(4)?;
    }
    let sections = [(0usize, ancount), (1, nscount), (2, arcount)];
    for (section, count) in sections {
        for _ in 0..count {
            let (name, next) = read_name(packet, offset)?;
            offset = next;
            let rtype = be16(packet, offset)?;
            let class = be16(packet, offset + 2)?;
            let ttl = be32(packet, offset + 4)?;
            let rdlen = be16(packet, offset + 8)? as usize;
            let rdata_offset = offset + 10;
            let rdata_end = rdata_offset.checked_add(rdlen)?;
            if rdata_end > packet.len() {
                return None;
            }
            let data = if rtype == TYPE_A && rdlen == 4 {
                let bytes = &packet[rdata_offset..rdata_end];
                RData::A(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
            } else if rtype == TYPE_AAAA && rdlen == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&packet[rdata_offset..rdata_end]);
                RData::Aaaa(Ipv6Addr::from(octets))
            } else if rtype == TYPE_CNAME {
                read_name(packet, rdata_offset)
                    .map(|(name, _)| RData::Cname(name))
                    .unwrap_or(RData::Other)
            } else {
                RData::Other
            };
            f(
                section,
                Record {
                    name,
                    rtype,
                    class,
                    ttl,
                    ttl_offset: offset + 4,
                    data,
                },
            );
            offset = rdata_end;
        }
    }
    Some(())
}

/// Answer records only (the additional section is not an answer).
pub fn answer_records(packet: &[u8]) -> Vec<Record> {
    let mut out = Vec::new();
    let _ = walk_records(packet, |section, record| {
        if section == 0 {
            out.push(record);
        }
    });
    out
}

/// Minimum TTL of the answer section. `None` means "no cacheable answer"
/// (empty answer or no answer records at all).
pub fn min_ttl(packet: &[u8]) -> Option<u32> {
    let mut min: Option<u32> = None;
    let _ = walk_records(packet, |section, record| {
        if section == 0 {
            min = Some(min.map_or(record.ttl, |value| value.min(record.ttl)));
        }
    });
    min
}

/// Decrements every non-OPT TTL by `elapsed` seconds (saturating at zero), so
/// a cached answer ages exactly like an answer that stayed in a resolver.
pub fn age_response(packet: &mut [u8], elapsed: u64) {
    if elapsed == 0 {
        return;
    }
    let elapsed = u32::try_from(elapsed).unwrap_or(u32::MAX);
    let mut updates: Vec<(usize, u32)> = Vec::new();
    let _ = walk_records(packet, |_section, record| {
        if record.rtype != TYPE_OPT {
            updates.push((record.ttl_offset, record.ttl.saturating_sub(elapsed)));
        }
    });
    for (offset, ttl) in updates {
        if offset + 4 <= packet.len() {
            packet[offset..offset + 4].copy_from_slice(&ttl.to_be_bytes());
        }
    }
}

/// False when the answer section holds no A/AAAA records for an address
/// query; used by the compat path to decide whether to ask the foreign group.
pub fn answer_addresses(packet: &[u8]) -> Vec<IpAddr> {
    answer_records(packet)
        .into_iter()
        .filter_map(|record| record.address())
        .collect()
}

/// Human readable answer preview for the audit log.
pub fn answer_preview(packet: &[u8], limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    for record in answer_records(packet) {
        let text = match record.data {
            RData::A(ip) => ip.to_string(),
            RData::Aaaa(ip) => ip.to_string(),
            RData::Cname(name) => format!("CNAME {name}"),
            RData::Other => continue,
        };
        out.push(text);
        if out.len() >= limit {
            break;
        }
    }
    out
}

/// Builds a plain query (used by the WebUI "resolve now" tool).
pub fn make_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&FLAG_RD.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    for _ in 0..3 {
        packet.extend_from_slice(&0u16.to_be_bytes());
    }
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            continue;
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet
}

/// Appends an EDNS Client Subnet option, replacing any OPT the client sent.
/// Returns `None` when the query cannot be parsed.
pub fn with_ecs(packet: &[u8], client: IpAddr, prefix: u8) -> Option<Vec<u8>> {
    let parsed = parse_query(packet)?;
    let (family, addr, max_prefix) = match client {
        IpAddr::V4(ip) => (1u16, ip.octets().to_vec(), 32u8),
        IpAddr::V6(ip) => (2u16, ip.octets().to_vec(), 128u8),
    };
    let prefix = prefix.min(max_prefix);
    let used = ((prefix as usize) + 7) / 8;
    let mut ecs = Vec::with_capacity(8 + used);
    ecs.extend_from_slice(&8u16.to_be_bytes()); // option-code ECS
    ecs.extend_from_slice(&((4 + used) as u16).to_be_bytes());
    ecs.extend_from_slice(&family.to_be_bytes());
    ecs.push(prefix);
    ecs.push(0); // scope prefix
    ecs.extend_from_slice(&addr[..used]);

    let mut opt_ttl = 0u32;
    let _ = walk_records(packet, |section, record| {
        if section == 2 && record.rtype == TYPE_OPT {
            // Preserve the DNSSEC OK (DO) bit (0x8000 in OPT flags).
            opt_ttl = record.ttl & 0x0000_8000;
        }
    });

    let mut out = packet[..parsed.question_end].to_vec();
    // qdcount stays; clear an/ns counts, set arcount=1.
    for offset in [6usize, 8] {
        out[offset..offset + 2].copy_from_slice(&0u16.to_be_bytes());
    }
    out[10..12].copy_from_slice(&1u16.to_be_bytes());
    out.push(0); // root name
    out.extend_from_slice(&TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&1232u16.to_be_bytes()); // UDP payload size
    out.extend_from_slice(&opt_ttl.to_be_bytes()); // extended rcode / flags (DO preserved)
    out.extend_from_slice(&(ecs.len() as u16).to_be_bytes());
    out.extend_from_slice(&ecs);
    Some(out)
}

struct RawRecord<'a> {
    section: usize,
    name: String,
    rtype: u16,
    rclass: u16,
    ttl: u32,
    rdata: &'a [u8],
    rdata_offset: usize,
}

fn parse_records(packet: &[u8]) -> Option<(usize, Vec<RawRecord<'_>>)> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = be16(packet, 4)? as usize;
    let counts = [
        be16(packet, 6)? as usize,
        be16(packet, 8)? as usize,
        be16(packet, 10)? as usize,
    ];
    let mut offset = 12usize;
    for _ in 0..qdcount {
        let (_, next) = read_name(packet, offset)?;
        offset = next.checked_add(4)?;
        if offset > packet.len() {
            return None;
        }
    }
    let question_end = offset;
    let mut records = Vec::with_capacity(counts.iter().sum());
    for (section, count) in counts.iter().enumerate() {
        for _ in 0..*count {
            let (name, next) = read_name(packet, offset)?;
            offset = next;
            let rtype = be16(packet, offset)?;
            let rclass = be16(packet, offset + 2)?;
            let ttl = be32(packet, offset + 4)?;
            let rdlen = be16(packet, offset + 8)? as usize;
            let rdata_offset = offset.checked_add(10)?;
            let rdata_end = rdata_offset.checked_add(rdlen)?;
            let rdata = packet.get(rdata_offset..rdata_end)?;
            records.push(RawRecord {
                section,
                name,
                rtype,
                rclass,
                ttl,
                rdata,
                rdata_offset,
            });
            offset = rdata_end;
        }
    }
    Some((question_end, records))
}

fn record_address(record: &RawRecord<'_>) -> Option<IpAddr> {
    match record.rtype {
        TYPE_A if record.rdata.len() == 4 => Some(IpAddr::V4(Ipv4Addr::new(
            record.rdata[0],
            record.rdata[1],
            record.rdata[2],
            record.rdata[3],
        ))),
        TYPE_AAAA if record.rdata.len() == 16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(record.rdata);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// Writes a domain name uncompressed. Rebuilt packets contain no compression
/// pointers at all, so dropping a record can never leave a dangling offset.
fn write_name(out: &mut Vec<u8>, name: &str) {
    for label in name.split('.').filter(|label| !label.is_empty()) {
        if label.len() > 63 {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

/// Re-encodes rdata with any embedded name decompressed, so previously
/// compressed pointers into the original packet become plain labels.
fn expand_rdata(packet: &[u8], record: &RawRecord<'_>) -> Vec<u8> {
    let start = record.rdata_offset;
    let end = start + record.rdata.len();
    let tail = |from: usize| -> Vec<u8> { packet[from.min(end)..end].to_vec() };
    let quoted = |packet: &[u8], at: usize| -> Option<(String, usize)> {
        let (name, next) = read_name(packet, at)?;
        (next <= end).then_some((name, next))
    };
    let prefixed = |prefix: usize| -> Option<Vec<u8>> {
        if record.rdata.len() <= prefix {
            return None;
        }
        let (name, next) = quoted(packet, start + prefix)?;
        let mut out = record.rdata[..prefix].to_vec();
        write_name(&mut out, &name);
        out.extend_from_slice(&tail(next));
        Some(out)
    };
    let expanded = match record.rtype {
        TYPE_NS | TYPE_PTR | TYPE_CNAME => {
            quoted(packet, start).map(|(name, next)| {
                let mut out = Vec::new();
                write_name(&mut out, &name);
                out.extend_from_slice(&tail(next));
                out
            })
        }
        TYPE_MX => prefixed(2),
        TYPE_SRV => prefixed(6),
        TYPE_SVCB | TYPE_HTTPS => prefixed(2),
        TYPE_SOA => {
            if let Some((mname, next)) = quoted(packet, start) {
                if let Some((rname, next2)) = quoted(packet, next) {
                    let mut out = Vec::new();
                    write_name(&mut out, &mname);
                    write_name(&mut out, &rname);
                    out.extend_from_slice(&tail(next2));
                    Some(out)
                } else {
                    None
                }
            } else {
                None
            }
        }
        _ => None,
    };
    expanded.unwrap_or_else(|| record.rdata.to_vec())
}

/// Drops A/AAAA answer records whose address satisfies `failed`, keeping the
/// rest of the message (CNAMEs, healthy addresses, authority/additional
/// sections). Returns `None` when nothing changed, or when every address
/// record would be dropped: an empty answer is worse than the original,
/// because the client would lose its last route to the name.
pub fn drop_failed_addresses<F: Fn(IpAddr) -> bool>(packet: &[u8], failed: F) -> Option<Vec<u8>> {
    let (question_end, records) = parse_records(packet)?;
    let mut kept = 0usize;
    let mut dropped = 0usize;
    for record in &records {
        if record.section != 0 {
            continue;
        }
        if let Some(ip) = record_address(record) {
            if failed(ip) {
                dropped += 1;
            } else {
                kept += 1;
            }
        }
    }
    if dropped == 0 || kept == 0 {
        return None;
    }
    let mut out = packet[..12].to_vec();
    out.extend_from_slice(&packet[12..question_end]);
    let mut counts = [0u16; 3];
    for record in &records {
        if record.section == 0 {
            if let Some(ip) = record_address(record) {
                if failed(ip) {
                    continue;
                }
            }
        }
        write_name(&mut out, &record.name);
        out.extend_from_slice(&record.rtype.to_be_bytes());
        out.extend_from_slice(&record.rclass.to_be_bytes());
        out.extend_from_slice(&record.ttl.to_be_bytes());
        let rdata = expand_rdata(packet, record);
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(&rdata);
        if let Some(count) = counts.get_mut(record.section) {
            *count += 1;
        }
    }
    out[6..8].copy_from_slice(&counts[0].to_be_bytes());
    out[8..10].copy_from_slice(&counts[1].to_be_bytes());
    out[10..12].copy_from_slice(&counts[2].to_be_bytes());
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        make_query(0x1234, name, qtype)
    }

    fn response(query: &[u8], answers: &[(u16, &[u8])], ttl: u32) -> Vec<u8> {
        let parsed = parse_query(query).unwrap();
        let mut packet = query[..parsed.question_end].to_vec();
        packet[2] = 0x81;
        packet[3] = 0x80;
        packet[6..8].copy_from_slice(&(answers.len() as u16).to_be_bytes());
        for (rtype, rdata) in answers {
            packet.extend_from_slice(&[0xc0, 0x0c]); // pointer to question name
            packet.extend_from_slice(&rtype.to_be_bytes());
            packet.extend_from_slice(&1u16.to_be_bytes());
            packet.extend_from_slice(&ttl.to_be_bytes());
            packet.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            packet.extend_from_slice(rdata);
        }
        packet
    }

    #[test]
    fn parses_question_and_roundtrips_id() {
        let packet = query("www.example.com", TYPE_A);
        let parsed = parse_query(&packet).unwrap();
        assert_eq!(parsed.id, 0x1234);
        assert_eq!(parsed.question.name, "www.example.com");
        assert_eq!(parsed.question.qtype, TYPE_A);
        assert_eq!(parsed.question.qclass, 1);
    }

    #[test]
    fn rejects_responses_and_empty_questions() {
        let mut packet = query("example.com", TYPE_A);
        packet[2] |= 0x80;
        assert!(parse_query(&packet).is_none());
        let mut empty = query("example.com", TYPE_A);
        empty[4] = 0;
        empty[5] = 0;
        assert!(parse_query(&empty).is_none());
    }

    #[test]
    fn replies_keep_question_and_set_rcode() {
        let packet = query("blocked.example", TYPE_A);
        let reply = build_reply(&packet, RCODE_NXDOMAIN);
        assert_eq!(&reply[0..2], &packet[0..2]);
        assert_eq!(rcode(&reply), RCODE_NXDOMAIN);
        assert_eq!(&reply[12..], &packet[12..]);
    }

    #[test]
    fn negative_reply_includes_cached_soa_and_zero_answers() {
        let packet = query("aeventlog.beacon.qq.com", TYPE_A);
        let nodata = build_negative_reply(&packet, RCODE_NOERROR, 60);
        assert_eq!(rcode(&nodata), RCODE_NOERROR);
        assert_eq!(be16(&nodata, 4), Some(1)); // qdcount
        assert_eq!(be16(&nodata, 6), Some(0)); // ancount
        assert_eq!(be16(&nodata, 8), Some(1)); // nscount
        assert_eq!(&nodata[12..12 + packet[12..].len() - 4], &packet[12..packet.len() - 4]);
        assert!(answer_addresses(&nodata).is_empty());
        let mut soa_ttl = None;
        let walked = walk_records(&nodata, |section, record| {
            if section == 1 {
                soa_ttl = Some(record.ttl);
            }
        });
        assert!(walked.is_some());
        assert_eq!(soa_ttl, Some(60));

        let nx = build_negative_reply(&packet, RCODE_NXDOMAIN, 30);
        assert_eq!(rcode(&nx), RCODE_NXDOMAIN);
        assert_eq!(be16(&nx, 8), Some(1));
        assert!(build_negative_reply(&[0u8, 1, 2], RCODE_NOERROR, 60).is_empty());
    }

    #[test]
    fn reads_answers_and_ages_ttls() {
        let packet = query("a.example", TYPE_A);
        let mut answer = response(&packet, &[(TYPE_A, &[1, 2, 3, 4])], 120);
        assert_eq!(
            answer_addresses(&answer),
            vec!["1.2.3.4".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(min_ttl(&answer), Some(120));
        age_response(&mut answer, 30);
        assert_eq!(min_ttl(&answer), Some(90));
        age_response(&mut answer, 500);
        assert_eq!(min_ttl(&answer), Some(0));
    }

    #[test]
    fn cname_preview_is_readable() {
        let packet = query("www.example", TYPE_A);
        let mut cname = Vec::new();
        cname.push(4);
        cname.extend_from_slice(b"host");
        cname.push(7);
        cname.extend_from_slice(b"example");
        cname.push(0);
        let answer = response(&packet, &[(TYPE_CNAME, &cname)], 60);
        assert_eq!(answer_preview(&answer, 4), vec!["CNAME host.example"]);
    }

    #[test]
    fn ecs_option_replaces_edns() {
        let packet = query("example.com", TYPE_A);
        let with = with_ecs(&packet, "2408:8888::8".parse().unwrap(), 56).unwrap();
        let parsed = parse_query(&with).unwrap();
        assert_eq!(parsed.question.name, "example.com");
        assert_eq!(u16::from_be_bytes([with[10], with[11]]), 1);
        // OPT: root(1) + type(2) + class(2) + ttl(4) + rdlen(2) = 11 bytes,
        // then the option header.
        let opt = parsed.question_end;
        assert_eq!(u16::from_be_bytes([with[opt + 1], with[opt + 2]]), TYPE_OPT);
        let option = opt + 11;
        assert_eq!(u16::from_be_bytes([with[option], with[option + 1]]), 8);
        // family=2 (IPv6), prefix=56, scope=0, then 7 address bytes.
        assert_eq!(u16::from_be_bytes([with[option + 4], with[option + 5]]), 2);
        assert_eq!(with[option + 6], 56);
        assert_eq!(with[option + 7], 0);
    }

    #[test]
    fn ecs_preserves_dnssec_do_bit() {
        let mut packet = query("dnssec.example.com", TYPE_A);
        packet[10..12].copy_from_slice(&1u16.to_be_bytes());
        packet.push(0); // root name
        packet.extend_from_slice(&TYPE_OPT.to_be_bytes());
        packet.extend_from_slice(&4096u16.to_be_bytes());
        packet.extend_from_slice(&0x0000_8000u32.to_be_bytes()); // DO bit set
        packet.extend_from_slice(&0u16.to_be_bytes());

        let with = with_ecs(&packet, "1.2.3.4".parse().unwrap(), 24).unwrap();
        let parsed = parse_query(&with).unwrap();
        let opt = parsed.question_end;
        let ttl = u32::from_be_bytes([with[opt + 5], with[opt + 6], with[opt + 7], with[opt + 8]]);
        assert_eq!(ttl & 0x0000_8000, 0x0000_8000);
    }

    #[test]
    fn bad_response_classification() {
        let packet = query("example.com", TYPE_A);
        let mut servfail = build_reply(&packet, RCODE_SERVFAIL);
        assert!(is_bad_response(&servfail));
        servfail[3] = RCODE_NXDOMAIN;
        assert!(!is_bad_response(&servfail));
        let mut not_response = packet.clone();
        not_response[2] &= 0x7f;
        assert!(is_bad_response(&not_response));
    }

    #[test]
    fn name_pointer_loop_is_rejected() {
        let mut packet = vec![0u8; 12];
        packet.extend_from_slice(&[0xc0, 0x0c]);
        assert!(read_name(&packet, 12).is_none());
    }

    #[test]
    fn drops_failed_addresses_and_keeps_healthy_ones() {
        let packet = query("multi.example", TYPE_A);
        let answer = response(
            &packet,
            &[
                (TYPE_A, &[120, 204, 207, 74]),
                (TYPE_A, &[117, 185, 141, 218]),
            ],
            300,
        );
        let bad: IpAddr = "120.204.207.74".parse().unwrap();
        let filtered = drop_failed_addresses(&answer, |ip| ip == bad).expect("filtered");
        assert_eq!(filtered[6..8], [0, 1]);
        assert_eq!(
            answer_addresses(&filtered),
            vec!["117.185.141.218".parse::<IpAddr>().unwrap()]
        );
        // Rebuilding must produce a packet the existing parsers still read.
        let reparsed = parse_query(&filtered);
        assert!(reparsed.is_none(), "answers are responses, not queries");
        assert_eq!(min_ttl(&filtered), Some(300));
        assert_eq!(answer_preview(&filtered, 4), vec!["117.185.141.218"]);
    }

    #[test]
    fn keeps_answer_when_every_address_failed() {
        let packet = query("onlybad.example", TYPE_A);
        let answer = response(&packet, &[(TYPE_A, &[120, 204, 207, 74])], 300);
        assert!(drop_failed_addresses(&answer, |_| true).is_none());
        assert!(drop_failed_addresses(&answer, |_| false).is_none());
    }

    #[test]
    fn rebuild_decompresses_cname_chain() {
        // CNAME rdata pointing back at the question name (offset 12), which
        // is the compressed shape real resolvers return for CDN aliases.
        let packet = query("cdn.example", TYPE_A);
        let parsed = parse_query(&packet).unwrap();
        let mut answer = packet[..parsed.question_end].to_vec();
        answer[2] = 0x81;
        answer[3] = 0x80;
        answer[6..8].copy_from_slice(&2u16.to_be_bytes());
        // CNAME answer: pointer to qname, rdata pointer to "alias" name bytes
        let alias = b"\x05alias\x07example\x00";
        let alias_offset = parsed.question_end + 12;
        answer.extend_from_slice(&[0xc0, 0x0c]);
        answer.extend_from_slice(&TYPE_CNAME.to_be_bytes());
        answer.extend_from_slice(&1u16.to_be_bytes());
        answer.extend_from_slice(&60u32.to_be_bytes());
        answer.extend_from_slice(&(alias.len() as u16).to_be_bytes());
        answer.extend_from_slice(alias);
        answer.extend_from_slice(&[0xc0, alias_offset as u8]);
        answer.extend_from_slice(&TYPE_A.to_be_bytes());
        answer.extend_from_slice(&1u16.to_be_bytes());
        answer.extend_from_slice(&60u32.to_be_bytes());
        answer.extend_from_slice(&4u16.to_be_bytes());
        answer.extend_from_slice(&[1, 2, 3, 4]);

        let filtered = drop_failed_addresses(&answer, |_| true);
        assert!(filtered.is_none(), "sole A record must stay");

        // Now add a second, healthy A record; the bad one goes away and the
        // CNAME must remain readable without any compression pointer.
        answer[6..8].copy_from_slice(&3u16.to_be_bytes());
        answer.extend_from_slice(&[0xc0, alias_offset as u8]);
        answer.extend_from_slice(&TYPE_A.to_be_bytes());
        answer.extend_from_slice(&1u16.to_be_bytes());
        answer.extend_from_slice(&60u32.to_be_bytes());
        answer.extend_from_slice(&4u16.to_be_bytes());
        answer.extend_from_slice(&[5, 6, 7, 8]);
        let dead: IpAddr = "1.2.3.4".parse().unwrap();
        let filtered = drop_failed_addresses(&answer, |ip| ip == dead).unwrap();
        assert_eq!(filtered[6..8], [0, 2]);
        assert_eq!(
            answer_preview(&filtered, 4),
            vec!["CNAME alias.example", "5.6.7.8"]
        );
    }
}
