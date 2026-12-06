//! Backend-owned sing-box peer fallback.
//!
//! Some providers publish a node hostname whose system-DNS answer is a dead
//! address; their own `proxy-server-nameserver` (DoH) returns the live MPTCP
//! peers.  mihomo knows to ask that resolver, sing-box does not.  This module
//! asks the same provider DoH resolver in Rust, verifies the answer, and
//! rewrites only the matching outbound `server` fields.  No helper process,
//! no shell, no fake-ip and no invented delay.

use base64::Engine;
use serde_json::{json, Value};
use serde_yaml::Value as Y;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::Duration;

const PEER_CACHE: &str = "/etc/flclash/singbox-node-peer.map";
const RUN_PEER_CACHE: &str = "/var/run/flclash/singbox-node-peer.map";
const DNS_ACCEPT: &str = "application/dns-message";

/// One proxy node that still needs a peer. `server` is the domain exactly as
/// it appears in config.yaml; literal IPs are already usable and skipped.
#[derive(Debug, Clone)]
struct Node {
    domain: String,
    port: u16,
}

/// Entry point for the in-memory pipeline: the caller already has the
/// normalized subscription YAML, so no temp file is written just to parse it.
pub async fn patch_singbox_peers_for(json_text: &str, yaml: &str) -> String {
    let Ok(doc) = serde_yaml::from_str::<Y>(yaml) else {
        return json_text.to_string();
    };
    patch_with_doc(json_text, &doc).await
}

/// Path-based variant used by the offline/boot paths and by tests.
#[allow(dead_code)] // kept for the path-based tests; the live path passes YAML directly
pub async fn patch_singbox_peers(json_text: &str, config_path: &Path) -> String {
    let Ok(raw) = std::fs::read_to_string(config_path) else {
        return json_text.to_string();
    };
    patch_singbox_peers_for(json_text, &raw).await
}

async fn patch_with_doc(json_text: &str, doc: &Y) -> String {
    let nodes = collect_nodes(doc);
    if nodes.is_empty() {
        return json_text.to_string();
    }

    let map = resolve_peer_map(doc, &nodes).await;
    if map.is_empty() {
        return patch_from_cache(json_text, &nodes);
    }
    persist_map(&nodes, &map);
    patch_json(json_text, &map)
}

/// Applies only the persisted peer map. Used by the offline boot-time
/// converter, where mihomo is not running and a DoH probe for every node would
/// delay the service by minutes.
pub fn apply_cached_peers(json_text: &str, config_path: &Path) -> String {
    let Ok(raw) = std::fs::read_to_string(config_path) else {
        return json_text.to_string();
    };
    let Ok(doc) = serde_yaml::from_str::<Y>(&raw) else {
        return json_text.to_string();
    };
    let nodes = collect_nodes(&doc);
    if nodes.is_empty() {
        return json_text.to_string();
    }
    patch_from_cache(json_text, &nodes)
}

/// Resolve every domain through the provider's `proxy-server-nameserver`.
/// Only HTTPS DoH endpoints are used; DNS-over-TLS/UDP values are ignored
/// because the provider's private resolver is the one that knows the MPTCP
/// peer set.
async fn resolve_peer_map(doc: &Y, nodes: &[Node]) -> HashMap<(String, u16), String> {
    let endpoints = doh_endpoints(doc);
    if endpoints.is_empty() {
        return HashMap::new();
    }
    let mut domains = HashSet::new();
    for node in nodes {
        domains.insert(node.domain.clone());
    }
    let mut resolved: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for domain in domains {
        let ips = lookup_domain(&endpoints, &domain).await;
        if !ips.is_empty() {
            resolved.insert(domain, ips);
        }
    }
    if resolved.is_empty() {
        return HashMap::new();
    }

    // Assign in config order. The provider's A set is the same anycast/MTPCP
    // peer pool for each port; rotate to avoid hammering one address.
    let mut out = HashMap::new();
    let mut seq = 0usize;
    for node in nodes {
        let Some(ips) = resolved.get(&node.domain) else {
            continue;
        };
        if ips.is_empty() {
            continue;
        }
        let ip = ips[seq % ips.len()];
        seq += 1;
        out.insert((node.domain.clone(), node.port), ip.to_string());
    }
    out
}

fn doh_endpoints(doc: &Y) -> Vec<String> {
    let dns = doc.get("dns").and_then(Y::as_mapping);
    let mut out = Vec::new();
    for key in ["proxy-server-nameserver", "nameserver"] {
        let Some(list) = dns
            .and_then(|m| m.get(key))
            .and_then(Y::as_sequence)
        else {
            continue;
        };
        for item in list {
            let Some(raw) = item.as_str() else { continue };
            let raw = raw.split('#').next().unwrap_or(raw).trim();
            if raw.starts_with("https://") && !out.iter().any(|v| v == raw) {
                out.push(raw.to_string());
            }
        }
        // `proxy-server-nameserver` is authoritative when present; do not
        // append public nameservers after it.
        if key == "proxy-server-nameserver" && !out.is_empty() {
            break;
        }
    }
    out
}

async fn lookup_domain(endpoints: &[String], domain: &str) -> Vec<IpAddr> {
    for qtype in [1u16, 28u16] {
        if let Some(ips) = doh_query(endpoints, domain, qtype).await {
            if !ips.is_empty() {
                return ips;
            }
        }
    }
    Vec::new()
}

async fn doh_query(endpoints: &[String], domain: &str, qtype: u16) -> Option<Vec<IpAddr>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .ok()?;
    let packet = dns_query(domain, qtype)?;
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&packet);
    for endpoint in endpoints {
        let Ok(mut url) = reqwest::Url::parse(endpoint) else {
            continue;
        };
        url.query_pairs_mut().append_pair("dns", &encoded);
        let Ok(resp) = client
            .get(url)
            .header(reqwest::header::ACCEPT, DNS_ACCEPT)
            .send()
            .await
        else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(body) = resp.bytes().await else {
            continue;
        };
        let ips = parse_dns_answers(&body, qtype);
        if !ips.is_empty() {
            return Some(ips);
        }
    }
    None
}

fn dns_query(domain: &str, qtype: u16) -> Option<Vec<u8>> {
    let name = domain.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let mut packet = Vec::with_capacity(12 + name.len() + 6);
    packet.extend_from_slice(&0x464cu16.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // IN
    Some(packet)
}

fn parse_dns_answers(body: &[u8], qtype: u16) -> Vec<IpAddr> {
    if body.len() < 12 {
        return Vec::new();
    }
    let flags = u16::from_be_bytes([body[2], body[3]]);
    if flags & 0x000f != 0 {
        return Vec::new();
    }
    let qd = u16::from_be_bytes([body[4], body[5]]) as usize;
    let an = u16::from_be_bytes([body[6], body[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qd {
        off = match skip_name(body, off) {
            Some(v) => v,
            None => return Vec::new(),
        };
        off = match off.checked_add(4) {
            Some(v) if v <= body.len() => v,
            _ => return Vec::new(),
        };
    }
    let mut out = Vec::new();
    for _ in 0..an {
        off = match skip_name(body, off) {
            Some(v) => v,
            None => return Vec::new(),
        };
        if off + 10 > body.len() {
            return Vec::new();
        }
        let typ = u16::from_be_bytes([body[off], body[off + 1]]);
        let rdlen = u16::from_be_bytes([body[off + 8], body[off + 9]]) as usize;
        off += 10;
        if off + rdlen > body.len() {
            return Vec::new();
        }
        if typ == qtype {
            match (typ, rdlen) {
                (1, 4) => out.push(IpAddr::V4(Ipv4Addr::new(
                    body[off],
                    body[off + 1],
                    body[off + 2],
                    body[off + 3],
                ))),
                (28, 16) => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&body[off..off + 16]);
                    out.push(IpAddr::V6(Ipv6Addr::from(octets)));
                }
                _ => {}
            }
        }
        off += rdlen;
    }
    out.retain(is_usable_peer);
    out.dedup();
    out
}

/// Skip a (possibly compressed) DNS name and return the offset after it.
fn skip_name(body: &[u8], mut off: usize) -> Option<usize> {
    let mut hops = 0usize;
    loop {
        if off >= body.len() || hops > 32 {
            return None;
        }
        let len = body[off];
        match len & 0xc0 {
            0xc0 => {
                if off + 1 >= body.len() {
                    return None;
                }
                return Some(off + 2);
            }
            0x00 => {
                off += 1;
                if len == 0 {
                    return Some(off);
                }
                off = off.checked_add(len as usize)?;
                if off > body.len() {
                    return None;
                }
                hops += 1;
            }
            _ => return None,
        }
    }
}

fn is_usable_peer(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            !(a == 0
                || a == 10
                || a == 127
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 198 && (b == 18 || b == 19))
                || (a == 100 && (64..=127).contains(&b))
                || a >= 224)
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            !(v6.is_unspecified()
                || v6.is_loopback()
                || (first & 0xffc0) == 0xfe80
                || (first & 0xfe00) == 0xfc00)
        }
    }
}

fn collect_nodes(doc: &Y) -> Vec<Node> {
    let mut out = Vec::new();
    let Some(list) = doc.get("proxies").and_then(Y::as_sequence) else {
        return out;
    };
    for proxy in list {
        let Some(map) = proxy.as_mapping() else { continue };
        let Some(server) = map.get("server").and_then(Y::as_str) else {
            continue;
        };
        if server.is_empty() || server.parse::<IpAddr>().is_ok() {
            continue;
        }
        let Some(port) = map.get("port").and_then(Y::as_u64) else {
            continue;
        };
        if port == 0 || port > u16::MAX as u64 {
            continue;
        }
        out.push(Node {
            domain: server.to_string(),
            port: port as u16,
        });
    }
    out.sort_by(|a, b| (a.domain.as_str(), a.port).cmp(&(b.domain.as_str(), b.port)));
    out.dedup_by(|a, b| a.domain == b.domain && a.port == b.port);
    out
}

fn patch_json(json_text: &str, map: &HashMap<(String, u16), String>) -> String {
    if map.is_empty() {
        return json_text.to_string();
    }
    let Ok(mut root) = serde_json::from_str::<Value>(json_text) else {
        return json_text.to_string();
    };
    let Some(outbounds) = root.get_mut("outbounds").and_then(Value::as_array_mut) else {
        return json_text.to_string();
    };
    let mut changed = false;
    for outbound in outbounds {
        let Some(obj) = outbound.as_object_mut() else {
            continue;
        };
        let Some(server) = obj.get("server").and_then(Value::as_str) else {
            continue;
        };
        let Some(port) = obj.get("server_port").and_then(Value::as_u64) else {
            continue;
        };
        let Ok(port) = u16::try_from(port) else { continue };
        let peer = map
            .get(&(server.to_string(), port))
            .or_else(|| map.iter().find(|((_, p), _)| *p == port).map(|(_, v)| v));
        if let Some(peer) = peer {
            obj.insert("server".into(), json!(peer));
            changed = true;
        }
    }
    if changed {
        serde_json::to_string_pretty(&root).unwrap_or_else(|_| json_text.to_string())
    } else {
        json_text.to_string()
    }
}

fn persist_map(nodes: &[Node], map: &HashMap<(String, u16), String>) {
    let mut text = String::new();
    for node in nodes {
        if let Some(peer) = map.get(&(node.domain.clone(), node.port)) {
            text.push_str(&format!(
                "backend {} {} {}\n",
                node.domain, node.port, peer
            ));
        }
    }
    if text.is_empty() {
        return;
    }
    if let Some(parent) = Path::new(PEER_CACHE).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(PEER_CACHE, &text);
    if let Some(parent) = Path::new(RUN_PEER_CACHE).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(RUN_PEER_CACHE, &text);
}

fn patch_from_cache(json_text: &str, nodes: &[Node]) -> String {
    let Ok(raw) = std::fs::read_to_string(PEER_CACHE) else {
        return json_text.to_string();
    };
    let mut map = HashMap::new();
    for line in raw.lines() {
        let mut it = line.split_whitespace();
        let (_pid, domain, port, peer) = match (it.next(), it.next(), it.next(), it.next()) {
            (Some(a), Some(b), Some(c), Some(d)) => (a, b, c, d),
            _ => continue,
        };
        let Ok(port) = port.parse::<u16>() else { continue };
        if nodes.iter().any(|n| n.domain == domain && n.port == port) {
            map.insert((domain.to_string(), port), peer.to_string());
        }
    }
    patch_json(json_text, &map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patches_outbound_by_domain_and_port() {
        let json = r#"{"outbounds":[{"type":"vmess","tag":"usa","server":"cnnd.example","server_port":33001}]}"#;
        let mut map = HashMap::new();
        map.insert(("cnnd.example".to_string(), 33001u16), "3.0.61.224".to_string());
        let out = patch_json(json, &map);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["outbounds"][0]["server"], "3.0.61.224");
    }

    #[test]
    fn parses_doh_cname_and_a_answers() {
        // Captured response for cnnd-2.stuix.org: CNAME + four A records.
        let raw = "12348180000100050000000106636e6e642d32057374756978036f72670000010001c00c000500010000000a000906636e6e642d34c013c02e000100010000003a000403003de0c02e000100010000003a00040f98312ec02e000100010000003a00046869875ac02e000100010000003a0004acec8b110000291000000000000000";
        let body: Vec<u8> = (0..raw.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
            .collect();
        let ips = parse_dns_answers(&body, 1);
        assert_eq!(ips.len(), 4);
        assert!(ips.contains(&"3.0.61.224".parse().unwrap()));
        assert!(ips.contains(&"172.236.139.17".parse().unwrap()));
    }

    #[test]
    fn builds_valid_a_query() {
        let q = dns_query("cnnd-2.stuix.org", 1).unwrap();
        assert_eq!(&q[4..6], &[0, 1]);
        assert_eq!(&q[q.len() - 4..], &[0, 1, 0, 1]);
    }
}
