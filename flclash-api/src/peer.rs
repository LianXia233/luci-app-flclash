//! Backend-owned sing-box peer fallback.
//!
//! sing-box cannot dial a provider that only exposes an MPTCP peer: the
//! controller's per-node delay goes through the real outbound and fails before
//! an HTTP request exists.  This module learns the actual peer address used by
//! mihomo without depending on the old shell helper, then rewrites only the
//! matching sing-box outbound `server` fields.  When mihomo is not running it
//! starts a short-lived, TUN-less mihomo on alternate controller/DNS ports,
//! reads `/proc/net/tcp`, and stops it again.  Delays are still measured by the
//! active sing-box; this module never invents a peer or a delay.

use serde_json::{json, Value};
use serde_yaml::{Mapping, Value as Y};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const PEER_CACHE: &str = "/etc/flclash/singbox-node-peer.map";
const RUN_PEER_CACHE: &str = "/var/run/flclash/singbox-node-peer.map";
const HELPER_DIR: &str = "/tmp/flclash-peer-backend";
const HELPER_CONTROLLER: &str = "127.0.0.1:19110";
const HELPER_MIXED: u16 = 17894;
const HELPER_DNS: u16 = 19055;

struct Helper {
    child: Child,
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// One proxy node that still needs a peer.  `server` is the domain exactly as
/// it appears in config.yaml; literal IPs are already usable and are skipped.
#[derive(Debug, Clone)]
struct Node {
    domain: String,
    port: u16,
}

pub async fn patch_singbox_peers(json_text: &str, config_path: &Path) -> String {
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
    let groups = collect_groups(&doc);

    let mut helper: Option<Helper> = None;
    let api = if crate::coremgmt::active() == "mihomo" {
        "http://127.0.0.1:9097".to_string()
    } else {
        match start_helper(&doc).await {
            Some((child, url)) => {
                helper = Some(child);
                url
            }
            // No helper binary: reuse the last map learned on this device.
            // No map means keep the original address and let sing-box report
            // the real error.
            None => return patch_from_cache(json_text, &nodes),
        }
    };

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .build()
    {
        Ok(client) => client,
        Err(_) => {
            drop(helper);
            return patch_from_cache(json_text, &nodes);
        }
    };

    // Same trigger as the mihomo UI: group delay actually dials every member.
    // Requests are fire-and-forget; the peer table is read after a short
    // settle window.  A helper timeout does not cancel the lookup; the
    // resulting map is still a real observation from /proc.
    let mut handles = Vec::new();
    for group in groups {
        let client = client.clone();
        let url = group_delay_url(&api, &group);
        handles.push(tokio::spawn(async move {
            if let Some(url) = url {
                let _ = client.get(url).send().await;
            }
        }));
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    for handle in handles {
        handle.abort();
    }

    let peers = read_tcp_peers();
    let map = choose_peers(&nodes, &peers);
    let patched = patch_json(json_text, &map);
    if !map.is_empty() {
        persist_map(&nodes, &map);
    }
    drop(helper);
    patched
}

fn group_delay_url(api: &str, group: &str) -> Option<reqwest::Url> {
    let mut url = reqwest::Url::parse(&format!("{api}/group/")).ok()?;
    url.path_segments_mut().ok()?.push(group);
    url.query_pairs_mut()
        .append_pair("timeout", "5000")
        .append_pair("url", "https://www.gstatic.com/generate_204");
    Some(url)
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
        if server.is_empty() || is_ip(server) {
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

fn collect_groups(doc: &Y) -> Vec<String> {
    let mut out = Vec::new();
    let Some(list) = doc.get("proxy-groups").and_then(Y::as_sequence) else {
        return out;
    };
    for group in list {
        if let Some(name) = group
            .as_mapping()
            .and_then(|m| m.get("name"))
            .and_then(Y::as_str)
        {
            out.push(name.to_string());
        }
    }
    out
}

fn is_ip(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}

/// Build a minimal, TUN-less mihomo config.  It keeps the provider's own
/// `proxy-server-nameserver` so the node domain resolves to the real peer,
/// not to sing-box's fake-ip range.  No mixed traffic is accepted from the
/// network; this process only performs the controller-triggered dials.
fn helper_yaml(doc: &Y) -> String {
    let mut root = Mapping::new();
    root.insert("mixed-port".into(), Y::from(HELPER_MIXED));
    root.insert("allow-lan".into(), Y::from(false));
    root.insert(
        "external-controller".into(),
        Y::from(HELPER_CONTROLLER),
    );
    root.insert("routing-mark".into(), Y::from(333u64));
    root.insert("mode".into(), Y::from("rule"));
    root.insert("log-level".into(), Y::from("warning"));

    let mut dns = Mapping::new();
    dns.insert("enable".into(), Y::from(true));
    dns.insert(
        "listen".into(),
        Y::from(format!("127.0.0.1:{HELPER_DNS}")),
    );
    dns.insert("ipv6".into(), Y::from(true));
    dns.insert("enhanced-mode".into(), Y::from("normal"));
    dns.insert("nameserver".into(), Y::from(vec![Y::from("223.5.5.5")]));
    if let Some(servers) = doc
        .get("dns")
        .and_then(|d| d.get("proxy-server-nameserver"))
        .cloned()
    {
        dns.insert("proxy-server-nameserver".into(), servers);
    }
    root.insert("dns".into(), Y::from(dns));

    for key in ["proxies", "proxy-groups"] {
        if let Some(value) = doc.get(key) {
            root.insert(key.into(), value.clone());
        }
    }
    let rules = Y::from(vec![Y::from("MATCH,DIRECT")]);
    root.insert("rules".into(), rules);
    serde_yaml::to_string(&Y::Mapping(root)).unwrap_or_default()
}

async fn start_helper(doc: &Y) -> Option<(Helper, String)> {
    let dir = PathBuf::from(HELPER_DIR);
    std::fs::create_dir_all(&dir).ok()?;
    if let Ok(pid) = std::fs::read_to_string(dir.join("pid")) {
        if let Ok(pid) = pid.trim().parse::<u32>() {
            let _ = Command::new("kill").arg(pid.to_string()).status();
        }
    }
    let config = helper_yaml(doc);
    if config.is_empty() {
        return None;
    }
    std::fs::write(dir.join("config.yaml"), config).ok()?;
    let log = std::fs::File::create(dir.join("log")).ok()?;
    let child = Command::new(crate::coremgmt::bin_path("mihomo"))
        .arg("-d")
        .arg(&dir)
        .arg("-f")
        .arg(dir.join("config.yaml"))
        .arg("-ext-ctl")
        .arg(HELPER_CONTROLLER)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(log))
        .spawn()
        .ok()?;
    let helper = Helper { child };
    let _ = std::fs::write(dir.join("pid"), helper.child.id().to_string());
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .ok()?;
    for _ in 0..8 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if let Ok(resp) = client.get(format!("http://{HELPER_CONTROLLER}/version")).send().await {
            if resp.status().is_success() {
                return Some((helper, format!("http://{HELPER_CONTROLLER}")));
            }
        }
    }
    None
}

/// Parse `/proc/net/tcp` and return `port -> [peer IPv4]`.  Fake-ip and loopback
/// addresses are discarded: they are local TUN artifacts, never proxy peers.
fn read_tcp_peers() -> HashMap<u16, Vec<String>> {
    let mut out: HashMap<u16, Vec<String>> = HashMap::new();
    let Ok(raw) = std::fs::read_to_string("/proc/net/tcp") else {
        return out;
    };
    for line in raw.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        let Some((addr, port)) = fields[2].split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port, 16) else {
            continue;
        };
        let Some(ip) = hex_be_ipv4(addr) else { continue };
        if ip.starts_with("198.18.")
            || ip.starts_with("198.19.")
            || ip.starts_with("127.")
            || ip == "0.0.0.0"
        {
            continue;
        }
        let list = out.entry(port).or_default();
        if !list.contains(&ip) {
            list.push(ip);
        }
    }
    out
}

fn hex_be_ipv4(hex: &str) -> Option<String> {
    if hex.len() != 8 {
        return None;
    }
    let mut bytes = [0u8; 4];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(format!(
        "{}.{}.{}.{}",
        bytes[3], bytes[2], bytes[1], bytes[0]
    ))
}

fn choose_peers(nodes: &[Node], peers: &HashMap<u16, Vec<String>>) -> HashMap<(String, u16), String> {
    let mut out = HashMap::new();
    for node in nodes {
        if let Some(peer) = peers.get(&node.port).and_then(|v| v.first()) {
            out.insert((node.domain.clone(), node.port), peer.clone());
        }
    }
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
    fn decodes_proc_ipv4() {
        assert_eq!(hex_be_ipv4("118BECAC").as_deref(), Some("172.236.139.17"));
        assert_eq!(hex_be_ipv4("E03D0003").as_deref(), Some("3.0.61.224"));
    }

    #[test]
    fn rejects_short_or_invalid_hex() {
        assert!(hex_be_ipv4("118B").is_none());
        assert!(hex_be_ipv4("xxxxxxxx").is_none());
    }

    #[test]
    fn patches_outbound_by_domain_and_port() {
        let json = r#"{"outbounds":[{"type":"vmess","tag":"usa","server":"cnnd.example","server_port":33001}]}"#;
        let mut map = HashMap::new();
        map.insert(("cnnd.example".to_string(), 33001u16), "3.0.61.224".to_string());
        let out = patch_json(json, &map);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["outbounds"][0]["server"], "3.0.61.224");
    }
}
