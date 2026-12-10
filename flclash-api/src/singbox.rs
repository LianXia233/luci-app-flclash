//! Clash/mihomo `config.yaml` -> sing-box 1.14 JSON converter.
//!
//! This is the "lossless" bridge that lets one subscription drive both cores:
//! the API already normalises every subscription format into a mihomo
//! `config.yaml`; `convert()` parses that YAML into structured data and emits
//! a sing-box config with the equivalent proxies, groups, rules, DNS and TUN.
//!
//! Design goals:
//!   - same mixed-port / external-controller so the WebUI and proxy port do
//!     not move when the core is switched;
//!   - every node type the subscription converter can produce is translated
//!     (ss/ssr/vmess/vless/trojan/hysteria/hysteria2/tuic/socks5/http);
//!   - proxy-groups become selector/urltest (relay is best-effort via chain);
//!   - Clash rules -> route rules, fake-ip DNS -> sing-box fakeip, TUN -> tun;
//!   - the core also serves the LAN DNS listener that the Rust rules engine
//!     to port 1053 (a `direct` inbound + `hijack-dns` route action), so DNS
//!     and fake-ip behave the same as under mihomo;
//!   - `route.default_mark` mirrors mihomo's `routing-mark: 333`, which lets
//!     the nft OUTPUT chain exempt the core's own traffic (local takeover).
//!
//! Unknown rule kinds and node types are skipped (with a direct fallback)
//! rather than producing an invalid sing-box config. Every outbound reference
//! is checked against the emitted tags before it reaches `route.final` or a
//! rule, because a single dangling tag makes `sing-box check` reject the whole
//! config and the core never starts.

use serde_json::{json, Value as J};
use serde_yaml::Value as Y;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Where geo rule-set binaries are provisioned (core-update.sh / geo-update.sh).
const GEO_DIR: &str = "/etc/flclash";
/// mihomo `routing-mark` / nft CORE_MARK (0x14d). Emitted as `route.default_mark`.
const ROUTE_MARK: u64 = 333;
const DNS_PORT_DEFAULT: u16 = 1053;
/// LAN DNS listener inside the core; the Rust rules engine hijacks client :53 here.
const DNS_INBOUND_TAG: &str = "dns-in";
/// Dedicated direct outbound used as `detour` by every directly-dialed DNS
/// upstream. It carries `routing_mark` so those connections leave with the
/// core mark and the router's OUTPUT redirect accepts them; the plain `DIRECT`
/// outbound has no dial options, and sing-box refuses such a detour outright
/// ("detour to an empty direct outbound makes no sense").
const DNS_DIRECT_DETOUR: &str = "dns-direct";

// ------------------------------------------------------- takeover policy

/// ACL / bypass policy rendered into the sing-box route table.
///
/// TUN interception is layered: sing-box owns `auto_route` / `auto_redirect`
/// and installs its own nftables table, so the plugin's `inet flclash` chains
/// never see LAN traffic in TUN mode. A kernel-level `bypass` action
/// (sing-box 1.13+, Linux + `auto_redirect`) is the TUN equivalent of an nft
/// `accept` rule — the packet is not even copied into the core. In
/// REDIRECT/TPROXY the action is inert (no auto_redirect), and nft owns the
/// decision, so the same document is safe in every mode.
#[derive(Debug, Default, Clone)]
pub struct TakeoverPolicy {
    /// `all` | `allow` (only listed clients proxied) | `block` (listed bypass)
    pub acl_mode: String,
    pub ips: Vec<String>,
    pub ips6: Vec<String>,
    pub macs: Vec<String>,
    pub bypass_cidrs: Vec<String>,
    pub bypass_cidrs6: Vec<String>,
    pub bypass_ports: Vec<u16>,
    /// `all` | `common` | `custom`
    pub port_mode: String,
    pub port_list: Vec<u16>,
}

impl TakeoverPolicy {
    /// Empty means "every port". Kept in step with the nft renderer so both
    /// data planes proxy exactly the same set.
    pub fn effective_ports(&self) -> Vec<u16> {
        match self.port_mode.as_str() {
            "common" => crate::rules::COMMON_PORTS.to_vec(),
            "custom" => {
                let mut ports = self.port_list.clone();
                ports.sort_unstable();
                ports.dedup();
                ports
            }
            _ => Vec::new(),
        }
    }

    fn sources(&self) -> Option<J> {
        let mut parts: Vec<J> = Vec::new();
        let mut cidrs: Vec<String> = Vec::new();
        cidrs.extend(self.ips.iter().cloned());
        cidrs.extend(self.ips6.iter().cloned());
        if !cidrs.is_empty() {
            parts.push(json!({ "ip_cidr": cidrs }));
        }
        if !self.macs.is_empty() {
            parts.push(json!({ "source_mac_address": self.macs }));
        }
        match parts.len() {
            0 => None,
            1 => parts.pop(),
            _ => Some(json!({ "type": "logical", "mode": "or", "rules": parts })),
        }
    }

    /// Rules that must precede every routing rule. `bypass` has no `outbound`:
    /// it only matches in the auto-redirect pre-match, and is skipped for
    /// established or non-TUN connections.
    pub fn rules(&self) -> Vec<J> {
        let mut rules: Vec<J> = Vec::new();
        let ports = self.effective_ports();
        if !ports.is_empty() {
            rules.push(json!({ "port": ports, "invert": true, "action": "bypass" }));
        }
        let mut cidrs: Vec<String> = Vec::new();
        cidrs.extend(self.bypass_cidrs.iter().cloned());
        cidrs.extend(self.bypass_cidrs6.iter().cloned());
        if !cidrs.is_empty() {
            rules.push(json!({ "ip_cidr": cidrs, "action": "bypass" }));
        }
        if !self.bypass_ports.is_empty() {
            rules.push(json!({ "port": self.bypass_ports, "action": "bypass" }));
        }
        match self.acl_mode.as_str() {
            "block" => {
                if let Some(sources) = self.sources() {
                    let mut rule = sources;
                    rule["action"] = json!("bypass");
                    rules.push(rule);
                }
            }
            "allow" => match self.sources() {
                Some(mut sources) => {
                    sources["invert"] = json!(true);
                    sources["action"] = json!("bypass");
                    rules.push(sources);
                }
                None => {
                    // Same degradation as the nft path: an allow list without
                    // entries must not bypass the whole LAN.
                    crate::rules::log_line(
                        "acl_mode=allow but client list is empty; TUN policy proxies all",
                    );
                }
            },
            _ => {}
        }
        rules
    }
}

/// Reads the policy from `/etc/config/flclash`. Field validation mirrors the
/// nft renderer (`valid_ipv4_cidr` and friends) so a malformed entry can never
/// reach the core as an invalid route rule.
pub fn policy_from_uci_dir(dir: &Path) -> TakeoverPolicy {
    let flclash = crate::uci::Uci::load(&dir.join("flclash"));
    let mut ips = Vec::new();
    let mut ips6 = Vec::new();
    let mut macs = Vec::new();
    for value in flclash.list("proxy", "acl_ip") {
        if crate::rules::valid_ipv4_cidr(value.trim()) {
            ips.push(value.trim().to_string());
        }
    }
    for value in flclash.list("proxy", "acl_ip6") {
        if crate::rules::valid_ipv6_cidr(value.trim()) {
            ips6.push(value.trim().to_string());
        }
    }
    for value in flclash.list("proxy", "acl_mac") {
        if crate::rules::valid_mac(value.trim()) {
            macs.push(value.trim().to_string());
        }
    }
    let mut bypass_cidrs = Vec::new();
    let mut bypass_cidrs6 = Vec::new();
    for value in flclash.list("proxy", "bypass_cidr") {
        if crate::rules::valid_ipv4_cidr(value.trim()) {
            bypass_cidrs.push(value.trim().to_string());
        }
    }
    for value in flclash.list("proxy", "bypass_cidr6") {
        if crate::rules::valid_ipv6_cidr(value.trim()) {
            bypass_cidrs6.push(value.trim().to_string());
        }
    }
    let bypass_ports = flclash
        .list("proxy", "bypass_port")
        .iter()
        .filter_map(|value| value.trim().parse::<u16>().ok())
        .filter(|port| *port > 0)
        .collect();
    TakeoverPolicy {
        acl_mode: match flclash.get("proxy", "acl_mode").as_deref() {
            Some("allow" | "block") => flclash.get("proxy", "acl_mode").unwrap_or_default(),
            _ => "all".to_string(),
        },
        ips,
        ips6,
        macs,
        bypass_cidrs,
        bypass_cidrs6,
        bypass_ports,
        port_mode: match flclash.get("proxy", "port_mode").as_deref() {
            Some("common" | "custom") => flclash.get("proxy", "port_mode").unwrap_or_default(),
            _ => "all".to_string(),
        },
        port_list: flclash
            .list("proxy", "port_list")
            .iter()
            .filter_map(|value| value.trim().parse::<u16>().ok())
            .filter(|port| *port > 0)
            .collect(),
    }
}

pub fn policy_from_uci() -> TakeoverPolicy {
    let dir = std::env::var("FLCLASH_UCI_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/etc/config"));
    policy_from_uci_dir(&dir)
}

/// Inserts the policy rules ahead of every other route rule. MAC matching needs
/// neighbour discovery, which sing-box only performs when asked to.
pub fn apply_takeover_policy(cfg: &mut J, policy: &TakeoverPolicy) {
    let rules = policy.rules();
    if rules.is_empty() {
        return;
    }
    let Some(route) = cfg.get_mut("route") else {
        return;
    };
    let Some(array) = route.get_mut("rules").and_then(|value| value.as_array_mut()) else {
        return;
    };
    array.splice(0..0, rules);
    if !policy.macs.is_empty() {
        route["find_neighbor"] = json!(true);
    }
}

// ------------------------------------------------------------- yaml helpers

fn ystr(y: &Y, key: &str) -> Option<String> {
    match y.get(key) {
        Some(Y::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(Y::Number(n)) => Some(n.to_string()),
        Some(Y::Bool(b)) => Some(b.to_string()),
        _ => None,
    }
}

/// First non-empty key wins. Used for the many aliases Clash configs use.
fn ystr_any(y: &Y, keys: &[&str]) -> String {
    for key in keys {
        if let Some(v) = ystr(y, key) {
            return v;
        }
    }
    String::new()
}

fn ybool(y: &Y, key: &str) -> bool {
    ybool_opt(y, key).unwrap_or(false)
}

fn ybool_opt(y: &Y, key: &str) -> Option<bool> {
    match y.get(key) {
        Some(Y::Bool(b)) => Some(*b),
        Some(Y::String(s)) => match s.as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        Some(Y::Number(n)) => Some(n.as_i64().unwrap_or(0) != 0),
        _ => None,
    }
}

fn yint(y: &Y, key: &str, default: i64) -> i64 {
    match y.get(key) {
        Some(Y::Number(n)) => n.as_i64().unwrap_or(default),
        Some(Y::String(s)) => s.parse().unwrap_or(default),
        _ => default,
    }
}

fn ystrings(y: &Y, key: &str) -> Vec<String> {
    match y.get(key) {
        Some(Y::Sequence(seq)) => seq
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect(),
        Some(Y::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

/// Like `ystrings`, but also splits comma-separated values (`alpn: h2,http/1.1`).
fn ycsv(y: &Y, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    for item in ystrings(y, key) {
        for part in item.split(',') {
            let part = part.trim();
            if !part.is_empty() {
                out.push(part.to_string());
            }
        }
    }
    out
}

/// Folks write `port: 443` or `port: "443"`; hysteria may use `ports: 1000-2000`.
fn first_port(s: &str) -> i64 {
    s.split(|c: char| !c.is_ascii_digit())
        .find(|p| !p.is_empty())
        .and_then(|p| p.parse().ok())
        .unwrap_or(0)
}

fn port_of(y: &Y) -> i64 {
    if let Some(p) = y.get("port") {
        return match p {
            Y::Number(n) => n.as_i64().unwrap_or(0),
            Y::String(s) => first_port(s),
            _ => 0,
        };
    }
    // hysteria / hysteria2 sometimes expose only `ports`.
    first_port(&ystr_any(y, &["ports", "port-range"]))
}

/// "1000-2000,3000" -> ["1000:2000", "3000"] (sing-box PortRange syntax).
fn server_ports(y: &Y) -> Option<Vec<String>> {
    let raw = ystr_any(y, &["ports", "port-range"]);
    if raw.is_empty() {
        return None;
    }
    let list: Vec<String> = raw
        .split(',')
        .map(|item| item.trim().replace('-', ":"))
        .filter(|item| !item.is_empty() && item.chars().all(|c| c.is_ascii_digit() || c == ':'))
        .collect();
    if list.is_empty() {
        None
    } else {
        Some(list)
    }
}

// ------------------------------------------------------------- geo resources

/// Presence of the local binary rule-sets. References are only emitted when
/// the file exists: sing-box treats a missing local rule-set as a fatal error,
/// while a skipped rule still leaves the rest of the route working.
struct GeoResources {
    dir: PathBuf,
    geoip_cn: bool,
    geosite_cn: bool,
}

impl GeoResources {
    fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            geoip_cn: dir.join("geoip-cn.srs").is_file(),
            geosite_cn: dir.join("geosite-cn.srs").is_file(),
        }
    }

    fn path(&self, tag: &str) -> Option<PathBuf> {
        match tag {
            "geoip-cn" if self.geoip_cn => Some(self.dir.join("geoip-cn.srs")),
            "geosite-cn" if self.geosite_cn => Some(self.dir.join("geosite-cn.srs")),
            _ => None,
        }
    }
}

// ------------------------------------------------------------- TLS/transport

fn reality_object(ro: &serde_yaml::Mapping) -> J {
    let mut out = serde_json::Map::new();
    if let Some(v) = ro.get("public-key").and_then(|v| v.as_str()) {
        if !v.is_empty() {
            out.insert("public_key".into(), json!(v));
        }
    }
    if let Some(v) = ro.get("short-id").and_then(|v| v.as_str()) {
        if !v.is_empty() {
            out.insert("short_id".into(), json!(v));
        }
    }
    J::Object(out)
}

fn tls_object(y: &Y) -> Option<J> {
    // `tls: false` / absent -> no TLS object.
    match y.get("tls") {
        Some(Y::Bool(false)) => return None,
        Some(Y::String(s)) if s == "false" || s.is_empty() => return None,
        _ => {}
    }
    let mut has_tls = matches!(y.get("tls"), Some(Y::Bool(true)) | Some(Y::String(_)))
        || y.get("tls").map(|v| v.is_mapping()).unwrap_or(false)
        || !ystr_any(y, &["servername", "sni", "server-name"]).is_empty()
        || !ystr_any(y, &["fingerprint", "client-fingerprint"]).is_empty()
        || y.get("reality-opts")
            .map(|v| v.is_mapping())
            .unwrap_or(false);
    let alpn = ycsv(y, "alpn");
    has_tls = has_tls || !alpn.is_empty();
    if !has_tls {
        return None;
    }

    // Nested `tls: {server-name, skip-cert-verify, alpn, fingerprint}` overrides.
    let mut server_name = ystr_any(y, &["servername", "sni", "server-name"]);
    let mut insecure = ybool(y, "skip-cert-verify");
    let mut nested_alpn = alpn.clone();
    let mut fingerprint = ystr_any(y, &["fingerprint", "client-fingerprint"]);
    let mut reality: Option<J> = None;

    if let Some(Y::Mapping(tls_map)) = y.get("tls") {
        if let Some(v) = tls_map.get("server-name").and_then(|v| v.as_str()) {
            server_name = v.to_string();
        }
        if let Some(v) = tls_map.get("servername").and_then(|v| v.as_str()) {
            server_name = v.to_string();
        }
        if let Some(v) = tls_map.get("insecure") {
            insecure = matches!(v, Y::Bool(true)) || matches!(v, Y::String(s) if s == "true");
        }
        if let Some(v) = tls_map.get("skip-cert-verify") {
            insecure = matches!(v, Y::Bool(true)) || matches!(v, Y::String(s) if s == "true");
        }
        if let Some(v) = tls_map.get("alpn") {
            nested_alpn = match v {
                Y::Sequence(seq) => seq
                    .iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect(),
                Y::String(s) => s
                    .split(',')
                    .map(|part| part.trim().to_string())
                    .filter(|part| !part.is_empty())
                    .collect(),
                _ => nested_alpn,
            };
        }
        if let Some(v) = tls_map.get("fingerprint").and_then(|v| v.as_str()) {
            fingerprint = v.to_string();
        }
        if let Some(Y::Mapping(ro)) = tls_map.get("reality-opts") {
            reality = Some(reality_object(ro));
        }
    }
    // Some subscriptions put reality-opts at the node's top level.
    if reality.is_none() {
        if let Some(Y::Mapping(ro)) = y.get("reality-opts") {
            reality = Some(reality_object(ro));
        }
    }

    // Some configs hide sni inside ws/grpc host headers; do not guess unless set.
    let mut t = json!({"enabled": true});
    let obj = t.as_object_mut().unwrap();
    if !server_name.is_empty() {
        obj.insert("server_name".into(), json!(server_name));
    }
    if insecure {
        obj.insert("insecure".into(), json!(true));
    }
    if !nested_alpn.is_empty() {
        obj.insert("alpn".into(), json!(nested_alpn));
    }
    if !fingerprint.is_empty() {
        obj.insert(
            "utls".into(),
            json!({"enabled": true, "fingerprint": fingerprint}),
        );
    }
    if let Some(r) = reality {
        // An empty reality object still tells sing-box to use REALITY; only
        // attach it when a public key was actually present.
        if r.as_object().map(|m| !m.is_empty()).unwrap_or(false) {
            obj.insert("reality".into(), r);
        }
    }
    Some(t)
}

/// Map Clash `network` + `*-opts` into a sing-box `transport` object.
fn transport_object(y: &Y) -> Option<J> {
    let network = ystr(y, "network")
        .unwrap_or_default()
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase();
    match network.as_str() {
        "ws" | "websocket" => {
            let mut ws = serde_json::Map::new();
            ws.insert("type".into(), json!("ws"));
            // Flat form: ws-path / ws-headers.
            let mut path = ystr(y, "ws-path").unwrap_or_default();
            let mut headers: Vec<(String, String)> = Vec::new();
            if let Some(Y::Mapping(h)) = y.get("ws-headers") {
                for (k, v) in h {
                    if let (Some(kk), Some(s)) = (k.as_str(), v.as_str()) {
                        headers.push((kk.to_string(), s.to_string()));
                    }
                }
            }
            if let Some(Y::Mapping(opts)) = y.get("ws-opts") {
                if let Some(v) = opts.get("path").and_then(|v| v.as_str()) {
                    path = v.to_string();
                }
                if let Some(Y::Mapping(h)) = opts.get("headers") {
                    headers.clear();
                    for (k, v) in h {
                        if let (Some(kk), Some(s)) = (k.as_str(), v.as_str()) {
                            headers.push((kk.to_string(), s.to_string()));
                        }
                    }
                }
                if let Some(v) = opts.get("early-data-header-name").and_then(|v| v.as_str()) {
                    ws.insert("early_data_header_name".into(), json!(v));
                }
                if let Some(v) = opts.get("max-early-data").and_then(|v| v.as_i64()) {
                    ws.insert("max_early_data".into(), json!(v));
                }
            }
            ws.insert(
                "path".into(),
                json!(if path.is_empty() {
                    "/".to_string()
                } else {
                    path
                }),
            );
            if !headers.is_empty() {
                let mut hm = serde_json::Map::new();
                for (k, v) in headers {
                    hm.insert(k, json!(v));
                }
                ws.insert("headers".into(), J::Object(hm));
            }
            Some(J::Object(ws))
        }
        "grpc" => {
            let mut service = ystr(y, "grpc-service-name").unwrap_or_default();
            if let Some(Y::Mapping(opts)) = y.get("grpc-opts") {
                if let Some(v) = opts.get("grpc-service-name").and_then(|v| v.as_str()) {
                    service = v.to_string();
                }
            }
            let mut g = serde_json::Map::new();
            g.insert("type".into(), json!("grpc"));
            if !service.is_empty() {
                g.insert("service_name".into(), json!(service));
            }
            Some(J::Object(g))
        }
        "h2" | "http" => {
            let mut hosts = ystrings(y, "h2-host");
            let mut path = ystr(y, "h2-path").unwrap_or_else(|| "/".to_string());
            if let Some(opts) = y.get("h2-opts") {
                hosts = ystrings(opts, "host");
                path = ystr(opts, "path").unwrap_or(path);
            }
            let mut h = serde_json::Map::new();
            h.insert("type".into(), json!("http"));
            if !hosts.is_empty() {
                h.insert("host".into(), json!(hosts));
            }
            h.insert("path".into(), json!(path));
            Some(J::Object(h))
        }
        _ => None,
    }
}

// ------------------------------------------------------------- node mapping

/// sing-box rejects `tls` / `transport` on outbound types that do not model
/// them, so only attach the objects the protocol actually supports.
fn supports_tls(typ: &str) -> bool {
    matches!(
        typ,
        "vmess" | "vless" | "trojan" | "hysteria" | "hysteria2" | "tuic" | "anytls" | "http"
    )
}

fn supports_transport(typ: &str) -> bool {
    matches!(typ, "vmess" | "vless" | "trojan")
}

thread_local! {
    /// Outbounds whose server is still a domain: (tag, domain, port).
    /// Resolved in one batch after all proxies are converted, but only for
    /// subscriptions that publish their own `proxy-server-nameserver`.
    static IPV6_TARGETS: std::cell::RefCell<Vec<(String, String, i64)>> =
        std::cell::RefCell::new(Vec::new());
}

/// Build an RFC 1035 AAAA query for one domain.
fn dns_query_aaaa(domain: &str) -> Vec<u8> {
    let mut q = Vec::with_capacity(32);
    q.extend_from_slice(&[0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.split('.').filter(|l| !l.is_empty()) {
        let n = label.len().min(63);
        q.push(n as u8);
        q.extend_from_slice(&label.as_bytes()[..n]);
    }
    q.push(0);
    q.extend_from_slice(&[0x00, 0x1c, 0x00, 0x01]); // QTYPE AAAA, QCLASS IN
    q
}

/// Parse AAAA answers out of a DNS wire response.
fn parse_aaaa(resp: &[u8]) -> Vec<String> {
    if resp.len() < 12 {
        return Vec::new();
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut off = 12usize;
    let skip_name = |off: &mut usize| -> bool {
        while *off < resp.len() {
            let b = resp[*off];
            if b & 0xc0 == 0xc0 {
                *off += 2;
                return *off <= resp.len();
            }
            if b == 0 {
                *off += 1;
                return true;
            }
            *off += 1 + b as usize;
        }
        false
    };
    for _ in 0..qd {
        if !skip_name(&mut off) || off + 4 > resp.len() {
            return Vec::new();
        }
        off += 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        if !skip_name(&mut off) || off + 10 > resp.len() {
            break;
        }
        let typ = u16::from_be_bytes([resp[off], resp[off + 1]]);
        let rdlen = u16::from_be_bytes([resp[off + 8], resp[off + 9]]) as usize;
        off += 10;
        if off + rdlen > resp.len() {
            break;
        }
        if typ == 28 && rdlen == 16 {
            let mut b = [0u8; 16];
            b.copy_from_slice(&resp[off..off + 16]);
            out.push(std::net::Ipv6Addr::from(b).to_string());
        }
        off += rdlen;
    }
    out
}

fn airport_servers(doc: &Y, key: &str) -> Vec<String> {
    let Some(dns) = doc.get("dns") else { return Vec::new() };
    let Some(v) = dns.get(key) else { return Vec::new() };
    let mut out = Vec::new();
    let mut push = |s: &str| {
        let s = s.trim().trim_matches('"').trim();
        if s.starts_with("https://") && !out.iter().any(|x: &String| x == s) {
            out.push(s.to_string());
        }
    };
    match v {
        Y::String(s) => push(s),
        Y::Sequence(seq) => {
            for i in seq {
                if let Some(s) = i.as_str() {
                    push(s);
                }
            }
        }
        _ => {}
    }
    out
}

/// Query the airport's own DoH (`proxy-server-nameserver`) for AAAA.
fn doh_aaaa(server: &str, domain: &str) -> Vec<String> {
    use base64::Engine;
    let wire = dns_query_aaaa(domain);
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&wire);
    let ok = std::process::Command::new("curl")
        .args([
            "-sS", "-m", "6", "--get", "--data-urlencode", &format!("dns={b64}"),
            "-H", "accept: application/dns-message", server,
        ])
        .output();
    match ok {
        Ok(o) if o.status.success() && !o.stdout.is_empty() => parse_aaaa(&o.stdout),
        _ => Vec::new(),
    }
}


/// TCP probe to an IPv6 node address. The router's transparent-proxy OUTPUT
/// rules only exempt traffic carrying the core's routing mark, so a plain
/// connect() from the API process is redirected and fails even when the node
/// is reachable. Mark the probe socket with ROUTE_MARK to see the real path.
fn probe_v6(ip: &str, port: i64) -> bool {
    use std::mem::size_of;
    let Ok(addr) = ip.parse::<std::net::Ipv6Addr>() else {
        return false;
    };
    unsafe {
        let fd = libc::socket(libc::AF_INET6, libc::SOCK_STREAM, 0);
        if fd < 0 {
            return false;
        }
        let mark: libc::c_int = ROUTE_MARK as libc::c_int;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const _ as *const libc::c_void,
            size_of::<libc::c_int>() as u32,
        );
        let tv = libc::timeval { tv_sec: 1, tv_usec: 200_000 };
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            &tv as *const _ as *const libc::c_void,
            size_of::<libc::timeval>() as u32,
        );
        let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
        sa.sin6_family = libc::AF_INET6 as u16;
        sa.sin6_port = (port.clamp(1, 65535) as u16).to_be();
        sa.sin6_addr = libc::in6_addr { s6_addr: addr.octets() };
        let rc = libc::connect(
            fd,
            &sa as *const _ as *const libc::sockaddr,
            size_of::<libc::sockaddr_in6>() as u32,
        );
        libc::close(fd);
        rc == 0
    }
}


fn active_profile_id() -> Option<String> {
    let txt = std::fs::read_to_string("/etc/flclash/index.json").ok()?;
    let v: J = serde_json::from_str(&txt).ok()?;
    for p in v.as_array()? {
        if p.get("active").and_then(|a| a.as_bool()) == Some(true) {
            return p.get("id").and_then(|i| i.as_str()).map(|s| s.to_string());
        }
    }
    None
}

/// Upper bound on how many distinct node domains are resolved through the
/// airport DoH during one conversion.
///
/// The AAAA lookup is a synchronous `curl` child process (up to 6 s each), so
/// a large subscription could otherwise keep the conversion busy for minutes.
/// Beyond the budget the remaining nodes keep their domain and are resolved by
/// sing-box itself, which is the correct fallback.
const MAX_IPV6_PROBE_DOMAINS: usize = 24;

/// Wall-clock budget for the whole IPv6 resolution pass.
const IPV6_PROBE_BUDGET: std::time::Duration = std::time::Duration::from_secs(45);

/// Replace domain servers of ipv6-prefer outbounds with an AAAA that actually
/// accepts a TCP connection on that proxy port. Airport DNS often returns
/// several AAAA records and only one is reachable from this network, so
/// probing beats blindly taking the first record.
fn apply_ipv6_targets(outbounds: &mut [J], doc: &Y) {
    let targets = IPV6_TARGETS.with(|c| std::mem::take(&mut *c.borrow_mut()));
    if targets.is_empty() {
        return;
    }
    // Per-subscription isolation: only the active subscription's own
    // proxy-server-nameserver may resolve its nodes. A profile without one
    // must keep the domain and let sing-box's normal DNS handle it; it must
    // never borrow another profile's cached address.
    if airport_servers(doc, "proxy-server-nameserver").is_empty() {
        return;
    }
    let servers = airport_servers(doc, "proxy-server-nameserver");
    // Addresses already verified for THIS subscription: cache lines are
    // "<profile-id> <domain> <ipv6>". Unscoped lines are ignored so a profile
    // switch cannot inject a foreign airport's address.
    let profile = active_profile_id();
    let mut known_domain: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    if let Some(pid) = profile.as_deref() {
        for path in [
            "/etc/flclash/singbox-node-ipv6.map",
            "/var/run/flclash/singbox-node-ipv6.map",
        ] {
            if let Ok(txt) = std::fs::read_to_string(path) {
                for line in txt.lines() {
                    let mut it = line.split_whitespace();
                    if let (Some(p), Some(d), Some(ip)) = (it.next(), it.next(), it.next()) {
                        if p == pid {
                            known_domain.insert(d.to_string(), ip.to_string());
                        }
                    }
                }
            }
        }
    }
    let mut candidates: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let mut chosen: std::collections::HashMap<(String, i64), Option<String>> =
        std::collections::HashMap::new();
    // Budget: stop resolving new domains once the cap or the deadline is hit.
    let deadline = std::time::Instant::now() + IPV6_PROBE_BUDGET;
    let mut resolved_domains = 0usize;
    for (tag, domain, port) in targets {
        let key = (domain.clone(), port);
        let pick = if let Some(v) = chosen.get(&key) {
            v.clone()
        } else {
            let list = candidates.entry(domain.clone()).or_insert_with(|| {
                // A domain we already resolved for another node reuses the
                // answer; a new one only costs a lookup while budget remains.
                if resolved_domains >= MAX_IPV6_PROBE_DOMAINS
                    || std::time::Instant::now() >= deadline
                {
                    return Vec::new();
                }
                resolved_domains += 1;
                let mut list = Vec::new();
                for s in &servers {
                    list = doh_aaaa(s, &domain);
                    if !list.is_empty() {
                        break;
                    }
                }
                // No system-resolver fallback here: this profile's airport
                // published its own resolver, so only its answer is trusted.
                list
            });
            let known = known_domain
                .get(&domain)
                .cloned()
                .filter(|ip| list.iter().any(|x| x == ip));
            let mut found = known;
            if found.is_none() {
                for ip in list.iter() {
                    if probe_v6(ip, port) {
                        found = Some(ip.clone());
                        break;
                    }
                }
            }
            chosen.insert(key, found.clone());
            found
        };
        if let Some(ip) = pick {
            if let Some(o) = outbounds.iter_mut().find(|o| o.get("tag").and_then(|v| v.as_str()) == Some(tag.as_str())) {
                o["server"] = json!(ip);
            }
        }
    }
}

fn common(typ: &str, name: &str, y: &Y) -> J {
    let server = ystr(y, "server").unwrap_or_default();
    if !is_ip(&server) {
        IPV6_TARGETS.with(|c| {
            c.borrow_mut().push((name.to_string(), server.clone(), port_of(y)))
        });
    }
    let mut o = json!({
        "type": typ,
        "tag": name,
        "server": server,
        "server_port": port_of(y),
    });
    {
        let obj = o.as_object_mut().unwrap();
        if supports_tls(typ) {
            if let Some(tls) = tls_object(y) {
                obj.insert("tls".into(), tls);
            }
        }
        if supports_transport(typ) {
            if let Some(tr) = transport_object(y) {
                obj.insert("transport".into(), tr);
            }
        }
        // Clash subscriptions expose `mptcp: true`; mihomo dials the node over
        // Multipath TCP. Without this sing-box falls back to a single-path
        // connection, which some providers reject with 502 even when the node
        // is healthy. `tcp_multi_path` is a Dial Field in sing-box 1.4+.
        if ybool(y, "mptcp") {
            obj.insert("tcp_multi_path".into(), json!(true));
        }
        // TCP Fast Open removes the extra round trip from every new TCP
        // handshake. mihomo exposes it per node as `tfo`; without the mapping
        // a subscription that relies on TFO silently dials the slow way.
        if ybool(y, "tfo") || ybool_opt(y, "tcp-fast-open").unwrap_or(false) {
            obj.insert("tcp_fast_open".into(), json!(true));
        }
        // mihomo's `smux` block maps 1:1 onto sing-box `multiplex`. Only the
        // subscription's own opt-in is honoured: enabling mux against a server
        // that does not speak it makes every connection fail.
        if let Some(smux) = y.get("smux").filter(|v| v.is_mapping()) {
            if ybool(smux, "enabled") {
                let proto = ystr(smux, "protocol").unwrap_or_default();
                let protocol = match proto.to_ascii_lowercase().as_str() {
                    "yamux" => "yamux",
                    "h2mux" => "h2mux",
                    _ => "smux",
                };
                let mut mux = json!({"enabled": true, "protocol": protocol});
                let streams = yint(smux, "max-streams", 0);
                if streams > 0 {
                    mux["max_streams"] = json!(streams);
                }
                if ybool(smux, "padding") {
                    mux["padding"] = json!(true);
                }
                obj.insert("multiplex".into(), mux);
            }
        }
    }
    o
}

/// Clash SIP003 plugin options are a string in sing-box; the previous object
/// form failed `sing-box check` ("cannot unmarshal object into string").
fn apply_ss_plugin(m: &mut serde_json::Map<String, J>, p: &Y) {
    let Some(plugin) = ystr(p, "plugin") else {
        return;
    };
    let plugin_l = plugin.to_ascii_lowercase();
    let opts = p.get("plugin-opts");
    if plugin_l == "obfs" || plugin_l.starts_with("obfs-local") {
        m.insert("plugin".into(), json!("obfs-local"));
        let mut parts: Vec<String> = Vec::new();
        if let Some(opts) = opts {
            let mode = ystr_any(opts, &["mode", "obfs"]);
            if !mode.is_empty() {
                parts.push(format!("obfs={mode}"));
            }
            let host = ystr_any(opts, &["host", "obfs-host"]);
            if !host.is_empty() {
                parts.push(format!("obfs-host={host}"));
            }
        }
        if !parts.is_empty() {
            m.insert("plugin_opts".into(), json!(parts.join(";")));
        }
    } else if plugin_l.starts_with("v2ray-plugin") {
        m.insert("plugin".into(), json!("v2ray-plugin"));
        let mut parts: Vec<String> = Vec::new();
        if let Some(opts) = opts {
            let mode = ystr(opts, "mode").unwrap_or_default();
            if !mode.is_empty() {
                parts.push(format!("mode={mode}"));
            }
            if ybool(opts, "tls") {
                parts.push("tls".into());
            }
            let host = ystr_any(opts, &["host"]);
            if !host.is_empty() {
                parts.push(format!("host={host}"));
            }
            let path = ystr(opts, "path").unwrap_or_default();
            if !path.is_empty() {
                parts.push(format!("path={path}"));
            }
        }
        if !parts.is_empty() {
            m.insert("plugin_opts".into(), json!(parts.join(";")));
        }
    }
}

/// Convert one Clash proxy mapping into a sing-box outbound. Returns None for
/// types sing-box cannot express (the caller substitutes a direct outbound).
fn proxy_to_outbound(p: &Y) -> Option<J> {
    let name = ystr(p, "name").unwrap_or_else(|| "node".to_string());
    let typ = ystr(p, "type").unwrap_or_default().to_lowercase();

    let mut out = match typ.as_str() {
        "ss" | "shadowsocks" => {
            let mut o = common("shadowsocks", &name, p);
            {
                let m = o.as_object_mut().unwrap();
                // Clash subscriptions sometimes ship metadata/placeholder
                // nodes with the shorthand `cipher: chacha20`. mihomo tolerates
                // it, but sing-box aborts startup with "unknown method".
                let raw_method = ystr_any(p, &["cipher", "method"]);
                let method = match raw_method.to_ascii_lowercase().as_str() {
                    "chacha20" | "chacha20-ietf" => "chacha20-ietf-poly1305".to_string(),
                    _ => raw_method,
                };
                m.insert("method".into(), json!(method));
                m.insert(
                    "password".into(),
                    json!(ystr(p, "password").unwrap_or_default()),
                );
                // sing-box enables both transports by default; honour an
                // explicit `udp: false` so UDP is not attempted on a node that
                // does not carry it.
                if ybool_opt(p, "udp") == Some(false) {
                    m.insert("network".into(), json!(["tcp"]));
                }
                apply_ss_plugin(m, p);
            }
            o
        }
        // SSR was removed in sing-box 1.6; degrade to direct (the caller maps
        // unsupported tags to a direct outbound so groups/rules still resolve).
        "ssr" | "shadowsocksr" => return None,
        "vmess" => {
            let mut o = common("vmess", &name, p);
            {
                let m = o.as_object_mut().unwrap();
                m.insert("uuid".into(), json!(ystr(p, "uuid").unwrap_or_default()));
                let aid = yint(p, "alterId", 0);
                m.insert("alter_id".into(), json!(aid));
                let sec = ystr_any(p, &["cipher", "security"]);
                if !sec.is_empty() {
                    m.insert("security".into(), json!(sec));
                }
            }
            o
        }
        "vless" => {
            let mut o = common("vless", &name, p);
            {
                let m = o.as_object_mut().unwrap();
                m.insert("uuid".into(), json!(ystr(p, "uuid").unwrap_or_default()));
                let flow = ystr(p, "flow").unwrap_or_default();
                if !flow.is_empty() {
                    m.insert("flow".into(), json!(flow));
                }
                if ybool(p, "packet-addr") {
                    m.insert("packet_addr".into(), json!(true));
                }
            }
            o
        }
        "trojan" => {
            let mut o = common("trojan", &name, p);
            {
                let m = o.as_object_mut().unwrap();
                m.insert(
                    "password".into(),
                    json!(ystr(p, "password").unwrap_or_default()),
                );
            }
            o
        }
        "hysteria" => {
            let mut o = common("hysteria", &name, p);
            {
                let m = o.as_object_mut().unwrap();
                // sing-box requires up/down; Clash defaults are 50/100 Mbps.
                let up = first_port(&ystr_any(p, &["up", "up_mbps"]));
                let down = first_port(&ystr_any(p, &["down", "down_mbps"]));
                m.insert("up_mbps".into(), json!(if up > 0 { up } else { 50 }));
                m.insert("down_mbps".into(), json!(if down > 0 { down } else { 100 }));
                let auth = ystr_any(p, &["auth-str", "password", "auth"]);
                if !auth.is_empty() {
                    // `auth` means base64 in sing-box; a Clash auth string is
                    // plain text, so it belongs in `auth_str`.
                    m.insert("auth_str".into(), json!(auth));
                }
                let obfs = ystr_any(p, &["obfs"]);
                if !obfs.is_empty() {
                    m.insert("obfs".into(), json!(obfs));
                }
                if let Some(ports) = server_ports(p) {
                    m.remove("server_port");
                    m.insert("server_ports".into(), json!(ports));
                }
                let hop = ystr_any(p, &["hop-interval", "hop_interval"]);
                if !hop.is_empty() {
                    m.insert("hop_interval".into(), json!(hop));
                }
            }
            o
        }
        "hysteria2" | "hy2" => {
            let mut o = common("hysteria2", &name, p);
            {
                let m = o.as_object_mut().unwrap();
                m.insert(
                    "password".into(),
                    json!(ystr(p, "password").unwrap_or_default()),
                );
                // Clash spells obfuscation as `obfs: salamander` +
                // `obfs-password: <pw>`; older links carry the password in
                // `obfs` itself.
                let obfs_type = ystr(p, "obfs").unwrap_or_default();
                let obfs_pw = ystr_any(p, &["obfs-password", "obfs_password"]);
                let password = if !obfs_pw.is_empty() {
                    obfs_pw
                } else if !obfs_type.is_empty() && obfs_type != "salamander" {
                    obfs_type
                } else {
                    String::new()
                };
                if !password.is_empty() {
                    m.insert(
                        "obfs".into(),
                        json!({"type": "salamander", "password": password}),
                    );
                }
                if let Some(ports) = server_ports(p) {
                    m.remove("server_port");
                    m.insert("server_ports".into(), json!(ports));
                }
                let hop = ystr_any(p, &["hop-interval", "hop_interval"]);
                if !hop.is_empty() {
                    m.insert("hop_interval".into(), json!(hop));
                }
                let up = first_port(&ystr_any(p, &["up", "up_mbps"]));
                let down = first_port(&ystr_any(p, &["down", "down_mbps"]));
                if up > 0 {
                    m.insert("up_mbps".into(), json!(up));
                }
                if down > 0 {
                    m.insert("down_mbps".into(), json!(down));
                }
            }
            o
        }
        "tuic" => {
            let mut o = common("tuic", &name, p);
            {
                let m = o.as_object_mut().unwrap();
                m.insert("uuid".into(), json!(ystr(p, "uuid").unwrap_or_default()));
                let password = ystr_any(p, &["password", "token"]);
                if !password.is_empty() {
                    m.insert("password".into(), json!(password));
                }
                let cc = ystr_any(p, &["congestion-controller", "congestion_control"]);
                if !cc.is_empty() {
                    m.insert("congestion_control".into(), json!(cc));
                }
                let relay = ystr_any(p, &["udp-relay-mode", "udp_relay_mode"]);
                if matches!(relay.as_str(), "native" | "quic") {
                    m.insert("udp_relay_mode".into(), json!(relay));
                }
            }
            o
        }
        "socks5" | "socks" => {
            let mut o = common("socks", &name, p);
            {
                let m = o.as_object_mut().unwrap();
                let u = ystr(p, "username");
                let pw = ystr(p, "password");
                if u.is_some() || pw.is_some() {
                    m.insert("username".into(), json!(u.unwrap_or_default()));
                    m.insert("password".into(), json!(pw.unwrap_or_default()));
                }
            }
            o
        }
        "http" => {
            let mut o = common("http", &name, p);
            {
                let m = o.as_object_mut().unwrap();
                let u = ystr(p, "username");
                let pw = ystr(p, "password");
                if u.is_some() || pw.is_some() {
                    m.insert("username".into(), json!(u.unwrap_or_default()));
                    m.insert("password".into(), json!(pw.unwrap_or_default()));
                }
            }
            o
        }
        "anytls" => {
            // anytls is TLS-only; password + tls (sni/insecure/fingerprint are
            // picked up by tls_object from the Clash top-level fields).
            let mut o = common("anytls", &name, p);
            {
                let m = o.as_object_mut().unwrap();
                m.insert(
                    "password".into(),
                    json!(ystr(p, "password").unwrap_or_default()),
                );
            }
            o
        }
        "direct" => json!({"type": "direct", "tag": name}),
        "reject" => return None, // sing-box rejects via route action, not outbound
        _ => return None,
    };

    let obj = out.as_object_mut().unwrap();
    obj.entry("tag".to_string()).or_insert(json!(name));
    // Hysteria / Hysteria2 / TUIC / anytls are TLS-only; sing-box rejects them
    // without an explicit tls object. Supply a minimal one when Clash didn't.
    if matches!(
        typ.as_str(),
        "hysteria" | "hysteria2" | "hy2" | "tuic" | "anytls"
    ) && !obj.contains_key("tls")
    {
        obj.insert("tls".into(), json!({"enabled": true}));
    }
    Some(out)
}

// ------------------------------------------------------------- group mapping

struct GroupDef {
    name: String,
    kind: String,
    members: Vec<String>,
    url: String,
    interval: i64,
    tolerance: i64,
}

/// Raw group graph, used to break reference cycles before sing-box sees them.
fn group_reaches(
    graph: &HashMap<String, Vec<String>>,
    from: &str,
    target: &str,
    seen: &mut HashSet<String>,
) -> bool {
    if from == target {
        return true;
    }
    if !seen.insert(from.to_string()) {
        return false;
    }
    graph
        .get(from)
        .map(|members| {
            members
                .iter()
                .any(|member| group_reaches(graph, member, target, seen))
        })
        .unwrap_or(false)
}

/// 切换节点/组时是否中断已有连接（UCI `main.interrupt_connections`，默认开）。
/// 对照 homeproxy 的「Interrupt existing connections」。
fn interrupt_exist_connections() -> bool {
    let flclash = crate::uci::Uci::load(Path::new("/etc/config/flclash"));
    let value = flclash
        .get("main", "interrupt_connections")
        .unwrap_or_default();
    !matches!(value.trim(), "0" | "false" | "no" | "off")
}

fn group_to_outbound(def: &GroupDef, members: Vec<String>) -> Option<J> {
    let interrupt = interrupt_exist_connections();
    if members.is_empty() {
        return None;
    }
    // A selector's default must be a usable proxy, not DIRECT/REJECT and not
    // a metadata/placeholder node. Some subscriptions put DIRECT first and
    // include fake "traffic remaining"/"expiry" entries that can never
    // connect. Prefer an auto-select (urltest) group first — it probes and
    // picks a live node — then the first plausible real node.
    let is_placeholder = |m: &str| -> bool {
        let lower = m.to_ascii_lowercase();
        m == "DIRECT"
            || m == "REJECT"
            || lower.contains("remaining")
            || lower.contains("expire")
            || lower.contains("剩余")
            || lower.contains("过期")
            || lower.contains("流量")
            || lower.contains("到期")
    };
    let default_out = members
        .iter()
        .find(|m| m.to_ascii_lowercase().contains("自动选择"))
        .or_else(|| members.iter().find(|m| !is_placeholder(m)))
        .cloned()
        .unwrap_or_else(|| members[0].clone());

    match def.kind.as_str() {
        "select" => Some(json!({
            "type": "selector",
            "tag": def.name,
            "outbounds": members,
            "default": default_out,
            // Without this, connections opened before a switch keep using the
            // old outbound until they close themselves.
            "interrupt_exist_connections": interrupt,
        })),
        "url-test" | "fallback" | "load-balance" => {
            // sing-box has a single `urltest` outbound (no distinct fallback).
            let url = if def.url.is_empty() {
                "http://www.gstatic.com/generate_204".to_string()
            } else {
                def.url.clone()
            };
            // sing-box refuses to start when interval > idle_timeout (it
            // aborts the whole core, not just the group). Clamp the probe
            // interval and always emit an idle_timeout that can contain it.
            let interval = def.interval.clamp(1, 3600);
            let idle = interval.max(1800);
            let mut o = json!({
                "type": "urltest",
                "tag": def.name,
                "outbounds": members,
                "url": url,
                "interval": format!("{}s", interval),
                "idle_timeout": format!("{}s", idle),
                "interrupt_exist_connections": interrupt,
            });
            if def.tolerance > 0 {
                o["tolerance"] = json!(def.tolerance);
            }
            Some(o)
        }
        "relay" => {
            // sing-box has no first-class relay group; emit a urltest over the
            // chain members so the group still routes through the same nodes.
            Some(json!({
                "type": "urltest",
                "tag": def.name,
                "outbounds": members,
            }))
        }
        _ => None,
    }
}

// ------------------------------------------------------------- rule mapping

#[derive(Clone, PartialEq)]
enum Target {
    Reject,
    Direct,
    Tag(String),
    Skip,
}

/// Refuse to emit an outbound reference that does not exist: one dangling tag
/// makes sing-box reject the entire config.
fn policy_target(policy: &str, known: &HashSet<String>) -> Target {
    let policy = policy.trim().trim_matches('"');
    match policy.to_ascii_uppercase().as_str() {
        "REJECT" | "REJECT-DROP" => Target::Reject,
        "DIRECT" | "COMPATIBLE" | "GLOBAL" => Target::Direct,
        // PASS rules intentionally fall through; they have no outbound.
        "PASS" => Target::Skip,
        _ => {
            if known.contains(policy) {
                Target::Tag(policy.to_string())
            } else {
                Target::Direct
            }
        }
    }
}

fn apply_target(rule: &mut serde_json::Map<String, J>, target: &Target) -> bool {
    // Since 1.11 a rule carries its verb in `action`; a bare `outbound` is the
    // legacy pre-1.11 form that 1.15 still decodes but is scheduled for
    // removal. Emitting `action: route` keeps the document future-proof and
    // lets `reject`/`bypass` share one code path.
    match target {
        Target::Reject => {
            rule.insert("action".into(), json!("reject"));
        }
        Target::Direct => {
            rule.insert("action".into(), json!("route"));
            rule.insert("outbound".into(), json!("DIRECT"));
        }
        Target::Tag(tag) => {
            rule.insert("action".into(), json!("route"));
            rule.insert("outbound".into(), json!(tag));
        }
        Target::Skip => return false,
    }
    true
}

/// Split a Clash port value ("443" or "1000-2000") into a sing-box matcher.
fn port_rule(value: &str) -> Option<(&'static str, J)> {
    let value = value.trim();
    if value.chars().all(|c| c.is_ascii_digit()) {
        let port: u16 = value.parse().ok()?;
        return Some(("port", json!([port])));
    }
    let (start, end) = value.split_once('-')?;
    if !start.chars().all(|c| c.is_ascii_digit()) || !end.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(("port_range", json!([format!("{start}:{end}")])))
}

/// Matchers that make a rule depend on the *resolved* destination address.
/// sing-box only resolves a domain when a `resolve` action asks for it (1.12+),
/// so without one every `IP-CIDR`/`GEOIP` rule in a subscription is dead code
/// for sniffed domain traffic.
fn needs_resolution(rule: &J) -> bool {
    let Some(obj) = rule.as_object() else {
        return false;
    };
    if obj.contains_key("ip_cidr") || obj.get("ip_is_private").is_some() {
        return true;
    }
    obj.get("rule_set").and_then(|v| v.as_str()) == Some("geoip-cn")
}

/// Domain matchers that can be unioned without changing semantics.
const DOMAIN_KEYS: [&str; 4] = ["domain", "domain_suffix", "domain_keyword", "domain_regex"];

/// Keys that name a rule's destination; folding needs both sides to agree.
const TARGET_KEYS: [&str; 2] = ["outbound", "server"];

/// Matches the subset of a rule that can be folded: exactly one domain matcher
/// plus the same action and destination (`outbound` for route rules, `server`
/// for DNS rules).
fn foldable(rule: &J) -> Option<(&str, Vec<String>, Option<&str>, Option<(&str, &str)>)> {
    let obj = rule.as_object()?;
    let mut key: Option<&str> = None;
    let mut values: Vec<String> = Vec::new();
    for (k, v) in obj {
        if DOMAIN_KEYS.contains(&k.as_str()) {
            if key.is_some() {
                return None;
            }
            key = Some(k.as_str());
            values = v
                .as_array()?
                .iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect();
            continue;
        }
        if k == "action" || TARGET_KEYS.contains(&k.as_str()) {
            continue;
        }
        return None;
    }
    let target = TARGET_KEYS.iter().find_map(|k| {
        obj.get(*k)
            .and_then(|v| v.as_str())
            .map(|v| (*k, v))
    });
    Some((
        key?,
        values,
        obj.get("action").and_then(|v| v.as_str()),
        target,
    ))
}

/// Drops rules that repeat an earlier one verbatim. A duplicate can never
/// fire (the first match already returned), so removing it only saves a scan
/// slot; DNS rules hit this often because `nameserver-policy`, `fake-ip-filter`
/// and the built-in CN rule can all resolve to the same upstream.
fn dedupe_rules(rules: Vec<J>) -> Vec<J> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<J> = Vec::with_capacity(rules.len());
    for rule in rules {
        let key = rule.to_string();
        if seen.insert(key) {
            out.push(rule);
        }
    }
    out
}

/// Folds runs of same-policy domain rules into one rule with a longer domain
/// list. A 10k-line subscription otherwise reaches the core as 10k separate
/// rules, each of which costs a JSON decode, a matcher allocation and a linear
/// scan position. Folding is only applied to *adjacent* rules with an
/// identical action/outbound and the same matcher key, so precedence and
/// fall-through semantics are untouched.
fn fold_domain_rules(rules: Vec<J>) -> Vec<J> {
    let mut out: Vec<J> = Vec::new();
    for rule in rules {
        let folded = match (out.last().and_then(foldable), foldable(&rule)) {
            (Some((ka, mut va, aa, ta)), Some((kb, vb, ab, tb)))
                if ka == kb && aa == ab && ta == tb =>
            {
                let mut seen: HashSet<String> = va.iter().cloned().collect();
                for v in vb {
                    if seen.insert(v.clone()) {
                        va.push(v);
                    }
                }
                let action = out
                    .last()
                    .and_then(|r| r.get("action"))
                    .cloned();
                let mut merged = serde_json::Map::new();
                merged.insert(ka.to_string(), json!(va));
                if let Some(action) = action {
                    merged.insert("action".into(), action);
                }
                if let Some((target_key, tag)) = ta {
                    merged.insert(target_key.to_string(), json!(tag));
                }
                Some(J::Object(merged))
            }
            _ => None,
        };
        match folded {
            Some(merged) => {
                out.pop();
                out.push(merged);
            }
            None => out.push(rule),
        }
    }
    out
}

/// Translate a Clash rule line into a sing-box route rule. Returns the final
/// outbound name via `final_out` when the rule is MATCH.
fn rule_to_route(
    raw: &str,
    known: &HashSet<String>,
    geo: &GeoResources,
    used_sets: &mut HashSet<String>,
    final_out: &mut Option<String>,
    fakeip: bool,
) -> Option<J> {
    let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
    if parts.is_empty() || parts[0].is_empty() || parts[0].starts_with('#') {
        return None;
    }
    let kind = parts[0].to_uppercase();
    let value = parts.get(1).copied().unwrap_or("").trim_matches('"');
    let policy = parts.get(2).copied().unwrap_or("DIRECT");
    let target = policy_target(policy, known);

    let mut rule = serde_json::Map::new();
    match kind.as_str() {
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-REGEX" => {
            if value.is_empty() {
                return None;
            }
            let key = match kind.as_str() {
                "DOMAIN" => "domain",
                "DOMAIN-SUFFIX" => "domain_suffix",
                "DOMAIN-KEYWORD" => "domain_keyword",
                _ => "domain_regex",
            };
            rule.insert(key.into(), json!([value]));
        }
        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" => {
            if value.is_empty() {
                return None;
            }
            let key = if kind == "SRC-IP-CIDR" {
                "source_ip_cidr"
            } else {
                "ip_cidr"
            };
            rule.insert(key.into(), json!([value]));
        }
        "GEOIP" => {
            let code = value.to_lowercase();
            if code == "private" || code == "lan" {
                rule.insert("ip_is_private".into(), json!(true));
            } else if code == "cn" && fakeip {
                // Under fake-ip the connection destination is a synthetic
                // address from 198.18.0.0/15, so an IP rule-set can never
                // match and `GEOIP,CN,DIRECT` would silently send mainland
                // traffic through the proxy. The profile author's intent is
                // "mainland destinations stay direct", which geosite-cn
                // expresses in the domain space fake-ip actually keeps.
                if geo.geosite_cn {
                    used_sets.insert("geosite-cn".into());
                    rule.insert("rule_set".into(), json!("geosite-cn"));
                } else if geo.geoip_cn {
                    used_sets.insert("geoip-cn".into());
                    rule.insert("rule_set".into(), json!("geoip-cn"));
                } else {
                    return None;
                }
            } else if code == "cn" && geo.geoip_cn {
                used_sets.insert("geoip-cn".into());
                rule.insert("rule_set".into(), json!("geoip-cn"));
            } else {
                // No local rule-set: dropping the rule keeps the core bootable.
                return None;
            }
        }
        "GEOSITE" => {
            let code = value.to_lowercase();
            if code == "private" {
                rule.insert(
                    "domain_suffix".into(),
                    json!(["lan", "local", "arpa", "home.arpa"]),
                );
            } else if code == "cn" && geo.geosite_cn {
                used_sets.insert("geosite-cn".into());
                rule.insert("rule_set".into(), json!("geosite-cn"));
            } else {
                return None;
            }
        }
        "DST-PORT" | "SOURCE-PORT" | "SRC-PORT" => {
            let (key, value) = port_rule(value)?;
            let key = if kind == "DST-PORT" {
                key
            } else if key == "port" {
                "source_port"
            } else {
                "source_port_range"
            };
            rule.insert(key.into(), value);
        }
        "NETWORK" => {
            let networks: Vec<String> = value
                .split('/')
                .map(|n| n.trim().to_lowercase())
                .filter(|n| matches!(n.as_str(), "tcp" | "udp"))
                .collect();
            if networks.is_empty() {
                return None;
            }
            rule.insert("network".into(), json!(networks));
        }
        "PROCESS-NAME" => {
            if value.is_empty() {
                return None;
            }
            rule.insert("process_name".into(), json!([value]));
        }
        "PROCESS-PATH" => {
            if value.is_empty() {
                return None;
            }
            rule.insert("process_path".into(), json!([value]));
        }
        "MATCH" | "FINAL" => {
            // Clash MATCH/FINAL is two segments: `MATCH,POLICY` (policy is
            // parts[1]), unlike normal `TYPE,VALUE,POLICY` rules.
            match policy_target(value, known) {
                Target::Tag(tag) => *final_out = Some(tag),
                Target::Reject => return Some(json!({"action": "reject"})),
                Target::Direct | Target::Skip => *final_out = Some("DIRECT".into()),
            }
            return None;
        }
        // RULE-SET / IP-ASN / logical rules and unknown kinds are deliberately
        // skipped: emitting them would break `sing-box check`. The `final`
        // outbound still keeps traffic flowing.
        _ => return None,
    }

    if !apply_target(&mut rule, &target) {
        return None;
    }
    Some(J::Object(rule))
}

// ------------------------------------------------------------- DNS

fn is_ip(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}

/// Splits "host:port" (bracketed IPv6 aware) into (host, port). A bare IPv6
/// literal without brackets is returned untouched: its colon prefix can never
/// parse as a port, so the host-side colon test keeps it whole.
fn split_host_port_str(s: &str) -> (String, Option<u16>) {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = rest[..end].to_string();
            let port = rest[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok());
            return (host, port);
        }
    }
    if let Some(i) = s.rfind(':') {
        if !s[..i].contains(':') {
            if let Ok(port) = s[i + 1..].parse::<u16>() {
                return (s[..i].to_string(), Some(port));
            }
        }
    }
    (s.to_string(), None)
}

/// Parse a Clash DNS address string into sing-box 1.12+'s typed server object.
/// 1.14 removed the legacy `address` field in favour of `type` + `server`
/// (+ `server_port`): an embedded ":port" used to be left inside `server`,
/// which sing-box reads as a literal hostname and the upstream never resolves.
fn parse_dns_addr(addr: &str) -> (&'static str, String, Option<u16>) {
    let addr = addr.trim();
    let (typ, hostpart) = if let Some(rest) = addr.strip_prefix("https://") {
        ("https", rest.split('/').next().unwrap_or(rest))
    } else if let Some(rest) = addr.strip_prefix("h3://") {
        ("h3", rest.split('/').next().unwrap_or(rest))
    } else if let Some(rest) = addr.strip_prefix("tls://") {
        ("tls", rest)
    } else if let Some(rest) = addr.strip_prefix("tcp://") {
        ("tcp", rest)
    } else if let Some(rest) = addr.strip_prefix("quic://") {
        ("quic", rest)
    } else if let Some(rest) = addr.strip_prefix("udp://") {
        ("udp", rest)
    } else {
        // Bare IP / hostname defaults to UDP. Addresses with an embedded path
        // (legacy DoH without scheme) are reduced to their host.
        ("udp", addr.split('/').next().unwrap_or(addr))
    };
    let (host, port) = split_host_port_str(hostpart);
    (typ, host, port)
}

fn dns_server(addr: &str) -> J {
    let (typ, host, port) = parse_dns_addr(addr);
    let mut s = json!({"type": typ, "server": host});
    if let Some(p) = port {
        s["server_port"] = json!(p);
    }
    // `parse_dns_addr` keeps only the authority. Dropping the path silently
    // rewrites every DoH endpoint to the default `/dns-query`, which breaks
    // resolvers with a per-account path (AdGuard, NextDNS profiles).
    if let Some(path) = doh_path(addr) {
        s["path"] = json!(path);
    }
    s
}

fn dns_server_tagged(addr: &str, tag: &str, bootstrap: &str, detour: Option<&str>) -> J {
    let mut s = dns_server(addr);
    s["tag"] = json!(tag);
    let host = s
        .get("server")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if !is_ip(&host) && !bootstrap.is_empty() {
        // sing-box 1.12+ takes a DomainResolveOptions object here; a bare
        // string is the legacy form and emits a deprecation warning.
        s["domain_resolver"] = json!({"server": bootstrap});
    }
    if let Some(detour) = detour {
        s["detour"] = json!(detour);
    }
    s
}

/// Identity of an upstream for de-duplication. Two entries are the same
/// resolver when scheme, authority, path and dial path agree; the tag and the
/// bootstrap resolver are presentation details.
fn upstream_key(addr: &str, detour: Option<&str>) -> String {
    let (typ, host, port) = parse_dns_addr(addr);
    format!(
        "{typ}|{host}|{}|{}|{}",
        port.map(|p| p.to_string()).unwrap_or_default(),
        detour.unwrap_or("-"),
        doh_path(addr).unwrap_or_default()
    )
}

/// Adds an upstream once and returns the tag that owns it. Subscriptions
/// routinely list the same IP as `default-nameserver` and `nameserver`;
/// without folding them sing-box opens two identical sockets and keeps two
/// independent caches for the same server.
fn push_upstream(
    servers: &mut Vec<J>,
    seen: &mut HashMap<String, String>,
    addr: &str,
    tag: &str,
    bootstrap: &str,
    detour: Option<&str>,
) -> String {
    let key = upstream_key(addr, detour);
    if let Some(existing) = seen.get(&key) {
        return existing.clone();
    }
    servers.push(dns_server_tagged(addr, tag, bootstrap, detour));
    seen.insert(key, tag.to_string());
    tag.to_string()
}

fn dns_enabled(y: &Y) -> bool {
    let Some(dns) = y.get("dns") else {
        return false;
    };
    if !dns.is_mapping() {
        return false;
    }
    // A subscription may omit `enable` entirely; the router-owned dns block
    // written by enforce_invariants does too, and mihomo treats the section as
    // enabled. Only an explicit false disables the module.
    ybool_opt(dns, "enable").unwrap_or(true) && ybool_opt(dns, "enabled").unwrap_or(true)
}

fn dns_listen(y: &Y, allow_lan: bool, ipv6: bool) -> (String, u16) {
    let raw = y
        .get("dns")
        .and_then(|dns| ystr(dns, "listen"))
        .unwrap_or_default();
    let (host, port) = split_host_port_str(&raw);
    let port = port.filter(|p| *p > 0).unwrap_or(DNS_PORT_DEFAULT);
    // Match the nft redirect: with IPv6 interception enabled the hijack also
    // sends AAAA/`::1` queries here, so a v4-only bind silently black-holed
    // every IPv6 lookup. "::" is a dual-stack wildcard on Linux and is what
    // HomeProxy uses for the same inbound.
    let wildcard = if ipv6 { "::" } else { "0.0.0.0" };
    let host = if host.is_empty() || host == "0.0.0.0" || host == "::" || host == "[::]" {
        if allow_lan {
            wildcard.to_string()
        } else {
            "127.0.0.1".to_string()
        }
    } else {
        host
    };
    (host, port)
}

struct DnsOut {
    object: J,
    resolver: String,
    strategy: String,
}

/// Provider resolvers (`proxy-server-nameserver`). Only HTTPS endpoints can
/// carry the per-subscription DoH path, and only they know a node's live peer
/// set, so they are the only upstreams allowed to answer node names.
fn proxy_server_dns_endpoints(y: &Y) -> Vec<String> {
    let Some(dns) = y.get("dns").and_then(Y::as_mapping) else {
        return Vec::new();
    };
    let Some(list) = dns.get("proxy-server-nameserver").and_then(Y::as_sequence) else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for item in list {
        let Some(raw) = item.as_str() else { continue };
        let raw = raw.split('#').next().unwrap_or(raw).trim();
        if raw.is_empty() {
            continue;
        }
        // Airports publish DoH/DoT/TCP/UDP/bare IP endpoints. Any of them may
        // answer node names; sing-box builds the matching typed server.
        if !out.iter().any(|v| v == raw) {
            out.push(raw.to_string());
        }
    }
    out
}

/// DoH path of a resolver URL (`https://host:port/some/path`, `h3://…`).
fn doh_path(url: &str) -> Option<String> {
    let url = url.trim();
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("h3://"))?;
    let idx = rest.find('/')?;
    let tail = &rest[idx..];
    let path = tail.split('#').next().unwrap_or(tail);
    if path.is_empty() {
        None
    } else {
        Some(path.to_string())
    }
}

/// Domain names of the subscription's nodes. These are the only names the
/// provider resolver may answer; leaking them to a public resolver returns a
/// polluted address that the tunnel can never dial.
fn node_server_domains(y: &Y) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let Some(Y::Sequence(nodes)) = y.get("proxies") else {
        return out;
    };
    for node in nodes {
        let Some(host) = node.get("server").and_then(|v| v.as_str()) else {
            continue;
        };
        let host = host.trim();
        if host.is_empty() || is_ip(host) {
            continue;
        }
        if !out.iter().any(|d| d == host) {
            out.push(host.to_string());
        }
    }
    out
}

/// A provider resolver reached through the tunnel is a deadlock: carrying the
/// tunnel already needs the node, and the node needs this resolver. Keep those
/// endpoints on the direct path whatever the subscription's rules say.
fn provider_resolver_route(y: &Y) -> Option<J> {
    let endpoints = proxy_server_dns_endpoints(y);
    if endpoints.is_empty() {
        return None;
    }
    let mut domains: Vec<String> = Vec::new();
    let mut cidrs: Vec<String> = Vec::new();
    for url in endpoints {
        let (_, host, _) = parse_dns_addr(&url);
        if host.is_empty() {
            continue;
        }
        if is_ip(&host) {
            let cidr = if host.contains(':') {
                format!("{host}/128")
            } else {
                format!("{host}/32")
            };
            if !cidrs.iter().any(|c| c == &cidr) {
                cidrs.push(cidr);
            }
        } else if !domains.iter().any(|d| d == &host) {
            domains.push(host);
        }
    }
    if domains.is_empty() && cidrs.is_empty() {
        return None;
    }
    let mut rule = serde_json::Map::new();
    if !domains.is_empty() {
        rule.insert("domain".to_string(), json!(domains));
    }
    if !cidrs.is_empty() {
        rule.insert("ip_cidr".to_string(), json!(cidrs));
    }
    rule.insert("action".to_string(), json!("route"));
    rule.insert("outbound".to_string(), json!("DIRECT"));
    Some(J::Object(rule))
}

/// Build the sing-box DNS module from the Clash `dns:` block.
///
/// Split DNS parity:
///   - `nameserver` / `direct-nameserver` are direct upstreams;
///   - `fallback` servers dial through the main proxy group (`detour`);
///   - `nameserver-policy` domain keys become DNS rules, `geosite:cn`
///     resolves through `geosite-cn.srs` when that local rule-set exists;
///   - fake-ip gets an explicit A/AAAA rule (sing-box forbids fakeip as
///     `final`), fake-ip-filter entries are answered by the real resolver.
/// IP literals of the DNS upstreams configured in the dns section plus the
/// public UDP recursion pool. Traffic to them is never proxied: a client
/// with a hard-coded Private DNS / DoT resolver (e.g. dot://120.53.53.53:443)
/// gets its DNS refused when the core dials the resolver from a proxy exit.
fn dns_server_ips(y: &Y) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let Some(dns) = y.get("dns").and_then(Y::as_mapping) else {
        return out;
    };
    for key in [
        "default-nameserver",
        "nameserver",
        "direct-nameserver",
        "fallback",
        "proxy-server-nameserver",
    ] {
        // The value may be a sequence or a single string; walk it directly
        // (ystrings(dns, key) would look the key up *inside* the value).
        match dns.get(key) {
            Some(Y::Sequence(seq)) => {
                for item in seq {
                    if let Some(addr) = item.as_str() {
                        let (_, host, _) = parse_dns_addr(addr);
                        if !host.is_empty() && is_ip(&host) && !out.iter().any(|v| v == &host) {
                            out.push(host.clone());
                        }
                    }
                }
            }
            Some(Y::String(s)) => {
                let (_, host, _) = parse_dns_addr(s);
                if !host.is_empty() && is_ip(&host) && !out.iter().any(|v| v == &host) {
                    out.push(host.clone());
                }
            }
            _ => {}
        }
    }
    for spec in crate::dnsengine::upstream::PUBLIC_UDP_FALLBACK {
        if let Some(tail) = spec.split_once("://").map(|(_, t)| t.trim()) {
            if let Ok(ip) = tail.parse::<std::net::IpAddr>() {
                let text = ip.to_string();
                if !out.contains(&text) {
                    out.push(text);
                }
            }
        }
    }
    out
}

fn dns_object(
    y: &Y,
    group_names: &[String],
    geo: &GeoResources,
    used_sets: &mut HashSet<String>,
    ipv6: bool,
) -> Option<DnsOut> {
    let dns = y.get("dns")?;
    if !dns.is_mapping() || !dns_enabled(y) {
        return None;
    }

    let fakeip = ystr(dns, "enhanced-mode").as_deref() == Some("fake-ip") || ybool(dns, "fake-ip");
    let range = ystr(dns, "fake-ip-range").unwrap_or_else(|| "198.18.0.1/16".into());
    let dns_ipv6 = ybool_opt(dns, "ipv6").unwrap_or(true);
    let strategy = if ipv6 && dns_ipv6 {
        "prefer_ipv4"
    } else {
        "ipv4_only"
    };

    let mut servers: Vec<J> = Vec::new();
    let mut rules: Vec<J> = Vec::new();
    let mut seen: HashMap<String, String> = HashMap::new();

    // 1) Bootstrap: plain-IP resolvers used for every hostname upstream. A
    //    hostname bootstrap pointing at itself can never resolve.
    let mut bootstrap_tag = String::new();
    for (idx, addr) in ystrings(dns, "default-nameserver").iter().enumerate() {
        let (_, host, _) = parse_dns_addr(addr);
        if !is_ip(&host) {
            continue;
        }
        let tag = format!("dns-bootstrap-{idx}");
        bootstrap_tag = push_upstream(
            &mut servers,
            &mut seen,
            addr,
            &tag,
            "",
            Some(DNS_DIRECT_DETOUR),
        );
        // Only the first bootstrap resolver is referenced by other servers.
        break;
    }
    if bootstrap_tag.is_empty() {
        let mut direct_ip = None;
        let mut from_nameserver = false;
        for key in ["proxy-server-nameserver", "nameserver", "direct-nameserver"] {
            for addr in ystrings(dns, key) {
                let (_, host, _) = parse_dns_addr(&addr);
                if is_ip(&host) {
                    direct_ip = Some(addr);
                    from_nameserver = key == "nameserver";
                    break;
                }
            }
            if direct_ip.is_some() {
                break;
            }
        }
        // Borrowing the first plain-IP nameserver as the bootstrap resolver is
        // the common case. Naming it `dns-domestic-0` (instead of
        // `dns-bootstrap`) lets step 2 fold into it, so the document keeps one
        // upstream and the tags still read the way operators expect.
        bootstrap_tag = if from_nameserver {
            "dns-domestic-0".to_string()
        } else {
            "dns-bootstrap".to_string()
        };
        bootstrap_tag = push_upstream(
            &mut servers,
            &mut seen,
            direct_ip.as_deref().unwrap_or("223.5.5.5"),
            &bootstrap_tag,
            "",
            Some(DNS_DIRECT_DETOUR),
        );
    }

    // 2) Domestic (directly resolved) upstreams.
    let mut domestic_tags: Vec<String> = Vec::new();
    for (idx, addr) in ystrings(dns, "nameserver").iter().enumerate() {
        let tag = format!("dns-domestic-{idx}");
        let tag = push_upstream(
            &mut servers,
            &mut seen,
            addr,
            &tag,
            &bootstrap_tag,
            Some(DNS_DIRECT_DETOUR),
        );
        domestic_tags.push(tag);
    }
    if domestic_tags.is_empty() {
        let tag = push_upstream(
            &mut servers,
            &mut seen,
            "223.5.5.5",
            "dns-domestic-0",
            &bootstrap_tag,
            Some(DNS_DIRECT_DETOUR),
        );
        domestic_tags.push(tag);
    }
    let domestic = domestic_tags[0].clone();

    // 3) direct-nameserver: used for fake-ip-filter entries.
    let mut direct_tags: Vec<String> = Vec::new();
    for (idx, addr) in ystrings(dns, "direct-nameserver").iter().enumerate() {
        let tag = format!("dns-direct-{idx}");
        let tag = push_upstream(
            &mut servers,
            &mut seen,
            addr,
            &tag,
            &bootstrap_tag,
            Some(DNS_DIRECT_DETOUR),
        );
        direct_tags.push(tag);
    }
    let real_tag = direct_tags
        .first()
        .cloned()
        .unwrap_or_else(|| domestic.clone());

    // 4) Foreign upstreams: dial through the main proxy group.
    let detour = group_names.first().map(|s| s.as_str());
    let mut foreign_tags: Vec<String> = Vec::new();
    for (idx, addr) in ystrings(dns, "fallback").iter().enumerate() {
        let tag = format!("dns-foreign-{idx}");
        let tag = push_upstream(&mut servers, &mut seen, addr, &tag, &bootstrap_tag, detour);
        foreign_tags.push(tag);
    }

    // 4.5) Provider resolvers. Dialed directly, never through the tunnel:
    //      routing them through it would make resolving a node depend on that
    //      very node. Their hostnames are bootstrapped by the domestic
    //      encrypted resolver, and they are wired to the node names only.
    let mut provider_tags: Vec<String> = Vec::new();
    for (idx, url) in proxy_server_dns_endpoints(y).iter().enumerate() {
        let tag = format!("dns-provider-{idx}");
        let mut srv = dns_server_tagged(url, &tag, "", Some(DNS_DIRECT_DETOUR));
        if let Some(path) = doh_path(url) {
            srv["path"] = json!(path);
        }
        let (_, host, _) = parse_dns_addr(url);
        if !host.is_empty() && !is_ip(&host) {
            srv["domain_resolver"] = json!({"server": domestic.clone(), "strategy": strategy});
        }
        servers.push(srv);
        provider_tags.push(tag);
    }
    let node_domains = node_server_domains(y);
    if let Some(tag) = provider_tags.first() {
        if !node_domains.is_empty() {
            // First rule wins: node names must never fall through to a public
            // or proxied resolver and come back polluted.
            rules.insert(0, json!({"domain": node_domains, "server": tag}));
        }
    } else if !node_domains.is_empty() {
        // No airport-provided resolver: resolve node names through the direct
        // domestic resolver. Falling through to the normal split would ask the
        // proxy to resolve the proxy's own node (a deadlock) and would leak
        // another profile's resolver into this subscription.
        rules.insert(0, json!({"domain": node_domains, "server": real_tag}));
    }

    // 5) nameserver-policy: custom domain keys become DNS rules. geosite keys
    //    that have no local rule-set are skipped (the final server covers them).
    let mut policy_cache: HashMap<String, String> = HashMap::new();
    let mut policy_seq = 0usize;
    let mut add_policy_server = |servers: &mut Vec<J>, addr: &str| -> Option<String> {
        if let Some(tag) = policy_cache.get(addr) {
            return Some(tag.clone());
        }
        let (_, host, _) = parse_dns_addr(addr);
        if host.is_empty() {
            return None;
        }
        let tag = format!("dns-policy-{policy_seq}");
        policy_seq += 1;
        servers.push(dns_server_tagged(
            addr,
            &tag,
            &bootstrap_tag,
            Some(DNS_DIRECT_DETOUR),
        ));
        policy_cache.insert(addr.to_string(), tag.clone());
        Some(tag)
    };
    if let Some(policy) = dns.get("nameserver-policy").and_then(|v| v.as_mapping()) {
        for (key, value) in policy {
            let Some(key) = key.as_str() else {
                continue;
            };
            let addrs: Vec<String> = match value {
                Y::Sequence(seq) => seq
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect(),
                Y::String(s) => s
                    .split(',')
                    .map(|part| part.trim().to_string())
                    .filter(|part| !part.is_empty())
                    .collect(),
                _ => Vec::new(),
            };
            if addrs.is_empty() {
                continue;
            }
            let lower = key.to_ascii_lowercase();
            if lower == "geosite:cn" || lower == "geosite:private" {
                if geo.geosite_cn && lower == "geosite:cn" {
                    used_sets.insert("geosite-cn".into());
                    rules.push(json!({"rule_set": "geosite-cn", "server": domestic}));
                }
                continue;
            }
            if lower.starts_with("geosite:") || lower.starts_with("rule-set:") {
                continue;
            }
            let Some(server) = addrs
                .iter()
                .find_map(|addr| add_policy_server(&mut servers, addr))
            else {
                continue;
            };
            let mut rule = serde_json::Map::new();
            if let Some(domain) = key.strip_prefix("+.").or_else(|| key.strip_prefix("*.")) {
                rule.insert("domain_suffix".into(), json!([domain]));
            } else if let Some(domain) = key.strip_prefix('+') {
                rule.insert("domain_suffix".into(), json!([domain]));
            } else if let Some(regex) = key.strip_prefix("regex:") {
                rule.insert("domain_regex".into(), json!([regex]));
            } else {
                rule.insert("domain".into(), json!([key]));
            }
            rule.insert("server".into(), json!(server));
            rules.push(J::Object(rule));
        }
    }

    // 6) fake-ip-filter: answer through the real resolver so LAN/router names
    //    and captive-portal probes keep working.
    for item in ystrings(dns, "fake-ip-filter") {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        if let Some(code) = item.strip_prefix("geosite:") {
            if code.eq_ignore_ascii_case("cn") && geo.geosite_cn {
                used_sets.insert("geosite-cn".into());
                rules.push(json!({"rule_set": "geosite-cn", "server": real_tag}));
            }
            continue;
        }
        if let Some(regex) = item.strip_prefix("regex:") {
            rules.push(json!({"domain_regex": [regex], "server": real_tag}));
        } else if let Some(domain) = item.strip_prefix("+.").or_else(|| item.strip_prefix("*.")) {
            rules.push(json!({"domain_suffix": [domain], "server": real_tag}));
        } else if let Some(domain) = item.strip_prefix('+') {
            rules.push(json!({"domain_suffix": [domain], "server": real_tag}));
        } else {
            rules.push(json!({"domain": [item], "server": real_tag}));
        }
    }

    // 7) CN domains resolve domestically even under fake-ip; everything else
    //    gets a fake address and is routed by the subscription's domain rules.
    if geo.geosite_cn {
        used_sets.insert("geosite-cn".into());
        rules.push(json!({"rule_set": "geosite-cn", "server": domestic}));
    }

    if fakeip {
        let mut f = json!({
            "type": "fakeip",
            "tag": "dns-fakeip",
            "inet4_range": range,
        });
        if strategy != "ipv4_only" {
            f["inet6_range"] = json!("fc00::/18");
        }
        servers.push(f);
        // sing-box forbids a fakeip server as the default (`final`) resolver;
        // route A/AAAA queries to it explicitly instead.
        rules.push(json!({
            "query_type": ["A", "AAAA"],
            "server": "dns-fakeip",
        }));
    }

    // 8) Upstream fallback. sing-box requires a preceding `evaluate` action
    //    before response-based matching, so the foreign resolver is evaluated
    //    first and only a SERVFAIL/REFUSED (or a mainland answer) is retried
    //    through the domestic resolver. This mirrors HomeProxy's DNS policy
    //    while keeping the document valid for sing-box 1.14+.
    if !fakeip {
        if let Some(foreign) = foreign_tags.first() {
            rules.push(json!({
                "action": "evaluate",
                "server": foreign,
                "timeout": "3s",
            }));
            for rcode in ["SERVFAIL", "REFUSED"] {
                rules.push(json!({
                    "match_response": true,
                    "response_rcode": rcode,
                    "server": domestic,
                }));
            }
            if geo.geoip_cn {
                used_sets.insert("geoip-cn".into());
                rules.push(json!({
                    "rule_set": "geoip-cn",
                    "match_response": true,
                    "server": domestic,
                }));
            }
            // Finish with the evaluated response; without this sing-box applies
            // `final` and queries the foreign resolver a second time.
            rules.push(json!({"match_response": true, "action": "respond"}));
        }
    }

    // Under fake-ip every answer is synthesised locally, so the domestic
    // resolver is the right default. Under redir-host the real answer matters:
    // send unmatched names through the proxied foreign upstream when present.
    let final_tag = if fakeip {
        domestic.clone()
    } else if let Some(foreign) = foreign_tags.first() {
        foreign.clone()
    } else {
        domestic.clone()
    };

    // Every bootstrap lookup inherits the answer-family policy, otherwise a
    // DoH hostname can resolve to AAAA on an IPv4-only uplink and the whole
    // server becomes unreachable.
    for server in servers.iter_mut() {
        if let Some(resolver) = server.get_mut("domain_resolver") {
            if resolver.get("strategy").is_none() {
                resolver["strategy"] = json!(strategy);
            }
        }
    }

    // Spell out the implicit default: a DNS rule that only names a `server`
    // has always meant `action: route`, and 1.12 made that explicit. Writing
    // it keeps DNS and route rules readable in the same document.
    for rule in rules.iter_mut() {
        if let Some(obj) = rule.as_object_mut() {
            if !obj.contains_key("action") && obj.contains_key("server") {
                obj.insert("action".into(), json!("route"));
            }
        }
    }
    // Same folding for DNS rules: fake-ip-filter lists and nameserver-policy
    // entries often expand into dozens of adjacent rules aimed at one server.
    let rules = dedupe_rules(fold_domain_rules(rules));

    Some(DnsOut {
        object: json!({
            "servers": servers,
            "rules": rules,
            "final": final_tag,
            "strategy": strategy,
            "reverse_mapping": true,
        }),
        resolver: bootstrap_tag,
        strategy: strategy.to_string(),
    })
}

fn tun_inbound(y: &Y, ipv6: bool) -> Option<J> {
    let tun = y.get("tun")?;
    if !tun.is_mapping() || !(ybool(tun, "enable") || ybool(tun, "enabled")) {
        return None;
    }
    // sing-box 1.15 replaced both the system and the gvisor stacks with a
    // built-in one (faster, lower memory); the `stack` key is deprecated and
    // removed in 1.17, so it is never emitted. Subscriptions still carry
    // `stack: gvisor` and it is intentionally ignored.
    let mtu = yint(tun, "mtu", 1500).clamp(1280, 9000);
    let mut address = vec!["172.19.0.1/30"];
    let mut route_address = vec!["0.0.0.0/0"];
    if ipv6 {
        address.push("fdfe:dcba:9876::1/126");
        route_address.push("::/0");
    }
    let mut tun_obj = json!({
        "type": "tun",
        "tag": "tun-in",
        "address": address,
        "mtu": mtu,
        "auto_route": true,
        // Native nftables redirect for LAN traffic; the Rust rules engine does not
        // install its own TUN rules, so this is what makes TUN mode work.
        "auto_redirect": true,
        "strict_route": false,
        // UDP NAT entries expire after 5 minutes by default; games and QUIC
        // keep sending on a flow that long, and a trimmed entry means a new
        // handshake. 10m trades a few KiB for fewer stalls.
        "udp_timeout": "10m",
        "route_address": route_address,
        "route_exclude_address": [
            "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
            "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "224.0.0.0/4",
            "240.0.0.0/4", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"
        ],
    });
    if let Some(name) = ystr(tun, "interface-name") {
        if !name.is_empty() {
            tun_obj["interface_name"] = json!(name);
        }
    }
    Some(tun_obj)
}

// ------------------------------------------------------------- main convert

/// mihomo log levels are not sing-box levels: `warning` is invalid in sing-box
/// and made every core start fail with "unknown log level: warning".
fn singbox_log_level(level: &str) -> &'static str {
    match level.to_ascii_lowercase().as_str() {
        "silent" => "error",
        "warning" | "warn" => "warn",
        "error" => "error",
        "debug" => "debug",
        "trace" => "trace",
        _ => "info",
    }
}

/// Pick the manual selector used as the global/direct-mode exit.
fn main_proxy_group(
    defs: &[GroupDef],
    emitted: &HashSet<String>,
    final_tag: &str,
) -> Option<String> {
    if emitted.contains(final_tag)
        && defs
            .iter()
            .any(|d| d.name == final_tag && d.kind == "select")
    {
        return Some(final_tag.to_string());
    }
    for def in defs {
        if !emitted.contains(&def.name) || def.kind != "select" {
            continue;
        }
        let lower = def.name.to_ascii_lowercase();
        if def.name.contains("节点选择")
            || def.name.contains("选择")
            || def.name.contains("代理")
            || lower.contains("proxy")
        {
            return Some(def.name.clone());
        }
    }
    defs.iter()
        .find(|d| emitted.contains(&d.name) && d.kind == "select")
        .map(|d| d.name.clone())
        .or_else(|| {
            defs.iter()
                .find(|d| emitted.contains(&d.name))
                .map(|d| d.name.clone())
        })
}

/// Parse a mihomo/Clash config.yaml and produce a sing-box 1.14 JSON config.
pub fn convert(yaml: &str) -> Result<String, String> {
    // `FLCLASH_GEO_DIR` lets the test suite (and a staging install) point the
    // converter at rule-sets outside /etc/flclash without a rebuild.
    let dir = std::env::var("FLCLASH_GEO_DIR").unwrap_or_else(|_| GEO_DIR.to_string());
    convert_with_geo(yaml, Path::new(&dir))
}

/// True when the running kernel has IPv6 disabled at runtime. Read failures
/// keep IPv6 enabled: only an explicit `=1` degrades the conversion.
fn ipv6_kernel_disabled() -> bool {
    match std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6") {
        Ok(content) => content.trim() == "1",
        Err(_) => false,
    }
}

fn convert_with_geo(yaml: &str, geo_dir: &Path) -> Result<String, String> {
    let mut doc: Y = serde_yaml::from_str(yaml).map_err(|e| format!("YAML 解析失败: {}", e))?;
    // Export the same view of the document mihomo has: YAML 1.1 merge keys
    // are expanded before groups/proxies are translated.
    crate::convert::expand_yaml_merges(&mut doc, 0);
    IPV6_TARGETS.with(|c| c.borrow_mut().clear());
    if !doc.is_mapping() {
        return Err("config.yaml 顶层必须是映射".into());
    }
    let geo = GeoResources::new(geo_dir);

    let mixed_port: i64 = first_port(&ystr(&doc, "mixed-port").unwrap_or_else(|| "7892".into()));
    let mixed_port = if mixed_port > 0 { mixed_port } else { 7892 };
    let controller = ystr_any(&doc, &["external-controller", "external_controller"]);
    let controller = if controller.is_empty() {
        "127.0.0.1:9097".to_string()
    } else {
        controller
    };
    let mode = ystr(&doc, "mode").unwrap_or_else(|| "rule".into());
    let mode = match mode.as_str() {
        "global" | "direct" | "rule" => mode,
        _ => "rule".to_string(),
    };
    let log_level = ystr(&doc, "log-level").unwrap_or_else(|| "info".into());
    let allow_lan = ybool(&doc, "allow-lan");
    let mut ipv6 = ybool_opt(&doc, "ipv6").unwrap_or(false);

    // Firmware-level IPv6 tolerance: a kernel booted with
    // net.ipv6.conf.all.disable_ipv6=1 must not take the whole core down with
    // "address family not supported by protocol". Degrade to IPv4-only instead
    // of failing sing-box check / startup.
    if ipv6 && ipv6_kernel_disabled() {
        ipv6 = false;
    }

    // Resolved once for the whole document: the TUN inbound decides whether
    // the core mark pair (default_mark / dns-direct routing_mark) may be
    // emitted at all (see the route object below).
    let tun = tun_inbound(&doc, ipv6);

    // 1) proxies -> outbounds. Keep a set of valid tags for group filtering.
    // TUN + auto_redirect: the core installs its own nftables table and marks
    // redirected LAN traffic itself. Emitting routing_mark / default_mark
    // here is rejected by sing-box ("routing_mark is conflict with
    // tun.auto_redirect") and would kill every dns-direct dial, so the
    // marked outbound degrades to a plain direct one in TUN mode.
    let mut outbounds: Vec<J> = vec![
        json!({"type": "direct", "tag": "DIRECT"}),
    ];
    if tun.is_some() {
        outbounds.push(json!({"type": "direct", "tag": DNS_DIRECT_DETOUR}));
    } else {
        outbounds.push(json!({"type": "direct", "tag": DNS_DIRECT_DETOUR, "routing_mark": ROUTE_MARK}));
    }
    let mut proxy_tags: HashSet<String> = HashSet::new();
    proxy_tags.insert("DIRECT".to_string());

    if let Some(Y::Sequence(proxies)) = doc.get("proxies") {
        for p in proxies {
            if !p.is_mapping() {
                continue;
            }
            let name = ystr(p, "name").unwrap_or_default();
            match proxy_to_outbound(p) {
                Some(o) => {
                    if !name.is_empty() {
                        proxy_tags.insert(name.clone());
                    }
                    outbounds.push(o);
                }
                None => {
                    // Unsupported node type: map to a direct outbound under the
                    // same tag so groups/rules referencing it still resolve.
                    if !name.is_empty() {
                        proxy_tags.insert(name.clone());
                        outbounds.push(json!({"type": "direct", "tag": name}));
                    }
                }
            }
        }
    }

    // 2) groups -> selector/urltest. Two passes over the raw graph keep
    //    forward references (a group listing a group defined later) intact;
    //    back-edges are dropped so sing-box never sees a cyclic dependency.
    let mut defs: Vec<GroupDef> = Vec::new();
    if let Some(Y::Sequence(groups)) = doc.get("proxy-groups") {
        for g in groups {
            if !g.is_mapping() {
                continue;
            }
            let name = ystr(g, "name").unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            defs.push(GroupDef {
                name,
                kind: ystr(g, "type").unwrap_or_default().to_ascii_lowercase(),
                members: ystrings(g, "proxies"),
                url: ystr(g, "url").unwrap_or_default(),
                interval: yint(g, "interval", 300).max(1),
                tolerance: yint(g, "tolerance", 0),
            });
        }
    }
    let graph: HashMap<String, Vec<String>> = defs
        .iter()
        .map(|d| (d.name.clone(), d.members.clone()))
        .collect();
    let all_groups: HashSet<String> = defs.iter().map(|d| d.name.clone()).collect();
    let mut group_names: Vec<String> = Vec::new();
    let mut emitted_groups: HashSet<String> = HashSet::new();
    for def in &defs {
        let mut members: Vec<String> = Vec::new();
        for member in &def.members {
            if member == &def.name {
                continue;
            }
            let is_proxy = proxy_tags.contains(member);
            let is_group = all_groups.contains(member)
                && !group_reaches(&graph, member, &def.name, &mut HashSet::new());
            if (is_proxy || is_group) && !members.contains(member) {
                members.push(member.clone());
            }
        }
        if let Some(o) = group_to_outbound(def, members) {
            emitted_groups.insert(def.name.clone());
            group_names.push(def.name.clone());
            outbounds.push(o);
        }
    }

    let mut known = proxy_tags.clone();
    known.extend(emitted_groups.iter().cloned());

    // 3) rules -> route rules. fake-ip decides how `GEOIP` can be expressed:
    //    the destination address is synthetic, so an IP rule-set is unusable.
    let fakeip_mode = doc
        .get("dns")
        .filter(|d| d.is_mapping())
        .map(|d| {
            ystr(d, "enhanced-mode").as_deref() == Some("fake-ip") || ybool(d, "fake-ip")
        })
        .unwrap_or(false);
    let mut final_out: Option<String> = Some("DIRECT".to_string());
    let mut clash_rules: Vec<J> = Vec::new();
    let mut used_sets: HashSet<String> = HashSet::new();
    if let Some(Y::Sequence(rules)) = doc.get("rules") {
        for r in rules {
            if let Some(s) = r.as_str() {
                if let Some(route) =
                    rule_to_route(s, &known, &geo, &mut used_sets, &mut final_out, fakeip_mode)
                {
                    clash_rules.push(route);
                }
            }
        }
    }

    // Fold adjacent same-policy domain rules (subscriptions list thousands of
    // them in a row) and make IP matchers reachable: a `resolve` action before
    // the first address-based rule turns the sniffed domain into a real
    // address, which is the only way `IP-CIDR`/`GEOIP` can ever match under
    // redirect/tproxy/TUN. Under fake-ip resolution would only return the
    // synthetic address again, so the action is skipped there.
    let mut clash_rules = dedupe_rules(fold_domain_rules(clash_rules));

    // 4) DNS first: it decides whether a DNS inbound/hijack rule is needed.
    let detour_groups = {
        let mut list: Vec<String> = Vec::new();
        let final_tag = final_out.clone().unwrap_or_default();
        // A single-node subscription has no proxy-group; dialing the fallback
        // DNS through the selected node is still better than leaking it direct.
        if final_tag != "DIRECT" && known.contains(&final_tag) {
            list.push(final_tag);
        }
        for def in &defs {
            if def.kind == "select"
                && emitted_groups.contains(&def.name)
                && !list.contains(&def.name)
            {
                list.push(def.name.clone());
            }
        }
        for name in &group_names {
            if !list.contains(name) {
                list.push(name.clone());
            }
        }
        list
    };
    let dns = dns_object(&doc, &detour_groups, &geo, &mut used_sets, ipv6);
    // `resolve` needs a resolver to talk to: without a DNS module the action
    // would fail at connect time, so the rules stay as literal-IP only.
    if !fakeip_mode && dns.is_some() {
        if let Some(pos) = clash_rules.iter().position(needs_resolution) {
            clash_rules.insert(pos, json!({"action": "resolve"}));
        }
    }
    let mut inbounds: Vec<J> = Vec::new();
    let mut pre_rules: Vec<J> = Vec::new();
    // When allow-lan is false the core must not expose the proxy/DNS listener
    // to the LAN; the rules engine forces allow-lan=true before a takeover
    // start, so REDIRECT/TPROXY traffic is unaffected. With IPv6 interception
    // on, every listener uses the dual-stack wildcard: the IPv6 redirect and
    // TPROXY rules deliver to ::1, which a 0.0.0.0 socket never accepts.
    let wildcard = if ipv6 { "::" } else { "0.0.0.0" };
    let mixed_listen = if allow_lan { wildcard } else { "127.0.0.1" };
    inbounds.push(json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": mixed_listen,
        "listen_port": mixed_port,
    }));
    // the rules engine redirects LAN TCP to 7893 and TPROXYs UDP to 7894.
    // Both must listen on the wildcard: prerouting REDIRECT delivers to the
    // incoming interface's address (192.168.x.1) and TPROXY's transparent
    // socket lookup needs to match non-loopback original destinations.
    inbounds.push(json!({
        "type": "redirect",
        "tag": "redir-in",
        "listen": wildcard,
        "listen_port": 7893,
    }));
    inbounds.push(json!({
        "type": "tproxy",
        "tag": "tproxy-in",
        "listen": wildcard,
        "listen_port": 7894,
    }));
    if dns.is_some() {
        // The Rust rules engine hijacks client :53 to this listener; the
        // `hijack-dns` action turns it into a normal sing-box DNS query.
        let (listen, port) = dns_listen(&doc, allow_lan, ipv6);
        inbounds.push(json!({
            "type": "direct",
            "tag": DNS_INBOUND_TAG,
            "listen": listen,
            "listen_port": port,
        }));
        // TUN traffic that dials a DNS server directly (hard-coded :53) must
        // not leak outside the resolver either.
        if tun.is_some() {
            pre_rules.push(json!({
                "inbound": [DNS_INBOUND_TAG, "tun-in"],
                "action": "hijack-dns",
            }));
        } else {
            pre_rules.push(json!({"inbound": DNS_INBOUND_TAG, "action": "hijack-dns"}));
        }
    }
    // Recover the real domain for redirected/TUN connections whose rules are
    // domain-based; fake-ip alone does not cover hard-coded IP traffic.
    pre_rules.push(json!({"action": "sniff"}));
    // Provider resolvers must stay off the tunnel even when the subscription's
    // own rules would send them through it.
    if let Some(rule) = provider_resolver_route(&doc) {
        pre_rules.push(rule);
    }
    if let Some(t) = &tun {
        inbounds.push(t.clone());
    }

    // 5) Route: the mode is baked in because sing-box's clash_api has no
    //    runtime global/direct switch (mode-list is always ["rule"]).
    let mut final_tag = final_out.unwrap_or_else(|| "DIRECT".into());
    if !known.contains(&final_tag) {
        final_tag = "DIRECT".into();
    }
    // DNS server IPs are never proxied (client Private-DNS/DoT resolvers
    // refuse a dial from a proxy exit; see dns_server_ips).
    let dns_ips = dns_server_ips(&doc);
    if !dns_ips.is_empty() {
        pre_rules.push(json!({
            "ip_cidr": dns_ips,
            "action": "route",
            "outbound": "DIRECT",
        }));
    }

    let mut route_rules = pre_rules;
    if mode == "global" || mode == "direct" {
        route_rules.push(json!({
            "ip_cidr": ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
                        "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
                        "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4"],
            "action": "route",
            "outbound": "DIRECT",
        }));
        if mode == "direct" {
            final_tag = "DIRECT".into();
        } else if let Some(main) = main_proxy_group(&defs, &emitted_groups, &final_tag) {
            final_tag = main;
        }
    } else {
        route_rules.extend(clash_rules);
    }

    // 6) Resolve geoip/geosite references into local binary rule-sets. A
    //    missing file means the referencing rule was already skipped, so the
    //    core still boots on a device without downloaded geo data.
    let mut rule_sets: Vec<J> = Vec::new();
    for tag in ["geoip-cn", "geosite-cn"] {
        if !used_sets.contains(tag) {
            continue;
        }
        if let Some(path) = geo.path(tag) {
            rule_sets.push(json!({
                "tag": tag,
                "type": "local",
                "format": "binary",
                "path": path.to_string_lossy(),
            }));
        }
    }

    apply_ipv6_targets(&mut outbounds, &doc);

    // A node name must be answered by the provider resolver. sing-box dials an
    // outbound's `server` through its own `domain_resolver`, not through the
    // DNS rules, and the bootstrap answer is a polluted address the node is
    // unreachable on - so pin every node outbound to the provider resolver.
    let node_domains = node_server_domains(&doc);
    if dns.is_some() && !node_domains.is_empty() && !proxy_server_dns_endpoints(&doc).is_empty() {
        let node_strategy = if ipv6 { "prefer_ipv4" } else { "ipv4_only" };
        for outbound in outbounds.iter_mut() {
            let host = outbound
                .get("server")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let Some(host) = host else { continue };
            if !node_domains.iter().any(|d| d == &host) {
                continue;
            }
            if outbound.get("domain_resolver").is_none() {
                outbound["domain_resolver"] =
                    json!({"server": "dns-provider-0", "strategy": node_strategy});
            }
        }
    }

    // Matches mihomo's routing-mark / nft CORE_MARK, so the OUTPUT chain can
    // exempt the core's own traffic (local takeover) — but only when nft
    // owns interception. In TUN mode sing-box's auto_redirect installs its
    // own table and marks redirected traffic itself; emitting default_mark
    // alongside it is rejected outright ("default_mark is conflict with
    // tun.auto_redirect") and the local-takeover mark has no meaning there.
    let mut route_obj = json!({
        "rules": route_rules,
        "final": final_tag,
        "auto_detect_interface": true,
    });
    if tun.is_none() {
        route_obj["default_mark"] = json!(ROUTE_MARK);
    }
    let mut cfg = json!({
        "log": {"level": singbox_log_level(&log_level)},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route_obj,
        "experimental": {
            "clash_api": {
                "external_controller": controller,
                "default_mode": mode,
            }
        },
    });
    // Put the cache in /tmp so the core can run as an unprivileged user
    // (uid 5566) for the OUTPUT-redirect loop guard; /etc/flclash is root-only.
    cfg["experimental"]["cache_file"] = json!({
        "enabled": true,
        "path": "/tmp/flclash-singbox-cache.db",
        // FakeIP mappings are only persisted when this is enabled. Without it
        // sing-box logs "missing fakeip record" for every lookup whose mapping
        // was created before the last core restart.
        "store_fakeip": true,
        // Persist the DNS cache too (1.14+). A core restart — profile switch,
        // UCI apply — otherwise re-resolves every name on the first page load.
        "store_dns": true,
        // `flush_interval` was removed in sing-box 1.14 and is rejected as an
        // unknown field by `sing-box check`; keep the document compatible with
        // both 1.14 and 1.15 by relying on the version default.
    });
    if !rule_sets.is_empty() {
        cfg["route"]["rule_set"] = json!(rule_sets);
    }
    if let Some(dns) = dns {
        cfg["route"]["default_domain_resolver"] =
            json!({"server": dns.resolver, "strategy": dns.strategy});
        cfg["dns"] = dns.object;
    }

    // The ACL/port policy only reaches the core in TUN mode (nft owns the
    // other two modes). Unit tests stay deterministic and cover the pure
    // builder instead.
    let tun_enabled = cfg
        .get("inbounds")
        .and_then(|value| value.as_array())
        .map(|inbounds| inbounds.iter().any(|inbound| inbound["type"] == "tun"))
        .unwrap_or(false);
    if tun_enabled && !cfg!(test) {
        apply_takeover_policy(&mut cfg, &policy_from_uci());
    }

    serde_json::to_string_pretty(&cfg).map_err(|e| format!("JSON 序列化失败: {}", e))
}

// ------------------------------------------ sing-box JSON -> mihomo YAML

// The local-import endpoint also accepts native sing-box configs. The stored
// profile's source of truth is mihomo YAML (`p<id>.yaml`), so a sing-box JSON
// has to be translated back rather than saved verbatim: `apply_profile()`
// regenerates both core configs from that YAML. Everything that cannot be
// expressed in mihomo is skipped — the result must still be loadable.

fn jstr(v: &J, key: &str) -> String {
    match v.get(key) {
        Some(J::String(s)) => s.trim().to_string(),
        Some(J::Number(n)) => n.to_string(),
        Some(J::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn jbool(v: &J, key: &str) -> bool {
    matches!(v.get(key), Some(J::Bool(true)))
        || matches!(v.get(key), Some(J::String(s)) if s == "true")
}

fn jint(v: &J, key: &str) -> i64 {
    match v.get(key) {
        Some(J::Number(n)) => n.as_i64().unwrap_or_else(|| n.as_f64().unwrap_or(0.0) as i64),
        // sing-box spells durations like "300s"; mihomo wants plain seconds.
        Some(J::String(s)) => s
            .trim()
            .trim_end_matches(|c: char| c.is_ascii_alphabetic())
            .parse()
            .unwrap_or(0),
        _ => 0,
    }
}

fn jfirst(v: &J, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_array())
        .and_then(|a| a.first())
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string()
}

fn jlist(v: &J, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    x.as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default()
}

fn insert_str(m: &mut serde_json::Map<String, J>, key: &str, value: String) {
    if !value.is_empty() {
        m.insert(key.into(), json!(value));
    }
}

/// sing-box TLS object -> the flat mihomo node fields that `tls_object()`
/// reads back.
fn tls_to_proxy(p: &mut serde_json::Map<String, J>, tls: &J) {
    if !tls.is_object() {
        return;
    }
    if let Some(enabled) = tls.get("enabled") {
        let on = matches!(enabled, J::Bool(true))
            || matches!(enabled, J::String(s) if s == "true");
        if !on {
            return;
        }
    }
    p.insert("tls".into(), json!(true));
    insert_str(p, "servername", jstr(tls, "server_name"));
    if jbool(tls, "insecure") {
        p.insert("skip-cert-verify".into(), json!(true));
    }
    let alpn = jlist(tls, "alpn");
    if !alpn.is_empty() {
        p.insert("alpn".into(), json!(alpn));
    }
    if let Some(utls) = tls.get("utls") {
        insert_str(p, "client-fingerprint", jstr(utls, "fingerprint"));
    }
    if let Some(reality) = tls.get("reality") {
        let mut ro = serde_json::Map::new();
        insert_str(&mut ro, "public-key", jstr(reality, "public_key"));
        insert_str(&mut ro, "short-id", jstr(reality, "short_id"));
        if !ro.is_empty() {
            p.insert("reality-opts".into(), J::Object(ro));
            // mihomo requires a browser fingerprint for REALITY handshakes.
            if p.get("client-fingerprint").and_then(|v| v.as_str()).unwrap_or("").is_empty() {
                p.insert("client-fingerprint".into(), json!("chrome"));
            }
        }
    }
}

/// sing-box transport object -> mihomo `network` + `*-opts` fields.
fn transport_to_proxy(p: &mut serde_json::Map<String, J>, tr: &J) {
    match jstr(tr, "type").to_ascii_lowercase().as_str() {
        "ws" => {
            p.insert("network".into(), json!("ws"));
            let mut opts = serde_json::Map::new();
            insert_str(&mut opts, "path", jstr(tr, "path"));
            if let Some(headers) = tr.get("headers").and_then(|v| v.as_object()) {
                opts.insert("headers".into(), J::Object(headers.clone()));
            }
            insert_str(
                &mut opts,
                "early-data-header-name",
                jstr(tr, "early_data_header_name"),
            );
            if let Some(n) = tr.get("max_early_data").and_then(|v| v.as_i64()) {
                opts.insert("max-early-data".into(), json!(n));
            }
            if !opts.is_empty() {
                p.insert("ws-opts".into(), J::Object(opts));
            }
        }
        "grpc" => {
            p.insert("network".into(), json!("grpc"));
            let mut opts = serde_json::Map::new();
            insert_str(&mut opts, "grpc-service-name", jstr(tr, "service_name"));
            if !opts.is_empty() {
                p.insert("grpc-opts".into(), J::Object(opts));
            }
        }
        "http" => {
            p.insert("network".into(), json!("h2"));
            let mut opts = serde_json::Map::new();
            let hosts = jlist(tr, "host");
            if !hosts.is_empty() {
                opts.insert("host".into(), json!(hosts));
            }
            insert_str(&mut opts, "path", jstr(tr, "path"));
            if !opts.is_empty() {
                p.insert("h2-opts".into(), J::Object(opts));
            }
        }
        _ => {}
    }
}

/// Port-hop range, emitted by sing-box as an array or a "a:b" string.
fn ports_string(v: &J) -> String {
    if let Some(a) = v.get("server_ports").and_then(|x| x.as_array()) {
        let parts: Vec<String> = a
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.replace(':', "-")))
            .collect();
        if !parts.is_empty() {
            return parts.join(",");
        }
    }
    jstr(v, "server_ports").replace(':', "-")
}

fn outbound_to_proxy(ob: &J, name: &str) -> Option<J> {
    let typ = jstr(ob, "type").to_ascii_lowercase();
    // mihomo has a built-in DIRECT; defining one would duplicate the tag that
    // `convert()` always emits and make the regenerated config invalid.
    if typ == "direct" && name == "DIRECT" {
        return None;
    }
    let mut p = serde_json::Map::new();
    p.insert("name".into(), json!(name));
    let mihomo_type = match typ.as_str() {
        "shadowsocks" => {
            insert_str(&mut p, "cipher", jstr(ob, "method"));
            insert_str(&mut p, "password", jstr(ob, "password"));
            if let Some(plugin) = ob.get("plugin").and_then(|v| v.as_str()) {
                p.insert("plugin".into(), json!(plugin));
                if let Some(opts) = ob.get("plugin_opts").and_then(|v| v.as_str()) {
                    let mut po = serde_json::Map::new();
                    for part in opts.split(';') {
                        if let Some((k, v)) = part.split_once('=') {
                            po.insert(k.trim().replace('-', "_"), json!(v.trim()));
                        }
                    }
                    if !po.is_empty() {
                        p.insert("plugin-opts".into(), J::Object(po));
                    }
                }
            }
            "ss"
        }
        "vmess" => {
            insert_str(&mut p, "uuid", jstr(ob, "uuid"));
            let aid = jstr(ob, "alter_id");
            if !aid.is_empty() {
                p.insert("alterId".into(), json!(aid.parse::<i64>().unwrap_or(0)));
            }
            let sec = jstr(ob, "security");
            p.insert(
                "cipher".into(),
                json!(if sec.is_empty() { "auto".to_string() } else { sec }),
            );
            "vmess"
        }
        "vless" => {
            insert_str(&mut p, "uuid", jstr(ob, "uuid"));
            insert_str(&mut p, "flow", jstr(ob, "flow"));
            "vless"
        }
        "trojan" => {
            insert_str(&mut p, "password", jstr(ob, "password"));
            "trojan"
        }
        "hysteria" => {
            let auth = jstr(ob, "auth_str");
            insert_str(
                &mut p,
                "auth-str",
                if auth.is_empty() { jstr(ob, "auth") } else { auth },
            );
            insert_str(&mut p, "obfs", jstr(ob, "obfs"));
            insert_str(&mut p, "hop-interval", jstr(ob, "hop_interval"));
            let up = jint(ob, "up_mbps");
            let down = jint(ob, "down_mbps");
            if up > 0 {
                p.insert("up".into(), json!(up));
            }
            if down > 0 {
                p.insert("down".into(), json!(down));
            }
            let ports = ports_string(ob);
            if !ports.is_empty() {
                p.insert("ports".into(), json!(ports));
            }
            "hysteria"
        }
        "hysteria2" | "hy2" => {
            insert_str(&mut p, "password", jstr(ob, "password"));
            if let Some(o) = ob.get("obfs").and_then(|v| v.as_object()) {
                insert_str(
                    &mut p,
                    "obfs",
                    o.get("type").and_then(|v| v.as_str()).unwrap_or("").trim().to_string(),
                );
                insert_str(
                    &mut p,
                    "obfs-password",
                    o.get("password").and_then(|v| v.as_str()).unwrap_or("").trim().to_string(),
                );
            }
            insert_str(&mut p, "hop-interval", jstr(ob, "hop_interval"));
            let up = jint(ob, "up_mbps");
            let down = jint(ob, "down_mbps");
            if up > 0 {
                p.insert("up".into(), json!(up));
            }
            if down > 0 {
                p.insert("down".into(), json!(down));
            }
            let ports = ports_string(ob);
            if !ports.is_empty() {
                p.insert("ports".into(), json!(ports));
            }
            "hysteria2"
        }
        "tuic" => {
            insert_str(&mut p, "uuid", jstr(ob, "uuid"));
            insert_str(&mut p, "password", jstr(ob, "password"));
            insert_str(
                &mut p,
                "congestion-controller",
                jstr(ob, "congestion_control"),
            );
            insert_str(&mut p, "udp-relay-mode", jstr(ob, "udp_relay_mode"));
            "tuic"
        }
        "socks" | "socks5" => {
            insert_str(&mut p, "username", jstr(ob, "username"));
            insert_str(&mut p, "password", jstr(ob, "password"));
            "socks5"
        }
        "http" => {
            insert_str(&mut p, "username", jstr(ob, "username"));
            insert_str(&mut p, "password", jstr(ob, "password"));
            "http"
        }
        "anytls" => {
            insert_str(&mut p, "password", jstr(ob, "password"));
            "anytls"
        }
        "direct" => "direct",
        "reject" => "reject",
        // SSH / wireguard / shadowsocks-2022 and future types have no mihomo
        // equivalent here; dropping them keeps the profile loadable.
        _ => return None,
    };
    if !matches!(typ.as_str(), "direct" | "reject") {
        let server = jstr(ob, "server");
        p.insert(
            "server".into(),
            json!(if server.is_empty() { "127.0.0.1".to_string() } else { server }),
        );
        let port = jstr(ob, "server_port");
        p.insert("port".into(), json!(port.parse::<i64>().unwrap_or(0)));
    }
    p.insert("type".into(), json!(mihomo_type));
    if let Some(tls) = ob.get("tls") {
        tls_to_proxy(&mut p, tls);
    }
    if let Some(tr) = ob.get("transport") {
        transport_to_proxy(&mut p, tr);
    }
    Some(J::Object(p))
}

/// sing-box selector/urltest outbound -> mihomo proxy group.
fn outbound_to_group(
    ob: &J,
    name: &str,
    tags: &HashSet<String>,
    renamed: &HashMap<String, String>,
) -> Option<J> {
    let kind = match jstr(ob, "type").to_ascii_lowercase().as_str() {
        "selector" => "select",
        "urltest" => "url-test",
        _ => return None,
    };
    let members: Vec<String> = jlist(ob, "outbounds")
        .into_iter()
        .map(|m| renamed.get(&m).cloned().unwrap_or(m))
        .filter(|m| tags.contains(m) || m == "DIRECT" || m == "REJECT")
        .collect();
    if members.is_empty() {
        return None;
    }
    let mut g = serde_json::Map::new();
    g.insert("name".into(), json!(name));
    g.insert("type".into(), json!(kind));
    g.insert("proxies".into(), json!(members));
    if kind == "url-test" {
        insert_str(&mut g, "url", jstr(ob, "url"));
        g.insert("interval".into(), json!(jint(ob, "interval").clamp(1, 3600)));
        let tolerance = jint(ob, "tolerance");
        if tolerance > 0 {
            g.insert("tolerance".into(), json!(tolerance));
        }
    }
    Some(J::Object(g))
}

/// Normalize a sing-box outbound reference into a name mihomo's validator
/// accepts. Unknown tags (dns-out, rule-set targets, ...) must never become a
/// dangling rule target.
fn normalize_target(
    raw: &str,
    known: &HashSet<String>,
    fallback: &str,
    renamed: &HashMap<String, String>,
) -> String {
    let t = raw.trim().trim_matches('"');
    let t = renamed.get(t).map(String::as_str).unwrap_or(t);
    match t.to_ascii_uppercase().as_str() {
        "DIRECT" | "COMPATIBLE" => "DIRECT".into(),
        "REJECT" | "REJECT-DROP" | "BLOCK" | "BLOCKED" => "REJECT".into(),
        "PASS" | "" => fallback.to_string(),
        _ if known.contains(t) => t.to_string(),
        _ => fallback.to_string(),
    }
}

/// Pick the first expressible matcher from a sing-box route rule. Returns the
/// `TYPE,VALUE` prefix; the caller appends the policy.
fn first_match(r: &J) -> Option<String> {
    const FIELDS: [(&str, &str); 14] = [
        ("domain", "DOMAIN"),
        ("domain_suffix", "DOMAIN-SUFFIX"),
        ("domain_keyword", "DOMAIN-KEYWORD"),
        ("domain_regex", "DOMAIN-REGEX"),
        ("geosite", "GEOSITE"),
        ("geoip", "GEOIP"),
        ("ip_cidr", "IP-CIDR"),
        ("source_ip_cidr", "SRC-IP-CIDR"),
        ("port", "DST-PORT"),
        ("source_port", "SRC-PORT"),
        ("port_range", "DST-PORT"),
        ("source_port_range", "SRC-PORT"),
        ("process_name", "PROCESS-NAME"),
        ("process_path", "PROCESS-PATH"),
    ];
    for (field, kind) in FIELDS {
        let value = jfirst(r, field);
        if value.is_empty() {
            continue;
        }
        let value = if field.ends_with("range") {
            value.replace(':', "-")
        } else {
            value
        };
        return Some(format!("{kind},{value}"));
    }
    let networks = jlist(r, "network").join("/");
    if !networks.is_empty() {
        return Some(format!("NETWORK,{networks}"));
    }
    if jbool(r, "ip_is_private") {
        return Some("GEOIP,private".into());
    }
    let mut sets = jlist(r, "rule_set");
    let single = jstr(r, "rule_set");
    if !single.is_empty() && !sets.contains(&single) {
        sets.push(single);
    }
    for tag in sets {
        match tag.to_ascii_lowercase().as_str() {
            "geoip-cn" => return Some("GEOIP,CN".into()),
            "geosite-cn" => return Some("GEOSITE,CN".into()),
            _ => {}
        }
    }
    None
}

fn route_rule_to_clash(
    r: &J,
    known: &HashSet<String>,
    fallback: &str,
    renamed: &HashMap<String, String>,
) -> Option<String> {
    if !r.is_object() {
        return None;
    }
    // These actions have no mihomo rule equivalent; emitting them as MATCH
    // would hijack all traffic.
    if matches!(
        jstr(r, "action").to_ascii_lowercase().as_str(),
        "hijack-dns" | "sniff" | "redirect" | "resolve"
    ) {
        return None;
    }
    let rejecting = matches!(jstr(r, "action").to_ascii_lowercase().as_str(), "reject" | "reject-drop");
    let target = if rejecting {
        "REJECT".to_string()
    } else {
        normalize_target(&jstr(r, "outbound"), known, fallback, renamed)
    };
    match first_match(r) {
        Some(prefix) => Some(format!("{prefix},{target}")),
        // A condition-less reject would block every connection: skip it.
        None if rejecting => None,
        None => Some(format!("MATCH,{target}")),
    }
}

/// sing-box DNS object -> mihomo `dns:` section. Best-effort: a failure here
/// must not prevent a usable profile from being imported.
fn dns_to_yaml(root: &J) -> Option<J> {
    let dns = root.get("dns")?;
    if !dns.is_object() {
        return None;
    }
    let mut nameserver: Vec<String> = Vec::new();
    let mut fallback: Vec<String> = Vec::new();
    let mut tag_addr: HashMap<String, String> = HashMap::new();
    if let Some(servers) = dns.get("servers").and_then(|v| v.as_array()) {
        for s in servers {
            if !s.is_object() {
                continue;
            }
            let typ = jstr(s, "type").to_ascii_lowercase();
            if typ == "fakeip" || typ == "fake-ip" {
                continue;
            }
            let host = jstr(s, "server");
            let port = jint(s, "server_port");
            let addr = match typ.as_str() {
                "https" | "http" => {
                    if host.is_empty() {
                        continue;
                    }
                    let scheme = if typ == "https" { "https" } else { "http" };
                    let path = jstr(s, "path");
                    format!(
                        "{scheme}://{host}{}{}",
                        if port > 0 { format!(":{port}") } else { String::new() },
                        if path.is_empty() { "/dns-query".into() } else { path }
                    )
                }
                "tls" => {
                    if host.is_empty() {
                        continue;
                    }
                    format!("tls://{host}:{}", if port > 0 { port } else { 853 })
                }
                "local" | "system" | "dhcp" => "system".to_string(),
                _ => {
                    if host.is_empty() {
                        continue;
                    }
                    if port > 0 { format!("{host}:{port}") } else { host }
                }
            };
            let tag = jstr(s, "tag");
            if !tag.is_empty() {
                tag_addr.insert(tag, addr.clone());
            }
            // A detached DNS query runs over a proxy group: mihomo's fallback.
            if !jstr(s, "detour").is_empty() {
                fallback.push(addr);
            } else {
                nameserver.push(addr);
            }
        }
    }
    if nameserver.is_empty() && fallback.is_empty() {
        return None;
    }
    let mut m = serde_json::Map::new();
    m.insert("enable".into(), json!(true));
    m.insert("nameserver".into(), json!(nameserver));
    if !fallback.is_empty() {
        m.insert("fallback".into(), json!(fallback));
    }
    if let Some(rules) = dns.get("rules").and_then(|v| v.as_array()) {
        let mut policy = serde_json::Map::new();
        for r in rules {
            if !r.is_object() {
                continue;
            }
            let addr = match tag_addr.get(&jstr(r, "server")) {
                Some(a) => a.clone(),
                None => continue,
            };
            let wildcard = jfirst(r, "domain_suffix");
            let key = if !wildcard.is_empty() {
                format!("*.{wildcard}")
            } else {
                jfirst(r, "domain")
            };
            if !key.is_empty() {
                policy.insert(key, json!(addr));
            }
        }
        if !policy.is_empty() {
            m.insert("nameserver-policy".into(), J::Object(policy));
        }
    }
    Some(J::Object(m))
}

/// Convert a native sing-box JSON config into a mihomo YAML profile that the
/// rest of this module (and `apply_profile`) can render back into both cores.
pub fn to_clash_yaml(text: &str) -> Result<String, String> {
    let doc: J = serde_json::from_str(text)
        .map_err(|e| format!("sing-box JSON 解析失败: {}", e))?;
    let root = doc
        .as_object()
        .ok_or_else(|| "sing-box 配置顶层必须是对象".to_string())?;
    let outbounds = root
        .get("outbounds")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "sing-box 配置缺少 outbounds 数组".to_string())?;

    // mihomo treats GLOBAL/PASS/REJECT-DROP as built-in policies: `convert()`
    // maps a group named GLOBAL straight to DIRECT. Rename such sing-box tags
    // (and every reference) so the imported profile keeps real proxy semantics.
    let mut renamed: HashMap<String, String> = HashMap::new();
    for ob in outbounds {
        let tag = jstr(ob, "tag");
        if matches!(tag.to_ascii_uppercase().as_str(), "GLOBAL" | "PASS" | "REJECT-DROP")
            && !renamed.contains_key(&tag)
        {
            let base = "🚀 代理组";
            let new_name = if renamed.values().any(|v| v.as_str() == base) {
                format!("{base}-{}", renamed.len() + 1)
            } else {
                base.to_string()
            };
            renamed.insert(tag, new_name);
        }
    }

    // Collect tags first so forward references inside groups/rules survive.
    let mut tags: HashSet<String> = HashSet::new();
    tags.insert("DIRECT".into());
    tags.insert("REJECT".into());
    for ob in outbounds {
        if let Some(tag) = ob.get("tag").and_then(|v| v.as_str()) {
            if !tag.trim().is_empty() {
                let t = tag.trim().to_string();
                tags.insert(renamed.get(&t).cloned().unwrap_or(t));
            }
        }
    }

    let mut proxies: Vec<J> = Vec::new();
    let mut groups: Vec<J> = Vec::new();
    let mut node_names: Vec<String> = Vec::new();
    let mut used_names: HashSet<String> = HashSet::new();
    // Outbound types with no mihomo equivalent (ssh/wireguard/ss2022/...) are
    // skipped by outbound_to_proxy. Record them so the operator sees a hint
    // in the generated YAML instead of silently losing nodes on import.
    let mut skipped: Vec<String> = Vec::new();
    for ob in outbounds {
        if !ob.is_object() {
            continue;
        }
        let typ = jstr(ob, "type").to_ascii_lowercase();
        let raw_tag = jstr(ob, "tag");
        let name = renamed.get(&raw_tag).cloned().unwrap_or_else(|| {
            if raw_tag.is_empty() {
                format!("node-{}", used_names.len() + 1)
            } else {
                raw_tag
            }
        });
        if !used_names.insert(name.clone()) {
            continue;
        }
        if typ == "selector" || typ == "urltest" {
            if let Some(g) = outbound_to_group(ob, &name, &tags, &renamed) {
                groups.push(g);
            }
        } else if let Some(p) = outbound_to_proxy(ob, &name) {
            node_names.push(jstr(&p, "name"));
            proxies.push(p);
        } else if typ != "reject" {
            // `reject` is expected (handled via route rules) and needs no hint.
            skipped.push(format!("{} [{}]", name, typ));
        }
    }
    // A config with no usable node still needs one proxy entry; use a
    // distinct tag because mihomo owns the built-in DIRECT name.
    if proxies.is_empty() {
        proxies.push(json!({"name": "DIRECT-NODE", "type": "direct", "server": "127.0.0.1", "port": 0}));
        node_names.push("DIRECT-NODE".into());
        used_names.insert("DIRECT-NODE".into());
    }

    // A manual selector over every node gives rule-mode traffic a sane exit,
    // matching the common `GLOBAL` / all-nodes selector in sing-box configs.
    let selects_exist = groups.iter().any(|g| jstr(g, "type") == "select");
    let all_nodes_grouped = groups.iter().any(|g| {
        let members = jlist(g, "proxies");
        (jstr(g, "name") == "🚀 代理组" || jstr(g, "type") == "select")
            && members.len() >= node_names.len()
            && node_names.iter().all(|n| members.contains(n))
    });
    if !used_names.contains("🚀 代理组") && (!selects_exist || all_nodes_grouped) {
        let mut members = node_names.clone();
        if !members.iter().any(|m| m == "DIRECT") {
            members.push("DIRECT".into());
        }
        groups.push(json!({"name": "🚀 代理组", "type": "select", "proxies": members}));
        used_names.insert("🚀 代理组".into());
    }

    let mut known: HashSet<String> = node_names.iter().cloned().collect();
    for g in &groups {
        known.insert(jstr(g, "name"));
    }
    known.insert("DIRECT".into());
    known.insert("REJECT".into());
    let fallback = if used_names.contains("🚀 代理组") {
        "🚀 代理组".to_string()
    } else {
        groups
            .iter()
            .find(|g| jstr(g, "type") == "select")
            .map(|g| jstr(g, "name"))
            .unwrap_or_else(|| "DIRECT".into())
    };

    let mut rules: Vec<J> = Vec::new();
    if let Some(rs) = root
        .get("route")
        .and_then(|r| r.get("rules"))
        .and_then(|v| v.as_array())
    {
        for r in rs {
            if let Some(line) = route_rule_to_clash(r, &known, &fallback, &renamed) {
                rules.push(J::String(line));
            }
        }
    }
    let has_match = rules
        .iter()
        .any(|r| r.as_str().unwrap_or("").starts_with("MATCH,"));
    let final_tag = root
        .get("route")
        .map(|r| jstr(r, "final"))
        .unwrap_or_default();
    if !final_tag.is_empty() {
        rules.push(J::String(format!(
            "MATCH,{}",
            normalize_target(&final_tag, &known, &fallback, &renamed)
        )));
    } else if !has_match {
        rules.push(J::String(format!("MATCH,{fallback}")));
    }

    let mut out = serde_yaml::Mapping::new();
    for (key, value) in [
        ("port", json!(0)),
        ("socks-port", json!(7891)),
        ("mixed-port", json!(7892)),
        ("redir-port", json!(7893)),
        ("tproxy-port", json!(7894)),
        ("allow-lan", json!(true)),
        ("mode", json!("rule")),
        ("external-controller", json!("127.0.0.1:9097")),
    ] {
        // `serde_yaml::to_value` on a serde_json::Value can fail (e.g. a map
        // with a non-string key), and this runs on user-supplied JSON. With
        // `panic = "abort"` an unwrap here would kill the whole API.
        let value = serde_yaml::to_value(value)
            .map_err(|e| format!("sing-box 配置转换失败: {e}"))?;
        out.insert(Y::String(key.into()), value);
    }
    out.insert(
        Y::String("proxies".into()),
        serde_yaml::to_value(J::Array(proxies)).map_err(|e| format!("sing-box 配置转换失败: {e}"))?,
    );
    out.insert(
        Y::String("proxy-groups".into()),
        serde_yaml::to_value(J::Array(groups)).map_err(|e| format!("sing-box 配置转换失败: {e}"))?,
    );
    out.insert(
        Y::String("rules".into()),
        serde_yaml::to_value(J::Array(rules)).map_err(|e| format!("sing-box 配置转换失败: {e}"))?,
    );
    if let Some(dns) = dns_to_yaml(&doc) {
        let value =
            serde_yaml::to_value(dns).map_err(|e| format!("sing-box 配置转换失败: {e}"))?;
        out.insert(Y::String("dns".into()), value);
    }
    let yaml = serde_yaml::to_string(&Y::Mapping(out))
        .map_err(|e| format!("YAML 序列化失败: {}", e))?;
    if skipped.is_empty() {
        return Ok(yaml);
    }
    // Prefix a YAML comment block listing every outbound we could not map.
    // Comments are ignored by both mihomo and our own validate() step, but are
    // visible when the user opens the profile in the raw YAML editor.
    let mut header = String::from(
        "# 由 sing-box JSON 自动转换而来。以下出站类型无 mihomo 对应项，已跳过：\n",
    );
    for s in &skipped {
        header.push_str("#   - ");
        header.push_str(s);
        header.push('\n');
    }
    header.push_str("# 如需使用这些节点，请在下方 proxies 中手工补充。\n");
    Ok(header + &yaml)
}

/// A tiny, always-valid sing-box document for a fresh install that has no
/// subscription yet. Without it the default core (sing-box) could not start
/// until the user imported a profile, and the UI showed a dead control plane.
/// It only carries direct egress, the LAN listeners and a working DNS module;
/// the first profile apply replaces it with the full converter output.
pub fn minimal_config(controller: &str, mixed_port: u16, mode: &str) -> String {
    let mode = match mode {
        "global" | "direct" => mode,
        _ => "rule",
    };
    let bootstrap = json!({
        "type": "udp",
        "server": "223.5.5.5",
        "tag": "dns-bootstrap",
    });
    let domestic = json!({
        "type": "https",
        "server": "223.5.5.5",
        "server_port": 443,
        "path": "/dns-query",
        "tag": "dns-domestic",
        "domain_resolver": {"server": "dns-bootstrap"},
    });
    // A fresh install has no proxy.ipv6 preference to consult; bind the
    // dual-stack wildcard unless the kernel explicitly disabled IPv6. The nft
    // hijack sends both families here and allow-lan forces the wildcard.
    let wildcard = if ipv6_kernel_disabled() { "0.0.0.0" } else { "::" };
    let document = json!({
        // No `timestamp`: procd forwards stderr to syslog, which already
        // prefixes every line. A second stamp only doubles the noise.
        "log": {"level": "info"},
        "dns": {
            "servers": [bootstrap, domestic],
            "rules": [],
            "final": "dns-domestic",
            "strategy": "prefer_ipv4",
            "reverse_mapping": true,
        },
        "inbounds": [
            // Loopback-only mixed proxy: a fresh install has no subscription
            // and must not expose an open LAN proxy. LAN takeover uses the
            // redirect/tproxy inbounds, and a real profile flips this to the
            // wildcard through allow-lan.
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": mixed_port},
            {"type": "redirect", "tag": "redir-in", "listen": wildcard, "listen_port": 7893},
            {"type": "tproxy", "tag": "tproxy-in", "listen": wildcard, "listen_port": 7894},
            {"type": "direct", "tag": "dns-in", "listen": wildcard, "listen_port": 1053},
        ],
        "outbounds": [{"type": "direct", "tag": "direct-out"}],
        "route": {
            "rules": [{"inbound": "dns-in", "action": "hijack-dns"}],
            "final": "direct-out",
            "auto_detect_interface": true,
            "default_mark": 333,
            "default_domain_resolver": {"server": "dns-bootstrap", "strategy": "prefer_ipv4"},
        },
        "experimental": {
            "clash_api": {
                "external_controller": controller,
                "default_mode": mode,
            }
        }
    });
    serde_json::to_string_pretty(&document).unwrap_or_else(|_| "{}".to_string())
}

/// Keeps the native profile document usable across a takeover toggle. The
/// converter bakes `allow-lan` into the mixed/DNS listener addresses at import
/// time; a profile imported while the proxy was off would otherwise keep
/// `127.0.0.1` after the user enables REDIRECT/TPROXY, so dnsmasq and the nft
/// redirect would hit a closed LAN socket.
pub fn ensure_runtime_listeners(text: &str, allow_lan: bool, ipv6: bool) -> String {
    let Ok(mut value) = serde_json::from_str::<J>(text) else {
        return text.to_string();
    };
    let wildcard = if ipv6 && !ipv6_kernel_disabled() {
        "::"
    } else {
        "0.0.0.0"
    };
    let listen = if allow_lan { wildcard } else { "127.0.0.1" };
    let Some(inbounds) = value.get_mut("inbounds").and_then(J::as_array_mut) else {
        return text.to_string();
    };
    let mut changed = false;
    for inbound in inbounds {
        let Some(obj) = inbound.as_object_mut() else {
            continue;
        };
        let tag = obj.get("tag").and_then(J::as_str).unwrap_or("");
        if !matches!(tag, "mixed-in" | "dns-in") {
            continue;
        }
        if obj.get("listen").and_then(J::as_str) != Some(listen) {
            obj.insert("listen".into(), json!(listen));
            changed = true;
        }
    }
    if !changed {
        return text.to_string();
    }
    serde_json::to_string_pretty(&value).unwrap_or_else(|_| text.to_string())
}

/// Normalises the converter output for the live sing-box build:
///   * Clash cipher aliases that sing-box rejects (`chacha20`, `chacha20-ietf`)
///     become the AEAD name so one placeholder node cannot abort the core;
///   * urltest intervals above the default 30 m idle timeout get an explicit
///     `idle_timeout`, otherwise sing-box refuses the whole config.
/// UCI `main.allow_insecure`：机场节点使用自签/伪装证书时，为所有 TLS
/// outbound 强制 `insecure: true`。节点自带的 skip-cert-verify 仍按节点生效。
fn allow_insecure_from_uci() -> bool {
    let flclash = crate::uci::Uci::load(Path::new("/etc/config/flclash"));
    matches!(
        flclash
            .get("main", "allow_insecure")
            .unwrap_or_default()
            .trim(),
        "1" | "true" | "yes" | "on"
    )
}

pub fn normalize_converted_json(text: &str) -> String {
    let Ok(mut value) = serde_json::from_str::<J>(text) else {
        return text.to_string();
    };
    let Some(outbounds) = value.get_mut("outbounds").and_then(J::as_array_mut) else {
        return text.to_string();
    };
    let mut changed = false;
    let global_insecure = allow_insecure_from_uci();
    for outbound in outbounds {
        let Some(obj) = outbound.as_object_mut() else {
            continue;
        };
        // 全局「允许不安全连接」。REALITY 自带证书校验语义，跳过。
        if global_insecure {
            if let Some(tls) = obj.get_mut("tls").and_then(|t| t.as_object_mut()) {
                let enabled = tls.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
                let reality = tls.contains_key("reality");
                if enabled && !reality && tls.get("insecure").and_then(|v| v.as_bool()) != Some(true) {
                    tls.insert("insecure".into(), json!(true));
                    changed = true;
                }
            }
        }
        if let Some(method) = obj.get("method").and_then(J::as_str) {
            if matches!(method, "chacha20" | "chacha20-ietf") {
                obj.insert("method".into(), json!("chacha20-ietf-poly1305"));
                changed = true;
            }
        }
        let is_urltest = obj.get("type").and_then(J::as_str) == Some("urltest");
        if !is_urltest {
            continue;
        }
        let interval = obj.get("interval").and_then(J::as_str).unwrap_or("");
        let seconds = interval
            .strip_suffix('s')
            .and_then(|v| v.parse::<u64>().ok())
            .map(|v| v)
            .or_else(|| {
                interval
                    .strip_suffix('m')
                    .and_then(|v| v.parse::<u64>().ok())
                    .map(|v| v * 60)
            })
            .or_else(|| {
                interval
                    .strip_suffix('h')
                    .and_then(|v| v.parse::<u64>().ok())
                    .map(|v| v * 3600)
            })
            .unwrap_or(0);
        if seconds > 1800 && !obj.contains_key("idle_timeout") {
            obj.insert("idle_timeout".into(), json!("86400s"));
            changed = true;
        }
    }
    if !changed {
        return text.to_string();
    }
    serde_json::to_string_pretty(&value).unwrap_or_else(|_| text.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const YAML: &str = r#"
mixed-port: 7892
external-controller: 127.0.0.1:9097
mode: rule
log-level: warning
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver: [223.5.5.5]
  fake-ip-filter: ['*.lan']
proxies:
  - name: ss1
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-256-gcm
    password: pass
    udp: true
  - name: vm1
    type: vmess
    server: 5.6.7.8
    port: 443
    uuid: uuid-1234
    alterId: 0
    cipher: auto
    tls: true
    servername: example.com
    network: ws
    ws-path: /ws
    ws-headers:
      Host: example.com
proxy-groups:
  - name: PROXY
    type: select
    proxies: [ss1, vm1, DIRECT]
rules:
  - DOMAIN-SUFFIX,google.com,PROXY
  - GEOIP,CN,DIRECT
  - MATCH,PROXY
"#;

    fn parse(json: &str) -> J {
        serde_json::from_str(json).unwrap()
    }

    fn temp_geo(tag_files: &[&str]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "flclash-geo-{}-{}",
            std::process::id(),
            tag_files.join("-")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        for name in tag_files {
            std::fs::write(dir.join(name), b"x").unwrap();
        }
        dir
    }

    #[test]
    fn parses_airport_doh_aaaa_response() {
        let bytes: Vec<u8> = (0..178)
            .map(|i| u8::from_str_radix(&"12348180000100050000000106636e6e642d32057374756978036f726700001c0001c00c000500010000000a000906636e6e642d34c013c02e001c0001000000f300102406da16022d04016468814342e52773c02e001c0001000000f300102406da1814c06d005b15ec6661446841c02e001c0001000000f3001026003c1500000000200076fffe887b2bc02e001c0001000000f3001026003c18000000002000cbfffee4756d0000291000000000000000"[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        let addrs = parse_aaaa(&bytes);
        assert!(addrs.iter().any(|a| a == "2600:3c15::2000:76ff:fe88:7b2b"), "{addrs:?}");
        assert_eq!(addrs.len(), 4);
    }

    #[test]
    fn converts_proxies_groups_rules() {
        let v = parse(&convert(YAML).unwrap());
        assert_eq!(v["inbounds"][0]["listen_port"], 7892);
        // transparent-proxy inbounds must be present for LAN takeover
        let ins = v["inbounds"].as_array().unwrap();
        assert!(ins
            .iter()
            .any(|i| i["type"] == "redirect" && i["listen_port"] == 7893));
        assert!(ins
            .iter()
            .any(|i| i["type"] == "tproxy" && i["listen_port"] == 7894));
        let outs = v["outbounds"].as_array().unwrap();
        assert!(outs
            .iter()
            .any(|o| o["tag"] == "ss1" && o["type"] == "shadowsocks"));
        assert!(outs
            .iter()
            .any(|o| o["tag"] == "vm1" && o["type"] == "vmess"));
        assert!(outs
            .iter()
            .any(|o| o["tag"] == "PROXY" && o["type"] == "selector"));
        let vm = outs.iter().find(|o| o["tag"] == "vm1").unwrap();
        assert_eq!(vm["transport"]["type"], "ws");
        assert_eq!(vm["transport"]["path"], "/ws");
        assert_eq!(vm["tls"]["server_name"], "example.com");
        // mihomo's `warning` is not a sing-box level; it must become `warn`.
        assert_eq!(v["log"]["level"], "warn");
    }

    #[test]
    fn dns_serves_lan_and_marks_default_route() {
        let v = parse(&convert(YAML).unwrap());
        let ins = v["inbounds"].as_array().unwrap();
        let dns_in = ins.iter().find(|i| i["tag"] == "dns-in").unwrap();
        assert_eq!(dns_in["type"], "direct");
        assert_eq!(dns_in["listen_port"], 1053);
        assert_eq!(
            dns_in["listen"], "127.0.0.1",
            "allow-lan=false keeps it local"
        );
        let rules = v["route"]["rules"].as_array().unwrap();
        assert!(rules
            .iter()
            .any(|r| r["inbound"] == "dns-in" && r["action"] == "hijack-dns"));
        assert!(rules.iter().any(|r| r["action"] == "sniff"));
        assert_eq!(v["route"]["default_mark"], 333);
    }

    #[test]
    fn allow_lan_binds_wildcard() {
        let yaml = YAML.replace("mixed-port: 7892", "mixed-port: 7892\nallow-lan: true");
        let v = parse(&convert(&yaml).unwrap());
        let ins = v["inbounds"].as_array().unwrap();
        let dns_in = ins.iter().find(|i| i["tag"] == "dns-in").unwrap();
        assert_eq!(dns_in["listen"], "0.0.0.0");
        let mixed = ins.iter().find(|i| i["tag"] == "mixed-in").unwrap();
        assert_eq!(mixed["listen"], "0.0.0.0");
    }

    #[test]
    fn converts_rules_and_fakeip() {
        // Use a private, empty geo dir so the presence of /etc/flclash on a
        // development host cannot change the expected rule set.
        let dir = temp_geo(&[]);
        let v = parse(&convert_with_geo(YAML, &dir).unwrap());
        assert_eq!(v["route"]["final"], "PROXY");
        let rules = v["route"]["rules"].as_array().unwrap();
        assert!(rules
            .iter()
            .any(|r| r["domain_suffix"] == json!(["google.com"])));
        // Without a local .srs, GEOIP rule_set rules are dropped so the core
        // never FATALs trying to download a remote set on a blocked network.
        assert!(!rules.iter().any(|r| r["rule_set"] == json!("geoip-cn")));
        assert!(v["route"].get("rule_set").is_none());
        let servers = v["dns"]["servers"].as_array().unwrap();
        assert!(servers.iter().any(|s| s["type"] == "fakeip"));
        // FakeIP must survive a core restart, otherwise sing-box 1.15 floods
        // the log with "missing fakeip record" after every restart.
        assert_eq!(v["experimental"]["cache_file"]["enabled"], json!(true));
        assert_eq!(v["experimental"]["cache_file"]["store_fakeip"], json!(true));
        // 1.14 rejects `flush_interval` as an unknown field.
        assert!(v["experimental"]["cache_file"].get("flush_interval").is_none());
        // The fake-ip filter must use the real resolver, not the fakeip server.
        let dns_rules = v["dns"]["rules"].as_array().unwrap();
        assert!(dns_rules.iter().any(|r| r["domain_suffix"] == json!(["lan"])
            && r["server"].as_str().is_some_and(|t| t.starts_with("dns-"))
            && r["server"] != json!("dns-fakeip")));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn geosite_and_geoip_use_local_rule_sets() {
        let dir = temp_geo(&["geoip-cn.srs", "geosite-cn.srs"]);
        let yaml = format!(
            "{}\nrules2: []\n",
            YAML.replace(
                "  - GEOIP,CN,DIRECT",
                "  - GEOSITE,cn,DIRECT\n  - GEOIP,CN,DIRECT\n  - GEOSITE,private,DIRECT"
            )
        );
        let v = parse(&convert_with_geo(&yaml, &dir).unwrap());
        let rules = v["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["rule_set"] == json!("geosite-cn")));
        // The sample profile runs fake-ip, where GEOIP,CN can only be honoured
        // in the domain space, so it is folded into geosite-cn and the ip set
        // is never referenced.
        assert!(!rules.iter().any(|r| r["rule_set"] == json!("geoip-cn")));
        assert!(rules.iter().any(|r| r["domain_suffix"]
            .as_array()
            .map(|suffixes| suffixes.contains(&json!("lan")))
            .unwrap_or(false)));
        let sets = v["route"]["rule_set"].as_array().unwrap();
        assert!(sets.iter().any(|s| s["tag"] == "geosite-cn"));
        assert!(!sets.iter().any(|s| s["tag"] == "geoip-cn"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn unknown_policy_falls_back_to_direct() {
        let yaml = YAML.replace(
            "  - DOMAIN-SUFFIX,google.com,PROXY",
            "  - DOMAIN-SUFFIX,google.com,GONE\n  - DOMAIN-SUFFIX,example.org,PASS",
        );
        let v = parse(&convert(&yaml).unwrap());
        let rules = v["route"]["rules"].as_array().unwrap();
        let gone = rules
            .iter()
            .find(|r| r["domain_suffix"] == json!(["google.com"]))
            .unwrap();
        assert_eq!(gone["outbound"], "DIRECT");
        assert!(!rules
            .iter()
            .any(|r| r["domain_suffix"] == json!(["example.org"])));
    }

    #[test]
    fn forward_group_references_and_cycles_are_resolved() {
        let yaml = r#"
mixed-port: 7892
proxies:
  - {name: a, type: ss, server: 1.1.1.1, port: 80, cipher: aes-128-gcm, password: x}
proxy-groups:
  - {name: G1, type: select, proxies: [G2, a]}
  - {name: G2, type: select, proxies: [a]}
  - {name: LOOP1, type: select, proxies: [LOOP2]}
  - {name: LOOP2, type: select, proxies: [LOOP1]}
rules:
  - MATCH,G1
"#;
        let v = parse(&convert(yaml).unwrap());
        let outs = v["outbounds"].as_array().unwrap();
        let g1 = outs.iter().find(|o| o["tag"] == "G1").unwrap();
        assert!(g1["outbounds"].as_array().unwrap().contains(&json!("G2")));
        assert!(!outs.iter().any(|o| o["tag"] == "LOOP1"));
        assert!(!outs.iter().any(|o| o["tag"] == "LOOP2"));
        assert_eq!(v["route"]["final"], "G1");
    }

    #[test]
    fn tun_excludes_management_networks() {
        let yaml = format!("{}\ntun:\n  enable: true\n  stack: gvisor\n", YAML);
        let v = parse(&convert(&yaml).unwrap());
        let tun = v["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["type"] == "tun")
            .unwrap();
        assert_eq!(tun["auto_route"], true);
        assert_eq!(tun["auto_redirect"], true);
        // sing-box 1.15's built-in stack replaced gvisor/system: the key is
        // deprecated and must not be emitted even when the profile asks for it.
        assert!(tun.get("stack").is_none());
        assert_eq!(tun["udp_timeout"], "10m");
        let excluded = tun["route_exclude_address"].as_array().unwrap();
        assert!(excluded.contains(&json!("192.168.0.0/16")));
        assert!(excluded.contains(&json!("fc00::/7")));
        // DNS dialled through TUN must also be answered by the core resolver.
        let hijack = v["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["action"] == "hijack-dns")
            .unwrap();
        assert_eq!(hijack["inbound"], json!(["dns-in", "tun-in"]));
        // The core mark pair must not accompany auto_redirect: sing-box
        // rejects the document outright ("conflict with tun.auto_redirect")
        // and every dns-direct dial dies. TUN mode is marked by the core.
        assert!(v["route"].get("default_mark").is_none());
        let dns_direct = v["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "dns-direct")
            .unwrap();
        assert!(dns_direct.get("routing_mark").is_none());
    }

    /// Regression: TUN + routing-mark both being emitted is what bricked DNS
    /// on live routers (sing-box refuses every marked dial). Assert the
    /// non-TUN path keeps the marks the nft takeover depends on.
    #[test]
    fn nft_mode_keeps_core_mark_for_output_redirect() {
        let v = parse(&convert(YAML).unwrap());
        assert_eq!(v["route"]["default_mark"], 333);
        let dns_direct = v["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "dns-direct")
            .unwrap();
        assert_eq!(dns_direct["routing_mark"], 333);
    }

    /// DNS server IPs are routed DIRECT: a client Private-DNS/DoT resolver
    /// (dot://120.53.53.53:443) must never be dialed through the proxy.

    #[test]
    fn tun_adds_ipv6_only_when_enabled() {
        // The converter degrades to IPv4-only when the *running* kernel has
        // IPv6 disabled; a CI host without IPv6 must not fail this assertion.
        if ipv6_kernel_disabled() {
            return;
        }
        let yaml = format!("{}\nipv6: true\ntun:\n  enable: true\n", YAML);
        let v = parse(&convert(&yaml).unwrap());
        let tun = v["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["type"] == "tun")
            .unwrap();
        assert!(tun["address"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a.as_str().unwrap().contains(':')));
        assert!(tun["route_address"]
            .as_array()
            .unwrap()
            .contains(&json!("::/0")));
        assert!(v["route"].get("default_mark").is_none());
    }

    #[test]
    fn rejects_non_mapping() {
        assert!(convert("- a\n- b\n").is_err());
    }

    #[test]
    fn dns_server_splits_embedded_ports() {
        let s = dns_server("https://dns.example.com:8443/dns-query");
        assert_eq!(s["server"], "dns.example.com");
        assert_eq!(s["server_port"], 8443);
        let s = dns_server("tls://8.8.8.8:853");
        assert_eq!(s["server"], "8.8.8.8");
        assert_eq!(s["server_port"], 853);
        let s = dns_server("223.5.5.5");
        assert_eq!(s["server"], "223.5.5.5");
        assert!(s.get("server_port").is_none());
        // Bare IPv6 without brackets must survive as the host.
        let s = dns_server("2001:db8::1");
        assert_eq!(s["server"], "2001:db8::1");
    }

    #[test]
    fn transparent_inbounds_listen_on_wildcard() {
        let v = parse(&convert(YAML).unwrap());
        let redir = v["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["type"] == "redirect")
            .unwrap();
        assert_eq!(redir["listen"], "0.0.0.0");
        let tproxy = v["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["type"] == "tproxy")
            .unwrap();
        assert_eq!(tproxy["listen"], "0.0.0.0");
    }

    #[test]
    fn all_hostname_upstreams_still_get_a_resolver() {
        // No plain-IP nameserver and no default-nameserver: the bootstrap
        // fallback must appear, and every hostname upstream must point at it.
        let yaml = "mixed-port: 7892\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver:\n    - https://doh.example.com/dns-query\n    - https://alt.example.com:5353/dns-query\n";
        let v = parse(&convert(yaml).unwrap());
        let servers = v["dns"]["servers"].as_array().unwrap();
        let bootstrap = servers
            .iter()
            .find(|s| s["tag"] == "dns-bootstrap")
            .unwrap();
        assert_eq!(bootstrap["server"], "223.5.5.5");
        for s in servers
            .iter()
            .filter(|s| s["tag"] != "dns-bootstrap" && s.get("server").is_some())
        {
            assert_eq!(s["domain_resolver"]["server"], "dns-bootstrap");
        }
        assert_eq!(
            v["route"]["default_domain_resolver"]["server"],
            "dns-bootstrap"
        );
        // A port embedded in the DoH URL lands in server_port, not in server.
        let alt = servers
            .iter()
            .find(|s| s["tag"] == "dns-domestic-1")
            .unwrap();
        assert_eq!(alt["server"], "alt.example.com");
        assert_eq!(alt["server_port"], 5353);
    }

    #[test]
    fn ss_plugin_opts_are_sip003_strings() {
        let yaml = r#"
mixed-port: 7892
proxies:
  - name: obfs
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-128-gcm
    password: x
    plugin: obfs
    plugin-opts:
      mode: tls
      host: bing.com
rules:
  - MATCH,DIRECT
"#;
        let v = parse(&convert(yaml).unwrap());
        let node = v["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "obfs")
            .unwrap();
        assert_eq!(node["plugin"], "obfs-local");
        assert_eq!(node["plugin_opts"], "obfs=tls;obfs-host=bing.com");
    }

    #[test]
    fn mptcp_nodes_enable_tcp_multi_path() {
        let yaml = r#"
mixed-port: 7892
proxies:
  - name: mptcp-node
    type: vmess
    server: 1.2.3.4
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    alterId: 0
    cipher: auto
    mptcp: true
rules:
  - MATCH,DIRECT
"#;
        let v = parse(&convert(yaml).unwrap());
        let node = v["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "mptcp-node")
            .unwrap();
        assert_eq!(node["tcp_multi_path"], true);
    }

    #[test]
    fn hysteria_uses_auth_str_and_required_rates() {
        let yaml = r#"
mixed-port: 7892
proxies:
  - name: hy
    type: hysteria
    server: 1.2.3.4
    port: 443
    auth-str: secret
    up: 20
    down: 50
rules:
  - MATCH,DIRECT
"#;
        let v = parse(&convert(yaml).unwrap());
        let node = v["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "hy")
            .unwrap();
        assert_eq!(node["auth_str"], "secret");
        assert!(node.get("auth").is_none());
        assert_eq!(node["up_mbps"], 20);
        assert_eq!(node["down_mbps"], 50);
    }

    #[test]
    fn singbox_json_to_yaml_minimal() {
        let json = r#"{
            "outbounds": [{"type": "direct", "tag": "DIRECT"}],
            "route": {
                "rules": [{"domain_suffix": ["example.com"], "outbound": "DIRECT"}],
                "final": "DIRECT"
            }
        }"#;
        let yaml = to_clash_yaml(json).unwrap();
        assert!(yaml.contains("proxies:"), "{yaml}");
        assert!(yaml.contains("proxy-groups:"), "{yaml}");
        assert!(yaml.contains("rules:"), "{yaml}");
        assert!(yaml.contains("mixed-port: 7892"));
        let doc: Y = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(doc.get("proxies").unwrap().as_sequence().unwrap().len(), 1);
        let rules = doc.get("rules").unwrap().as_sequence().unwrap();
        assert!(rules.iter().any(|r| r.as_str() == Some("DOMAIN-SUFFIX,example.com,DIRECT")));
        assert!(rules.iter().any(|r| r.as_str() == Some("MATCH,DIRECT")));
        // The regenerated JSON must remain a valid sing-box outline.
        let back: J = serde_json::from_str(&convert(&yaml).unwrap()).unwrap();
        assert!(back["outbounds"].as_array().unwrap().len() >= 1);
    }

    #[test]
    fn singbox_json_to_yaml_socks_and_selector() {
        let json = r#"{
            "outbounds": [
                {"type": "socks", "tag": "socks1", "server": "1.2.3.4",
                 "server_port": 1080, "username": "u", "password": "p"},
                {"type": "selector", "tag": "Proxy", "outbounds": ["socks1", "DIRECT"],
                 "default": "socks1"}
            ],
            "route": {"final": "Proxy"}
        }"#;
        let yaml = to_clash_yaml(json).unwrap();
        let doc: Y = serde_yaml::from_str(&yaml).unwrap();
        let proxies = doc.get("proxies").unwrap().as_sequence().unwrap();
        assert!(proxies.iter().any(|p| {
            p.get("name").and_then(|v| v.as_str()) == Some("socks1")
                && p.get("type").and_then(|v| v.as_str()) == Some("socks5")
                && p.get("port").and_then(|v| v.as_i64()) == Some(1080)
        }));
        let groups = doc.get("proxy-groups").unwrap().as_sequence().unwrap();
        assert!(groups.iter().any(|g| {
            g.get("name").and_then(|v| v.as_str()) == Some("Proxy")
                && g.get("type").and_then(|v| v.as_str()) == Some("select")
        }));
        let back: J = serde_json::from_str(&convert(&yaml).unwrap()).unwrap();
        let outs = back["outbounds"].as_array().unwrap();
        assert!(outs.iter().any(|o| o["tag"] == "socks1" && o["type"] == "socks"));
        assert!(outs.iter().any(|o| o["tag"] == "Proxy" && o["type"] == "selector"));
    }

    #[test]
    fn singbox_json_to_yaml_survives_full_import_pipeline() {
        let json = r#"{
            "outbounds": [
                {"type": "direct", "tag": "DIRECT"},
                {"type": "shadowsocks", "tag": "ss1", "server": "1.2.3.4",
                 "server_port": 8388, "method": "aes-256-gcm", "password": "pw"},
                {"type": "vmess", "tag": "vm1", "server": "5.6.7.8", "server_port": 443,
                 "uuid": "u-1", "alter_id": 0, "security": "auto",
                 "tls": {"enabled": true, "server_name": "example.com"},
                 "transport": {"type": "ws", "path": "/ws"}},
                {"type": "selector", "tag": "GLOBAL", "outbounds": ["ss1", "vm1", "DIRECT"]},
                {"type": "urltest", "tag": "auto", "outbounds": ["ss1", "vm1"],
                 "url": "http://www.gstatic.com/generate_204", "interval": "300s"}
            ],
            "route": {
                "rules": [
                    {"domain_suffix": ["google.com"], "outbound": "GLOBAL"},
                    {"ip_cidr": ["1.1.1.1/32"], "outbound": "DIRECT"},
                    {"action": "sniff"}
                ],
                "final": "GLOBAL"
            },
            "dns": {
                "servers": [
                    {"tag": "dns-remote", "type": "https", "server": "dns.example.com",
                     "server_port": 443, "path": "/dns-query", "detour": "GLOBAL"},
                    {"tag": "dns-local", "type": "udp", "server": "223.5.5.5", "server_port": 53}
                ],
                "rules": [{"domain_suffix": ["local.test"], "server": "dns-local"}]
            }
        }"#;
        let yaml = to_clash_yaml(json).unwrap();
        let (errors, _) = crate::mixin::validate(&yaml);
        assert!(errors.is_empty(), "errors={errors:?}\n{yaml}");
        let back: J = serde_json::from_str(&convert(&yaml).unwrap()).unwrap();
        let outs = back["outbounds"].as_array().unwrap();
        assert!(outs.iter().any(|o| o["tag"] == "ss1" && o["type"] == "shadowsocks"));
        assert!(outs.iter().any(|o| o["tag"] == "vm1" && o["type"] == "vmess"));
        // GLOBAL is a reserved mihomo policy (= DIRECT); it must be renamed
        // to a real select group so final routing still reaches the nodes.
        assert_eq!(back["route"]["final"], "🚀 代理组");
    }

    #[test]
    fn singbox_json_invalid_input_is_rejected() {
        assert!(to_clash_yaml("not json").is_err());
        assert!(to_clash_yaml("{}").is_err());
        assert!(to_clash_yaml("[]").is_err());
        assert!(to_clash_yaml(r#"{"outbounds": []}"#).is_ok());
    }

    #[test]
    fn singbox_json_skipped_outbounds_are_hinted_in_yaml() {
        // ssh / wireguard have no mihomo proxy equivalent. They must be
        // skipped (so the config still validates) but called out in a header
        // comment so the operator is not misled into thinking they imported.
        let json = r#"{
            "outbounds": [
                {"type": "ssh", "tag": "ssh-node", "server": "1.2.3.4"},
                {"type": "wireguard", "tag": "wg-node", "server": "5.6.7.8"},
                {"type": "socks", "tag": "ok-node", "server": "9.9.9.9", "server_port": 1080},
                {"type": "direct", "tag": "DIRECT"}
            ]
        }"#;
        let yaml = to_clash_yaml(json).unwrap();
        assert!(yaml.starts_with("# 由 sing-box JSON 自动转换而来"));
        assert!(yaml.contains("ssh-node [ssh]"), "missing ssh hint:\n{yaml}");
        assert!(yaml.contains("wg-node [wireguard]"), "missing wg hint:\n{yaml}");
        // The usable socks node survives; skipped ones are not silently kept.
        assert!(yaml.contains("ok-node"));
        assert!(!yaml.contains("name: ssh-node"));
        let (errors, _) = crate::mixin::validate(&yaml);
        assert!(errors.is_empty(), "errors={errors:?}\n{yaml}");
    }

    #[test]
    fn runtime_listeners_follow_allow_lan() {
        let doc = r#"{"inbounds":[
            {"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":7892},
            {"type":"direct","tag":"dns-in","listen":"127.0.0.1","listen_port":1053},
            {"type":"redirect","tag":"redir-in","listen":"0.0.0.0","listen_port":7893}
        ]}"#;
        let on = parse(&ensure_runtime_listeners(doc, true, false));
        assert_eq!(on["inbounds"][0]["listen"], "0.0.0.0");
        assert_eq!(on["inbounds"][1]["listen"], "0.0.0.0");
        assert_eq!(on["inbounds"][2]["listen"], "0.0.0.0");
        // IPv6 interception needs the dual-stack wildcard on the mixed/DNS
        // listeners; the redirect inbound is left as authored by the converter.
        let on6 = parse(&ensure_runtime_listeners(doc, true, true));
        let expected = if ipv6_kernel_disabled() { "0.0.0.0" } else { "::" };
        assert_eq!(on6["inbounds"][0]["listen"], expected);
        assert_eq!(on6["inbounds"][1]["listen"], expected);
        let off = parse(&ensure_runtime_listeners(doc, false, true));
        assert_eq!(off["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(off["inbounds"][1]["listen"], "127.0.0.1");
    }

    #[test]
    fn minimal_config_is_a_valid_direct_baseline() {
        let v = parse(&minimal_config("127.0.0.1:9097", 7892, "rule"));
        assert_eq!(v["inbounds"][0]["listen_port"], 7892);
        assert!(v["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["tag"] == "dns-in" && i["listen_port"] == 1053));
        assert_eq!(v["route"]["default_mark"], 333);
        assert_eq!(v["experimental"]["clash_api"]["external_controller"], "127.0.0.1:9097");
        assert_eq!(v["dns"]["final"], "dns-domestic");
        assert!(v["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["tag"] == "dns-domestic" && s["type"] == "https"));
    }

    #[test]
    fn normalize_converted_json_fixes_cipher_and_urltest() {
        let input = r#"{
            "outbounds": [
                {"type": "shadowsocks", "tag": "ss", "method": "chacha20", "server": "1.2.3.4"},
                {"type": "urltest", "tag": "auto", "interval": "1h", "outbounds": ["ss"]}
            ]
        }"#;
        let value = parse(&normalize_converted_json(input));
        assert_eq!(value["outbounds"][0]["method"], "chacha20-ietf-poly1305");
        assert_eq!(value["outbounds"][1]["idle_timeout"], "86400s");
    }

    #[test]
    fn dns_fallback_rules_are_emitted_for_foreign_resolvers() {
        let yaml = r#"
dns:
  enable: true
  enhanced-mode: redir-host
  nameserver: [223.5.5.5]
  fallback: [https://dns.google/dns-query]
proxies:
  - {name: ss1, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pass}
proxy-groups:
  - {name: PROXY, type: select, proxies: [ss1, DIRECT]}
rules:
  - MATCH,PROXY
"#;
        let value = parse(&convert(yaml).unwrap());
        let rules = value["dns"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["action"] == "evaluate" && r["server"] == "dns-foreign-0"));
        assert!(rules.iter().any(|r| r["response_rcode"] == "SERVFAIL"));
        assert!(rules.iter().any(|r| r["response_rcode"] == "REFUSED"));
        assert!(rules.iter().any(|r| r["action"] == "respond"));
        // The fallback server dials through the main group and carries an
        // explicit resolver, so sing-box can resolve the DoH hostname itself.
        let servers = value["dns"]["servers"].as_array().unwrap();
        let foreign = servers.iter().find(|s| s["tag"] == "dns-foreign-0").unwrap();
        assert_eq!(foreign["detour"], "PROXY");
        assert!(foreign.get("domain_resolver").is_some());
    }

    #[test]
    fn takeover_policy_block_bypasses_listed_clients() {
        let policy = TakeoverPolicy {
            acl_mode: "block".into(),
            ips: vec!["192.168.1.9".into()],
            ..Default::default()
        };
        let rules = policy.rules();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["action"], "bypass");
        assert_eq!(rules[0]["ip_cidr"][0], "192.168.1.9");
        assert!(rules[0].get("invert").is_none());
    }

    #[test]
    fn takeover_policy_allow_inverts_the_client_match() {
        let policy = TakeoverPolicy {
            acl_mode: "allow".into(),
            ips: vec!["192.168.1.7".into()],
            macs: vec!["aa:bb:cc:dd:ee:ff".into()],
            ..Default::default()
        };
        let rules = policy.rules();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["invert"], true);
        assert_eq!(rules[0]["action"], "bypass");
        assert_eq!(rules[0]["type"], "logical");
    }

    #[test]
    fn takeover_policy_ports_stay_in_sync_with_nft() {
        let common = TakeoverPolicy {
            port_mode: "common".into(),
            ..Default::default()
        };
        assert_eq!(common.effective_ports(), crate::rules::COMMON_PORTS.to_vec());
        let ports = common.rules();
        assert_eq!(ports[0]["invert"], true);
        assert!(ports[0]["port"].as_array().unwrap().contains(&json!(443)));

        let custom = TakeoverPolicy {
            port_mode: "custom".into(),
            port_list: vec![9000, 8080, 9000],
            ..Default::default()
        };
        assert_eq!(custom.effective_ports(), vec![8080, 9000]);

        let all = TakeoverPolicy::default();
        assert!(all.effective_ports().is_empty());
        assert!(all.rules().is_empty());
    }

    #[test]
    fn apply_takeover_policy_prepends_and_enables_neighbour_lookup() {
        let mut cfg = json!({
            "route": { "rules": [ {"action": "sniff"} ], "final": "PROXY" },
            "inbounds": [ {"type": "tun", "tag": "tun-in"} ]
        });
        let policy = TakeoverPolicy {
            acl_mode: "block".into(),
            macs: vec!["aa:bb:cc:dd:ee:ff".into()],
            bypass_ports: vec![25],
            ..Default::default()
        };
        apply_takeover_policy(&mut cfg, &policy);
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0]["port"][0], 25);
        assert_eq!(rules[1]["source_mac_address"][0], "aa:bb:cc:dd:ee:ff");
        assert_eq!(rules[2]["action"], "sniff");
        assert_eq!(cfg["route"]["find_neighbor"], true);
    }

    #[test]
    fn policy_from_uci_dir_reads_and_validates_lists() {
        let dir = std::env::temp_dir().join(format!("flclash-policy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("flclash"),
            "config flclash 'proxy'\n\toption acl_mode 'allow'\n\toption port_mode 'custom'\n\tlist acl_ip '192.168.1.5'\n\tlist acl_ip 'not-an-ip'\n\tlist acl_mac 'AA:BB:CC:DD:EE:FF'\n\tlist bypass_port '25'\n\tlist port_list '8443'\n",
        )
        .unwrap();
        let policy = policy_from_uci_dir(&dir);
        assert_eq!(policy.acl_mode, "allow");
        assert_eq!(policy.port_mode, "custom");
        assert_eq!(policy.ips, vec!["192.168.1.5"]);
        assert_eq!(policy.macs, vec!["AA:BB:CC:DD:EE:FF"]);
        assert_eq!(policy.bypass_ports, vec![25]);
        assert_eq!(policy.effective_ports(), vec![8443]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_action_precedes_address_rules() {
        let yaml = YAML.replace(
            "  - GEOIP,CN,DIRECT",
            "  - IP-CIDR,1.0.1.0/24,DIRECT\n  - GEOIP,CN,DIRECT",
        );
        let host = yaml.replace("enhanced-mode: fake-ip", "enhanced-mode: redir-host");
        let v = parse(&convert(&host).unwrap());
        let rules = v["route"]["rules"].as_array().unwrap();
        let resolve = rules
            .iter()
            .position(|r| r["action"] == "resolve")
            .expect("non fake-ip profiles need a resolve action");
        let ip = rules
            .iter()
            .position(|r| r["ip_cidr"] == json!(["1.0.1.0/24"]))
            .unwrap();
        assert!(resolve < ip, "resolve must run before the first ip matcher");
        // Exactly one action, not one per ip rule.
        assert_eq!(
            rules.iter().filter(|r| r["action"] == "resolve").count(),
            1
        );
    }

    #[test]
    fn fakeip_profiles_skip_resolve() {
        let yaml = YAML.replace(
            "  - GEOIP,CN,DIRECT",
            "  - IP-CIDR,1.0.1.0/24,DIRECT",
        );
        let v = parse(&convert(&yaml).unwrap());
        let rules = v["route"]["rules"].as_array().unwrap();
        // Resolving a synthetic destination can only return the synthetic
        // address again, so the action would cost a DNS round trip per flow.
        assert!(!rules.iter().any(|r| r["action"] == "resolve"));
    }

    #[test]
    fn adjacent_domain_rules_are_folded() {
        let yaml = format!(
            "{}\n  - DOMAIN-SUFFIX,a.example,PROXY\n  - DOMAIN-SUFFIX,b.example,PROXY\n  - DOMAIN-SUFFIX,c.example,DIRECT\n",
            YAML.replace("  - DOMAIN-SUFFIX,google.com,PROXY", "  - DOMAIN-SUFFIX,google.com,PROXY\n  - DOMAIN-SUFFIX,d.example,PROXY")
        );
        let v = parse(&convert(&yaml).unwrap());
        let rules = v["route"]["rules"].as_array().unwrap();
        let proxied: Vec<&serde_json::Value> = rules
            .iter()
            .filter(|r| r["outbound"] == json!("PROXY") && r.get("domain_suffix").is_some())
            .collect();
        assert_eq!(proxied.len(), 1, "{rules:#?}");
        assert_eq!(
            proxied[0]["domain_suffix"],
            json!(["google.com", "d.example", "a.example", "b.example"])
        );
        assert_eq!(proxied[0]["action"], "route");
    }

    #[test]
    fn identical_upstreams_share_one_tag() {
        // Same address inside one group collapses; the same address used by a
        // direct upstream and a proxied one stays separate, because their
        // detour differs and the dial path with it.
        let yaml = "mixed-port: 7892\ndns:\n  enable: true\n  default-nameserver: [223.5.5.5]\n  nameserver: [223.5.5.5, https://doh.example.com/custom/path]\n  direct-nameserver: [https://doh.example.com/custom/path]\n  fallback: [https://doh.example.com/custom/path]\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [DIRECT]\nrules:\n  - MATCH,DIRECT\n";
        let v = parse(&convert(yaml).unwrap());
        let servers = v["dns"]["servers"].as_array().unwrap();
        let udp: Vec<_> = servers
            .iter()
            .filter(|s| s["server"] == json!("223.5.5.5"))
            .collect();
        assert_eq!(udp.len(), 1, "{servers:#?}");
        // direct-nameserver folds into the nameserver entry (same detour).
        let doh_direct: Vec<_> = servers
            .iter()
            .filter(|s| s["server"] == json!("doh.example.com"))
            .filter(|s| s["detour"] == json!("dns-direct"))
            .collect();
        assert_eq!(doh_direct.len(), 1, "{servers:#?}");
        // The proxied copy keeps its own entry.
        let doh_proxied: Vec<_> = servers
            .iter()
            .filter(|s| s["server"] == json!("doh.example.com"))
            .filter(|s| s.get("detour").is_some() && s["detour"] != json!("dns-direct"))
            .collect();
        assert_eq!(doh_proxied.len(), 1, "{servers:#?}");
    }

    #[test]
    fn direct_dns_upstreams_detour_to_a_marked_direct_outbound() {
        let yaml = "mixed-port: 7892\ndns:\n  enable: true\n  default-nameserver: [223.5.5.5]\n  nameserver: [223.5.5.5]\n  direct-nameserver: [119.29.29.29]\n  fallback: [https://1.1.1.1/dns-query]\n  nameserver-policy:\n    'policy.example.com': [223.5.5.6]\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [DIRECT]\nrules:\n  - MATCH,DIRECT\n";
        let v = parse(&convert(yaml).unwrap());
        let servers = v["dns"]["servers"].as_array().unwrap();
        let by_tag = |tag: &str| {
            servers
                .iter()
                .find(|s| s["tag"] == tag)
                .unwrap_or_else(|| panic!("missing DNS server {tag}"))
        };
        // Every directly-dialed upstream carries the marked detour, whichever
        // tag the bootstrap folding produced.
        for tag in ["dns-bootstrap-0", "dns-direct-0", "dns-policy-0"] {
            assert_eq!(by_tag(tag)["detour"], "dns-direct", "{tag}");
        }
        // The proxied upstream must keep its own detour.
        assert_ne!(by_tag("dns-foreign-0")["detour"], json!("dns-direct"));

        // The detour target must exist and carry the core mark, otherwise
        // sing-box refuses to start ("empty direct outbound").
        let outbounds = v["outbounds"].as_array().unwrap();
        let marked = outbounds
            .iter()
            .find(|o| o["tag"] == "dns-direct")
            .expect("marked direct outbound");
        assert_eq!(marked["type"], "direct");
        assert_eq!(marked["routing_mark"], 333);
        // The plain DIRECT outbound stays untouched for routing.
        assert!(outbounds.iter().any(|o| o["tag"] == "DIRECT"
            && o["type"] == "direct"
            && o.get("routing_mark").is_none()));
    }

    #[test]
    fn doh_paths_survive_conversion() {
        let s = dns_server("https://doh.example.com:8443/abc/dns-query");
        assert_eq!(s["path"], "/abc/dns-query");
        let s = dns_server("h3://doh.example.com/dns-query");
        assert_eq!(s["type"], "h3");
        assert_eq!(s["path"], "/dns-query");
        // A plain UDP upstream must not grow a path key.
        assert!(dns_server("223.5.5.5").get("path").is_none());
    }

    #[test]
    fn generated_documents_carry_no_deprecated_keys() {
        let v = parse(&convert(YAML).unwrap());
        for rule in v["route"]["rules"].as_array().unwrap() {
            if rule.get("outbound").is_some() {
                assert_eq!(rule["action"], "route", "legacy outbound on {rule}");
            }
        }
        for server in v["dns"]["servers"].as_array().unwrap() {
            assert!(server.get("address").is_none(), "legacy DNS server {server}");
            if let Some(resolver) = server.get("domain_resolver") {
                assert!(resolver.is_object(), "legacy domain_resolver {server}");
            }
        }
        let tun = format!("{}\ntun:\n  enable: true\n  stack: gvisor\n", YAML);
        let v = parse(&convert(&tun).unwrap());
        let tun = v["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["type"] == "tun")
            .unwrap();
        assert!(tun.get("stack").is_none());
        assert!(v["route"].get("default_mark").is_none());
        assert!(v["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "dns-direct")
            .unwrap()
            .get("routing_mark")
            .is_none());
    }

    /// End-to-end schema gate: when a real core is provided, the converter's
    /// output must be accepted by its own decoder — including the `rule_set`
    /// references, which are compiled here with the same binary. Set
    /// `SINGBOX_BIN` to the core (CI does this); without it the test is a no-op.
    #[test]
    fn converted_documents_pass_the_real_core() {
        let Ok(bin) = std::env::var("SINGBOX_BIN") else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("flclash-check-{}", std::process::id()));
        let geo = dir.join("geo");
        std::fs::create_dir_all(&geo).unwrap();

        // Compile the two rule-sets the converter references, so `check` also
        // proves the `format: binary` + `path` pairing, not just the tag names.
        let compile = |name: &str, body: &str| {
            let src = geo.join(format!("{name}.json"));
            std::fs::write(&src, body).unwrap();
            let out = std::process::Command::new(&bin)
                .args(["rule-set", "compile"])
                .arg(&src)
                .arg("-o")
                .arg(geo.join(format!("{name}.srs")))
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "rule-set compile {name}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        compile(
            "geoip-cn",
            r#"{"version":3,"rules":[{"ip_cidr":["1.0.1.0/24"]}]}"#,
        );
        compile(
            "geosite-cn",
            r#"{"version":3,"rules":[{"domain_suffix":["cn","qq.com"]}]}"#,
        );

        let redir_host = YAML
            .replace("enhanced-mode: fake-ip", "enhanced-mode: redir-host")
            .replace(
                "nameserver: [223.5.5.5]",
                "nameserver: [223.5.5.5]\n  fallback: [https://doh.example.com/dns-query]",
            );
        let tun = format!("{YAML}\ntun:\n  enable: true\n  stack: gvisor\n");
        let variants: [(&str, String, bool); 4] = [
            ("fakeip", YAML.to_string(), false),
            ("fakeip-geo", YAML.to_string(), true),
            ("redir-host", redir_host, true),
            ("tun", tun, false),
        ];
        for (name, yaml, with_geo) in variants {
            let path = dir.join(format!("{name}.json"));
            let json = if with_geo {
                convert_with_geo(&yaml, &geo).unwrap()
            } else {
                convert(&yaml).unwrap()
            };
            assert!(
                !json.contains("\"rule_set\"") || with_geo,
                "{name}: rule-set reference without a compiled set"
            );
            std::fs::write(&path, json).unwrap();
            let out = std::process::Command::new(&bin)
                .arg("check")
                .arg("-c")
                .arg(&path)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{name}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tfo_and_smux_become_dial_fields() {
        let yaml = r#"
mixed-port: 7892
proxies:
  - {name: a, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: x, tfo: true, smux: {enabled: true, protocol: yamux, max-streams: 8, padding: true}}
  - {name: b, type: vmess, server: b.example.com, port: 443, uuid: u, alterId: 0, cipher: auto}
proxy-groups:
  - {name: PROXY, type: select, proxies: [a, b]}
rules:
  - MATCH,PROXY
"#;
        let v = parse(&convert(yaml).unwrap());
        let a = v["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "a")
            .unwrap();
        assert_eq!(a["tcp_fast_open"], true);
        assert_eq!(a["multiplex"]["protocol"], "yamux");
        assert_eq!(a["multiplex"]["max_streams"], 8);
        assert_eq!(a["multiplex"]["padding"], true);
        // No opt-in, no mux: guessing would break providers without support.
        let b = v["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "b")
            .unwrap();
        assert!(b.get("multiplex").is_none());
        assert!(b.get("tcp_fast_open").is_none());
    }

    #[test]
    fn node_domains_use_airport_resolver_or_direct_fallback() {
        let dir = temp_geo(&[]);
        let geo = GeoResources::new(&dir);
        let base = r#"
dns:
  enable: true
  enhanced-mode: redir-host
  nameserver: [223.5.5.5]
  direct-nameserver: [119.29.29.29]
proxies:
  - {name: a, type: ss, server: node.example.com, port: 8388, cipher: aes-256-gcm, password: x}
proxy-groups:
  - {name: PROXY, type: select, proxies: [a, DIRECT]}
rules:
  - MATCH,PROXY
"#;

        // No airport resolver: node names must go to the direct domestic
        // resolver, never through the proxy (which needs the node itself).
        let y: Y = serde_yaml::from_str(base).unwrap();
        let mut used = HashSet::new();
        let out = dns_object(&y, &["PROXY".to_string()], &geo, &mut used, true).unwrap();
        let rules = out.object["rules"].as_array().unwrap();
        let rule = rules
            .iter()
            .find(|rule| rule["domain"] == json!(["node.example.com"]))
            .expect("node domain rule");
        assert_eq!(rule["server"], "dns-direct-0");
        let servers = out.object["servers"].as_array().unwrap();
        assert!(!servers
            .iter()
            .any(|server| server["tag"] == "dns-provider-0"));

        // Airport publishes its own resolver: only that resolver answers the
        // node names, it is always direct (no detour), and its hostname is
        // bootstrapped by the domestic resolver.
        let with_provider = base.replace(
            "  direct-nameserver: [119.29.29.29]",
            "  direct-nameserver: [119.29.29.29]\n  proxy-server-nameserver: ['https://doh.airport.example/dns-query']",
        );
        let y: Y = serde_yaml::from_str(&with_provider).unwrap();
        let mut used = HashSet::new();
        let out = dns_object(&y, &["PROXY".to_string()], &geo, &mut used, true).unwrap();
        let rule = out.object["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|rule| rule["domain"] == json!(["node.example.com"]))
            .expect("node domain rule");
        assert_eq!(rule["server"], "dns-provider-0");
        let provider = out.object["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|server| server["tag"] == "dns-provider-0")
            .expect("provider server");
        assert_eq!(provider["detour"], "dns-direct");
        assert_eq!(provider["domain_resolver"]["server"], "dns-domestic-0");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn dns_rules_are_explicit_and_deduplicated() {
        let dir = temp_geo(&["geoip-cn.srs", "geosite-cn.srs"]);
        let yaml = YAML.replace(
            "  fake-ip-filter: ['*.lan']",
            "  fake-ip-filter: ['*.lan', 'geosite:cn']\n  nameserver-policy:\n    'geosite:cn': [223.5.5.5]",
        );
        let v = parse(&convert_with_geo(&yaml, &dir).unwrap());
        let rules = v["dns"]["rules"].as_array().unwrap();
        for rule in rules {
            assert!(
                rule.get("action").is_some(),
                "dns rule without explicit action: {rule}"
            );
        }
        let mut seen = std::collections::HashSet::new();
        for rule in rules {
            assert!(seen.insert(rule.to_string()), "duplicate dns rule: {rule}");
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}
