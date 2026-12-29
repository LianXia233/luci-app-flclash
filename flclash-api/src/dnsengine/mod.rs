//! Native DNS engine: the single DNS front-end of the plugin.
//!
//! Everything DNS-related runs here, inside `flclash-api` (Rust/Tokio): the
//! UDP/TCP listener dnsmasq points at, the domestic/foreign split, upstream
//! racing and failover, the TTL cache with optimistic refresh, rule lists and
//! subscriptions, ad blocking, ECS, preferred-IPv4 handling, and the audit
//! ring the WebUI/LuCI read. No external resolver binary is involved.
//!
//! Ports and the hand-off contract stay exactly where the old guard was: the
//! engine binds `flclash.dns.guard_port` (default 1055), publishes
//! `dns-guard.addr`, and `rules.rs` keeps writing `dns-guard.json` for the
//! fallback list. The foreign group forwards to the core's DNS listener
//! (`127.0.0.1:1053`) so fake-ip and proxy routing stay in sing-box; if the
//! core is down the configured foreign resolvers take over.

mod audit;
mod cache;
mod failures;
mod matcher;
mod rules;
pub mod upstream;
mod wire;

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;

use audit::{Audit, QueryRecord};
use cache::{Cache, Key as CacheKey, Lookup};
use matcher::Action;
use rules::RuleStore;
use upstream::Group;

const DEFAULT_LISTEN_PORT: u16 = 1055;
const DEFAULT_CORE_PORT: u16 = 1053;
const DEFAULT_MIXED_PORT: u16 = 7892;
/// Upper bound for `dns.failed_ip_ttl`: a transient direct-dial timeout must
/// not hide an address for longer than an hour.
const FAILED_IP_TTL_MAX_SECS: u64 = 3600;

/// Configuration snapshot. A new snapshot is built from UCI every two seconds
/// and applied only when its signature changes.
#[derive(Clone)]
pub struct Settings {
    pub listen: SocketAddr,
    pub core: Option<String>,
    pub domestic: Vec<String>,
    pub foreign: Vec<String>,
    pub bootstrap: Vec<String>,
    pub proxy_dns: Vec<String>,
    pub split: bool,
    /// compat | safe (engine split policy)
    pub mode: String,
    /// fake-ip | redir-host | mixed (sing-box core DNS mode, generated from UCI)
    pub core_mode: String,
    pub fake_ip_range: String,
    pub fake_ip_filter: Vec<String>,
    /// none | loyalsoldier | full | plus
    pub rule_preset: String,
    /// Rule sources as configured by the user (presets are applied on top).
    pub user_rule_sources: Vec<(String, String)>,
    /// core | direct
    pub foreign_via: String,
    pub block_aaaa: bool,
    /// Proxy IPv6 mode is "off": suppress AAAA answers automatically because
    /// v6_block drops forwarded public IPv6 traffic.
    pub ipv6_off: bool,
    pub block_qtypes: bool,
    pub block_ads: bool,
    pub prefer_v4: bool,
    pub ecs: Option<(IpAddr, u8)>,
    pub cache_size: usize,
    pub cache_lazy_secs: u64,
    /// How long a directly-dialled address that timed out stays filtered out
    /// of multi-address answers (0 disables the filter).
    pub failed_ip_ttl_secs: u64,
    pub concurrent: usize,
    pub timeout_ms: u64,
    pub learn_ttl_secs: u64,
    pub rules_dir: PathBuf,
    pub custom_rules: PathBuf,
    pub cn_srs: PathBuf,
    pub cn_ips_srs: PathBuf,
    pub rule_sources: Vec<(String, String)>,
    pub rule_update_hours: u64,
    pub mixed_port: u16,
    /// Native fallback resolvers published by the guard state (saved/dnsmasq).
    pub fallbacks: Vec<String>,
    /// Hash of the core-side DNS inputs (run mode, proxy mode, IPv6, fake-ip
    /// mode). A change invalidates cached answers even though no engine UCI
    /// key changed.
    pub cache_epoch: u64,
    pub signature: u64,
}

impl Default for Settings {
    fn default() -> Self {
        let mut settings = Settings {
            listen: SocketAddr::from(([0, 0, 0, 0], DEFAULT_LISTEN_PORT)),
            core: Some(format!("127.0.0.1:{DEFAULT_CORE_PORT}")),
            domestic: vec![
                "tls://dot.pub".into(),
                "https://223.5.5.5/dns-query".into(),
                "https://doh.pub/dns-query".into(),
            ],
            foreign: Vec::new(),
            bootstrap: vec!["223.5.5.5".into(), "119.29.29.29".into()],
            proxy_dns: Vec::new(),
            split: true,
            mode: "compat".into(),
            core_mode: "redir-host".into(),
            fake_ip_range: "198.18.0.1/16".into(),
            fake_ip_filter: Vec::new(),
            rule_preset: "loyalsoldier".into(),
            user_rule_sources: Vec::new(),
            foreign_via: "core".into(),
            block_aaaa: false,
            ipv6_off: false,
            block_qtypes: true,
            block_ads: false,
            prefer_v4: false,
            ecs: None,
            cache_size: 20_000,
            // Capped at 2 minutes: stale CDN A records must not outlive the
            // cache window, otherwise a dead node keeps getting dialled.
            cache_lazy_secs: 120,
            failed_ip_ttl_secs: 300,
            concurrent: 2,
            timeout_ms: 1_800,
            learn_ttl_secs: 3_600,
            rules_dir: PathBuf::from("/etc/flclash/dns-rules"),
            custom_rules: PathBuf::from("/etc/flclash/dns-rules.conf"),
            cn_srs: PathBuf::from("/etc/flclash/geosite-cn.srs"),
            cn_ips_srs: PathBuf::from("/etc/flclash/geoip-cn.srs"),
            rule_sources: Vec::new(),
            rule_update_hours: 12,
            mixed_port: DEFAULT_MIXED_PORT,
            fallbacks: Vec::new(),
            cache_epoch: 0,
            signature: 0,
        };
        settings.signature = settings.compute_signature();
        settings
    }
}

impl Settings {
    pub fn load() -> Settings {
        let uci_dir = std::env::var("FLCLASH_UCI_DIR").unwrap_or_else(|_| "/etc/config".into());
        let flclash = crate::uci::Uci::load(&PathBuf::from(&uci_dir).join("flclash"));

        let mut settings = Settings::default();
        let listen_port = flclash
            .get("dns", "guard_listen")
            .and_then(|value| parse_listen(&value, DEFAULT_LISTEN_PORT))
            .or_else(|| {
                flclash
                    .get("dns", "guard_port")
                    .and_then(|value| value.trim().parse::<u16>().ok())
                    .filter(|port| *port > 0)
                    .map(|port| SocketAddr::from(([0, 0, 0, 0], port)))
            })
            .unwrap_or(settings.listen);
        settings.listen = listen_port;

        let dom = clean_list(flclash.list("dns", "domestic_dns"));
        if !dom.is_empty() {
            settings.domestic = dom;
        }
        settings.foreign = clean_list(flclash.list("dns", "foreign_dns"));
        let boot = clean_list(flclash.list("dns", "bootstrap_dns"));
        if !boot.is_empty() {
            settings.bootstrap = boot;
        }
        settings.proxy_dns = clean_list(flclash.list("dns", "proxy_dns"));
        settings.split = flclash.bool("dns", "split", true);
        // Fake-IP is disabled; the engine reports the forced mode.
        settings.core_mode = "redir-host".into();
        settings.fake_ip_range = flclash
            .get("dns", "fake_ip_range")
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| settings.fake_ip_range.clone());
        settings.fake_ip_filter = clean_list(flclash.list("dns", "fake_ip_filter"));
        settings.rule_preset = match flclash.get("dns", "rule_preset").as_deref() {
            Some("none") => "none".into(),
            Some("full") => "full".into(),
            Some("plus") => "plus".into(),
            _ => "loyalsoldier".into(),
        };
        settings.mode = match flclash.get("dns", "engine_mode").as_deref() {
            Some("safe") => "safe".into(),
            _ => "compat".into(),
        };
        settings.foreign_via = match flclash.get("dns", "foreign_via").as_deref() {
            Some("direct") => "direct".into(),
            _ => "core".into(),
        };
        settings.block_aaaa = flclash.bool("dns", "block_aaaa", false);
        settings.ipv6_off = crate::rules::proxy_ipv6(&flclash) == "off";
        settings.block_qtypes = flclash.bool("dns", "block_qtypes", true);
        settings.block_ads = flclash.bool("dns", "block_ads", false);
        settings.prefer_v4 = flclash.bool("dns", "prefer_v4", false);
        settings.ecs = flclash
            .get("dns", "ecs")
            .and_then(|value| parse_ecs(&value));
        settings.cache_size = flclash
            .get("dns", "cache_size")
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(settings.cache_size)
            .clamp(64, 500_000);
        // Fresh TTL and stale window are each capped at 120 s by the cache
        // (total <= 240 s) so stale answers are served only briefly while a
        // background refresh fetches a clean answer.
        settings.cache_lazy_secs = flclash
            .get("dns", "cache_lazy_ttl")
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(settings.cache_lazy_secs)
            .min(Cache::CACHE_TTL_CAP.as_secs());
        settings.failed_ip_ttl_secs = flclash
            .get("dns", "failed_ip_ttl")
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(settings.failed_ip_ttl_secs)
            .min(FAILED_IP_TTL_MAX_SECS);
        settings.concurrent = flclash
            .get("dns", "concurrent")
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(settings.concurrent)
            .clamp(1, 4);
        settings.timeout_ms = flclash
            .get("dns", "timeout_ms")
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(settings.timeout_ms)
            .clamp(300, 10_000);
        settings.learn_ttl_secs = flclash
            .get("dns", "learn_ttl")
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(settings.learn_ttl_secs)
            .clamp(0, 86_400);
        settings.rule_update_hours = flclash
            .get("dns", "rule_update_hours")
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(settings.rule_update_hours)
            .clamp(1, 168);
        // Test/deployment overrides: the package always uses the /etc/flclash
        // paths, while the host test harness can point at a temporary tree.
        if let Ok(path) = std::env::var("FLCLASH_DNS_RULES_DIR") {
            if !path.trim().is_empty() {
                settings.rules_dir = PathBuf::from(path);
            }
        }
        if let Ok(path) = std::env::var("FLCLASH_DNS_RULES_FILE") {
            if !path.trim().is_empty() {
                settings.custom_rules = PathBuf::from(path);
            }
        }
        if let Ok(path) = std::env::var("FLCLASH_DNS_CN_SRS") {
            if !path.trim().is_empty() {
                settings.cn_srs = PathBuf::from(path);
            }
        }
        if let Ok(path) = std::env::var("FLCLASH_DNS_CN_IPS") {
            if !path.trim().is_empty() {
                settings.cn_ips_srs = PathBuf::from(path);
            }
        }

        let mut epoch = DefaultHasher::new();
        for value in [
            flclash.get("main", "mode").unwrap_or_default(),
            flclash.get("proxy", "mode").unwrap_or_default(),
            flclash.get("proxy", "ipv6").unwrap_or_default(),
            flclash.get("dns", "mode").unwrap_or_default(),
        ] {
            value.hash(&mut epoch);
        }
        settings.cache_epoch = epoch.finish();

        settings.mixed_port = flclash
            .get("main", "mixed_port")
            .and_then(|value| value.trim().parse::<u16>().ok())
            .filter(|port| *port > 0)
            .unwrap_or(DEFAULT_MIXED_PORT);

        // The rules engine publishes the core target and native fallbacks in the
        // guard state file; fall back to the UCI DNS port when it has not run yet.
        let (guard_core, guard_fallbacks) = read_guard_state();
        settings.fallbacks = guard_fallbacks;
        settings.core = guard_core.or_else(|| {
            flclash
                .get("proxy", "dns_port")
                .and_then(|value| value.trim().parse::<u16>().ok())
                .filter(|port| *port > 0)
                .map(|port| format!("127.0.0.1:{port}"))
        });

        let mut sources = Vec::new();
        for (category, key) in [
            ("domestic", "rule_domestic"),
            ("foreign", "rule_foreign"),
            ("block", "rule_block"),
            ("adblock", "rule_adblock"),
        ] {
            for url in clean_list(flclash.list("dns", key)) {
                if url.starts_with("http://")
                    || url.starts_with("https://")
                    || url.starts_with("file://")
                {
                    sources.push((category.to_string(), url));
                }
            }
        }
        settings.user_rule_sources = sources.clone();
        settings.rule_sources =
            apply_rule_preset(sources, &settings.rule_preset, settings.block_ads);

        settings.signature = settings.compute_signature();
        settings
    }

    fn compute_signature(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.listen.hash(&mut hasher);
        self.core.hash(&mut hasher);
        self.domestic.hash(&mut hasher);
        self.foreign.hash(&mut hasher);
        self.bootstrap.hash(&mut hasher);
        self.split.hash(&mut hasher);
        self.mode.hash(&mut hasher);
        self.foreign_via.hash(&mut hasher);
        self.block_aaaa.hash(&mut hasher);
        self.ipv6_off.hash(&mut hasher);
        self.block_qtypes.hash(&mut hasher);
        self.block_ads.hash(&mut hasher);
        self.prefer_v4.hash(&mut hasher);
        self.ecs.hash(&mut hasher);
        self.cache_size.hash(&mut hasher);
        self.cache_lazy_secs.hash(&mut hasher);
        self.failed_ip_ttl_secs.hash(&mut hasher);
        self.concurrent.hash(&mut hasher);
        self.timeout_ms.hash(&mut hasher);
        self.learn_ttl_secs.hash(&mut hasher);
        self.rule_sources.hash(&mut hasher);
        self.rule_update_hours.hash(&mut hasher);
        self.core_mode.hash(&mut hasher);
        self.fake_ip_range.hash(&mut hasher);
        self.fake_ip_filter.hash(&mut hasher);
        self.rule_preset.hash(&mut hasher);
        self.user_rule_sources.hash(&mut hasher);
        self.mixed_port.hash(&mut hasher);
        self.fallbacks.hash(&mut hasher);
        self.cache_epoch.hash(&mut hasher);
        hasher.finish()
    }

    /// Mtimes of everything that can change without a UCI write: the custom
    /// rules file, the bundled SRS files and downloaded subscriptions.
    fn files_signature(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        let core_config = PathBuf::from("/etc/flclash/config.yaml");
        for path in [
            &self.custom_rules,
            &self.cn_srs,
            &self.cn_ips_srs,
            &core_config,
        ] {
            hash_file(&mut hasher, path);
        }
        if let Ok(entries) = std::fs::read_dir(&self.rules_dir) {
            let mut files: Vec<PathBuf> = entries
                .filter_map(|entry| entry.ok().map(|e| e.path()))
                .collect();
            files.sort();
            for path in files {
                hash_file(&mut hasher, &path);
            }
        }
        hasher.finish()
    }

    /// Hash of the inputs that belong to the sing-box core's DNS block. A
    /// change is pushed to config.yaml (and the running core) automatically.
    fn core_dns_signature(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.split.hash(&mut hasher);
        self.core_mode.hash(&mut hasher);
        self.fake_ip_range.hash(&mut hasher);
        self.fake_ip_filter.hash(&mut hasher);
        self.domestic.hash(&mut hasher);
        self.foreign.hash(&mut hasher);
        self.bootstrap.hash(&mut hasher);
        self.proxy_dns.hash(&mut hasher);
        hasher.finish()
    }

    fn domestic_specs(&self) -> Vec<String> {
        let mut specs = self.domestic.clone();
        for server in &self.bootstrap {
            if let Ok(ip) = server.trim().parse::<IpAddr>() {
                specs.push(format!("udp://{ip}:53"));
            }
        }
        append_fallback_specs(&mut specs, &self.fallbacks);
        // Public UDP recursion roots after everything operator-configured: once
        // the DoH/DoT entries are all cooling, plain :53 is what still
        // answers (see upstream::PUBLIC_UDP_FALLBACK).
        for spec in upstream::PUBLIC_UDP_FALLBACK {
            if !specs.contains(&spec.to_string()) {
                specs.push(spec.to_string());
            }
        }
        specs
    }

    fn foreign_specs(&self) -> Vec<String> {
        let mut specs = Vec::new();
        if self.foreign_via == "core" {
            if let Some(core) = &self.core {
                specs.push(format!("udp://{core}"));
                specs.push(format!("tcp://{core}"));
            }
        }
        // Explicit proxy_dns resolvers belong to the proxy group when set.
        for entry in &self.proxy_dns {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            let spec = if trimmed.contains("://") {
                trimmed.to_string()
            } else {
                format!("udp://{trimmed}")
            };
            if !specs.contains(&spec) {
                specs.push(spec);
            }
        }
        for entry in &self.foreign {
            if !specs.contains(entry) {
                specs.push(entry.clone());
            }
        }
        // Do NOT append domestic guard fallbacks (plain UDP 223.5.5.5 etc.)
        // here: they bypass the proxy, risk DNS pollution on foreign names
        // and were logged under the "proxy" group label when they answered.
        specs
    }
}

fn string_list(value: &serde_json::Value) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                let text = item.as_str().ok_or("list items must be strings")?.trim();
                if !text.is_empty() {
                    out.push(text.to_string());
                }
            }
        }
        serde_json::Value::String(text) => {
            for line in text.lines() {
                let line = line.trim();
                if !line.is_empty() {
                    out.push(line.to_string());
                }
            }
        }
        serde_json::Value::Null => {}
        _ => return Err("expected an array or a string".into()),
    }
    if out.len() > 256 {
        return Err("list is too long".into());
    }
    for item in &out {
        if item.len() > 2048 {
            return Err("list item is too long".into());
        }
    }
    Ok(out)
}

fn valid_rule_url(url: &str) -> bool {
    (url.starts_with("http://") || url.starts_with("https://") || url.starts_with("file://"))
        && !url.chars().any(|ch| ch.is_whitespace())
}

fn user_rules(settings: &Settings, category: &str) -> Vec<String> {
    settings
        .user_rule_sources
        .iter()
        .filter(|(kind, _)| kind == category)
        .map(|(_, url)| url.clone())
        .collect()
}

fn clean_list(values: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for value in values {
        let value = value.trim();
        if value.is_empty() || value.starts_with('#') {
            continue;
        }
        if !out.iter().any(|existing| existing == value) {
            out.push(value.to_string());
        }
    }
    out
}

// Plain domain lists (one suffix per line), the format Surge rules publish.
const PRESET_DOMESTIC: &str =
    "https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/direct.txt";
const PRESET_FOREIGN: &str =
    "https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/proxy.txt";
const PRESET_BLOCK: &str =
    "https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/reject.txt";
// Known second source (surge RULE-SET line format, same parser accepts it).
// NSZA156/surge-geox-rules ships GeoSite/GeoIP rules derived from
// Loyalsoldier/v2ray-rules-dat; its CN sets union the direct list.
const PRESET_DOMESTIC_GEOX: &str =
    "https://raw.githubusercontent.com/NSZA156/surge-geox-rules/release/geo/geosite/cn.conf";

/// Known rule-source presets. A preset may list several URLs per category:
/// the engine loads every URL it has not seen and unions the lists, so a
/// dead upstream only degrades one source instead of the whole category.
fn preset_sources(preset: &str) -> Vec<(&'static str, &'static str)> {
    match preset {
        "loyalsoldier" => vec![
            ("domestic", PRESET_DOMESTIC),
            ("foreign", PRESET_FOREIGN),
        ],
        "full" => vec![
            ("domestic", PRESET_DOMESTIC),
            ("foreign", PRESET_FOREIGN),
            ("block", PRESET_BLOCK),
        ],
        "plus" => vec![
            // Loyalsoldier + GeoX CN union: broader domestic coverage when
            // the direct list misses domains the GeoSite cn set catches.
            ("domestic", PRESET_DOMESTIC),
            ("domestic", PRESET_DOMESTIC_GEOX),
            ("foreign", PRESET_FOREIGN),
            ("block", PRESET_BLOCK),
        ],
        _ => Vec::new(),
    }
}

/// Presets fill categories the user left empty; an explicit list always wins.
/// Preset `block` subscriptions (reject.txt) are only loaded when `block_ads`
/// is enabled; user-supplied `rule_block` entries always apply.
/// URLs already loaded (by the operator or a previous preset entry) are not
/// fetched twice, but a category may carry several sources to union.
fn apply_rule_preset(
    mut sources: Vec<(String, String)>,
    preset: &str,
    block_ads: bool,
) -> Vec<(String, String)> {
    for (category, url) in preset_sources(preset) {
        if category == "block" && !block_ads {
            continue;
        }
        if sources.iter().any(|(existing, existing_url)| {
            existing == category && existing_url == url
        }) {
            continue;
        }
        sources.push((category.to_string(), url.to_string()));
    }
    sources
}

/// True for multi-label search-domain leaks like `foo.bar.com.lan`. Because
/// LAN port 53 is redirected straight to the engine, dnsmasq's `local=/lan/`
/// never sees these names and would otherwise forward them to public DoT.
fn is_suffix_leak_lan(name: &str) -> bool {
    name.strip_suffix(".lan")
        .map(|prefix| prefix.contains('.'))
        .unwrap_or(false)
}

fn source_list_signature(sources: &[(String, String)]) -> u64 {
    let mut hasher = DefaultHasher::new();
    sources.hash(&mut hasher);
    hasher.finish()
}

fn parse_listen(spec: &str, default_port: u16) -> Option<SocketAddr> {
    let spec = spec.trim();
    if spec.is_empty() {
        return None;
    }
    if let Ok(addr) = spec.parse::<SocketAddr>() {
        return Some(addr);
    }
    let host = spec.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Some(SocketAddr::new(ip, default_port));
    }
    spec.rsplit_once(':').and_then(|(host, port)| {
        let ip = host.trim_start_matches('[').trim_end_matches(']');
        Some(SocketAddr::new(ip.parse().ok()?, port.parse().ok()?))
    })
}

fn parse_ecs(value: &str) -> Option<(IpAddr, u8)> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let (ip_text, prefix) = match value.rsplit_once('/') {
        Some((ip, prefix)) => (ip, prefix.parse::<u8>().ok()),
        None => (value, None),
    };
    let ip: IpAddr = ip_text.trim().parse().ok()?;
    let default_prefix = if ip.is_ipv4() { 24 } else { 56 };
    Some((
        ip,
        prefix
            .unwrap_or(default_prefix)
            .clamp(1, if ip.is_ipv4() { 32 } else { 128 }),
    ))
}

fn parse_socket(text: &str) -> Option<SocketAddr> {
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Some(addr);
    }
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    let (host, port) = text.rsplit_once(':')?;
    let ip = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .ok()?;
    Some(SocketAddr::new(ip, port.parse().ok()?))
}

fn run_dir() -> PathBuf {
    PathBuf::from(std::env::var("FLCLASH_RUN_DIR").unwrap_or_else(|_| "/var/run/flclash".into()))
}

fn append_fallback_specs(specs: &mut Vec<String>, fallbacks: &[String]) {
    for raw in fallbacks {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let spec = if trimmed.contains("://") {
            trimmed.to_string()
        } else {
            format!("udp://{trimmed}")
        };
        if !specs.contains(&spec) {
            specs.push(spec);
        }
    }
}

fn read_guard_state() -> (Option<String>, Vec<String>) {
    let path = std::env::var("FLCLASH_DNS_GUARD_STATE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| run_dir().join("dns-guard.json"));
    let Ok(text) = std::fs::read_to_string(path) else {
        return (None, Vec::new());
    };
    let Ok(value) = serde_json::from_str::<Value>(&text) else {
        return (None, Vec::new());
    };
    let core = value
        .get("core")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|core| !core.is_empty())
        .map(str::to_string);
    let mut fallbacks: Vec<String> = value
        .get("fallbacks")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    // A single guard fallback is a single point of failure when the primary
    // resolver stalls. Keep operator entries ahead and append one public
    // fallback only when fewer than two are configured.
    if fallbacks.len() < 2 {
        for extra in ["119.29.29.29:53", "223.6.6.6:53"] {
            let host = extra.split(':').next().unwrap_or("");
            if !fallbacks.iter().any(|item| item.starts_with(host)) {
                fallbacks.push(extra.to_string());
            }
            if fallbacks.len() >= 2 {
                break;
            }
        }
    }
    (core, fallbacks)
}

fn hash_file(hasher: &mut DefaultHasher, path: &Path) {
    if let Ok(meta) = std::fs::metadata(path) {
        path.hash(hasher);
        meta.len().hash(hasher);
        if let Ok(modified) = meta.modified() {
            if let Ok(duration) = modified.duration_since(UNIX_EPOCH) {
                duration.as_secs().hash(hasher);
            }
        }
    }
}

/// Clears dnsmasq's small cache. OpenWrt's base config pins `min-cache-ttl`
/// to one hour, so without this a policy change or a core restart would keep
/// serving old (fake-ip) answers even though the engine cache was flushed.
fn hup_dnsmasq() {
    let _ = std::process::Command::new("killall")
        .args(["-HUP", "dnsmasq"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn qtype_name(qtype: u16) -> String {
    match qtype {
        wire::TYPE_A => "A".into(),
        wire::TYPE_AAAA => "AAAA".into(),
        wire::TYPE_CNAME => "CNAME".into(),
        wire::TYPE_SOA => "SOA".into(),
        wire::TYPE_PTR => "PTR".into(),
        wire::TYPE_HTTPS => "HTTPS".into(),
        2 => "NS".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        33 => "SRV".into(),
        43 => "DS".into(),
        46 => "RRSIG".into(),
        48 => "DNSKEY".into(),
        64 => "SVCB".into(),
        255 => "ANY".into(),
        other => other.to_string(),
    }
}

fn random_id() -> u16 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.subsec_nanos())
        .unwrap_or(0);
    (nanos as u16) ^ (std::process::id() as u16) ^ 0xa5a5
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    Domestic,
    Foreign,
    Compat,
}

impl Route {
    fn flight_tag(self) -> u8 {
        match self {
            Route::Domestic => 0,
            Route::Foreign => 1,
            Route::Compat => 2,
        }
    }
}

struct FlightAnswer {
    result: Result<Vec<u8>, String>,
    upstream_tag: String,
    group_id: u8,
    used_rule: String,
}

struct Answer {
    reply: Vec<u8>,
    group: &'static str,
    upstream: String,
    rule: String,
    cached: bool,
    stale: bool,
    latency_ms: u64,
    error: String,
}

pub struct Engine {
    settings: RwLock<Settings>,
    file_signature: AtomicU64,
    rules: RwLock<Arc<RuleStore>>,
    cache: Cache,
    audit: Audit,
    domestic: RwLock<Arc<Group>>,
    foreign: RwLock<Arc<Group>>,
    /// Airport-private DoH resolvers (`dns.proxy-server-nameserver`). Raced as
    /// a group so one unreachable provider endpoint does not break every node
    /// lookup.
    provider: RwLock<Arc<Group>>,
    /// Node server hostnames from the active config.yaml; only these names are
    /// routed to the provider group.
    node_domains: RwLock<Arc<Vec<String>>>,
    bootstrap: RwLock<Vec<SocketAddr>>,
    /// domain → unix expiry for names the compat path decided to proxy.
    learned: Mutex<HashMap<String, i64>>,
    refresh_inflight: Mutex<HashSet<String>>,
    /// In-flight cold upstream resolutions, keyed by (name, qtype, qclass,
    /// route). Coalesces client A/AAAA bursts and UDP retransmissions onto
    /// one upstream fetch instead of multiplying upstream queries under load.
    query_inflight: Mutex<
        HashMap<
            (String, u16, u16, u8),
            tokio::sync::watch::Receiver<Option<Arc<FlightAnswer>>>,
        >,
    >,
    last_error: Mutex<String>,
    started: Instant,
    listening: AtomicBool,
    rule_update_running: AtomicBool,
    last_rule_update: AtomicI64,
    rule_update_error: Mutex<String>,
}

static ENGINE: OnceLock<Arc<Engine>> = OnceLock::new();

pub fn engine() -> Option<Arc<Engine>> {
    ENGINE.get().cloned()
}

/// Result of feeding one core log line into the failed-direct-IP registry.
#[derive(Debug, Default)]
pub struct CoreLogNotes {
    /// Newly recorded addresses that should be added to the nft escape set.
    pub recorded: Vec<IpAddr>,
    /// This line tripped the upstream-outage storm breaker; the caller should
    /// flush the nft escape set because the registry was just cleared.
    pub outage_started: bool,
}

/// Feeds one core log payload into the failed-direct-IP registry. Returns the
/// recorded addresses and whether an outage storm was just detected. No-op
/// while the filter is disabled (`dns.failed_ip_ttl = 0`) or before the
/// engine starts.
pub fn note_core_log(payload: &str) -> CoreLogNotes {
    let mut notes = CoreLogNotes::default();
    let Some(engine) = engine() else {
        return notes;
    };
    if engine.failed_ip_ttl() == 0 {
        return notes;
    }
    let ips = failures::parse_direct_timeouts(payload);
    if ips.is_empty() {
        return notes;
    }
    let now = now_secs();
    for ip in ips {
        match failures::record(ip, now) {
            failures::RecordOutcome::Recorded => notes.recorded.push(ip),
            failures::RecordOutcome::Outage => notes.outage_started = true,
            failures::RecordOutcome::Suppressed => {}
        }
    }
    notes
}

/// Escalates a repeatedly refused DIRECT target to the nft escape inbound.
/// Unlike `note_core_log`, this never alters DNS answers or the outage
/// breaker: it only rescues a flow whose direct path is consistently RST by
/// routing subsequent connections through the proxy escape listener.
pub fn note_repeated_refused(payload: &str) -> Option<std::net::IpAddr> {
    let engine = engine()?;
    if engine.failed_ip_ttl() == 0 {
        return None;
    }
    failures::record_repeated_refused(payload, now_secs())
}

/// Seconds left in the upstream-outage cooldown (0 when normal per-IP
/// tracking is active), surfaced in the DNS engine status payload.
pub fn failed_outage_remaining() -> i64 {
    failures::outage_remaining(now_secs())
}

/// Current failed-direct-IP TTL (0 when the filter is disabled).
pub fn failed_ip_ttl_secs() -> u64 {
    engine().map(|engine| engine.failed_ip_ttl()).unwrap_or(0)
}

/// Loopback port the engine listens on; sing-box points node `domain_resolver`
/// at this server so node names go through the airport-provider race group.
pub fn guard_listen_port() -> u16 {
    Settings::load().listen.port()
}

/// Starts the engine and its supervisor. Safe to call once at process start.
pub fn spawn(state: Arc<crate::state::AppState>) {
    let settings = Settings::load();
    let bootstrap = bootstrap_addrs(&settings);
    let engine = Arc::new(Engine {
        cache: Cache::new(settings.cache_size),
        settings: RwLock::new(settings),
        file_signature: AtomicU64::new(0),
        rules: RwLock::new(Arc::new(RuleStore::default())),
        audit: Audit::new(),
        domestic: RwLock::new(Arc::new(Group::new(&[], 1500, 2))),
        foreign: RwLock::new(Arc::new(Group::new(&[], 1500, 2))),
        provider: RwLock::new(Arc::new(Group::new(&[], 1500, 2))),
        node_domains: RwLock::new(Arc::new(Vec::new())),
        bootstrap: RwLock::new(bootstrap),
        learned: Mutex::new(HashMap::new()),
        refresh_inflight: Mutex::new(HashSet::new()),
        query_inflight: Mutex::new(HashMap::new()),
        last_error: Mutex::new(String::new()),
        started: Instant::now(),
        listening: AtomicBool::new(false),
        rule_update_running: AtomicBool::new(false),
        last_rule_update: AtomicI64::new(0),
        rule_update_error: Mutex::new(String::new()),
    });
    let _ = ENGINE.set(engine.clone());
    engine.apply(true);

    let supervisor = engine.clone();
    tokio::spawn(async move { supervisor.supervise(state).await });
    let server = engine.clone();
    tokio::spawn(async move { server.serve().await });
}

fn bootstrap_addrs(settings: &Settings) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for server in &settings.bootstrap {
        let server = server.trim();
        // A bare address (including IPv6) means port 53; an explicit
        // host:port / [v6]:port is honoured as written.
        let addr = server
            .parse::<IpAddr>()
            .map(|ip| SocketAddr::new(ip, 53))
            .ok()
            .or_else(|| parse_socket(server));
        if let Some(addr) = addr {
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    if out.is_empty() {
        out.push(SocketAddr::from(([223, 5, 5, 5], 53)));
        out.push(SocketAddr::from(([119, 29, 29, 29], 53)));
    }
    out
}

/// Reads the active config.yaml for node server hostnames and the airport's
/// private `proxy-server-nameserver` DoH list. Returns (node_domains, specs).
fn active_airport_resolvers() -> (Vec<String>, Vec<String>) {
    let Ok(text) = std::fs::read_to_string("/etc/flclash/config.yaml") else {
        return (Vec::new(), Vec::new());
    };
    let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(&text) else {
        return (Vec::new(), Vec::new());
    };
    let mut domains: Vec<String> = Vec::new();
    if let Some(proxies) = doc.get("proxies").and_then(|v| v.as_sequence()) {
        for proxy in proxies {
            let Some(server) = proxy.get("server").and_then(|v| v.as_str()) else {
                continue;
            };
            let host = server
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_ascii_lowercase();
            if host.is_empty() || host.parse::<IpAddr>().is_ok() {
                continue;
            }
            if !domains.contains(&host) {
                domains.push(host);
            }
        }
    }
    let mut specs: Vec<String> = Vec::new();
    if let Some(value) = doc
        .get("dns")
        .and_then(|dns| dns.get("proxy-server-nameserver"))
    {
        let items: Vec<String> = match value {
            serde_yaml::Value::String(s) => s
                .split(',')
                .map(|part| part.trim().to_string())
                .filter(|part| !part.is_empty())
                .collect(),
            serde_yaml::Value::Sequence(seq) => seq
                .iter()
                .filter_map(|item| item.as_str().map(|s| s.trim().to_string()))
                .filter(|item| !item.is_empty())
                .collect(),
            _ => Vec::new(),
        };
        for item in items {
            if !specs.contains(&item) {
                specs.push(item);
            }
        }
    }
    (domains, specs)
}

impl Engine {
    // ---------------------------------------------------------- lifecycle

    fn apply(&self, force: bool) {
        let mut settings = Settings::load();
        let files = settings.files_signature();
        settings.signature = settings.compute_signature();
        let old_signature = self.settings.read().map(|s| s.signature).unwrap_or(0);
        let old_files = self.file_signature.load(Ordering::Relaxed);
        if !force && settings.signature == old_signature && files == old_files {
            return;
        }

        let bootstrap = bootstrap_addrs(&settings);
        let domestic = Group::new(
            &settings.domestic_specs(),
            settings.timeout_ms,
            settings.concurrent,
        )
        .with_priority_first();
        let mut foreign = Group::new(
            &settings.foreign_specs(),
            settings.timeout_ms,
            settings.concurrent,
        );
        if settings.foreign_via == "core" {
            // With core routing, udp://core sits first in foreign_specs():
            // give sing-box's DNS listener the head start so proxied DoH and
            // other fallbacks only race when the core is slow or failing.
            foreign = foreign.with_priority_first();
        }
        let (provider_domains, provider_specs) = active_airport_resolvers();
        let provider = Group::new(&provider_specs, settings.timeout_ms, settings.concurrent);
        let mut errors = Vec::new();
        errors.extend(domestic.errors.iter().cloned());
        errors.extend(foreign.errors.iter().cloned());
        errors.extend(provider.errors.iter().cloned());
        if domestic.is_empty() {
            errors.push("no usable domestic upstream".into());
        }
        if foreign.is_empty() {
            errors.push("no usable foreign upstream (core disabled and no foreign_dns)".into());
        }

        let rules = Arc::new(RuleStore::load(&settings));
        if !rules.error.is_empty() {
            errors.push(format!("rules: {}", rules.error));
        }
        self.cache.set_capacity(settings.cache_size);
        let bind_changed = settings.listen
            != self
                .settings
                .read()
                .map(|s| s.listen)
                .unwrap_or(settings.listen);
        if settings.signature != old_signature || files != old_files || bind_changed {
            // Upstreams, flags or rules changed: answers cached under the old
            // policy must not survive, in the engine or in dnsmasq.
            self.cache.flush();
            hup_dnsmasq();
        }

        if let Ok(mut slot) = self.settings.write() {
            *slot = settings;
        }
        if let Ok(mut slot) = self.rules.write() {
            *slot = rules;
        }
        if let Ok(mut slot) = self.domestic.write() {
            *slot = Arc::new(domestic);
        }
        if let Ok(mut slot) = self.foreign.write() {
            *slot = Arc::new(foreign);
        }
        if let Ok(mut slot) = self.provider.write() {
            *slot = Arc::new(provider);
        }
        if let Ok(mut slot) = self.node_domains.write() {
            *slot = Arc::new(provider_domains);
        }
        if let Ok(mut slot) = self.bootstrap.write() {
            *slot = bootstrap;
        }
        self.file_signature.store(files, Ordering::Relaxed);
        if let Ok(mut slot) = self.last_error.lock() {
            *slot = errors.join("; ");
        }
        if !errors.is_empty() {
            eprintln!("flclash-dnsengine: {}", errors.join("; "));
        }
    }

    async fn supervise(self: Arc<Self>, state: Arc<crate::state::AppState>) {
        // Give the WAN/DNS path a moment before the first subscription
        // download; refresh on the configured interval afterwards.
        let mut next_download = now_secs() + 20;
        let mut last_sources: Option<u64> = None;
        let mut last_core_dns: Option<u64> = None;
        // Debounce core-loss detection: a single 300 ms probe timeout on a
        // busy router must not flush the entire DNS cache and HUP dnsmasq.
        let mut core_misses: u32 = 0;
        loop {
            self.apply(false);
            let settings = self.settings_snapshot();

            let sources_sig = source_list_signature(&settings.rule_sources);
            match last_sources {
                Some(previous) if previous != sources_sig => {
                    // A preset or a list edit should not wait hours for the
                    // next scheduled refresh.
                    next_download = now_secs();
                }
                None => next_download = next_download.max(now_secs() + 15),
                _ => {}
            }
            last_sources = Some(sources_sig);

            // The engine page is the only DNS configuration surface: mirror its
            // core-DNS inputs into config.yaml and reload the core. This runs
            // only when one of those inputs actually changed.
            let core_sig = settings.core_dns_signature();
            if let Some(previous) = last_core_dns {
                if previous != core_sig && self.started.elapsed().as_secs() >= 5 {
                    if let Err(error) = sync_core_dns(&state).await {
                        if let Ok(mut slot) = self.last_error.lock() {
                            *slot = format!("core DNS sync: {error}");
                        }
                    }
                }
            }
            last_core_dns = Some(core_sig);

            if !settings.rule_sources.is_empty() && now_secs() >= next_download {
                next_download = now_secs() + (settings.rule_update_hours * 3600) as i64;
                self.refresh_sources();
            }
            // Fake-ip answers are only valid while the core that produced
            // them keeps its mapping. A core crash/restart invalidates every
            // cached foreign answer, so drop the cache on a falling edge.
            if let Some(core) = settings.core.as_deref() {
                let alive = tokio::time::timeout(
                    Duration::from_millis(300),
                    tokio::net::TcpStream::connect(core),
                )
                .await
                .map(|result| result.is_ok())
                .unwrap_or(false);
                if alive {
                    core_misses = 0;
                } else {
                    core_misses = core_misses.saturating_add(1);
                    if core_misses == 3 {
                        self.cache.flush();
                        hup_dnsmasq();
                        println!("flclash-dnsengine: core DNS went away; cache flushed");
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    pub fn settings_snapshot(&self) -> Settings {
        self.settings
            .read()
            .map(|settings| settings.clone())
            .unwrap_or_default()
    }

    fn rules_snapshot(&self) -> Arc<RuleStore> {
        self.rules
            .read()
            .map(|rules| rules.clone())
            .unwrap_or_default()
    }

    fn group(&self, foreign: bool) -> Arc<Group> {
        let lock = if foreign {
            &self.foreign
        } else {
            &self.domestic
        };
        lock.read()
            .map(|group| group.clone())
            .unwrap_or_else(|_| Arc::new(Group::new(&[], 1500, 1)))
    }

    fn provider_group(&self) -> Arc<Group> {
        self.provider
            .read()
            .map(|group| group.clone())
            .unwrap_or_else(|_| Arc::new(Group::new(&[], 1500, 1)))
    }

    fn is_node_domain(&self, name: &str) -> bool {
        self.node_domains
            .read()
            .map(|domains| {
                domains
                    .iter()
                    .any(|domain| name == domain.as_str() || name.ends_with(&format!(".{domain}")))
            })
            .unwrap_or(false)
    }

    fn bootstrap_snapshot(&self) -> Vec<SocketAddr> {
        self.bootstrap
            .read()
            .map(|list| list.clone())
            .unwrap_or_default()
    }

    // ------------------------------------------------------------- lookup

    async fn answer(
        self: &Arc<Self>,
        query: &wire::Query,
        wire_bytes: &[u8],
        client: IpAddr,
        transport: &str,
    ) -> Option<Answer> {
        let started = Instant::now();
        let settings = self.settings_snapshot();
        let rules = self.rules_snapshot();
        let name = matcher::normalize_domain(&query.question.name);
        let qtype = query.question.qtype;

        // Request-type filters. Empty NOERROR (NODATA) carries an SOA record
        // so clients negative-cache the answer instead of re-querying every
        // few seconds on SOA-less responses.
        if settings.block_qtypes
            && matches!(qtype, wire::TYPE_SOA | wire::TYPE_PTR | wire::TYPE_HTTPS)
        {
            let reply = wire::build_negative_reply(wire_bytes, wire::RCODE_NOERROR, 60);
            if reply.is_empty() {
                return None;
            }
            return Some(self.finish(
                reply,
                "block",
                String::new(),
                "qtype".into(),
                false,
                false,
                started,
                client,
                transport,
                &name,
                qtype,
                String::new(),
            ));
        }
        if (settings.block_aaaa || settings.ipv6_off) && qtype == wire::TYPE_AAAA {
            let reply = wire::build_negative_reply(wire_bytes, wire::RCODE_NOERROR, 60);
            if reply.is_empty() {
                return None;
            }
            let tag = if settings.block_aaaa { "aaaa" } else { "ipv6-off" };
            return Some(self.finish(
                reply,
                "block",
                String::new(),
                tag.into(),
                false,
                false,
                started,
                client,
                transport,
                &name,
                qtype,
                String::new(),
            ));
        }

        // Multi-label `*.lan` search-suffix leaks must never leave the router.
        if is_suffix_leak_lan(&name) {
            let reply = wire::build_negative_reply(wire_bytes, wire::RCODE_NXDOMAIN, 60);
            if reply.is_empty() {
                return None;
            }
            return Some(self.finish(
                reply,
                "direct",
                "local".into(),
                "local-lan".into(),
                false,
                false,
                started,
                client,
                transport,
                &name,
                qtype,
                String::new(),
            ));
        }

        // Node server hostnames resolve through every airport-private DoH endpoint
        // at once (with failover to the domestic group) so a single dead
        // provider endpoint cannot knock all nodes offline.
        if self.is_node_domain(&name) {
            let provider = self.provider_group();
            if !provider.is_empty() {
                let bootstrap = self.bootstrap_snapshot();
                let (result, used_rule) = match provider.query(wire_bytes, None, &bootstrap).await {
                    Ok(answer) => (Ok(answer), "airport-provider"),
                    Err(_) => (
                        self.group(false).query(wire_bytes, None, &bootstrap).await,
                        "airport-provider-fallback",
                    ),
                };
                return Some(match result {
                    Ok((mut reply, upstream_tag)) => {
                        if reply.len() >= 2 {
                            wire::set_id(&mut reply, query.id);
                        }
                        self.finish(
                            reply,
                            "direct",
                            upstream_tag,
                            used_rule.into(),
                            false,
                            false,
                            started,
                            client,
                            transport,
                            &name,
                            qtype,
                            String::new(),
                        )
                    }
                    Err(error) => {
                        let reply = wire::build_reply(wire_bytes, wire::RCODE_SERVFAIL);
                        if reply.is_empty() {
                            return None;
                        }
                        self.finish(
                            reply,
                            "error",
                            String::new(),
                            used_rule.into(),
                            false,
                            false,
                            started,
                            client,
                            transport,
                            &name,
                            qtype,
                            error,
                        )
                    }
                });
            }
        }

        // Rule decision.
        let mut rule = String::new();
        let action = rules.action_for(&name, settings.block_ads);
        let route = match action {
            Some((Action::Adblock, tag)) => {
                // NODATA (NOERROR, 0 answers, SOA 60s) avoids NXDOMAIN-triggered
                // HTTPDNS fallback loops and `.lan` search-suffix expansion
                // seen in QQ/Beacon telemetry clients.
                rule = tag.into();
                let reply = wire::build_negative_reply(wire_bytes, wire::RCODE_NOERROR, 60);
                if reply.is_empty() {
                    return None;
                }
                return Some(self.finish(
                    reply,
                    "block",
                    String::new(),
                    rule,
                    false,
                    false,
                    started,
                    client,
                    transport,
                    &name,
                    qtype,
                    String::new(),
                ));
            }
            Some((Action::Reject, tag)) => {
                rule = tag.into();
                let reply = wire::build_negative_reply(wire_bytes, wire::RCODE_NOERROR, 60);
                if reply.is_empty() {
                    return None;
                }
                return Some(self.finish(
                    reply,
                    "block",
                    String::new(),
                    rule,
                    false,
                    false,
                    started,
                    client,
                    transport,
                    &name,
                    qtype,
                    String::new(),
                ));
            }
            Some((Action::Domestic, tag)) => {
                rule = tag.into();
                Route::Domestic
            }
            Some((Action::Foreign, tag)) => {
                rule = tag.into();
                Route::Foreign
            }
            None => {
                if let Some(until) = self.learned_until(&name) {
                    if until > now_secs() {
                        rule = "learned".into();
                        Route::Foreign
                    } else {
                        self.forget_learned(&name);
                        default_route(&settings, &mut rule)
                    }
                } else {
                    default_route(&settings, &mut rule)
                }
            }
        };

        // Preferred IPv4: answer AAAA with an empty NOERROR when an A record
        // exists. The A lookup goes through the same cache/pipeline (without
        // its own audit row) so this is cheap on repeat.
        if settings.prefer_v4 && qtype == wire::TYPE_AAAA {
            let a_wire = wire::make_query(random_id(), &name, wire::TYPE_A);
            if let Some(a_query) = wire::parse_query(&a_wire) {
                if let Some(a_answer) =
                    Box::pin(self.answer(&a_query, &a_wire, client, transport)).await
                {
                    if !wire::answer_addresses(&a_answer.reply).is_empty() {
                        let reply = wire::build_negative_reply(wire_bytes, wire::RCODE_NOERROR, 60);
                        if reply.is_empty() {
                            return None;
                        }
                        return Some(self.finish(
                            reply,
                            "direct",
                            String::new(),
                            "prefer-v4".into(),
                            false,
                            false,
                            started,
                            client,
                            transport,
                            &name,
                            qtype,
                            String::new(),
                        ));
                    }
                }
            }
        }

        // Cache: compat tries both groups (a previous query may have settled
        // on either side).
        let keys: [u8; 2] = match route {
            Route::Domestic => [0, 0],
            Route::Foreign => [1, 1],
            Route::Compat => [0, 1],
        };
        let lookup_keys: Vec<CacheKey> = keys
            .iter()
            .map(|&group| CacheKey {
                name: name.clone(),
                qtype,
                qclass: query.question.qclass,
                group,
            })
            .collect();
        let (matched_idx, lookup) = self.cache.lookup_any(&lookup_keys);
        let matched_group = matched_idx
            .map(|idx| lookup_keys[idx].group)
            .unwrap_or(keys[0]);
        {
            match lookup {
                Lookup::Fresh(reply) => {
                    let mut reply = self.filter_failed_ips(reply, &settings);
                    if reply.len() >= 2 {
                        wire::set_id(&mut reply, query.id);
                        return Some(self.finish(
                            reply,
                            if matched_group == 0 { "direct" } else { "proxy" },
                            String::new(),
                            if rule.is_empty() {
                                "cache".into()
                            } else {
                                rule.clone()
                            },
                            true,
                            false,
                            started,
                            client,
                            transport,
                            &name,
                            qtype,
                            String::new(),
                        ));
                    }
                }
                Lookup::Stale(reply) => {
                    self.schedule_refresh(
                        name.clone(),
                        qtype,
                        query.question.qclass,
                        matched_group,
                        wire_bytes.to_vec(),
                    );
                    let mut reply = self.filter_failed_ips(reply, &settings);
                    if reply.len() >= 2 {
                        wire::set_id(&mut reply, query.id);
                        return Some(self.finish(
                            reply,
                            if matched_group == 0 { "direct" } else { "proxy" },
                            String::new(),
                            if rule.is_empty() {
                                "stale".into()
                            } else {
                                rule.clone()
                            },
                            true,
                            true,
                            started,
                            client,
                            transport,
                            &name,
                            qtype,
                            String::new(),
                        ));
                    }
                }
                Lookup::Miss => {}
            }
        }

        // Upstream resolution (coalesced across concurrent identical misses).
        let flight_key = (
            name.clone(),
            qtype,
            query.question.qclass,
            route.flight_tag(),
        );
        let existing_rx = self
            .query_inflight
            .lock()
            .ok()
            .and_then(|map| map.get(&flight_key).cloned());
        let outcome: Arc<FlightAnswer> = if let Some(mut rx) = existing_rx {
            // Follower: wait for the leader's upstream answer. If the leader
            // task was dropped/aborted before sending, fall back to resolving
            // ourselves so a cancelled leader can never strand waiters.
            let mut got = None;
            loop {
                let snap = rx.borrow().clone();
                if let Some(value) = snap {
                    got = Some(value);
                    break;
                }
                if rx.changed().await.is_err() {
                    break;
                }
            }
            match got {
                Some(value) => value,
                None => Arc::new(
                    self.resolve_upstream(wire_bytes, &name, qtype, query.id, query.question.qclass, &settings, &rules, route, &rule)
                        .await,
                ),
            }
        } else {
            // Leader.
            let (tx, rx_new) = tokio::sync::watch::channel(None::<Arc<FlightAnswer>>);
            if let Ok(mut map) = self.query_inflight.lock() {
                map.insert(flight_key.clone(), rx_new);
            }
            let value = Arc::new(
                self.resolve_upstream(wire_bytes, &name, qtype, query.id, query.question.qclass, &settings, &rules, route, &rule)
                    .await,
            );
            let _ = tx.send(Some(value.clone()));
            if let Ok(mut map) = self.query_inflight.lock() {
                map.remove(&flight_key);
            }
            value
        };

        match &outcome.result {
            Ok(cached_reply) => {
                let mut reply = cached_reply.clone();
                if reply.len() >= 2 {
                    wire::set_id(&mut reply, query.id);
                }
                Some(self.finish(
                    reply,
                    if outcome.group_id == 0 { "direct" } else { "proxy" },
                    outcome.upstream_tag.clone(),
                    outcome.used_rule.clone(),
                    false,
                    false,
                    started,
                    client,
                    transport,
                    &name,
                    qtype,
                    String::new(),
                ))
            }
            Err(error) => {
                let reply = wire::build_reply(wire_bytes, wire::RCODE_SERVFAIL);
                if reply.is_empty() {
                    return None;
                }
                Some(self.finish(
                    reply,
                    "error",
                    String::new(),
                    outcome.used_rule.clone(),
                    false,
                    false,
                    started,
                    client,
                    transport,
                    &name,
                    qtype,
                    error.clone(),
                ))
            }
        }
    }

    async fn resolve_upstream(
        &self,
        wire_bytes: &[u8],
        name: &str,
        qtype: u16,
        query_id: u16,
        qclass: u16,
        settings: &Settings,
        rules: &Arc<RuleStore>,
        route: Route,
        rule: &str,
    ) -> FlightAnswer {
        let bootstrap = self.bootstrap_snapshot();
        let ecs = settings.ecs;
        let (result, group_id, used_rule) = match route {
            Route::Domestic => (
                self.group(false).query(wire_bytes, None, &bootstrap).await,
                0u8,
                if rule.is_empty() {
                    "default-direct".into()
                } else {
                    rule.to_string()
                },
            ),
            Route::Foreign => (
                self.group(true).query(wire_bytes, ecs, &bootstrap).await,
                1u8,
                if rule.is_empty() {
                    "default-proxy".into()
                } else {
                    rule.to_string()
                },
            ),
            Route::Compat => self.resolve_compat(wire_bytes, settings, rules, &bootstrap).await,
        };
        match result {
            Ok((reply, upstream_tag)) => {
                let mut reply = self.filter_failed_ips(reply, settings);
                if reply.len() >= 2 {
                    wire::set_id(&mut reply, query_id);
                }
                // Only cache real answers; a truncated reply must be retried
                // over TCP by the client and is not a cache candidate.
                let truncated = reply.len() >= 4 && (reply[2] & 0x02) != 0;
                if !truncated {
                    self.cache.store(
                        CacheKey {
                            name: name.to_string(),
                            qtype,
                            qclass,
                            group: group_id,
                        },
                        reply.clone(),
                        Duration::from_secs(settings.cache_lazy_secs),
                    );
                }
                FlightAnswer {
                    result: Ok(reply),
                    upstream_tag,
                    group_id,
                    used_rule,
                }
            }
            Err(error) => FlightAnswer {
                result: Err(error),
                upstream_tag: String::new(),
                group_id,
                used_rule,
            },
        }
    }

    async fn resolve_compat(
        &self,
        wire_bytes: &[u8],
        settings: &Settings,
        rules: &RuleStore,
        bootstrap: &[SocketAddr],
    ) -> (Result<(Vec<u8>, String), String>, u8, String) {
        let domestic = self.group(false).query(wire_bytes, None, bootstrap).await;
        match domestic {
            Ok((reply, tag)) => {
                let qtype = wire::parse_query(wire_bytes)
                    .map(|q| q.question.qtype)
                    .unwrap_or(0);
                let addresses = if matches!(qtype, wire::TYPE_A | wire::TYPE_AAAA) {
                    wire::answer_addresses(&reply)
                } else {
                    Vec::new()
                };
                let domestic_ok = if !matches!(qtype, wire::TYPE_A | wire::TYPE_AAAA) {
                    true
                } else if addresses.is_empty() {
                    false
                } else if rules.cn_ips.is_empty() {
                    // Without a CN IP table the domain list is the only
                    // signal; keeping the domestic answer is safer than
                    // proxying an unlisted name.
                    true
                } else {
                    addresses.iter().all(|ip| rules.is_cn_ip(*ip))
                };
                if domestic_ok {
                    return (Ok((reply, tag)), 0, "compat-domestic".into());
                }
                match self
                    .group(true)
                    .query(wire_bytes, settings.ecs, bootstrap)
                    .await
                {
                    Ok((foreign_reply, foreign_tag)) => {
                        if let Some(name) = wire::parse_query(wire_bytes)
                            .map(|query| matcher::normalize_domain(&query.question.name))
                        {
                            self.learn_foreign(&name, settings.learn_ttl_secs);
                        }
                        (Ok((foreign_reply, foreign_tag)), 1, "compat-foreign".into())
                    }
                    Err(_) => (Ok((reply, tag)), 0, "compat-domestic-fallback".into()),
                }
            }
            Err(domestic_error) => match self
                .group(true)
                .query(wire_bytes, settings.ecs, bootstrap)
                .await
            {
                Ok((reply, tag)) => (Ok((reply, tag)), 1, "compat-foreign".into()),
                Err(foreign_error) => (
                    Err(format!("{domestic_error}; foreign: {foreign_error}")),
                    0,
                    "compat-failed".into(),
                ),
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finish(
        &self,
        reply: Vec<u8>,
        group: &'static str,
        upstream: String,
        rule: String,
        cached: bool,
        stale: bool,
        started: Instant,
        client: IpAddr,
        transport: &str,
        name: &str,
        qtype: u16,
        error: String,
    ) -> Answer {
        let latency_ms = started.elapsed().as_millis() as u64;
        let rcode = wire::rcode(&reply);
        self.audit.record(QueryRecord {
            ts: now_secs(),
            client: client.to_string(),
            domain: name.to_string(),
            qtype: qtype_name(qtype),
            qtype_num: qtype,
            group: group.to_string(),
            rule: rule.clone(),
            upstream: upstream.clone(),
            latency_ms,
            rcode,
            cached,
            stale,
            transport: transport.to_string(),
            answers: wire::answer_preview(&reply, 6),
            error: error.clone(),
        });
        Answer {
            reply,
            group,
            upstream,
            rule,
            cached,
            stale,
            latency_ms,
            error,
        }
    }

    fn learned_until(&self, name: &str) -> Option<i64> {
        self.learned
            .lock()
            .ok()
            .and_then(|learned| learned.get(name).copied())
    }

    fn forget_learned(&self, name: &str) {
        if let Ok(mut learned) = self.learned.lock() {
            learned.remove(name);
        }
    }

    fn learn_foreign(&self, name: &str, ttl_secs: u64) {
        if ttl_secs == 0 || name.is_empty() {
            return;
        }
        if let Ok(mut learned) = self.learned.lock() {
            if learned.len() > 20_000 {
                learned.retain(|_, until| *until > now_secs());
                if learned.len() > 20_000 {
                    learned.clear();
                }
            }
            learned.insert(name.to_string(), now_secs() + ttl_secs as i64);
        }
    }

    fn schedule_refresh(
        self: &Arc<Self>,
        name: String,
        qtype: u16,
        qclass: u16,
        group_id: u8,
        wire_bytes: Vec<u8>,
    ) {
        let key = format!("{}|{}|{}|{}", name, qtype, qclass, group_id);
        {
            let Ok(mut inflight) = self.refresh_inflight.lock() else {
                return;
            };
            if !inflight.insert(key.clone()) {
                return;
            }
        }
        let engine = self.clone();
        let settings = self.settings_snapshot();
        let bootstrap = self.bootstrap_snapshot();
        tokio::spawn(async move {
            let result = engine
                .group(group_id == 1)
                .query(
                    &wire_bytes,
                    if group_id == 1 { settings.ecs } else { None },
                    &bootstrap,
                )
                .await;
            if let Ok((reply, _tag)) = result {
                let reply = engine.filter_failed_ips(reply, &settings);
                if reply.len() >= 4 && (reply[2] & 0x02) == 0 {
                    engine.cache.store(
                        CacheKey {
                            name,
                            qtype,
                            qclass,
                            group: group_id,
                        },
                        reply,
                        Duration::from_secs(settings.cache_lazy_secs),
                    );
                }
            }
            if let Ok(mut inflight) = engine.refresh_inflight.lock() {
                inflight.remove(&key);
            }
        });
    }

    // ------------------------------------------------------------- rules

    fn refresh_sources(self: &Arc<Self>) {
        if self.rule_update_running.swap(true, Ordering::SeqCst) {
            return;
        }
        let engine = self.clone();
        tokio::spawn(async move {
            let settings = engine.settings_snapshot();
            let _ = std::fs::create_dir_all(&settings.rules_dir);
            let mut errors = Vec::new();
            let client = match reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .connect_timeout(Duration::from_secs(8))
                .user_agent(concat!("luci-app-flclash/", env!("CARGO_PKG_VERSION")))
                // Try direct first; download_rule() retries through the core's
                // mixed proxy explicitly. Inheriting HTTP(S)_PROXY here would
                // make the "direct" attempt silently proxied (and fail when
                // the core is stopped).
                .no_proxy()
                .build()
            {
                Ok(client) => client,
                Err(error) => {
                    if let Ok(mut slot) = engine.rule_update_error.lock() {
                        *slot = format!("HTTP client: {error}");
                    }
                    engine.rule_update_running.store(false, Ordering::SeqCst);
                    return;
                }
            };
            for (category, url) in &settings.rule_sources {
                let path = settings.rules_dir.join(rules::source_file_name(url));
                if let Some(local) = url.strip_prefix("file://") {
                    // Local lists are copied into the cache directory so the
                    // same parser/reload path serves them.
                    match std::fs::copy(local, &path) {
                        Ok(_) => {}
                        Err(error) => errors.push(format!("{category}: {local}: {error}")),
                    }
                    continue;
                }
                if !url.starts_with("http") {
                    continue;
                }
                match download_rule(&client, url, settings.mixed_port).await {
                    Ok(bytes) => {
                        let tmp = path.with_extension("tmp");
                        if let Err(error) = std::fs::write(&tmp, &bytes) {
                            errors.push(format!("{category}: write {error}"));
                            continue;
                        }
                        if let Err(error) = std::fs::rename(&tmp, &path) {
                            errors.push(format!("{category}: rename {error}"));
                        }
                    }
                    Err(error) => errors.push(format!("{category}: {error}")),
                }
            }
            if let Ok(mut slot) = engine.rule_update_error.lock() {
                *slot = errors.join("; ");
            }
            engine.last_rule_update.store(now_secs(), Ordering::Relaxed);
            // Reload from disk and drop answers cached under the old lists.
            let settings = engine.settings_snapshot();
            let store = Arc::new(RuleStore::load(&settings));
            if let Ok(mut slot) = engine.rules.write() {
                *slot = store;
            }
            engine.cache.flush();
            engine
                .file_signature
                .store(settings.files_signature(), Ordering::Relaxed);
            engine.rule_update_running.store(false, Ordering::SeqCst);
        });
    }

    // ------------------------------------------------------------ status

    pub fn status(&self) -> Value {
        let settings = self.settings_snapshot();
        let rules = self.rules_snapshot();
        let domestic = self.group(false);
        let foreign = self.group(true);
        let learned = self.learned.lock().map(|map| map.len()).unwrap_or(0);
        let mut preset_dom = Vec::new();
        let mut preset_for = Vec::new();
        let mut preset_blk = Vec::new();
        for (cat, url) in preset_sources(&settings.rule_preset) {
            if cat == "block" && !settings.block_ads {
                continue;
            }
            match cat {
                "domestic" => preset_dom.push(url),
                "foreign" => preset_for.push(url),
                "block" => preset_blk.push(url),
                _ => {}
            }
        }
        let cfg_view = crate::config::file_config(Path::new("/etc/flclash/config.yaml"));
        let airport_psn = if cfg_view.dns_proxy_server_ns.is_empty()
            || cfg_view.dns_proxy_server_ns == settings.proxy_dns
            || (settings.proxy_dns.is_empty() && cfg_view.dns_proxy_server_ns == settings.domestic)
        {
            Vec::new()
        } else {
            cfg_view.dns_proxy_server_ns
        };
        json!({
            "running": self.listening.load(Ordering::Relaxed),
            "listen": settings.listen.to_string(),
            "core": settings.core,
            "uptime_seconds": self.started.elapsed().as_secs(),
            "settings": {
                "mode": settings.mode,
                "core_mode": settings.core_mode,
                "split": settings.split,
                "foreign_via": settings.foreign_via,
                "fake_ip_range": settings.fake_ip_range,
                "fake_ip_filter": settings.fake_ip_filter,
                "rule_preset": settings.rule_preset,
                "preset_rules": {
                    "domestic": preset_dom,
                    "foreign": preset_for,
                    "block": preset_blk,
                    "adblock": [],
                },
                "rule_domestic": user_rules(&settings, "domestic"),
                "rule_foreign": user_rules(&settings, "foreign"),
                "rule_block": user_rules(&settings, "block"),
                "rule_adblock": user_rules(&settings, "adblock"),
                "domestic": settings.domestic,
                "foreign": settings.foreign,
                "bootstrap": settings.bootstrap,
                "proxy_dns": settings.proxy_dns,
                "airport_proxy_dns": airport_psn,
                "block_aaaa": settings.block_aaaa,
                "ipv6_off": settings.ipv6_off,
                "block_qtypes": settings.block_qtypes,
                "block_ads": settings.block_ads,
                "prefer_v4": settings.prefer_v4,
                "ecs": settings.ecs.map(|(ip, prefix)| format!("{ip}/{prefix}")),
                "cache_size": settings.cache_size,
                "cache_lazy_ttl": settings.cache_lazy_secs,
                "failed_ip_ttl": settings.failed_ip_ttl_secs,
                "concurrent": settings.concurrent,
                "timeout_ms": settings.timeout_ms,
                "learn_ttl": settings.learn_ttl_secs,
                "guard_port": settings.listen.port(),
                "rule_update_hours": settings.rule_update_hours,
            },
            "cache": self.cache.snapshot(),
            "audit": self.audit.snapshot(),
            "failed_direct_ips": failures::snapshot(now_secs(), settings.failed_ip_ttl_secs)
                .into_iter()
                .map(|(ip, age_seconds)| json!({"ip": ip, "age_seconds": age_seconds}))
                .collect::<Vec<_>>(),
            "failed_direct_outage_seconds": failures::outage_remaining(now_secs()),
            "domestic": domestic.snapshot(),
            "foreign": foreign.snapshot(),
            "rules": rules.counts(),
            "sources": rules.sources,
            "learned": learned,
            "last_error": self.last_error.lock().map(|value| value.clone()).unwrap_or_default(),
            "rule_update": {
                "running": self.rule_update_running.load(Ordering::Relaxed),
                "last": self.last_rule_update.load(Ordering::Relaxed),
                "error": self.rule_update_error.lock().map(|value| value.clone()).unwrap_or_default(),
            },
        })
    }

    pub fn queries(&self, limit: usize, filter: &str) -> Vec<QueryRecord> {
        self.audit.queries(limit, filter)
    }

    pub fn flush(&self) {
        self.cache.flush();
        self.audit.clear();
        failures::clear();
        hup_dnsmasq();
    }

    /// Seconds a timed-out direct address stays filtered out (0 = disabled).
    pub fn failed_ip_ttl(&self) -> u64 {
        self.settings
            .read()
            .map(|settings| settings.failed_ip_ttl_secs)
            .unwrap_or(0)
    }

    /// Filters addresses that recently timed out directly out of an answer,
    /// but only when at least one healthy address remains (`None` otherwise).
    fn filter_failed_ips(&self, reply: Vec<u8>, settings: &Settings) -> Vec<u8> {
        match failures::filter_reply(&reply, now_secs(), settings.failed_ip_ttl_secs) {
            Some(filtered) => filtered,
            None => reply,
        }
    }

    pub fn update_rules(self: &Arc<Self>) {
        self.refresh_sources();
    }

    pub fn reload(&self) {
        self.apply(true);
    }

    /// Applies a small validated patch to `/etc/config/flclash` and reloads.
    /// The LuCI page writes UCI directly; this path exists for the HTML5
    /// WebUI, which only speaks HTTP to flclash-api.
    pub fn update_config(patch: &serde_json::Value) -> Result<(), String> {
        use std::process::Command;
        let Some(object) = patch.as_object() else {
            return Err("expected a JSON object".into());
        };
        let mut sets: Vec<(String, String)> = Vec::new();
        let mut deletes: Vec<String> = Vec::new();
        let mut lists: Vec<(String, Vec<String>)> = Vec::new();
        for (key, value) in object {
            match key.as_str() {
                "split" => {
                    let value = value.as_bool().ok_or("split must be a boolean")?;
                    sets.push((key.clone(), if value { "1" } else { "0" }.into()));
                }
                "mode" => {
                    // Fake-IP is disabled; only redir-host is accepted.
                    let value = value.as_str().unwrap_or("");
                    if value != "redir-host" {
                        return Err("Fake-IP is disabled; mode must be redir-host".into());
                    }
                    sets.push((key.clone(), value.to_string()));
                }
                "fake_ip_range" => {
                    let value = value.as_str().unwrap_or("").trim();
                    if value.is_empty()
                        || value.len() > 64
                        || value.chars().any(|ch| ch.is_whitespace())
                    {
                        return Err("fake_ip_range is invalid".into());
                    }
                    sets.push((key.clone(), value.to_string()));
                }
                "rule_preset" => {
                    let value = value.as_str().unwrap_or("");
                    if !matches!(value, "none" | "loyalsoldier" | "full" | "plus") {
                        return Err("rule_preset must be none, loyalsoldier, full or plus".into());
                    }
                    sets.push((key.clone(), value.to_string()));
                }
                "rule_domestic" | "rule_foreign" | "rule_block" | "rule_adblock" => {
                    let values = string_list(value)?;
                    for url in &values {
                        if !valid_rule_url(url) {
                            return Err(format!("{key}: invalid rule URL `{url}`"));
                        }
                    }
                    lists.push((key.clone(), values));
                }
                "rule_update_hours" => {
                    let value = value.as_u64().ok_or("rule_update_hours must be a number")?;
                    if !(1..=168).contains(&value) {
                        return Err("rule_update_hours must be between 1 and 168".into());
                    }
                    sets.push((key.clone(), value.to_string()));
                }
                "fake_ip_filter" => {
                    lists.push((key.clone(), string_list(value)?));
                }
                "domestic_dns" | "foreign_dns" | "bootstrap_dns" | "proxy_dns" => {
                    let values = string_list(value)?;
                    for server in &values {
                        if server.len() > 512 || server.chars().any(|ch| ch.is_whitespace()) {
                            return Err(format!("{key}: invalid DNS server `{server}`"));
                        }
                    }
                    lists.push((key.clone(), values));
                }
                "engine_mode" => {
                    let value = value.as_str().unwrap_or("");
                    if !matches!(value, "compat" | "safe") {
                        return Err("engine_mode must be compat or safe".into());
                    }
                    sets.push((key.clone(), value.to_string()));
                }
                "foreign_via" => {
                    let value = value.as_str().unwrap_or("");
                    if !matches!(value, "core" | "direct") {
                        return Err("foreign_via must be core or direct".into());
                    }
                    sets.push((key.clone(), value.to_string()));
                }
                "block_ads" | "block_aaaa" | "block_qtypes" | "prefer_v4" => {
                    let value = value
                        .as_bool()
                        .ok_or_else(|| format!("{key} must be a boolean"))?;
                    sets.push((key.clone(), if value { "1" } else { "0" }.into()));
                }
                "cache_size" => {
                    let value = value.as_u64().ok_or("cache_size must be a number")?;
                    if !(64..=500_000).contains(&value) {
                        return Err("cache_size must be between 64 and 500000".into());
                    }
                    sets.push((key.clone(), value.to_string()));
                }
                "cache_lazy_ttl" => {
                    let value = value
                        .as_u64()
                        .ok_or_else(|| format!("{key} must be a number"))?;
                    if value > Cache::CACHE_TTL_CAP.as_secs() {
                        return Err(format!(
                            "cache_lazy_ttl must be <= {} seconds",
                            Cache::CACHE_TTL_CAP.as_secs()
                        ));
                    }
                    sets.push((key.clone(), value.to_string()));
                }
                "learn_ttl" => {
                    let value = value
                        .as_u64()
                        .ok_or_else(|| format!("{key} must be a number"))?;
                    sets.push((key.clone(), value.to_string()));
                }
                "failed_ip_ttl" => {
                    let value = value
                        .as_u64()
                        .ok_or_else(|| format!("{key} must be a number"))?;
                    if value > FAILED_IP_TTL_MAX_SECS {
                        return Err(format!(
                            "failed_ip_ttl must be <= {FAILED_IP_TTL_MAX_SECS} seconds"
                        ));
                    }
                    sets.push((key.clone(), value.to_string()));
                }
                "concurrent" => {
                    let value = value.as_u64().ok_or("concurrent must be a number")?;
                    if !(1..=4).contains(&value) {
                        return Err("concurrent must be between 1 and 4".into());
                    }
                    sets.push((key.clone(), value.to_string()));
                }
                "timeout_ms" => {
                    let value = value.as_u64().ok_or("timeout_ms must be a number")?;
                    if !(300..=10_000).contains(&value) {
                        return Err("timeout_ms must be between 300 and 10000".into());
                    }
                    sets.push((key.clone(), value.to_string()));
                }
                "ecs" => {
                    let value = value.as_str().unwrap_or("").trim();
                    if value.is_empty() {
                        deletes.push(key.clone());
                    } else if parse_ecs(value).is_none() {
                        return Err("ecs must be an address with an optional prefix".into());
                    } else {
                        sets.push((key.clone(), value.to_string()));
                    }
                }
                _ => return Err(format!("unknown setting `{key}`")),
            }
        }
        for (key, values) in &lists {
            // Deleting a missing option/list is not an error: a fresh install
            // has no fake_ip_filter/rule_* entries yet.
            let _ = Command::new("uci")
                .args(["-q", "delete", &format!("flclash.dns.{key}")])
                .status();
            for value in values {
                let status = Command::new("uci")
                    .args(["add_list", &format!("flclash.dns.{key}={value}")])
                    .status()
                    .map_err(|error| format!("uci: {error}"))?;
                if !status.success() {
                    return Err(format!("uci add_list {key} failed"));
                }
            }
        }
        for key in &deletes {
            // Same as above: clearing an already-absent option is a no-op.
            let _ = Command::new("uci")
                .args(["-q", "delete", &format!("flclash.dns.{key}")])
                .status();
        }
        for (key, value) in &sets {
            let status = Command::new("uci")
                .args(["set", &format!("flclash.dns.{key}={value}")])
                .status()
                .map_err(|error| format!("uci: {error}"))?;
            if !status.success() {
                return Err(format!("uci set {key} failed"));
            }
        }
        let status = Command::new("uci")
            .args(["commit", "flclash"])
            .status()
            .map_err(|error| format!("uci: {error}"))?;
        if !status.success() {
            return Err("uci commit failed".into());
        }
        if let Some(engine) = engine() {
            // The supervisor notices the rule-source signature change and
            // starts exactly one refresh; calling update_rules() here as well
            // downloaded every list twice.
            engine.apply(true);
        }
        Ok(())
    }

    /// Manual lookup used by the WebUI/LuCI tools.
    pub async fn resolve(self: &Arc<Self>, name: &str, qtype: u16) -> Value {
        let name = matcher::normalize_domain(name);
        let wire_bytes = wire::make_query(random_id(), &name, qtype);
        let Some(query) = wire::parse_query(&wire_bytes) else {
            return json!({"error": "invalid query"});
        };
        match self
            .answer(&query, &wire_bytes, IpAddr::V4(Ipv4Addr::LOCALHOST), "api")
            .await
        {
            Some(answer) => json!({
                "name": name,
                "type": qtype_name(qtype),
                "rcode": wire::rcode(&answer.reply),
                "answers": wire::answer_preview(&answer.reply, 16),
                "group": answer.group,
                "rule": answer.rule,
                "upstream": answer.upstream,
                "cached": answer.cached,
                "stale": answer.stale,
                "elapsed_ms": answer.latency_ms,
                "error": answer.error,
            }),
            None => json!({"error": "query rejected"}),
        }
    }

    // ----------------------------------------------------------- listeners

    async fn serve(self: Arc<Self>) {
        loop {
            match self.serve_once().await {
                Ok(()) => eprintln!("flclash-dnsengine: listener closed; restarting"),
                Err(error) => {
                    self.listening.store(false, Ordering::Relaxed);
                    eprintln!("flclash-dnsengine: {error}; retrying in 5s");
                }
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

    async fn serve_once(self: &Arc<Self>) -> Result<(), String> {
        let listen = self.settings_snapshot().listen;
        let targets = listen_targets(listen);
        if targets.is_empty() {
            return Err(format!("invalid listen address {listen}"));
        }
        let mut udp_sockets = Vec::new();
        let mut tcp_listeners = Vec::new();
        let mut bound = Vec::new();
        let mut last_error = String::new();
        for target in targets {
            match bind_udp(target) {
                Ok(udp) => match bind_tcp(target) {
                    Ok(tcp) => {
                        udp_sockets.push(Arc::new(udp));
                        tcp_listeners.push(tcp);
                        bound.push(target.to_string());
                    }
                    Err(error) => last_error = format!("bind tcp {target}: {error}"),
                },
                Err(error) => last_error = format!("bind udp {target}: {error}"),
            }
        }
        if udp_sockets.is_empty() || tcp_listeners.is_empty() {
            return Err(if last_error.is_empty() {
                format!("could not bind {listen}")
            } else {
                last_error
            });
        }
        let _ = std::fs::create_dir_all(run_dir());
        let addr_path = run_dir().join("dns-guard.addr");
        let advertised = bound.first().cloned().unwrap_or_else(|| listen.to_string());
        let _ = std::fs::write(&addr_path, format!("{advertised}\n"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&addr_path, std::fs::Permissions::from_mode(0o600));
        }
        self.listening.store(true, Ordering::Relaxed);
        println!("flclash-dnsengine: listening on {}", bound.join(", "));

        let permits = Arc::new(Semaphore::new(512));
        let mut tasks = tokio::task::JoinSet::new();

        for udp in udp_sockets {
            let engine = self.clone();
            let permits = permits.clone();
            tasks.spawn(async move {
                let mut buffer = vec![0u8; 65535];
                loop {
                    let Ok((len, peer)) = udp.recv_from(&mut buffer).await else {
                        break;
                    };
                    if len < 12 || !is_lan_peer(peer.ip()) {
                        continue;
                    }
                    let Ok(permit) = permits.clone().try_acquire_owned() else {
                        continue;
                    };
                    let query = buffer[..len].to_vec();
                    let socket = udp.clone();
                    let engine = engine.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Some(answer) = handle_packet(&engine, &query, peer.ip(), "udp").await
                        {
                            let _ = socket.send_to(&answer, peer).await;
                        }
                    });
                }
            });
        }
        // A changed listen port must take effect without restarting the whole
        // control plane: close the sockets and let serve() rebind.
        {
            let engine = self.clone();
            tasks.spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    if engine.settings_snapshot().listen != listen {
                        break;
                    }
                }
            });
        }
        for tcp in tcp_listeners {
            let engine = self.clone();
            let permits = permits.clone();
            tasks.spawn(async move {
                loop {
                    let Ok((stream, peer)) = tcp.accept().await else {
                        break;
                    };
                    if !is_lan_peer(peer.ip()) {
                        continue;
                    }
                    let engine = engine.clone();
                    let permits = permits.clone();
                    tokio::spawn(async move {
                        let Ok(permit) = permits.acquire_owned().await else {
                            return;
                        };
                        let _permit = permit;
                        let _ = handle_tcp(engine, stream, peer.ip()).await;
                    });
                }
            });
        }

        let _ = tasks.join_next().await;
        tasks.abort_all();
        self.listening.store(false, Ordering::Relaxed);
        Ok(())
    }
}

/// Rewrites config.yaml's DNS block from UCI and refreshes the prebuilt
/// sing-box document. The running core is reloaded only when it is actually
/// running and enabled: changing a DNS setting while the proxy is off must
/// never start the core (the old save_config path did exactly that through
/// service-core restart).
async fn sync_core_dns(state: &Arc<crate::state::AppState>) -> Result<(), String> {
    let path = state.config_path();
    let text = std::fs::read_to_string(&path)
        .map_err(|error| format!("read {}: {error}", path.display()))?;
    let enforced = crate::config::enforce_invariants(&text)?;
    if enforced != text {
        crate::config::write_atomic(&path, enforced.as_bytes())?;
    }
    let _ = crate::profiles::refresh_active_singbox(state);

    let uci_dir = std::env::var("FLCLASH_UCI_DIR").unwrap_or_else(|_| "/etc/config".into());
    let flclash = crate::uci::Uci::load(&PathBuf::from(uci_dir).join("flclash"));
    let core_enabled = flclash.bool("main", "enabled", false);
    if core_enabled && crate::ctrl::core_reachable(state).await {
        crate::profiles::reload_core(state).await;
    }
    Ok(())
}

async fn handle_packet(
    engine: &Arc<Engine>,
    packet: &[u8],
    client: IpAddr,
    transport: &str,
) -> Option<Vec<u8>> {
    let query = wire::parse_query(packet)?;
    engine
        .answer(&query, packet, client, transport)
        .await
        .map(|answer| answer.reply)
}

async fn handle_tcp(
    engine: Arc<Engine>,
    mut stream: TcpStream,
    client: IpAddr,
) -> Result<(), String> {
    let mut len_buf = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| "read timeout".to_string())?
        .map_err(|error| format!("read: {error}"))?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len < 12 {
        return Err("short query".into());
    }
    let mut query = vec![0u8; len];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut query))
        .await
        .map_err(|_| "read timeout".to_string())?
        .map_err(|error| format!("read: {error}"))?;
    let Some(answer) = handle_packet(&engine, &query, client, "tcp").await else {
        return Ok(());
    };
    let mut framed = Vec::with_capacity(answer.len() + 2);
    framed.extend_from_slice(&(answer.len() as u16).to_be_bytes());
    framed.extend_from_slice(&answer);
    tokio::time::timeout(Duration::from_secs(3), stream.write_all(&framed))
        .await
        .map_err(|_| "write timeout".to_string())?
        .map_err(|error| format!("write: {error}"))?;
    Ok(())
}

fn default_route(settings: &Settings, rule: &mut String) -> Route {
    if !settings.split {
        *rule = "split-off".into();
        return Route::Domestic;
    }
    if settings.mode == "safe" {
        *rule = "mode-safe".into();
        Route::Foreign
    } else {
        *rule = "mode-compat".into();
        Route::Compat
    }
}

/// Waits briefly for the core's local mixed port to come up. Rule refreshes
/// can race a core reload/restart, and dialing the port before sing-box binds
/// it only produces a misleading "connection refused".
async fn wait_for_local_port(port: u16, timeout: Duration) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = Instant::now() + timeout;
    loop {
        if matches!(
            tokio::time::timeout(Duration::from_millis(200), TcpStream::connect(addr)).await,
            Ok(Ok(_))
        ) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
}

/// Downloads one rule source, direct first and through the local mixed proxy
/// second (many rule repositories are unreachable without the proxy). A
/// transient TLS EOF or a core reload that has not opened the mixed port yet
/// is retried instead of failing the whole refresh.
async fn download_rule(
    client: &reqwest::Client,
    url: &str,
    mixed_port: u16,
) -> Result<Vec<u8>, String> {
    const ATTEMPTS: usize = 3;
    let (proxied, mut proxy_error) = match reqwest::Proxy::all(format!("http://127.0.0.1:{mixed_port}")) {
        Ok(proxy) => match reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(8))
            .user_agent(concat!("luci-app-flclash/", env!("CARGO_PKG_VERSION")))
            .proxy(proxy)
            .build()
        {
            Ok(proxied) => (Some(proxied), String::new()),
            Err(error) => (None, format!("proxy client: {error}")),
        },
        Err(error) => (None, format!("proxy: {error}")),
    };
    let mut direct_error = String::new();
    for attempt in 0..ATTEMPTS {
        match fetch_rule(client, url).await {
            Ok(bytes) => return Ok(bytes),
            Err(error) => direct_error = error,
        }
        if let Some(proxy_client) = proxied.as_ref() {
            let port_wait = if attempt == 0 {
                Duration::from_millis(800)
            } else {
                Duration::from_millis(1500)
            };
            if wait_for_local_port(mixed_port, port_wait).await {
                match fetch_rule(proxy_client, url).await {
                    Ok(bytes) => return Ok(bytes),
                    Err(error) => proxy_error = error,
                }
            } else {
                proxy_error = format!("127.0.0.1:{mixed_port} 未监听");
            }
        }
        if attempt + 1 < ATTEMPTS {
            let backoff = if attempt == 0 { 500 } else { 1200 };
            tokio::time::sleep(Duration::from_millis(backoff)).await;
        }
    }
    Err(format!(
        "直连未成功（{}）；经本地代理 127.0.0.1:{mixed_port} 重试也未成功（{}）",
        summarize_rule_error(&direct_error),
        summarize_rule_error(&proxy_error)
    ))
}

fn clip_text(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// Turns reqwest/rustls error chains into one short, UI-friendly sentence.
/// The raw chains are many layers deep and often include a docs.rs URL, which
/// used to turn the DNS Engine page into a wall of orange text.
fn summarize_rule_error(error: &str) -> String {
    let trimmed = error.trim();
    if trimmed.is_empty() {
        return "未知错误".into();
    }
    let lower = trimmed.to_ascii_lowercase();
    let short_prefix = trimmed.starts_with("HTTP ")
        || trimmed.starts_with("rule source exceeds")
        || trimmed.starts_with("proxy:")
        || trimmed.starts_with("proxy client:");
    if short_prefix {
        return clip_text(trimmed, 96);
    }
    if lower.contains("connection refused") {
        return "连接被拒绝".into();
    }
    if lower.contains("close_notify")
        || lower.contains("unexpected eof")
        || lower.contains("error decoding response body")
        || lower.contains("error reading a body")
        || lower.contains("unexpected end of file")
    {
        return "TLS 连接被远端提前关闭".into();
    }
    if lower.contains("timed out") || lower.contains("timeout") {
        return "请求超时".into();
    }
    if lower.contains("connection reset") || lower.contains("os error 104") {
        return "连接被重置".into();
    }
    if lower.contains("dns error")
        || lower.contains("failed to lookup")
        || lower.contains("could not resolve")
    {
        return "域名解析失败".into();
    }
    if lower.contains("certificate") || lower.contains("handshake") || lower.contains("tls") {
        return "TLS 握手失败".into();
    }
    if lower.contains("network is unreachable") || lower.contains("no route to host") {
        return "网络不可达".into();
    }
    let first = trimmed.split(" <- ").next().unwrap_or(trimmed);
    let clean = first.split(": https://").next().unwrap_or(first);
    clip_text(clean, 96)
}

fn download_error(error: &dyn std::error::Error) -> String {
    let mut out = error.to_string();
    let mut source = error.source();
    let mut depth = 0;
    while let Some(cause) = source {
        depth += 1;
        if depth > 6 {
            break;
        }
        out.push_str(" <- ");
        out.push_str(&cause.to_string());
        source = cause.source();
    }
    out
}

async fn fetch_rule(client: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|error| download_error(&error))?;
    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status().as_u16()));
    }
    if let Some(length) = response.content_length() {
        if length > 32 * 1024 * 1024 {
            return Err("rule source exceeds 32 MiB".into());
        }
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|error| download_error(&error))?;
    if bytes.len() > 32 * 1024 * 1024 {
        return Err("rule source exceeds 32 MiB".into());
    }
    Ok(bytes.to_vec())
}

// ------------------------------------------------------------ socket bits

fn is_lan_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
                || (octets[0] == 192 && octets[1] == 0)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || (v6.segments()[0] & 0xe000) == 0x2000
        }
    }
}

fn listen_targets(spec: SocketAddr) -> Vec<SocketAddr> {
    if spec.ip().is_unspecified() {
        if spec.is_ipv4() {
            vec![
                spec,
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), spec.port()),
            ]
        } else {
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), spec.port()),
                spec,
            ]
        }
    } else {
        vec![spec]
    }
}

fn bind_udp(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        let _ = socket.set_only_v6(true);
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    UdpSocket::from_std(socket.into())
}

fn bind_tcp(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        let _ = socket.set_only_v6(true);
    }
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_listen_and_ecs() {
        assert_eq!(
            parse_listen("0.0.0.0:1055", 1055),
            Some(SocketAddr::from(([0, 0, 0, 0], 1055)))
        );
        assert_eq!(
            parse_listen("127.0.0.1", 1055),
            Some(SocketAddr::from(([127, 0, 0, 1], 1055)))
        );
        assert_eq!(
            parse_ecs("1.2.3.4/24"),
            Some(("1.2.3.4".parse().unwrap(), 24))
        );
        assert_eq!(parse_ecs(""), None);
    }

    #[test]
    fn default_route_modes() {
        let mut rule = String::new();
        let mut settings = Settings::default();
        assert!(matches!(default_route(&settings, &mut rule), Route::Compat));
        settings.mode = "safe".into();
        assert!(matches!(
            default_route(&settings, &mut rule),
            Route::Foreign
        ));
        settings.split = false;
        assert!(matches!(
            default_route(&settings, &mut rule),
            Route::Domestic
        ));
    }

    #[test]
    fn domestic_specs_include_bootstrap() {
        let settings = Settings::default();
        let specs = settings.domestic_specs();
        assert!(specs.iter().any(|spec| spec.contains("223.5.5.5")));
    }

    #[test]
    fn preset_plus_unions_two_known_sources() {
        let sources = apply_rule_preset(Vec::new(), "plus", true);
        let domestic: Vec<&str> = sources
            .iter()
            .filter(|(cat, _)| cat == "domestic")
            .map(|(_, url)| url.as_str())
            .collect();
        assert_eq!(domestic.len(), 2, "domestic carries both known sources: {domestic:?}");
        assert!(sources.iter().any(|(cat, url)| cat == "foreign" && url.contains("surge-rules/release/proxy.txt")));
        assert!(sources.iter().any(|(cat, url)| cat == "block" && url.contains("surge-rules/release/reject.txt")));
    }

    #[test]
    fn preset_block_sources_follow_block_ads_switch() {
        for preset in ["full", "plus"] {
            let off = apply_rule_preset(Vec::new(), preset, false);
            assert!(!off.iter().any(|(cat, _)| cat == "block"), "{preset} with ads off: {off:?}");
            assert!(off.iter().any(|(cat, _)| cat == "domestic"));
            assert!(off.iter().any(|(cat, _)| cat == "foreign"));

            let on = apply_rule_preset(Vec::new(), preset, true);
            assert!(on.iter().any(|(cat, url)| cat == "block" && url.contains("reject.txt")));
        }
        // Explicit user rule_block stays active even when block_ads is off.
        let user_block = vec![("block".to_string(), "file:///tmp/my-block.txt".to_string())];
        let kept = apply_rule_preset(user_block, "plus", false);
        assert!(kept.iter().any(|(cat, url)| cat == "block" && url == "file:///tmp/my-block.txt"));
    }

    #[test]
    fn suffix_leak_lan_only_matches_multi_label_names() {
        assert!(is_suffix_leak_lan("aeventlog.beacon.qq.com.lan"));
        assert!(is_suffix_leak_lan("a.b.lan"));
        assert!(!is_suffix_leak_lan("router.lan"));
        assert!(!is_suffix_leak_lan("lan"));
        assert!(!is_suffix_leak_lan("www.qq.com"));
    }

    #[test]
    fn explicit_urls_win_over_preset_entries() {
        let sources = vec![("domestic".to_string(), "file:///etc/flclash/my-cn.txt".to_string())];
        let out = apply_rule_preset(sources, "plus", true);
        // The operator's file:// URL stays; the preset adds its four entries
        // (two domestic sources, foreign, block) — five in total.
        assert!(out.len() == 5, "{out:?}");
        assert!(out.iter().any(|(_, url)| url == "file:///etc/flclash/my-cn.txt"));
    }

    #[test]
    fn lan_peer_filter() {
        for ok in ["127.0.0.1", "192.168.1.2", "fd00::1", "2001:4860::8888"] {
            assert!(is_lan_peer(ok.parse().unwrap()), "{ok}");
        }
        for bad in ["8.8.8.8", "1.1.1.1", "::"] {
            assert!(!is_lan_peer(bad.parse().unwrap()), "{bad}");
        }
    }

    #[test]
    fn compat_policy_uses_cn_table() {
        let mut settings = Settings::default();
        settings.domestic = vec!["udp://223.5.5.5".into()];
        settings.foreign = vec!["udp://1.1.1.1".into()];
        settings.core = None;
        assert!(settings
            .foreign_specs()
            .iter()
            .any(|spec| spec.contains("1.1.1.1")));
        assert!(settings
            .domestic_specs()
            .iter()
            .any(|spec| spec.contains("223.5.5.5")));
    }

    #[test]
    fn rule_download_errors_are_summarized() {
        let tls = "error decoding response body <- request or response body error <- error reading a body from connection <- peer closed connection without sending TLS close_notify: https://docs.rs/rustls/latest/rustls/manual/_03_howto/index.html#unexpected-eof";
        assert_eq!(summarize_rule_error(tls), "TLS 连接被远端提前关闭");
        let refused = "error sending request for url (https://example.com/a.txt) <- client error (Connect) <- tunnel error: failed to create underlying connection <- tcp connect error <- Connection refused (os error 111)";
        assert_eq!(summarize_rule_error(refused), "连接被拒绝");
        assert_eq!(summarize_rule_error("HTTP 404"), "HTTP 404");
        assert_eq!(summarize_rule_error("operation timed out"), "请求超时");
        let missing = "127.0.0.1:7892 未监听";
        assert_eq!(summarize_rule_error(missing), missing);
        assert!(summarize_rule_error(tls).len() < 40);
    }

    #[test]
    fn signature_tracks_mixed_port_and_fallbacks_join_specs() {
        let mut a = Settings::default();
        let sig_a = a.compute_signature();
        a.mixed_port = 7899;
        assert_ne!(sig_a, a.compute_signature());

        a.fallbacks = vec!["192.168.1.1:53".into()];
        // Domestic fallbacks stay in the domestic group only: plain domestic
        // UDP must never answer foreign-group queries and get labelled proxy.
        assert!(!a
            .foreign_specs()
            .iter()
            .any(|spec| spec == "udp://192.168.1.1:53"));
        assert!(a
            .domestic_specs()
            .iter()
            .any(|spec| spec == "udp://192.168.1.1:53"));
    }

    #[test]
    fn foreign_specs_keep_core_first_and_include_explicit_proxy_dns() {
        let mut s = Settings::default();
        s.foreign_via = "core".into();
        s.core = Some("127.0.0.1:1053".into());
        s.proxy_dns = vec!["https://dns.example/proxy".into(), "223.5.5.5:5353".into()];
        s.foreign = vec!["https://1.1.1.1/dns-query".into()];
        s.fallbacks = vec!["119.29.29.29:53".into()];
        let specs = s.foreign_specs();
        assert_eq!(specs[0], "udp://127.0.0.1:1053");
        assert_eq!(specs[1], "tcp://127.0.0.1:1053");
        assert_eq!(specs[2], "https://dns.example/proxy");
        assert_eq!(specs[3], "udp://223.5.5.5:5353");
        assert_eq!(specs[4], "https://1.1.1.1/dns-query");
        assert!(!specs.iter().any(|spec| spec.contains("119.29.29.29")));
    }
}
