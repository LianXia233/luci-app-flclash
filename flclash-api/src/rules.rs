//! Native transparent-proxy state machine.
//!
//! Replaces the former 1 967-line `proxy-rules.sh`. The shell version forked
//! `uci`, `awk`, `sed`, `grep`, `netstat`, `nft`, `ip` and `ubus` dozens of
//! times per convergence; on a 128 MB ARM router that fork storm was the
//! dominant cost of every 20 s sync and a source of race conditions. This
//! module keeps the same state machine (UCI wish → live REDIRECT/TPROXY/TUN)
//! but:
//!
//!   * reads UCI directly (`crate::uci`) instead of forking `uci get`;
//!   * edits config.yaml line-by-line in Rust instead of `awk` pipelines;
//!   * decides readiness from a ruleset signature instead of six `nft list`
//!     calls per sync;
//!   * never treats another proxy addon's core as "ours", so stale rules are
//!     always removed when *this* core stops;
//!   * hands DNS to the native Rust engine with its own split/cache/failover
//!     (see `dnsengine/`) instead of pointing dnsmasq at
//!     a socket that may already be dead.
//!
//! External binaries still used: `nft` and `ip` (kernel API), `fw4` /
//! `/etc/init.d/dnsmasq` (system integration), `uci` for writes only, `ubus`
//! for netifd status, `modprobe` for kernel modules. No shell script logic.

use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::uci::Uci;

pub const TABLE: &str = "flclash";
pub const FWMARK: &str = "0x162";
pub const CORE_MARK: &str = "0x14d";
pub const DNS_PORT_DEFAULT: u16 = 1053;
pub const GUARD_PORT_DEFAULT: u16 = 1055;
pub const REDIR_PORT_DEFAULT: u16 = 7893;
pub const TPROXY_PORT_DEFAULT: u16 = 7894;
/// LAN connections to a destination IP that timed out on a DIRECT dial are
/// redirected here instead; sing-box routes this inbound through the proxy.
pub const ESCAPE_PORT_DEFAULT: u16 = 7895;
pub const GENERATION_FILE: &str = "generation";

const PRIVATE_V4: &str = "10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4";
const PRIVATE_V6: &str = "::1/128, fc00::/7, fe80::/10, ff00::/8";

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}

pub fn run_dir() -> PathBuf {
    PathBuf::from(env_or("FLCLASH_RUN_DIR", "/var/run/flclash"))
}

fn state_file() -> PathBuf {
    PathBuf::from(env_or(
        "FLCLASH_STATE_FILE",
        "/tmp/flclash-proxy.state",
    ))
}

fn gen_file() -> PathBuf {
    PathBuf::from(env_or(
        "FLCLASH_GENERATION_FILE",
        &run_dir().join(GENERATION_FILE).to_string_lossy(),
    ))
}

fn data_dir() -> PathBuf {
    PathBuf::from(env_or("FLCLASH_DATA_DIR", "/etc/flclash"))
}

fn config_path() -> PathBuf {
    PathBuf::from(env_or("FLCLASH_CONFIG", "/etc/flclash/config.yaml"))
}

fn uci_dir() -> PathBuf {
    PathBuf::from(env_or("FLCLASH_UCI_DIR", "/etc/config"))
}

fn nft_bin() -> String {
    env_or("FLCLASH_NFT", "/usr/sbin/nft")
}

fn dryrun() -> bool {
    std::env::var("FLCLASH_DRYRUN").map(|v| v == "1").unwrap_or(false)
}

/// Public wrapper so the converter can emit the same tagged log lines.
pub fn log_line(message: &str) {
    log(message);
}

fn log(message: &str) {
    // procd captures stderr into syslog; direct CLI calls show it on the
    // terminal. Avoid forking `logger` on the hot path.
    eprintln!("flclash-proxy: {message}");
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn u16_value(value: Option<String>, default: u16) -> u16 {
    value
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(default)
}

// ---------------------------------------------------------------- context

#[derive(Debug, Clone, Default)]
pub struct Acl {
    pub mode: String,
    pub ips: Vec<String>,
    pub ips6: Vec<String>,
    pub macs: Vec<String>,
    pub bypass_cidrs: Vec<String>,
    pub bypass_cidrs6: Vec<String>,
    pub bypass_ports: Vec<u16>,
}

/// Immutable snapshot of everything one convergence needs. UCI is only changed
/// by another process, so a single read at entry is consistent enough.
#[derive(Debug, Clone)]
pub struct Ctx {
    pub run_dir: PathBuf,
    pub data_dir: PathBuf,
    pub config_path: PathBuf,
    pub uci_dir: PathBuf,
    pub flclash: Uci,
    pub dhcp: Uci,
    pub firewall: Uci,
    pub mode: String,
    pub ipv6_mode: String,
    pub quic: String,
    /// `all` proxies every port; `common` only the well-known web/IM set;
    /// `custom` only `port_list`. Everything else is left to normal routing.
    pub port_mode: String,
    pub port_list: Vec<u16>,
    pub controller: String,
    pub mixed_port: u16,
    pub redir_port: u16,
    pub tproxy_port: u16,
    pub dns_port: u16,
    pub guard_port: u16,
    pub api_port: u16,
    pub webui_wan: bool,
    pub local_takeover: bool,
    pub lan_ifs: Vec<String>,
    pub lan_if: String,
    /// Global/ULA IPv6 on-link prefixes assigned to LAN devices.
    pub lan_v6_cidrs: Vec<String>,
    pub ssh_port: u16,
    pub acl: Acl,
    /// DNS server IPs exempted from interception (see dns_server_ips).
    pub dns_ips: Vec<String>,
    pub dns_ips6: Vec<String>,
}

/// IP literals of the DNS upstreams configured in config.yaml's dns section
/// plus the public UDP recursion pool. Traffic to these addresses must never
/// be intercepted: a client with a hard-coded Private DNS / DoT resolver
/// (e.g. dot://120.53.53.53:443) gets its DNS refused when the core dials
/// the resolver from a proxy exit instead of passing the packet through —
/// the error floods the log and wastes a dial per lookup.
fn dns_server_ips(path: &Path) -> (Vec<String>, Vec<String>) {
    let mut v4: Vec<String> = Vec::new();
    let mut v6: Vec<String> = Vec::new();
    let Ok(text) = fs::read_to_string(path) else {
        return (v4, v6);
    };
    // 2-space-style indented `- item` lines under `dns:`; stop at the next
    // top-level key. Entries carry udp://, tls://, https:// or nothing.
    let mut in_dns = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("dns:") {
            in_dns = true;
            continue;
        }
        if in_dns && !trimmed.is_empty() && !line.starts_with(' ') && !line.starts_with('\t') {
            in_dns = false;
        }
        if !in_dns {
            continue;
        }
        let Some(item) = trimmed.strip_prefix('-') else {
            continue;
        };
        let item = item.split('#').next().unwrap_or(item).trim();
        let item = match item.split_once("://") {
            Some((_, tail)) => tail,
            None => item,
        };
        let item = item.split('/').next().unwrap_or(item).trim();
        let item = item.split('@').last().unwrap_or(item).trim();
        if item.is_empty() {
            continue;
        }
        if let Ok(ip) = item.parse::<IpAddr>() {
            let text = ip.to_string();
            if ip.is_ipv4() {
                if !v4.contains(&text) {
                    v4.push(text);
                }
            } else if !v6.contains(&text) {
                v6.push(text);
            }
        }
    }
    for spec in crate::dnsengine::upstream::PUBLIC_UDP_FALLBACK {
        if let Some(tail) = spec.split_once("://").map(|(_, t)| t.trim()) {
            // Pool entries are written host:port; try the tail as-is
            // first, then fall back to the host part before the port.
            let ip: Option<IpAddr> = tail
                .parse::<IpAddr>()
                .ok()
                .or_else(|| tail.rsplit_once(':').and_then(|(host, _)| host.parse::<IpAddr>().ok()));
            if let Some(ip) = ip {
                let text = ip.to_string();
                if ip.is_ipv4() {
                    if !v4.contains(&text) {
                        v4.push(text);
                    }
                } else if !v6.contains(&text) {
                    v6.push(text);
                }
            }
        }
    }
    (v4, v6)
}

impl Ctx {
    pub fn load() -> Self {
        let uci_dir = uci_dir();
        let flclash = Uci::load(&uci_dir.join("flclash"));
        let dhcp = Uci::load(&uci_dir.join("dhcp"));
        let firewall = Uci::load(&uci_dir.join("firewall"));
        let network = Uci::load(&uci_dir.join("network"));
        let dropbear = Uci::load(&uci_dir.join("dropbear"));
        let system = Uci::load(&uci_dir.join("system"));

        let mode = proxy_mode(&flclash);
        let ipv6_mode = proxy_ipv6(&flclash);
        let quic = match flclash.get("proxy", "quic").as_deref() {
            Some("proxy" | "reject" | "bypass") => flclash.get("proxy", "quic").unwrap_or_default(),
            _ => "proxy".to_string(),
        };
        let port_mode = match flclash.get("proxy", "port_mode").as_deref() {
            Some("common" | "custom") => flclash.get("proxy", "port_mode").unwrap_or_default(),
            _ => "all".to_string(),
        };
        let port_list: Vec<u16> = flclash
            .list("proxy", "port_list")
            .iter()
            .filter_map(|v| v.trim().parse::<u16>().ok())
            .filter(|p| *p > 0)
            .collect();
        let controller = flclash
            .get("main", "external_controller")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "127.0.0.1:9097".to_string());
        let mixed_port = u16_value(flclash.get("main", "mixed_port"), 7892);
        let redir_port = u16_value(flclash.get("proxy", "redir_port"), REDIR_PORT_DEFAULT);
        let tproxy_port = u16_value(flclash.get("proxy", "tproxy_port"), TPROXY_PORT_DEFAULT);
        let dns_port = u16_value(flclash.get("proxy", "dns_port"), DNS_PORT_DEFAULT);
        let guard_port = flclash
            .get("dns", "guard_listen")
            .and_then(|value| split_host_port(&value).map(|(_, port)| port))
            .or_else(|| {
                flclash
                    .get("dns", "guard_port")
                    .and_then(|value| value.trim().parse::<u16>().ok())
            })
            .filter(|port| *port > 0)
            .unwrap_or(GUARD_PORT_DEFAULT);
        let api_listen = flclash.get("api", "listen").unwrap_or_default();
        let api_port = api_listen
            .rsplit(':')
            .next()
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|p| *p > 0)
            .unwrap_or(9098);
        let webui_wan = flclash.bool("webui", "wan_access", false);
        let local_takeover = flclash.bool("proxy", "local_takeover", true);

        let (lan_ifs, lan_if) = detect_lan_interfaces(&flclash, &network, &firewall);
        let lan_v6_cidrs = detect_lan_ipv6_cidrs(&lan_ifs);
        let ssh_port = {
            let port = dropbear
                .get("@dropbear[0]", "Port")
                .or_else(|| system.get("@system[0]", "ssh_port"))
                .unwrap_or_default();
            port.parse::<u16>().ok().filter(|p| *p > 0).unwrap_or(22)
        };

        let acl = Acl {
            mode: match flclash.get("proxy", "acl_mode").as_deref() {
                Some("allow" | "block") => flclash.get("proxy", "acl_mode").unwrap_or_default(),
                _ => "all".to_string(),
            },
            ips: valid_list(&flclash.list("proxy", "acl_ip"), valid_ipv4_cidr),
            ips6: valid_list(&flclash.list("proxy", "acl_ip6"), valid_ipv6_cidr),
            macs: valid_list(&flclash.list("proxy", "acl_mac"), valid_mac),
            bypass_cidrs: valid_list(&flclash.list("proxy", "bypass_cidr"), valid_ipv4_cidr),
            bypass_cidrs6: valid_list(&flclash.list("proxy", "bypass_cidr6"), valid_ipv6_cidr),
            bypass_ports: flclash
                .list("proxy", "bypass_port")
                .iter()
                .filter_map(|v| v.trim().parse::<u16>().ok())
                .filter(|p| *p > 0)
                .collect(),
        };
        let (dns_ips, dns_ips6) = dns_server_ips(&config_path());

        Self {
            run_dir: run_dir(),
            data_dir: data_dir(),
            config_path: config_path(),
            uci_dir,
            flclash,
            dhcp,
            firewall,
            mode,
            ipv6_mode,
            quic,
            port_mode,
            port_list,
            controller,
            mixed_port,
            redir_port,
            tproxy_port,
            dns_port,
            guard_port,
            api_port,
            webui_wan,
            local_takeover,
            lan_ifs,
            lan_if,
            lan_v6_cidrs,
            ssh_port,
            acl,
            dns_ips,
            dns_ips6,
        }
    }

    fn nft(&self) -> String {
        nft_bin()
    }

    fn dnsmasq_conf_path(&self) -> PathBuf {
        dnsmasq_conf_dir(&self.dhcp, &self.uci_dir).join("flclash-dns.conf")
    }

    fn fw4_include(&self) -> PathBuf {
        // Persistent on purpose: `/etc/config/firewall` (kept by sysupgrade)
        // references this path, so it must live in the same lifecycle. A
        // /var/run file vanished on reboot/upgrade while the include stayed,
        // leaving fw4 with a dangling reference and silently dropping the WAN
        // guard.
        PathBuf::from("/etc/flclash/fw4-input.nft")
    }

    fn guard_state_path(&self) -> PathBuf {
        self.run_dir.join("dns-guard.json")
    }

    fn guard_addr_path(&self) -> PathBuf {
        self.run_dir.join("dns-guard.addr")
    }

    fn lan_sig_path(&self) -> PathBuf {
        self.run_dir.join("lan.sig")
    }

    fn rules_sig_path(&self) -> PathBuf {
        self.run_dir.join("rules.sig")
    }

    fn guard_target(&self) -> Option<String> {
        let addr = fs::read_to_string(self.guard_addr_path())
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let addr = addr.unwrap_or_else(|| format!("0.0.0.0:{}", self.guard_port));
        let port = addr.rsplit(':').next()?.parse::<u16>().ok()?;
        Some(format!("127.0.0.1:{port}"))
    }

    fn guard_alive(&self) -> bool {
        let Some(target) = self.guard_target() else {
            return false;
        };
        tcp_open(&target, Duration::from_millis(250))
    }
}

/// UCI wish → live mode. `proxy.enabled` / `main.tun_enabled` are migration
/// inputs only; `proxy.mode` is authoritative.
pub fn proxy_mode(flclash: &Uci) -> String {
    match flclash.get("proxy", "mode").as_deref() {
        Some(mode @ ("off" | "redirect" | "tproxy" | "tun")) => mode.to_string(),
        _ => {
            if flclash.get("main", "tun_enabled").as_deref() == Some("1") {
                "tun".to_string()
            } else if flclash.get("proxy", "enabled").as_deref() == Some("1") {
                "tproxy".to_string()
            } else {
                "off".to_string()
            }
        }
    }
}

pub fn proxy_ipv6(flclash: &Uci) -> String {
    match flclash.get("proxy", "ipv6").as_deref() {
        Some(mode @ ("off" | "proxy" | "direct")) => mode.to_string(),
        _ => {
            if flclash.get("proxy", "filter_aaaa").as_deref() == Some("1") {
                "off".to_string()
            } else {
                "proxy".to_string()
            }
        }
    }
}

fn valid_list<F: Fn(&str) -> bool>(items: &[String], valid: F) -> Vec<String> {
    items
        .iter()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty() && valid(v))
        .collect()
}

// ------------------------------------------------------------ validation

pub fn valid_ipv4_cidr(value: &str) -> bool {
    let (addr, mask) = match value.split_once('/') {
        Some((addr, mask)) => {
            if mask.is_empty() || mask.len() > 2 {
                return false;
            }
            let Ok(mask) = mask.parse::<u8>() else {
                return false;
            };
            if mask > 32 {
                return false;
            }
            (addr, Some(mask))
        }
        None => (value, None),
    };
    let _ = mask;
    let mut count = 0;
    for octet in addr.split('.') {
        if octet.is_empty() || octet.len() > 3 {
            return false;
        }
        let Ok(number) = octet.parse::<u16>() else {
            return false;
        };
        if number > 255 {
            return false;
        }
        count += 1;
    }
    count == 4
}

pub fn valid_ipv6_cidr(value: &str) -> bool {
    let (addr, mask) = match value.split_once('/') {
        Some((addr, mask)) => {
            if mask.is_empty() || mask.len() > 3 {
                return false;
            }
            let Ok(mask) = mask.parse::<u16>() else {
                return false;
            };
            if mask > 128 {
                return false;
            }
            (addr, Some(mask))
        }
        None => (value, None),
    };
    let _ = mask;
    addr.parse::<Ipv6Addr>().is_ok()
}

pub fn valid_mac(value: &str) -> bool {
    let parts: Vec<&str> = value.split(':').collect();
    parts.len() == 6
        && parts.iter().all(|part| {
            part.len() == 2 && part.chars().all(|c| c.is_ascii_hexdigit())
        })
}

fn valid_ifname(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

// ---------------------------------------------------------------- LAN

fn ubus_l3_device(interface: &str) -> Option<String> {
    if !valid_ifname(interface) {
        return None;
    }
    let output = Command::new("ubus")
        .args([
            "-t",
            "2",
            "call",
            &format!("network.interface.{interface}"),
            "status",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value: Value = serde_json::from_slice(&output.stdout).ok()?;
    value
        .get("l3_device")
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|v| valid_ifname(v))
}

/// All LAN-facing bridge devices. Explicit `flclash.proxy.lan_if` wins and is
/// the only source when set, so a manual override never triggers ubus forks.
pub fn detect_lan_interfaces(flclash: &Uci, network: &Uci, firewall: &Uci) -> (Vec<String>, String) {
    fn add_device(devices: &mut Vec<String>, value: &str) {
        let value = value.trim();
        if valid_ifname(value) && !devices.iter().any(|existing| existing == value) {
            devices.push(value.to_string());
        }
    }
    let mut devices: Vec<String> = Vec::new();

    let explicit = flclash.list("proxy", "lan_if");
    if !explicit.is_empty() {
        for dev in explicit {
            add_device(&mut devices, &dev);
        }
    } else {
        // Firewall zones that represent LANs: their network names are resolved
        // through netifd so guest/VLAN bridges are included too.
        for zone in firewall.sections_of("zone") {
            for network_name in zone.list("network") {
                let lower = network_name.to_ascii_lowercase();
                if !(lower == "lan"
                    || lower.starts_with("lan_")
                    || lower.ends_with("_lan")
                    || lower
                        .strip_prefix("lan")
                        .map(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
                        .unwrap_or(false))
                {
                    continue;
                }
                if let Some(dev) = ubus_l3_device(&network_name) {
                    add_device(&mut devices, &dev);
                }
            }
        }
        if let Some(dev) = network.get("lan", "device") {
            for value in dev.split_whitespace() {
                add_device(&mut devices, value);
            }
        }
        if let Some(dev) = ubus_l3_device("lan") {
            add_device(&mut devices, &dev);
        }
        if devices.is_empty() {
            // Last resort: any bridge that is not obviously WAN-side.
            if let Ok(entries) = fs::read_dir("/sys/class/net") {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    let is_bridge = entry.path().join("bridge").is_dir();
                    if is_bridge && !name.starts_with("br-wan") {
                        add_device(&mut devices, &name);
                    }
                }
            }
        }
        if devices.is_empty() {
            add_device(&mut devices, "br-lan");
        }
    }

    let first = devices.first().cloned().unwrap_or_else(|| "br-lan".into());
    (devices, first)
}

pub fn nft_if_list(ifs: &[String]) -> String {
    ifs.iter()
        .map(|dev| format!("\"{dev}\""))
        .collect::<Vec<_>>()
        .join(", ")
}

fn ipv6_interface_network(value: &str) -> Option<String> {
    let (address, prefix_len) = value.split_once('/')?;
    let address: Ipv6Addr = address.parse().ok()?;
    let prefix_len: u8 = prefix_len.parse().ok()?;
    if prefix_len > 128 {
        return None;
    }

    let bits = u128::from(address);
    let mask = if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix_len))
    };
    let network = Ipv6Addr::from(bits & mask);
    Some(format!("{network}/{prefix_len}"))
}

/// Connected global/ULA IPv6 prefixes on LAN bridges.
///
/// The static private_v6 set only contains ULA/link-local/multicast ranges.
/// A dynamic carrier-delegated LAN prefix otherwise makes the output leak
/// guard drop odhcpd replies to global client addresses.
pub fn detect_lan_ipv6_cidrs(lan_ifs: &[String]) -> Vec<String> {
    let mut cidrs = Vec::new();

    for dev in lan_ifs {
        if !valid_ifname(dev) {
            continue;
        }
        let Some(output) = run("ip", &["-6", "addr", "show", "dev", dev]) else {
            continue;
        };
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let line = line.trim();
            if !line.starts_with("inet6 ") || !line.contains(" scope global") {
                continue;
            }
            let Some(address) = line.split_whitespace().nth(1) else {
                continue;
            };
            let Some(cidr) = ipv6_interface_network(address) else {
                continue;
            };
            if valid_ipv6_cidr(&cidr) && !cidrs.contains(&cidr) {
                cidrs.push(cidr);
            }
        }
    }

    cidrs
}

// ---------------------------------------------------------------- process

fn run(program: &str, args: &[&str]) -> Option<Output> {
    Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .ok()
}

fn run_ok(program: &str, args: &[&str]) -> bool {
    run(program, args)
        .map(|output| output.status.success())
        .unwrap_or(false)
}

fn run_stdin(program: &str, args: &[&str], input: &[u8]) -> Option<Output> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input).ok()?;
    }
    child.wait_with_output().ok()
}

fn uci_write(args: &[&str]) -> bool {
    let mut full: Vec<&str> = vec!["-q"];
    full.extend_from_slice(args);
    let ok = run_ok("uci", &full);
    if !ok {
        log(&format!("uci {} failed", args.join(" ")));
    }
    ok
}

/// `uci add_list`-style helper that keeps the package committed.
fn uci_set(key: &str, value: &str) -> bool {
    uci_write(&["set", &format!("{key}={value}")])
}

fn uci_add_list(key: &str, value: &str) -> bool {
    uci_write(&["add_list", &format!("{key}={value}")])
}

fn uci_delete(key: &str) -> bool {
    uci_write(&["delete", key])
}

fn uci_commit(package: &str) -> bool {
    uci_write(&["commit", package])
}

/// Non-blocking file lock shared by every state-changing action. `flock` is
/// released by the kernel when the process dies, so a killed sync cannot leave
/// a permanent lock behind.
struct FileLock {
    file: fs::File,
}

impl FileLock {
    fn acquire(path: &Path, wait: Duration, nonblocking: bool) -> Option<Self> {
        if std::env::var("FLCLASH_LOCK_HELD").map(|v| v == "1").unwrap_or(false) {
            return Some(Self {
                file: fs::File::open("/dev/null").ok()?,
            });
        }
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(path)
            .ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let fd = file.as_raw_fd();
            let start = Instant::now();
            loop {
                let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
                if rc == 0 {
                    return Some(Self { file });
                }
                if nonblocking || start.elapsed() >= wait {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (wait, nonblocking);
            Some(Self { file })
        }
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            unsafe {
                libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

fn lock_path() -> PathBuf {
    PathBuf::from(env_or(
        "FLCLASH_LOCK_FILE",
        "/var/run/flclash-proxy.lock",
    ))
}

// ------------------------------------------------------------ /proc probing

#[derive(Debug, Clone)]
struct ProcEntry {
    pid: u32,
    comm: String,
    cmdline: String,
}

fn proc_entries() -> Vec<ProcEntry> {
    let mut out = Vec::new();
    let Ok(dir) = fs::read_dir("/proc") else {
        return out;
    };
    for entry in dir.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|v| v.parse::<u32>().ok()) else {
            continue;
        };
        let base = entry.path();
        let comm = fs::read_to_string(base.join("comm"))
            .unwrap_or_default()
            .trim()
            .to_string();
        if comm.is_empty() {
            continue;
        }
        let cmdline = fs::read(base.join("cmdline"))
            .map(|bytes| {
                bytes
                    .split(|b| *b == 0)
                    .map(|part| String::from_utf8_lossy(part).to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        out.push(ProcEntry { pid, comm, cmdline });
    }
    out
}

fn our_core_markers(ctx: &Ctx) -> [String; 5] {
    [
        // sing-box is started with -c /var/run/flclash/singbox.json.
        format!("{}/singbox.json", ctx.run_dir.display()),
        // Legacy/alternate location used by some versions.
        format!("{}/singbox.json", ctx.data_dir.display()),
        format!("{}/core.sock", ctx.run_dir.display()),
        "-d /etc/flclash".to_string(),
        format!("-f {}/", ctx.data_dir.display()),
    ]
}

/// A mihomo/sing-box process that belongs to this plugin. Another addon's
/// core must never make the cleanup path believe "our core is still starting"
/// — that was why stale rules survived a core stop when Nikki/OpenClash ran
/// alongside.
fn core_proc_ours(ctx: &Ctx) -> bool {
    let markers = our_core_markers(ctx);
    proc_entries().iter().any(|entry| {
        // `mihomo` is legacy residue from 1.x: it can still hold TUN/routes, so
        // it counts as "a core is running" and blocks destructive cleanup.
        matches!(entry.comm.as_str(), "mihomo" | "sing-box")
            && markers
                .iter()
                .any(|marker| entry.cmdline.contains(marker))
    })
}

fn core_other_running(ctx: &Ctx) -> bool {
    let markers = our_core_markers(ctx);
    proc_entries().iter().any(|entry| {
        // `mihomo` is legacy residue from 1.x: it can still hold TUN/routes, so
        // it counts as "a core is running" and blocks destructive cleanup.
        matches!(entry.comm.as_str(), "mihomo" | "sing-box")
            && !markers
                .iter()
                .any(|marker| entry.cmdline.contains(marker))
    })
}

fn controller_addr(ctx: &Ctx) -> Option<SocketAddr> {
    let raw = ctx.controller.trim();
    let raw = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"))
        .unwrap_or(raw);
    let (host, port) = if let Some(rest) = raw.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':').unwrap_or("9097");
        (host.to_string(), port.parse::<u16>().ok()?)
    } else {
        let (host, port) = raw.rsplit_once(':')?;
        (host.to_string(), port.parse::<u16>().ok()?)
    };
    let host = match host.as_str() {
        "" | "0.0.0.0" | "::" | "*" => "127.0.0.1".to_string(),
        other => other.to_string(),
    };
    let ip: IpAddr = if let Ok(ip) = host.parse() {
        ip
    } else if host.eq_ignore_ascii_case("localhost") {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        return None;
    };
    Some(SocketAddr::new(ip, port))
}

fn tcp_open(target: &str, timeout: Duration) -> bool {
    let Ok(addr) = target.parse::<SocketAddr>() else {
        return false;
    };
    TcpStream::connect_timeout(&addr, timeout).is_ok()
}

fn core_alive(ctx: &Ctx) -> bool {
    let Some(addr) = controller_addr(ctx) else {
        return false;
    };
    TcpStream::connect_timeout(&addr, Duration::from_millis(400)).is_ok()
}

fn wait_core(ctx: &Ctx, seconds: u64) -> bool {
    let mut waited = 0u64;
    while waited < seconds {
        if core_alive(ctx) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(500));
        waited += 1;
    }
    core_alive(ctx)
}

fn wait_core_if_starting(ctx: &Ctx) -> bool {
    if core_alive(ctx) {
        return true;
    }
    if !core_proc_ours(ctx) {
        return false;
    }
    wait_core(ctx, 20)
}

fn core_restart(ctx: &Ctx) -> bool {
    if dryrun() {
        return true;
    }
    // Delete only the `core` instance: the API/WebUI keep their WebSocket
    // sessions, and procd re-declares the core on the next `start`.
    let _ = run(
        "ubus",
        &[
            "call",
            "service",
            "delete",
            r#"{"name":"flclash","instance":"core"}"#,
        ],
    );
    std::thread::sleep(Duration::from_millis(800));
    let ok = Command::new("/etc/init.d/flclash")
        .arg("start")
        .env("FLCLASH_RELOAD", "1")
        .env("FLCLASH_LOCK_HELD", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    if !ok {
        log("core restart failed; degrading to off (no hijack rules)");
        set_state("off");
        return false;
    }
    let up = wait_core(ctx, 20);
    if up {
        clear_core_down_marker(ctx);
    }
    up
}

// --------------------------------------------------------- /proc listeners

/// True when any socket is listening on `port`. Used to verify dnsmasq after a
/// restart and to reject dead loopback upstreams. Reads /proc, never forks
/// `netstat` (BusyBox builds disagree on its output format).
fn port_listening(port: u16, loopback_only: bool) -> bool {
    for file in [
        "/proc/net/tcp",
        "/proc/net/tcp6",
        "/proc/net/udp",
        "/proc/net/udp6",
    ] {
        let Ok(text) = fs::read_to_string(file) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let mut fields = line.split_whitespace();
            let Some(local) = fields.nth(1) else {
                continue;
            };
            let Some((addr, port_hex)) = local.split_once(':') else {
                continue;
            };
            let Ok(found_port) = u16::from_str_radix(port_hex, 16) else {
                continue;
            };
            if found_port != port {
                continue;
            }
            if !loopback_only {
                return true;
            }
            // A wildcard bind also accepts loopback connections. This matters
            // for mihomo's `[::]:1053` listener in IPv6 proxy mode: the old
            // netstat grep only matched a literal 127.0.0.1, so dns_on()
            // believed the core was dead and skipped the hand-off entirely.
            let wildcard = match addr.len() {
                8 => addr.eq_ignore_ascii_case("00000000"),
                32 => addr.chars().all(|c| c == '0'),
                _ => false,
            };
            let loopback = match addr.len() {
                // 127.0.0.1 in /proc is little-endian hex.
                8 => addr.eq_ignore_ascii_case("0100007F"),
                // ::1 in /proc/net/tcp6 is 32 hex chars, little-endian words.
                32 => addr
                    .to_ascii_uppercase()
                    .ends_with("01000000000000000000000000000000")
                    || addr.eq_ignore_ascii_case("00000000000000000000000001000000"),
                _ => false,
            };
            if loopback || wildcard {
                return true;
            }
        }
    }
    false
}

fn dns_listener_check(target: &str) -> bool {
    let Some((host, port)) = split_host_port(target) else {
        return false;
    };
    let loopback = host == "127.0.0.1" || host == "::1" || host == "localhost";
    port_listening(port, loopback)
}

fn split_host_port(value: &str) -> Option<(String, u16)> {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail
            .strip_prefix(':')
            .unwrap_or("53")
            .parse::<u16>()
            .ok()?;
        return Some((host.to_string(), port));
    }
    match value.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            Some((host.to_string(), port.parse::<u16>().ok()?))
        }
        // Bare IPv6 without a port.
        None => Some((value.to_string(), 53)),
        Some(_) => Some((value.to_string(), 53)),
    }
}

fn dns_listener_up(target: &str) -> bool {
    let mut waited = 0;
    while waited < 5 {
        if dns_listener_check(target) {
            return true;
        }
        waited += 1;
        std::thread::sleep(Duration::from_millis(800));
    }
    false
}

// ------------------------------------------------------------------ state

fn set_state(value: &str) {
    let path = state_file();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    if fs::write(&tmp, format!("{value}\n")).is_ok() {
        let _ = fs::rename(&tmp, &path);
    } else {
        let _ = fs::remove_file(&tmp);
    }
}

pub fn read_state() -> String {
    fs::read_to_string(state_file())
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "off".to_string())
}

fn gen_value() -> u64 {
    fs::read_to_string(gen_file())
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn gen_bump() {
    let path = gen_file();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let next = gen_value().wrapping_add(1);
    let _ = fs::write(&path, format!("{next}\n"));
}

fn write_atomic(path: &Path, content: &str, mode: u32) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    if fs::create_dir_all(parent).is_err() {
        return false;
    }
    let tmp = parent.join(format!(
        ".{}.tmp.{}",
        path.file_name()
            .map(|v| v.to_string_lossy().to_string())
            .unwrap_or_else(|| "flclash".into()),
        std::process::id()
    ));
    let ok = (|| {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        fs::rename(&tmp, path)?;
        Ok::<(), std::io::Error>(())
    })()
    .is_ok();
    if !ok {
        let _ = fs::remove_file(&tmp);
    }
    ok
}

fn write_if_changed(path: &Path, content: &str, mode: u32) -> bool {
    if fs::read_to_string(path).map(|old| old == content).unwrap_or(false) {
        return false;
    }
    write_atomic(path, content, mode)
}

// --------------------------------------------------------- config.yaml edit

/// Line-preserving YAML editor. The dns/tun blocks are router-owned scalars;
/// rewriting the whole document through serde_yaml would drop comments,
/// anchors and merge keys from a subscription the user may still want to
/// inspect. Every mutation is idempotent, so a 20 s sync converges without
/// touching the file when nothing changed.
#[derive(Debug, Clone)]
struct LineDoc {
    lines: Vec<String>,
}

impl LineDoc {
    fn parse(text: &str) -> Self {
        let mut lines: Vec<String> = text
            .split('\n')
            .map(|line| line.trim_end_matches('\r').to_string())
            .collect();
        if let Some(first) = lines.first_mut() {
            *first = first.trim_start_matches('\u{feff}').to_string();
        }
        if lines.last().map(|line| line.is_empty()).unwrap_or(false) {
            lines.pop();
        }
        Self { lines }
    }

    fn render(&self) -> String {
        let mut text = self.lines.join("\n");
        text.push('\n');
        text
    }

    fn top_index(&self, key: &str) -> Option<usize> {
        self.lines.iter().position(|line| {
            if line.starts_with(' ') || line.starts_with('\t') || line.starts_with('#') {
                return false;
            }
            let Some(rest) = line.strip_prefix(key) else {
                return false;
            };
            match rest.chars().next() {
                Some(':') => true,
                _ => false,
            }
        })
    }

    fn block_end(&self, start: usize) -> usize {
        let mut index = start + 1;
        while index < self.lines.len() {
            let line = &self.lines[index];
            if line.is_empty() || line.starts_with(' ') || line.starts_with('\t') || line.starts_with('#')
            {
                index += 1;
                continue;
            }
            break;
        }
        index
    }

    fn child_indent(&self, start: usize, end: usize) -> String {
        for line in &self.lines[start + 1..end] {
            if line.starts_with(' ') || line.starts_with('\t') {
                if !line.trim().is_empty() {
                    let indent: String = line
                        .chars()
                        .take_while(|c| *c == ' ' || *c == '\t')
                        .collect();
                    return indent;
                }
            }
        }
        "  ".to_string()
    }

    fn find_child(&self, start: usize, end: usize, key: &str) -> Option<usize> {
        for (offset, line) in self.lines[start + 1..end].iter().enumerate() {
            if !(line.starts_with(' ') || line.starts_with('\t')) {
                continue;
            }
            let trimmed = line.trim_start();
            if let Some(rest) = trimmed.strip_prefix(key) {
                if rest.starts_with(':') {
                    return Some(start + 1 + offset);
                }
            }
        }
        None
    }

    fn child_value_at(&self, start: usize, end: usize, key: &str) -> Option<String> {
        let index = self.find_child(start, end, key)?;
        let line = self.lines[index].trim_start();
        let (_, value) = line.split_once(':')?;
        Some(
            value
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_string(),
        )
    }

    fn set_child(&mut self, parent: &str, key: &str, value: &str) -> bool {
        let Some(start) = self.top_index(parent) else {
            return false;
        };
        let end = self.block_end(start);
        let indent = self.child_indent(start, end);
        if let Some(index) = self.find_child(start, end, key) {
            let new_line = format!("{indent}{key}: {value}");
            if self.lines[index] == new_line {
                return false;
            }
            self.lines[index] = new_line;
            return true;
        }
        self.lines.insert(end, format!("{indent}{key}: {value}"));
        true
    }

    fn set_top(&mut self, key: &str, value: &str) -> bool {
        if let Some(index) = self.top_index(key) {
            let new_line = format!("{key}: {value}");
            if self.lines[index] == new_line {
                return false;
            }
            self.lines[index] = new_line;
            return true;
        }
        self.lines.insert(0, format!("{key}: {value}"));
        true
    }

    fn append_block(&mut self, block: &str) -> bool {
        if !self.lines.is_empty() {
            self.lines.push(String::new());
        }
        for line in block.trim_end_matches('\n').split('\n') {
            self.lines.push(line.to_string());
        }
        true
    }

    fn append_child(&mut self, parent: &str, block: &str) -> bool {
        let Some(start) = self.top_index(parent) else {
            return false;
        };
        let end = self.block_end(start);
        let indent = self.child_indent(start, end);
        let mut inserted = false;
        for (offset, line) in block.trim_end_matches('\n').split('\n').enumerate() {
            if line.is_empty() {
                continue;
            }
            self.lines.insert(end + offset, format!("{indent}{line}"));
            inserted = true;
        }
        inserted
    }

    fn has_child_list(&self, parent: &str, key: &str) -> bool {
        let Some(start) = self.top_index(parent) else {
            return false;
        };
        let end = self.block_end(start);
        self.find_child(start, end, key).is_some()
    }
}

const DEFAULT_DNS_BLOCK: &str = r#"dns:
  enable: true
  listen: "0.0.0.0:1053"
  enhanced-mode: redir-host
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  nameserver:
    - 223.5.5.5
    - 119.29.29.29"#;

const DEFAULT_TUN_BLOCK: &str = r#"tun:
  enable: true
  stack: mixed
  auto-route: true
  auto-detect-interface: true
  route-exclude-address:
    - 10.0.0.0/8
    - 100.64.0.0/10
    - 127.0.0.0/8
    - 169.254.0.0/16
    - 172.16.0.0/12
    - 192.0.0.0/24
    - 192.168.0.0/16
    - 224.0.0.0/4
    - 240.0.0.0/4
    - ::1/128
    - fc00::/7
    - fe80::/10
    - ff00::/8
  dns-hijack:
    - any:53
  mtu: 1500"#;

const DEFAULT_SNIFFER_BLOCK: &str = r#"sniffer:
  enable: true
  sniff:
    HTTP:
      ports: [80, 8080-8880]
      override-destination: true
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443, 8443]"#;

/// Applies the device-critical scalars immediately before the core starts.
/// Returns true when the file changed (caller may need one core restart).
fn prepare_config(ctx: &Ctx) -> bool {
    let path = &ctx.config_path;
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let mut doc = LineDoc::parse(&raw);
    let mut changed = false;

    // `ipv6` top level follows the takeover policy; `off` filters AAAA in the
    // core DNS module as well.
    let want_v6 = ctx.ipv6_mode != "off";
    changed |= doc.set_top("ipv6", if want_v6 { "true" } else { "false" });

    // TUN switch is owned by the mode, not by a stale subscription value.
    let want_tun = ctx.mode == "tun";
    // A flow mapping (`tun: {}` / `dns: {}`) has no indented children; turn an
    // empty one into a block mapping before editing. A non-empty flow mapping
    // (`dns: {enable: true, …}`) is left untouched: losing its values would be
    // worse than skipping the safety net, and enforce_invariants rewrites it
    // into block style on the next save anyway.
    let mut skip_tun = false;
    let mut skip_dns = false;
    for parent in ["tun", "dns"] {
        if let Some(index) = doc.top_index(parent) {
            let value = doc.lines[index]
                .split_once(':')
                .map(|(_, v)| v.trim())
                .unwrap_or("");
            if value == "{}" {
                doc.lines[index] = format!("{parent}:");
                changed = true;
            } else if value.starts_with('{') {
                if parent == "tun" {
                    skip_tun = true;
                } else {
                    skip_dns = true;
                }
            }
        }
    }
    match doc.top_index("tun") {
        Some(start) if !skip_tun => {
            let end = doc.block_end(start);
            let current = doc
                .child_value_at(start, end, "enable")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if current != want_tun {
                changed |= doc.set_child("tun", "enable", if want_tun { "true" } else { "false" });
            }
            if want_tun && !doc.has_child_list("tun", "route-exclude-address") {
                changed |= doc.append_child(
                    "tun",
                    "route-exclude-address:\n  - 10.0.0.0/8\n  - 100.64.0.0/10\n  - 127.0.0.0/8\n  - 169.254.0.0/16\n  - 172.16.0.0/12\n  - 192.168.0.0/24\n  - 192.168.0.0/16\n  - 224.0.0.0/4\n  - 240.0.0.0/4\n  - ::1/128\n  - fc00::/7\n  - fe80::/10\n  - ff00::/8",
                );
            }
        }
        None if want_tun => {
            changed |= doc.append_block(DEFAULT_TUN_BLOCK);
        }
        None => {}
        Some(_) => {}
    }

    // DNS listener + enhanced-mode are router-owned. The LAN hijack needs a
    // listener on the core; a subscription may carry none at all.
    let dns_listen = if ctx.ipv6_mode == "proxy" {
        format!("[::]:{}", ctx.dns_port)
    } else {
        format!("0.0.0.0:{}", ctx.dns_port)
    };
    // Fake-IP is disabled plugin-wide: the core always runs redir-host.
    let dns_mode = "redir-host";
    if doc.top_index("dns").is_none() {
        let block = DEFAULT_DNS_BLOCK
            .replace("0.0.0.0:1053", &dns_listen)
            .replace("redir-host", dns_mode);
        changed |= doc.append_block(&block);
    } else if !skip_dns {
        changed |= doc.set_child("dns", "listen", &format!("\"{dns_listen}\""));
        let current_mode = doc
            .top_index("dns")
            .map(|start| doc.child_value_at(start, doc.block_end(start), "enhanced-mode"))
            .flatten()
            .unwrap_or_default();
        if current_mode != dns_mode {
            changed |= doc.set_child("dns", "enhanced-mode", dns_mode);
        }
        let want_dns_v6 = ctx.ipv6_mode != "off";
        let current_v6 = doc
            .top_index("dns")
            .map(|start| doc.child_value_at(start, doc.block_end(start), "ipv6"))
            .flatten();
        if current_v6
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(true)
            != want_dns_v6
        {
            changed |= doc.set_child("dns", "ipv6", if want_dns_v6 { "true" } else { "false" });
        }
    }

    // With real IPs (redir-host / mixed) domain rules only work when the core
    // sniffs TLS SNI / HTTP Host; subscriptions generated outside the WebUI may
    // omit the block entirely.
    let want_sniff = dns_mode == "redir-host"
        || ctx.flclash.get("dns", "mode").as_deref() == Some("mixed");
    if want_sniff && doc.top_index("sniffer").is_none() {
        changed |= doc.append_block(DEFAULT_SNIFFER_BLOCK);
    }

    // Route-local traffic is marked 333 by mihomo (`routing-mark`) and the
    // OUTPUT chain exempts it; without the mark the core's own dials loop.
    if doc.top_index("routing-mark").is_none() {
        if let Some(index) = doc.top_index("external-controller") {
            doc.lines.insert(index + 1, "routing-mark: 333".to_string());
        } else {
            doc.lines.insert(0, "routing-mark: 333".to_string());
        }
        changed = true;
    } else {
        let current = doc
            .top_index("routing-mark")
            .map(|index| {
                doc.lines[index]
                    .split_once(':')
                    .map(|(_, v)| v.trim().to_string())
                    .unwrap_or_default()
            })
            .unwrap_or_default();
        if current != "333" {
            changed |= doc.set_top("routing-mark", "333");
        }
    }

    // A dedicated HTTP listener cannot share the mixed listener port.
    let mixed = ctx.flclash.get("main", "mixed_port").unwrap_or_default();
    let http = doc
        .top_index("port")
        .map(|index| {
            doc.lines[index]
                .split_once(':')
                .map(|(_, v)| v.trim().to_string())
                .unwrap_or_default()
        })
        .unwrap_or_default();
    if !mixed.is_empty() && http == mixed {
        changed |= doc.set_top("port", "0");
    }

    // REDIRECT/TPROXY deliver LAN packets to the interface address, so the
    // core must bind the redir/tproxy listeners on the wildcard.
    let want_allow = ctx.mode != "off";
    let current_allow = doc
        .top_index("allow-lan")
        .map(|index| {
            doc.lines[index]
                .split_once(':')
                .map(|(_, v)| v.trim().eq_ignore_ascii_case("true"))
                .unwrap_or(false)
        })
        .unwrap_or(false);
    if current_allow != want_allow {
        changed |= doc.set_top("allow-lan", if want_allow { "true" } else { "false" });
    }

    if changed {
        let text = doc.render();
        if text != raw {
            if write_atomic(path, &text, 0o600) {
                log("prepared config.yaml (dns/tun/ipv6/allow-lan)");
                return true;
            }
            log("failed to write prepared config.yaml");
            return false;
        }
    }
    false
}

/// Minimal top-level scalar read (`key: value`), used for `dns.listen`.
fn read_top_scalar(path: &Path, root_key: &str, child_key: &str) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let doc = LineDoc::parse(&text);
    if child_key.is_empty() {
        let index = doc.top_index(root_key)?;
        let (_, value) = doc.lines[index].split_once(':')?;
        return Some(value.trim().trim_matches('"').trim_matches('\'').to_string());
    }
    let start = doc.top_index(root_key)?;
    let end = doc.block_end(start);
    doc.child_value_at(start, end, child_key)
}

fn yaml_top_bool(path: &Path, key: &str, default: bool) -> bool {
    read_top_scalar(path, key, "")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on"))
        .unwrap_or(default)
}

// ------------------------------------------------------------------ DNS

fn dnsmasq_conf_dir(dhcp: &Uci, uci_dir: &Path) -> PathBuf {
    if let Ok(dir) = std::env::var("FLCLASH_DNSMASQ_CONF_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    // OpenWrt renders dnsmasq's runtime config to /var/etc/dnsmasq.conf.<cfg>
    // (newer releases) or /tmp/etc/dnsmasq.conf.<cfg>; the first conf-dir=
    // line is authoritative for add-on drop-ins. Older firmware silently used
    // /tmp/dnsmasq.d even though dnsmasq read a different directory, so the
    // hand-off never took effect there.
    for base in ["/var/etc", "/tmp/etc"] {
        let Ok(entries) = fs::read_dir(base) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("dnsmasq.conf.") {
                continue;
            }
            if let Ok(text) = fs::read_to_string(entry.path()) {
                for line in text.lines() {
                    if let Some(rest) = line.strip_prefix("conf-dir=") {
                        let dir = rest.split(',').next().unwrap_or(rest).trim();
                        if !dir.is_empty() {
                            return PathBuf::from(dir.trim_end_matches('/'));
                        }
                    }
                }
            }
        }
    }
    if let Some(dir) = dhcp.get("@dnsmasq[0]", "confdir") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir.trim());
        }
    }
    let _ = uci_dir;
    PathBuf::from("/tmp/dnsmasq.d")
}

/// dnsmasq `server=` syntax → canonical `ip:port` for the Rust guard.
/// Domain-scoped entries (`/example.com/1.1.1.1`) lose their scope: the guard
/// is a whole-resolver fallback, not a per-domain router.
fn parse_native_server(raw: &str) -> Option<String> {
    let mut value = raw.trim();
    if value.is_empty() {
        return None;
    }
    if value.starts_with('/') {
        let (_, tail) = value.rsplit_once('/')?;
        value = tail.trim();
    }
    if let Some((head, _)) = value.split_once('@') {
        value = head.trim();
    }
    let normalized = value.replace('#', ":");
    let (host, port) = split_host_port(&normalized)?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let host = host.split('%').next().unwrap_or(host);
    let ip: IpAddr = host.parse().ok()?;
    if ip.is_unspecified() {
        return None;
    }
    Some(match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    })
}

fn format_dnsmasq_server(server: &str) -> String {
    let Some((host, port)) = split_host_port(server) else {
        return server.to_string();
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.contains(':') {
        format!("[{host}]#{port}")
    } else {
        format!("{host}#{port}")
    }
}

fn is_our_dns_target(server: &str, ctx: &Ctx) -> bool {
    let Some((host, port)) = split_host_port(server) else {
        return false;
    };
    let loopback = matches!(
        host.trim_start_matches('[').trim_end_matches(']'),
        "127.0.0.1" | "::1" | "localhost"
    );
    loopback && (port == ctx.guard_port || port == ctx.dns_port)
}

/// Native upstreams that dnsmasq/guard may fall back to. Dead loopback
/// upstreams left behind by an uninstalled proxy app are dropped, live local
/// resolvers (AdGuard Home / unbound) survive.
fn collect_fallbacks(ctx: &Ctx, primary: &str, core: &str) -> Vec<String> {
    let mut candidates: Vec<String> = Vec::new();
    let saved = ctx.flclash.list("proxy", "saved_server");
    if !saved.is_empty() {
        candidates.extend(saved);
    }
    candidates.extend(ctx.dhcp.list("@dnsmasq[0]", "server"));
    if let Some(bootstrap) = ctx.flclash.list("dns", "bootstrap_dns").first() {
        candidates.push(bootstrap.clone());
    }
    if candidates.is_empty() {
        candidates.push("223.5.5.5".to_string());
        candidates.push("119.29.29.29".to_string());
    }

    let mut out: Vec<String> = Vec::new();
    for raw in candidates {
        let Some(server) = parse_native_server(&raw) else {
            continue;
        };
        if server == primary || server == core || is_our_dns_target(&server, ctx) {
            continue;
        }
        if out.iter().any(|existing| existing == &server) {
            continue;
        }
        // A loopback upstream that is not listening is a dead hand-off from
        // another addon, not a native resolver.
        if let Some((host, port)) = split_host_port(&server) {
            let host = host.trim_start_matches('[').trim_end_matches(']');
            if matches!(host, "127.0.0.1" | "::1" | "localhost") && !port_listening(port, true) {
                continue;
            }
        }
        out.push(server);
        if out.len() >= 6 {
            break;
        }
    }
    if out.is_empty() {
        out.push("223.5.5.5:53".to_string());
        out.push("119.29.29.29:53".to_string());
    }
    out
}

fn dnsmasq_conf_text(primary: &str, fallbacks: &[String]) -> String {
    let mut text = String::from("no-poll\nno-resolv\n");
    // dnsmasq cache TTLs are configured through UCI (manage_dnsmasq_cache),
    // not here: OpenWrt's base config already sets min-cache-ttl, and a
    // duplicate keyword in a conf-dir drop-in makes dnsmasq fail with
    // "illegal repeated keyword".
    // strict-order pins the core/guard first and uses native upstreams only
    // when it fails, so a healthy proxy never races a plaintext resolver.
    text.push_str("strict-order\n");
    text.push_str(&format!("server={}\n", format_dnsmasq_server(primary)));
    for fallback in fallbacks {
        text.push_str(&format!("server={}\n", format_dnsmasq_server(fallback)));
    }
    text
}

fn write_guard_state(ctx: &Ctx, enabled: bool, core: &str, fallbacks: &[String]) {
    let state = json!({
        "enabled": enabled,
        "core": core,
        "fallbacks": fallbacks,
        "timeout_ms": 1500,
        "updated": now_secs(),
    });
    let text = serde_json::to_string_pretty(&state).unwrap_or_default();
    let _ = write_atomic(&ctx.guard_state_path(), &text, 0o600);
}

// Minimum spacing between FlClash-initiated config reload restarts of
// dnsmasq. Upstream commit 64bac47f4b ("look for other DHCP servers in the
// background") makes `dhcp_add()` skip writing `dhcp-range` while a background
// `udhcpc` probe runs (DHCPPROBEMAX=6 s), and a non-instance `stop_service`
// wipes `$DHCPPROBEDIR/*`. Stacking another restart on top of that probe
// invalidates `.probing`/`.res` and can leave dnsmasq listening on TCP :53
// with LAN DHCP permanently missing (the DHCPBOOTMAX retry timer only runs
// for the first 15 s after boot and `boot` is removed on the first
// non-instance start).
const DNSMASQ_RESTART_MIN_INTERVAL_SECS: i64 = 10;
// Minimum spacing between self-heal restarts when TCP :53 is up but LAN
// DHCPv4 is missing. Bounded so a persistently broken environment cannot
// turn the self-healer into a restart loop.
const LAN_DHCP_RECOVER_MIN_INTERVAL_SECS: i64 = 45;
const DHCP_PROBE_MAX_SECS: u64 = 6;
const DHCP_PROBE_DIR: &str = "/var/run/dnsmasq.dhcp-probe";

/// Whether UCI `dhcp` requires dnsmasq to serve IPv4 DHCP on `lan`.
/// Never assumes or mutates `force` — only observes what is configured.
fn lan_dhcpv4_expected_in(dhcp: &Uci) -> bool {
    dhcp.sections_of("dhcp").any(|sec| {
        let on_lan = sec.list("interface").iter().any(|name| name == "lan")
            || (sec.get("interface").is_none() && sec.name == "lan");
        if !on_lan || sec.bool("ignore", false) {
            return false;
        }
        sec.get("dhcpv4")
            .map(|mode| mode.trim() != "disabled")
            .unwrap_or(true)
    })
}

/// True when a rendered dnsmasq config has an IPv4 `dhcp-range` line.
/// IPv6-only ranges (`--dhcp-range=...::,constructor:...`) are ignored so
/// an IPv6-only range cannot masquerade as healthy IPv4 service.
fn generated_config_has_dhcp_range(text: &str) -> bool {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .any(|line| {
            let Some(rest) = line.trim_start_matches('-').strip_prefix("dhcp-range=") else {
                return false;
            };
            rest.split(',')
                .take(4)
                .any(|tok| tok.trim().parse::<std::net::Ipv4Addr>().is_ok())
        })
}

/// Rendered configs live at `<base>/dnsmasq.conf` or `<base>/dnsmasq.conf.<cfg>`;
/// ignore ad-hoc copies such as `.bak` / `.new` (or multi-dot backups) so a
/// leftover backup cannot mask a missing live config.
fn is_dnsmasq_runtime_config_name(name: &str) -> bool {
    if name == "dnsmasq.conf" {
        return true;
    }
    name.strip_prefix("dnsmasq.conf.")
        .map(|suffix| {
            suffix.starts_with("cfg")
                && suffix.len() > 3
                && suffix.chars().all(|c| c.is_ascii_alphanumeric())
        })
        .unwrap_or(false)
}

fn dnsmasq_runtime_dhcp_ranges_present() -> bool {
    for base in ["/var/etc", "/tmp/etc"] {
        let Ok(entries) = fs::read_dir(base) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !is_dnsmasq_runtime_config_name(&name) {
                continue;
            }
            if let Ok(text) = fs::read_to_string(entry.path()) {
                if generated_config_has_dhcp_range(&text) {
                    return true;
                }
            }
        }
    }
    false
}

fn lan_dhcpv4_runtime_ok(ctx: &Ctx) -> bool {
    if !lan_dhcpv4_expected_in(&ctx.dhcp) {
        return true;
    }
    port_listening(67, false) && dnsmasq_runtime_dhcp_ranges_present()
}

/// Parses `<start_uptime> <pid> <token>` (`pid` may be `-` before fork).
fn parse_probe_marker(text: &str) -> Option<(u64, Option<u32>)> {
    let mut fields = text.split_whitespace();
    let start = fields.next()?.parse::<u64>().ok()?;
    let pid = fields.next()?;
    let pid = if pid == "-" {
        None
    } else {
        pid.parse::<u32>().ok()
    };
    Some((start, pid))
}

fn probe_marker_running<F>(text: &str, now_uptime: u64, pid_alive: &F) -> bool
where
    F: Fn(u32) -> bool,
{
    let Some((start, pid)) = parse_probe_marker(text) else {
        return false;
    };
    now_uptime.saturating_sub(start) <= DHCP_PROBE_MAX_SECS
        && match pid {
            Some(pid) => pid_alive(pid),
            None => true,
        }
}

fn system_uptime_secs() -> Option<u64> {
    let text = fs::read_to_string("/proc/uptime").ok()?;
    text.split_whitespace().next()?.split('.').next()?.parse().ok()
}

fn probe_is_running(path: &Path, now_uptime: u64) -> bool {
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    probe_marker_running(&text, now_uptime, &|pid| {
        Path::new(&format!("/proc/{pid}")).is_dir()
    })
}

fn probes_in_flight(now_uptime: u64) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(DHCP_PROBE_DIR) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().map(|ext| ext == "probing").unwrap_or(false)
                && probe_is_running(&path, now_uptime)
            {
                out.push(path);
            }
        }
    }
    out
}

/// Remove only orphaned `.probing` markers (dead pid or older than
/// DHCPPROBEMAX). Live probes and their `.res` files stay untouched.
fn clean_stale_probe_markers() -> usize {
    let Some(now_uptime) = system_uptime_secs() else {
        return 0;
    };
    let mut removed = 0;
    if let Ok(entries) = fs::read_dir(DHCP_PROBE_DIR) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().map(|ext| ext == "probing").unwrap_or(false)
                && !probe_is_running(&path, now_uptime)
                && fs::remove_file(&path).is_ok()
            {
                removed += 1;
            }
        }
    }
    removed
}

fn wait_live_probes(max_wait: Duration) {
    let start = Instant::now();
    loop {
        let Some(now_uptime) = system_uptime_secs() else {
            return;
        };
        if probes_in_flight(now_uptime).is_empty() || start.elapsed() >= max_wait {
            return;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn dnsmasq_restart_lock_path(ctx: &Ctx) -> PathBuf {
    ctx.run_dir.join("dnsmasq-restart.lock")
}

fn dnsmasq_restart_at_path(ctx: &Ctx) -> PathBuf {
    ctx.run_dir.join("dnsmasq-restart.at")
}

fn dnsmasq_restart_pending_path(ctx: &Ctx) -> PathBuf {
    ctx.run_dir.join("dnsmasq-restart.pending")
}

fn dnsmasq_recover_at_path(ctx: &Ctx) -> PathBuf {
    ctx.run_dir.join("dnsmasq-dhcp-recover.at")
}

fn read_epoch_file(path: &Path) -> Option<i64> {
    fs::read_to_string(path).ok()?.trim().parse::<i64>().ok()
}

fn write_epoch_file(path: &Path, value: i64) {
    let _ = write_atomic(path, &format!("{value}\n"), 0o600);
}

fn cooldown_active(last: Option<i64>, now: i64, min_interval: i64) -> bool {
    last.map(|t| now.saturating_sub(t) < min_interval).unwrap_or(false)
}

fn dnsmasq_port_up_within(tries: u32) -> bool {
    for attempt in 0..tries {
        if port_listening(53, false) {
            return true;
        }
        if attempt + 1 < tries {
            std::thread::sleep(Duration::from_millis(800));
        }
    }
    false
}

fn dnsmasq_healthy_within(ctx: &Ctx, tries: u32, interval_ms: u64) -> bool {
    for attempt in 0..tries {
        if port_listening(53, false) && lan_dhcpv4_runtime_ok(ctx) {
            return true;
        }
        if attempt + 1 < tries {
            std::thread::sleep(Duration::from_millis(interval_ms));
        }
    }
    false
}

/// Recover a missing LAN DHCPv4 service without touching UCI `force` and
/// without touching nft rules. Caller must hold the dnsmasq restart lock.
fn recover_lan_dhcp_once(ctx: &Ctx) -> bool {
    if !lan_dhcpv4_expected_in(&ctx.dhcp) {
        return true;
    }
    if lan_dhcpv4_runtime_ok(ctx) {
        return true;
    }
    let rec_path = dnsmasq_recover_at_path(ctx);
    let now = now_secs();
    if cooldown_active(
        read_epoch_file(&rec_path),
        now,
        LAN_DHCP_RECOVER_MIN_INTERVAL_SECS,
    ) {
        return false;
    }
    write_epoch_file(&rec_path, now);
    clean_stale_probe_markers();
    log("LAN DHCPv4 not served by dnsmasq; performing coordinated recovery restart");
    let _ = run("/etc/init.d/dnsmasq", &["restart"]);
    dnsmasq_healthy_within(ctx, 14, 800)
}

/// Caller must hold `dnsmasq_restart_lock_path(ctx)`.
fn restart_dnsmasq_locked(ctx: &Ctx, force: bool, mark_pending: bool) -> bool {
    let at_path = dnsmasq_restart_at_path(ctx);
    let pending_path = dnsmasq_restart_pending_path(ctx);
    let now = now_secs();
    if !force
        && cooldown_active(
            read_epoch_file(&at_path),
            now,
            DNSMASQ_RESTART_MIN_INTERVAL_SECS,
        )
    {
        if mark_pending {
            // `write_if_changed` already updated the drop-in on disk; keep a
            // separate flag so a later converge pass still applies it once
            // the cooldown expires (otherwise write_if_changed=false would
            // never trigger the deferred restart).
            write_epoch_file(&pending_path, now);
        }
        return true;
    }

    // Never kill an in-flight background DHCP probe mid-flight; give it up
    // to 4 s to write `.res` and finish its reload, then clean dead markers.
    wait_live_probes(Duration::from_millis(4000));
    clean_stale_probe_markers();

    let _ = fs::remove_file(&pending_path);
    write_epoch_file(&at_path, now_secs());
    let _ = run("/etc/init.d/dnsmasq", &["restart"]);
    if dnsmasq_healthy_within(ctx, 12, 800) {
        return true;
    }

    if !port_listening(53, false) {
        // Prefer idempotent procd `start` (never SIGTERMs a running instance).
        for _ in 0..3 {
            let _ = run("/etc/init.d/dnsmasq", &["start"]);
            if dnsmasq_port_up_within(5) {
                break;
            }
        }
    }
    if lan_dhcpv4_runtime_ok(ctx) {
        return true;
    }
    recover_lan_dhcp_once(ctx)
}

fn dnsmasq_restart(ctx: &Ctx) -> bool {
    if dryrun() || !Path::new("/etc/init.d/dnsmasq").exists() {
        return true;
    }
    let lock_path = dnsmasq_restart_lock_path(ctx);
    let Some(_guard) = FileLock::acquire(&lock_path, Duration::from_secs(20), false) else {
        // Another FlClash process is restarting dnsmasq right now; defer to
        // a later converge pass instead of piling onto the same window.
        write_epoch_file(&dnsmasq_restart_pending_path(ctx), now_secs());
        return true;
    };
    restart_dnsmasq_locked(ctx, false, true)
}

fn dnsmasq_pending_restart(ctx: &Ctx) -> bool {
    dnsmasq_restart_pending_path(ctx).exists()
}

/// A `uci commit dhcp` already fires dnsmasq's procd `config.change` trigger
/// (full SIGTERM restart). Running `/etc/init.d/dnsmasq restart` on top of that
/// in the same second races procd and can leave the instance stuck `inactive`
/// (observed in 2.2.19-r1 deploy). Here we only wait for procd to settle and
/// verify BOTH TCP :53 and LAN DHCPv4 (upstream's background probe takes ~3 s
/// plus reload to publish `dhcp-range`), falling back to idempotent `start`
/// for a dead instance and one bounded DHCP recovery when only DHCP is lost.
fn dnsmasq_settle_after_uci_commit(ctx: &Ctx) -> bool {
    if dryrun() || !Path::new("/etc/init.d/dnsmasq").exists() {
        return true;
    }
    let lock_path = dnsmasq_restart_lock_path(ctx);
    let Some(_guard) = FileLock::acquire(&lock_path, Duration::from_secs(25), false) else {
        return true;
    };
    std::thread::sleep(Duration::from_millis(4000));
    if dnsmasq_healthy_within(ctx, 10, 800) {
        return true;
    }
    if !port_listening(53, false) {
        for _ in 0..4 {
            let _ = run("/etc/init.d/dnsmasq", &["start"]);
            if dnsmasq_port_up_within(5) {
                break;
            }
        }
    }
    if lan_dhcpv4_runtime_ok(ctx) {
        return true;
    }
    recover_lan_dhcp_once(ctx)
}

/// Periodic self-heal from the converge loop: never touch a setup where LAN
/// DHCPv4 is intentionally off (`ignore=1` / `dhcpv4=disabled` / `dhcp_guard=0`).
fn guard_lan_dhcpv4_health() {
    if dryrun() || !Path::new("/etc/init.d/dnsmasq").exists() {
        return;
    }
    let ctx = Ctx::load();
    if !ctx.flclash.bool("proxy", "dhcp_guard", true) || !lan_dhcpv4_expected_in(&ctx.dhcp) {
        return;
    }
    if lan_dhcpv4_runtime_ok(&ctx) {
        return;
    }
    let lock_path = dnsmasq_restart_lock_path(&ctx);
    let Some(_guard) = FileLock::acquire(&lock_path, Duration::ZERO, true) else {
        return;
    };
    recover_lan_dhcp_once(&ctx);
}

/// Profile switches only need dnsmasq's DNS cache emptied. Route through the
/// shared restart lock/cooldown instead of spawning an uncoordinated
/// `/etc/init.d/dnsmasq restart` (whose 15 s `kill_on_drop` timeout could kill
/// the script mid-DHCP-probe). If dnsmasq already restarted within the
/// cooldown its cache is empty anyway — return without scheduling a restart.
pub async fn flush_dnsmasq_cache_coordinated() {
    let _ = tokio::task::spawn_blocking(|| {
        if dryrun() || !Path::new("/etc/init.d/dnsmasq").exists() {
            return;
        }
        let ctx = Ctx::load();
        let lock_path = dnsmasq_restart_lock_path(&ctx);
        let Some(_guard) = FileLock::acquire(&lock_path, Duration::from_secs(10), false) else {
            return;
        };
        if cooldown_active(
            read_epoch_file(&dnsmasq_restart_at_path(&ctx)),
            now_secs(),
            DNSMASQ_RESTART_MIN_INTERVAL_SECS,
        ) {
            return;
        }
        restart_dnsmasq_locked(&ctx, false, false);
    })
    .await;
}

fn manage_filter_aaaa(ctx: &Ctx) -> bool {
    let want = ctx.ipv6_mode == "off";
    let managed = ctx
        .flclash
        .get("proxy", "dns_filter_managed")
        .as_deref()
        == Some("1");
    let current = ctx.dhcp.get("@dnsmasq[0]", "filter_aaaa").as_deref() == Some("1");
    if want && !current {
        uci_set("dhcp.@dnsmasq[0].filter_aaaa", "1");
        uci_set("flclash.proxy.dns_filter_managed", "1");
        uci_commit("dhcp");
        uci_commit("flclash");
        return true;
    }
    if !want && managed {
        uci_delete("dhcp.@dnsmasq[0].filter_aaaa");
        uci_delete("flclash.proxy.dns_filter_managed");
        uci_commit("dhcp");
        uci_commit("flclash");
        return true;
    }
    false
}

/// Bound dnsmasq's own cache to the same 2-minute window as the Rust engine.
///
/// OpenWrt base config pins `min-cache-ttl=3600` and `use-stale-cache=3600`,
/// which promotes a short upstream TTL to an hour and serves dead CDN A
/// records long after upstream removed them (repeated DIRECT dial timeouts).
/// We save the originals under `flclash.proxy.dns_cache_saved*` and restore
/// them on dns_off, mirroring the `manage_filter_aaaa` ownership pattern.
/// Written through UCI rather than the conf-dir drop-in because duplicating
/// `min-cache-ttl` there makes dnsmasq fail with "illegal repeated keyword".
fn manage_dnsmasq_cache(ctx: &Ctx, enable: bool) -> bool {
    const KEYS: [(&str, &str); 3] = [
        ("min_cache_ttl", "0"),
        ("max_cache_ttl", "120"),
        ("use_stale_cache", "0"),
    ];
    let managed = ctx.flclash.get("proxy", "dns_cache_managed").as_deref() == Some("1");

    if enable {
        if managed {
            return false;
        }
        let mut ok = true;
        for (key, _) in KEYS {
            let saved_key = format!("saved_{key}");
            let saved = ctx.dhcp.get("@dnsmasq[0]", key).unwrap_or_default();
            ok &= uci_set(&format!("flclash.proxy.{saved_key}"), &saved);
        }
        for (key, value) in KEYS {
            ok &= uci_set(&format!("dhcp.@dnsmasq[0].{key}"), value);
        }
        ok &= uci_set("flclash.proxy.dns_cache_managed", "1");
        if ok {
            uci_commit("dhcp");
            uci_commit("flclash");
            log("dnsmasq cache capped at 120s (UCI managed)");
        }
        return ok;
    }

    if !managed {
        return false;
    }
    let mut ok = true;
    for (key, _) in KEYS {
        let saved_key = format!("saved_{key}");
        let saved = ctx.flclash.get("proxy", &saved_key).unwrap_or_default();
        if saved.is_empty() {
            ok &= uci_delete(&format!("dhcp.@dnsmasq[0].{key}"));
        } else {
            ok &= uci_set(&format!("dhcp.@dnsmasq[0].{key}"), &saved);
        }
        ok &= uci_delete(&format!("flclash.proxy.{saved_key}"));
    }
    ok &= uci_delete("flclash.proxy.dns_cache_managed");
    if ok {
        uci_commit("dhcp");
        uci_commit("flclash");
        log("dnsmasq cache TTLs restored to saved values");
    }
    ok
}

/// True when the managed `filter_aaaa` flag is legacy residue this pass
/// should migrate away. When AAAA filtering is still wanted
/// (`ipv6_mode == "off"`), the flag is owned by `manage_filter_aaaa`, which
/// runs right after this in the same pass: deleting the option here would
/// flip the state and that function would set it straight back — two
/// unconditional `uci commit dhcp` per converge pass, each restarting
/// dnsmasq through the procd reload trigger. That produced a dnsmasq
/// SIGTERM storm every ~20s whenever the proxy was off and IPv6 was off
/// (observed in the field: filter_aaaa flapping ABSENT/1 with the dhcp
/// config mtime advancing on every flip).
fn managed_filter_is_legacy(ctx: &Ctx) -> bool {
    ctx.ipv6_mode != "off"
}

/// Restores the UCI state written by versions ≤1.8.9. Those versions pointed
/// `dhcp.@dnsmasq[0].server` at the core and set noresolv; a crash between the
/// two commits (or a config restore) could leave the LAN pointing at a dead
/// socket forever. The new engine owns DNS only through its drop-in file and
/// migrates the legacy keys back exactly once.
fn migrate_legacy_dns(ctx: &Ctx) -> bool {
    let saved = ctx.flclash.get("proxy", "dns_saved").as_deref() == Some("1");
    let managed = ctx
        .flclash
        .get("proxy", "dns_filter_managed")
        .as_deref()
        == Some("1");
    if !saved && !managed {
        return false;
    }
    if saved {
        let servers = ctx.flclash.list("proxy", "saved_server");
        let noresolv = ctx
            .flclash
            .get("proxy", "saved_noresolv")
            .unwrap_or_else(|| "0".to_string());
        let filter = ctx.flclash.get("proxy", "saved_filter_aaaa").unwrap_or_default();
        let mut ok = uci_delete("dhcp.@dnsmasq[0].server");
        for server in &servers {
            ok &= uci_add_list("dhcp.@dnsmasq[0].server", server);
        }
        ok &= uci_set("dhcp.@dnsmasq[0].noresolv", &noresolv);
        ok &= uci_delete("dhcp.@dnsmasq[0].filter_aaaa");
        if filter == "1" {
            ok &= uci_set("dhcp.@dnsmasq[0].filter_aaaa", "1");
        }
        if !ok {
            log("legacy DNS hand-off migration failed; will retry");
            return false;
        }
        for key in [
            "dns_saved",
            "saved_noresolv",
            "saved_filter_aaaa",
            "saved_server",
            "saved_server_empty",
        ] {
            uci_delete(&format!("flclash.proxy.{key}"));
        }
        uci_commit("dhcp");
        uci_commit("flclash");
        log(&format!(
            "migrated legacy DNS hand-off ({} native upstream(s))",
            servers.len()
        ));
        return true;
    }
    if managed && managed_filter_is_legacy(ctx) {
        let ok = uci_delete("dhcp.@dnsmasq[0].filter_aaaa");
        uci_delete("flclash.proxy.dns_filter_managed");
        uci_commit("dhcp");
        uci_commit("flclash");
        return ok;
    }
    false
}

/// Core-side DNS endpoint used by the nft hijack. For sing-box the port is
/// read from the generated JSON (tag `dns-in`), never guessed from a neighbour
/// `listen_port`; for mihomo it comes from `dns.listen`.
fn core_dns_target(ctx: &Ctx) -> Option<String> {
    for path in [PathBuf::from("/tmp/flclash-singbox.json"), ctx.run_dir.join("singbox.json")] {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        let Some(inbounds) = value.get("inbounds").and_then(Value::as_array) else {
            continue;
        };
        for inbound in inbounds {
            if inbound.get("tag").and_then(Value::as_str) != Some("dns-in") {
                continue;
            }
            let port = inbound
                .get("listen_port")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())?;
            if port == 0 {
                continue;
            }
            return Some(format!("127.0.0.1:{port}"));
        }
        // Parsed but no DNS inbound: try the other copy instead of returning
        // early (the /tmp copy can lag the run-dir document).
    }
    // No document yet: the core always listens on `dns_port` (the converter and
    // the init script share the same default), so hijacking there is correct
    // for the first start and for a core started without a JSON on disk.
    if ctx.dns_port > 0 {
        return Some(format!("127.0.0.1:{}", ctx.dns_port));
    }
    None
}

/// Removes the drop-in written by older builds into `/tmp/dnsmasq.d` when the
/// live confdir is somewhere else, so dnsmasq cannot see two `server=` sets.
fn remove_legacy_dnsmasq_dropin(active: &Path) -> bool {
    let legacy = Path::new("/tmp/dnsmasq.d/flclash-dns.conf");
    if active != legacy && legacy.exists() {
        return fs::remove_file(legacy).is_ok();
    }
    false
}

fn dns_on(ctx: &Ctx) -> Result<(), String> {
    let changed = prepare_config(ctx);
    if changed && core_alive(ctx) {
        if !core_restart(ctx) {
            return Err("core restart failed".into());
        }
        wait_core(ctx, 15);
    }

    let Some(core) = core_dns_target(ctx) else {
        // No DNS module in the core: do not hand dnsmasq to a dead socket.
        dns_off_inner(ctx, true);
        return Ok(());
    };

    let guard_alive = ctx.guard_alive();
    let primary = if guard_alive {
        ctx.guard_target().unwrap_or_else(|| core.clone())
    } else {
        core.clone()
    };
    if !guard_alive && !dns_listener_up(&core) {
        log(&format!("DNS hand-off skipped: nothing listening on {core}"));
        dns_off_inner(ctx, true);
        return Err("core DNS listener is not up".into());
    }

    let fallbacks = collect_fallbacks(ctx, &primary, &core);
    // Enabled even when dnsmasq stays native (ACL mode): the nft hijack sends
    // listed clients to the guard so they keep the native-upstream fallback.
    // If the guard is not bound yet nobody consumes this state; the next sync
    // picks it up once the listener is up.
    write_guard_state(ctx, true, &core, &fallbacks);

    let conf_path = ctx.dnsmasq_conf_path();
    let mut restart = remove_legacy_dnsmasq_dropin(&conf_path);
    if ctx.acl.mode != "all" {
        // Only selected clients are hijacked by nft. A global dnsmasq
        // upstream would route everyone else through the proxy resolver.
        for path in [
            conf_path.clone(),
            PathBuf::from(format!("{}.new", conf_path.display())),
        ] {
            if fs::remove_file(&path).is_ok() {
                restart = true;
            }
        }
    } else {
        let conf = dnsmasq_conf_text(&primary, &fallbacks);
        restart = write_if_changed(&conf_path, &conf, 0o644);
    }
    let legacy = migrate_legacy_dns(ctx);
    let filter = manage_filter_aaaa(ctx);
    let cache = manage_dnsmasq_cache(ctx, true);
    let uci_dhcp_committed = legacy || filter || cache;
    if uci_dhcp_committed {
        // procd's config.change trigger restarts the full dnsmasq instance,
        // which also loads our drop-in — do not issue a competing restart.
        dnsmasq_settle_after_uci_commit(ctx);
    } else if restart || dnsmasq_pending_restart(ctx) {
        dnsmasq_restart(ctx);
    }
    Ok(())
}

fn dns_off(ctx: &Ctx) {
    dns_off_inner(ctx, true);
}

fn dns_off_inner(ctx: &Ctx, manage_filter: bool) {
    let conf_path = ctx.dnsmasq_conf_path();
    let mut changed = remove_legacy_dnsmasq_dropin(&conf_path);
    for path in [conf_path.clone(), PathBuf::from(format!("{}.new", conf_path.display()))] {
        if fs::remove_file(&path).is_ok() {
            changed = true;
        }
    }
    let legacy = migrate_legacy_dns(ctx);
    let filter = manage_filter && manage_filter_aaaa(ctx);
    let cache = manage_dnsmasq_cache(ctx, false);
    changed |= legacy || filter || cache;
    let core = core_dns_target(ctx).unwrap_or_else(|| "127.0.0.1:1053".to_string());
    let fallbacks = collect_fallbacks(ctx, &core, &core);
    write_guard_state(ctx, false, &core, &fallbacks);
    if legacy || filter || cache {
        dnsmasq_settle_after_uci_commit(ctx);
    } else if changed || dnsmasq_pending_restart(ctx) {
        dnsmasq_restart(ctx);
    }
}

// ------------------------------------------------------------------ nftables

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum NftKind {
    Redirect,
    Tproxy,
    Tun,
}

fn local_takeover_ready(ctx: &Ctx) -> bool {
    if !ctx.local_takeover {
        return false;
    }
    // The redirect loop only exists when the core routes its own packets back
    // into the OUTPUT chain, i.e. when `default_mark` differs from our mark.
    // If the document cannot be read (first start, core not running yet) keep
    // the previous behaviour and install the chain: the converter always pins
    // `default_mark` to 333, so the pessimistic choice would only disable the
    // feature for a document we generated ourselves.
    let mut readable = false;
    for path in [PathBuf::from("/tmp/flclash-singbox.json"), ctx.run_dir.join("singbox.json")] {
        if let Ok(text) = fs::read_to_string(&path) {
            if let Ok(value) = serde_json::from_str::<Value>(&text) {
                readable = true;
                let mark = value
                    .get("route")
                    .and_then(|route| route.get("default_mark"))
                    .and_then(Value::as_u64);
                if mark == Some(333) {
                    return true;
                }
            }
        }
    }
    if !readable {
        return true;
    }
    log("core default_mark is not 333; local takeover disabled to avoid a redirect loop");
    false
}

/// Ports the `common` policy proxies. Deliberately web-only: 53 belongs to the
/// DNS guard (a tproxy rule at filter/mangle priority would beat the nat
/// hijack), 22 is already an explicit SSH bypass, and mail/VoIP/P2P ports are
/// left to the kernel because tunnelling them breaks more than it fixes.
pub const COMMON_PORTS: [u16; 4] = [80, 443, 8080, 8443];

/// Effective proxy port set. An empty vector means "all ports".
fn proxy_ports(ctx: &Ctx) -> Vec<u16> {
    match ctx.port_mode.as_str() {
        "common" => COMMON_PORTS.to_vec(),
        "custom" => {
            let mut ports = ctx.port_list.clone();
            ports.sort_unstable();
            ports.dedup();
            if ports.is_empty() {
                log("port_mode=custom without port_list; falling back to all ports");
            }
            ports
        }
        _ => Vec::new(),
    }
}

/// nft `th dport` payload: a single range for "all", otherwise an inline set.
fn port_match(ports: &[u16]) -> String {
    if ports.is_empty() {
        return "1-65535".to_string();
    }
    let list = ports
        .iter()
        .map(|port| port.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    format!("{{ {list} }}")
}

fn acl_rules(ctx: &Ctx, proto: &str) -> Vec<String> {
    let mut out = vec![format!(
        "{proto} dport {} accept comment \"FlClash SSH bypass\"",
        ctx.ssh_port
    )];
    if ctx.acl.mode == "block" {
        for ip in &ctx.acl.ips {
            out.push(format!("ip saddr {ip} accept"));
        }
        for ip in &ctx.acl.ips6 {
            out.push(format!("ip6 saddr {ip} accept"));
        }
        for mac in &ctx.acl.macs {
            out.push(format!("ether saddr {mac} accept"));
        }
    }
    for cidr in &ctx.acl.bypass_cidrs {
        out.push(format!("ip daddr {cidr} accept"));
    }
    for cidr in &ctx.acl.bypass_cidrs6 {
        out.push(format!("ip6 daddr {cidr} accept"));
    }
    for port in &ctx.acl.bypass_ports {
        out.push(format!("{proto} dport {port} accept"));
    }
    out
}

fn acl_dns_rules(ctx: &Ctx) -> Vec<String> {
    let mut out = Vec::new();
    if ctx.acl.mode == "block" {
        for ip in &ctx.acl.ips {
            out.push(format!("ip saddr {ip} accept"));
        }
        for ip in &ctx.acl.ips6 {
            out.push(format!("ip6 saddr {ip} accept"));
        }
        for mac in &ctx.acl.macs {
            out.push(format!("ether saddr {mac} accept"));
        }
    }
    for cidr in &ctx.acl.bypass_cidrs {
        out.push(format!("ip daddr {cidr} accept"));
    }
    for cidr in &ctx.acl.bypass_cidrs6 {
        out.push(format!("ip6 daddr {cidr} accept"));
    }
    out
}

fn dns_hijack_rules(ctx: &Ctx) -> Vec<String> {
    let Some(core) = core_dns_target(ctx) else {
        return Vec::new();
    };
    // Prefer the failover guard so clients with a hard-coded resolver also
    // benefit from native-upstream fallback. This applies to every ACL mode:
    // in ACL mode dnsmasq stays native, but listed clients are still hijacked,
    // and pointing them straight at the core would black-hole their DNS while
    // the core restarts. If the API/guard is not running, redirect straight at
    // the core as a last resort.
    let target = if ctx.guard_alive() {
        ctx.guard_target().unwrap_or_else(|| core.clone())
    } else {
        core.clone()
    };
    let Some((_, dns_port)) = split_host_port(&target) else {
        return Vec::new();
    };
    let lan = nft_if_list(&ctx.lan_ifs);
    let emit = |out: &mut Vec<String>, prefix: &str| {
        out.push(format!(
            "iifname {{ {lan} }} {prefix} ip daddr @private_v4 accept"
        ));
        out.push(format!(
            "iifname {{ {lan} }} {prefix} ct original ip daddr @private_v4 accept"
        ));
        out.push(format!(
            "iifname {{ {lan} }} {prefix} udp dport 53 redirect to :{dns_port}"
        ));
        out.push(format!(
            "iifname {{ {lan} }} {prefix} tcp dport 53 redirect to :{dns_port}"
        ));
        if ctx.ipv6_mode == "proxy" {
            out.push(format!(
                "iifname {{ {lan} }} {prefix} ip6 daddr @private_v6 accept"
            ));
            out.push(format!(
                "iifname {{ {lan} }} {prefix} meta nfproto ipv6 udp dport 53 redirect to :{dns_port}"
            ));
            out.push(format!(
                "iifname {{ {lan} }} {prefix} meta nfproto ipv6 tcp dport 53 redirect to :{dns_port}"
            ));
        }
    };
    let mut out = Vec::new();
    if ctx.acl.mode != "allow" {
        emit(&mut out, "");
        return out;
    }
    let mut listed = false;
    for ip in &ctx.acl.ips {
        emit(&mut out, &format!("ip saddr {ip}"));
        listed = true;
    }
    for ip in &ctx.acl.ips6 {
        emit(&mut out, &format!("ip6 saddr {ip}"));
        listed = true;
    }
    for mac in &ctx.acl.macs {
        emit(&mut out, &format!("ether saddr {mac}"));
        listed = true;
    }
    if !listed {
        log("acl_mode=allow but client list is empty; DNS falls back to all");
        emit(&mut out, "");
    }
    out
}

/// TCP escape rule lines for IPs whose direct dial timed out. Used inline by
/// the REDIRECT nat chain and by a dedicated nat prerouting chain in TPROXY
/// mode (a filter/mangle chain cannot emit a redirect verdict).
fn escape_tcp_rules(ctx: &Ctx) -> Vec<String> {
    let lan = nft_if_list(&ctx.lan_ifs);
    let ports = port_match(&proxy_ports(ctx));
    let rule = format!(
        "ip daddr @failed_direct_v4 tcp dport {ports} redirect to :{ESCAPE_PORT_DEFAULT}"
    );
    let mut out = Vec::new();
    if ctx.acl.mode != "allow" {
        out.push(format!("iifname {{ {lan} }} {rule}"));
        return out;
    }
    for ip in &ctx.acl.ips {
        out.push(format!("iifname {{ {lan} }} ip saddr {ip} {rule}"));
    }
    for mac in &ctx.acl.macs {
        out.push(format!("iifname {{ {lan} }} ether saddr {mac} {rule}"));
    }
    if out.is_empty() {
        log("acl_mode=allow but client list is empty; TCP escape falls back to all");
        out.push(format!("iifname {{ {lan} }} {rule}"));
    }
    out
}

fn intercept_rules(ctx: &Ctx, proto: &str) -> Vec<String> {
    let lan = nft_if_list(&ctx.lan_ifs);
    let ports = port_match(&proxy_ports(ctx));
    let escape_tail = if proto == "tcp" && ctx.mode != "tproxy" {
        Some(format!(
            "ip daddr @failed_direct_v4 tcp dport {ports} redirect to :{ESCAPE_PORT_DEFAULT}"
        ))
    } else {
        None
    };
    let tail = if proto == "tcp" {
        if ctx.mode == "tproxy" {
            format!(
                "ip daddr != @private_v4 ip daddr != @failed_direct_v4 tcp dport {ports} meta mark set {FWMARK} tproxy ip to 127.0.0.1:{} accept",
                ctx.tproxy_port
            )
        } else {
            format!(
                "ip daddr != @private_v4 tcp dport {ports} redirect to :{}",
                ctx.redir_port
            )
        }
    } else {
        format!(
            "ip daddr != @private_v4 meta l4proto udp udp dport {ports} meta mark set {FWMARK} tproxy ip to 127.0.0.1:{} accept",
            ctx.tproxy_port
        )
    };
    // DNS servers pass through un-intercepted (client Private DNS/DoT
    // resolvers refuse a dial from the proxy exit; see dns_server_ips).
    // The set only exists when the list is non-empty, so gate the rule too.
    let mut out: Vec<String> = Vec::new();
    if !ctx.dns_ips.is_empty() {
        out.push(format!("iifname {{ {lan} }} ip daddr @dns_servers accept"));
    }
    let push_scope = |out: &mut Vec<String>, prefix: &str| {
        if let Some(escape) = &escape_tail {
            out.push(format!("{prefix} {escape}"));
        }
        out.push(format!("{prefix} {tail}"));
    };
    if ctx.acl.mode != "allow" {
        push_scope(&mut out, &format!("iifname {{ {lan} }}"));
        return out;
    }
    for ip in &ctx.acl.ips {
        push_scope(&mut out, &format!("iifname {{ {lan} }} ip saddr {ip}"));
    }
    for mac in &ctx.acl.macs {
        push_scope(&mut out, &format!("iifname {{ {lan} }} ether saddr {mac}"));
    }
    if out.is_empty() {
        log("acl_mode=allow but client list is empty; falling back to all");
        push_scope(&mut out, &format!("iifname {{ {lan} }}"));
    }
    out
}

fn intercept_rules6(ctx: &Ctx, proto: &str) -> Vec<String> {
    if ctx.ipv6_mode != "proxy" {
        return Vec::new();
    }
    let lan = nft_if_list(&ctx.lan_ifs);
    let ports = port_match(&proxy_ports(ctx));
    let tail = if proto == "tcp" {
        if ctx.mode == "tproxy" {
            format!(
                "ip6 daddr != @private_v6 tcp dport {ports} meta mark set {FWMARK} tproxy ip6 to [::1]:{} accept",
                ctx.tproxy_port
            )
        } else {
            format!(
                "ip6 daddr != @private_v6 tcp dport {ports} redirect to :{}",
                ctx.redir_port
            )
        }
    } else {
        format!(
            "ip6 daddr != @private_v6 meta l4proto udp udp dport {ports} meta mark set {FWMARK} tproxy ip6 to [::1]:{} accept",
            ctx.tproxy_port
        )
    };
    // DNS servers pass through un-intercepted (IPv6 mirror of the v4 rule).
    let mut out: Vec<String> = Vec::new();
    if !ctx.dns_ips6.is_empty() {
        out.push(format!("iifname {{ {lan} }} ip6 daddr @dns_servers6 accept"));
    }
    if ctx.acl.mode != "allow" {
        out.push(format!("iifname {{ {lan} }} {tail}"));
        return out;
    }
    for ip in &ctx.acl.ips6 {
        out.push(format!("iifname {{ {lan} }} ip6 saddr {ip} {tail}"));
    }
    for mac in &ctx.acl.macs {
        out.push(format!("iifname {{ {lan} }} ether saddr {mac} {tail}"));
    }
    if out.is_empty() {
        log("acl_mode=allow has no IPv6 client entry; IPv6 stays direct");
    }
    out
}

fn quic_rules(ctx: &Ctx) -> Vec<String> {
    let lan = nft_if_list(&ctx.lan_ifs);
    // QUIC policy only matters when 443 is actually proxied; otherwise
    // rejecting UDP/443 would break the site without giving it a proxy path.
    let ports = proxy_ports(ctx);
    if !ports.is_empty() && !ports.contains(&443) {
        return Vec::new();
    }
    match ctx.quic.as_str() {
        "reject" => vec![format!(
            "iifname {{ {lan} }} meta l4proto udp udp dport 443 reject"
        )],
        "bypass" => vec![format!(
            "iifname {{ {lan} }} meta l4proto udp udp dport 443 accept"
        )],
        _ => Vec::new(),
    }
}

fn push_chain(out: &mut String, name: &str, kind: &str, hook: &str, priority: &str, rules: &[String]) {
    out.push_str(&format!(
        "\tchain {name} {{\n\t\ttype {kind} hook {hook} priority {priority}; policy accept;\n"
    ));
    for rule in rules {
        out.push_str(&format!("\t\t{rule}\n"));
    }
    out.push_str("\t}\n");
}

fn output_chain_rules(ctx: &Ctx) -> Vec<String> {
    let mut rules = vec![
        format!("meta mark {CORE_MARK} accept"),
        "ct direction reply accept".to_string(),
        "ip daddr @private_v4 accept".to_string(),
        "ct original ip daddr @private_v4 accept".to_string(),
    ];
    if ctx.ipv6_mode == "proxy" {
        rules.push("ip6 daddr @private_v6 accept".to_string());
        rules.push("ct original ip6 daddr @private_v6 accept".to_string());
        rules.push(format!(
            "ip6 daddr != @private_v6 meta l4proto tcp redirect to :{}",
            ctx.redir_port
        ));
    }
    rules.push(format!(
        "tcp dport {} accept comment \"FlClash SSH bypass\"",
        ctx.ssh_port
    ));
    rules.push("tcp dport 53 accept".to_string());
    rules.push(format!("tcp dport {} accept", ctx.redir_port));
    rules.push(format!("tcp dport {} accept", ctx.tproxy_port));
    rules.push(format!(
        "meta nfproto ipv4 meta l4proto tcp redirect to :{}",
        ctx.redir_port
    ));
    rules
}

fn render_nft(ctx: &Ctx, kind: NftKind) -> String {
    let mut out = format!("table inet {TABLE} {{\n");
    let mut private_v6 = PRIVATE_V6.to_string();
    for cidr in &ctx.lan_v6_cidrs {
        if valid_ipv6_cidr(cidr) && !private_v6.split(", ").any(|existing| existing == cidr) {
            private_v6.push_str(", ");
            private_v6.push_str(cidr);
        }
    }

    out.push_str(&format!(
        "\tset private_v4 {{ type ipv4_addr; flags interval; elements = {{ {PRIVATE_V4} }} }}\n"
    ));
    out.push_str(&format!(
        "\tset private_v6 {{ type ipv6_addr; flags interval; auto-merge; elements = {{ {private_v6} }} }}\n"
    ));
    // Populated dynamically from core DIRECT-dial timeouts by
    // `mark_failed_direct_ip`; elements expire on their own after the
    // configured failed-IP TTL.
    out.push_str("\tset failed_direct_v4 { type ipv4_addr; flags timeout; }\n");
    if !ctx.dns_ips.is_empty() {
        let elements = ctx.dns_ips.join(", ");
        if !elements.is_empty() {
            out.push_str(&format!(
                "\tset dns_servers {{ type ipv4_addr; flags interval; elements = {{ {} }} }}\n",
                elements
            ));
        }
    }
    if !ctx.dns_ips6.is_empty() {
        let elements = ctx.dns_ips6.join(", ");
        if !elements.is_empty() {
            out.push_str(&format!(
                "\tset dns_servers6 {{ type ipv6_addr; flags interval; auto-merge; elements = {{ {} }} }}\n",
                elements
            ));
        }
    }

    if kind != NftKind::Tun {
        let mut dns_rules = acl_dns_rules(ctx);
        dns_rules.extend(dns_hijack_rules(ctx));
        push_chain(
            &mut out,
            "prerouting_dns",
            "nat",
            "prerouting",
            "dstnat - 10",
            &dns_rules,
        );

        let mut tcp_rules = acl_rules(ctx, "tcp");
        tcp_rules.extend(intercept_rules(ctx, "tcp"));
        tcp_rules.extend(intercept_rules6(ctx, "tcp"));
        if kind == NftKind::Tproxy {
            push_chain(
                &mut out,
                "prerouting_tcp_tproxy",
                "filter",
                "prerouting",
                "mangle - 10",
                &tcp_rules,
            );
            // TPROXY filter chains cannot redirect; let failed-DIRECT IPv4 TCP
            // traverse to a nat prerouting chain that redirects it to escape-in.
            let escape_rules = escape_tcp_rules(ctx);
            if !escape_rules.is_empty() {
                push_chain(
                    &mut out,
                    "prerouting_escape",
                    "nat",
                    "prerouting",
                    "dstnat + 10",
                    &escape_rules,
                );
            }
        } else {
            push_chain(
                &mut out,
                "prerouting_tcp",
                "nat",
                "prerouting",
                "dstnat + 10",
                &tcp_rules,
            );
        }

        let mut udp_rules = acl_rules(ctx, "udp");
        udp_rules.extend(quic_rules(ctx));
        udp_rules.extend(intercept_rules(ctx, "udp"));
        udp_rules.extend(intercept_rules6(ctx, "udp"));
        push_chain(
            &mut out,
            "prerouting_udp",
            "filter",
            "prerouting",
            "mangle - 10",
            &udp_rules,
        );

        if ctx.ipv6_mode == "off" {
            push_chain(
                &mut out,
                "v6_block",
                "filter",
                "forward",
                "filter",
                &[
                    "ct state established,related accept".to_string(),
                    "ip6 daddr @private_v6 accept".to_string(),
                    "ct original ip6 daddr @private_v6 accept".to_string(),
                    "ip6 daddr != @private_v6 reject with icmpv6 type admin-prohibited comment \"FlClash IPv6 leak guard\""
                        .to_string(),
                ],
            );
            push_chain(
                &mut out,
                "v6_output_guard",
                "filter",
                "output",
                "filter",
                &[
                    "ct state established,related accept".to_string(),
                    "ct direction reply accept".to_string(),
                    // Health probes (e.g. h5000m-netmode WAN/modem reachability)
                    // use raw ICMPv6 echo sockets that cannot carry the core mark;
                    // let echo through so the guard only blocks leaked payload traffic.
                    "icmpv6 type { echo-request, echo-reply } accept".to_string(),
                    "oif lo accept".to_string(),
                    "ip6 daddr @private_v6 accept".to_string(),
                    "ct original ip6 daddr @private_v6 accept".to_string(),
                    format!("meta mark {CORE_MARK} accept"),
                    "ip6 daddr != @private_v6 reject with icmpv6 type admin-prohibited comment \"FlClash IPv6 local leak guard\""
                        .to_string(),
                ],
            );
        }
    }

    // DNS upstream DoH/DoT endpoints must bypass the local OUTPUT takeover:
    // resolver traffic from dnsmasq carries no CORE_MARK and would otherwise be
    // redirected into the proxy port, losing the upstream connection. Mark it
    // in the OUTPUT mangle hook, which runs before the nat OUTPUT chain below.
    if !ctx.dns_ips.is_empty() || !ctx.dns_ips6.is_empty() {
        let mut dns_direct = Vec::new();
        if !ctx.dns_ips.is_empty() {
            dns_direct.push(format!(
                "ip daddr @dns_servers tcp dport {{ 443, 853 }} meta mark set {CORE_MARK} comment \"FlClash DNS upstream direct\""
            ));
        }
        if !ctx.dns_ips6.is_empty() {
            dns_direct.push(format!(
                "ip6 daddr @dns_servers6 tcp dport {{ 443, 853 }} meta mark set {CORE_MARK} comment \"FlClash DNS upstream direct v6\""
            ));
        }
        // Domain-based DoT upstreams (e.g. tls://dot.pub) resolve to IPs that
        // never enter the static @dns_servers set, so their :853 connections
        // would fall through to the OUTPUT redirect and loop back into the
        // proxy. TCP/853 is reserved for DNS-over-TLS; mark it unconditionally.
        dns_direct.push(format!(
            "tcp dport 853 meta mark set {CORE_MARK} comment \"FlClash DoT upstream direct\""
        ));
        push_chain(
            &mut out,
            "output_dns_direct",
            "filter",
            "output",
            "mangle - 10",
            &dns_direct,
        );
    }

    if local_takeover_ready(ctx) {
        push_chain(
            &mut out,
            "output_tcp",
            "nat",
            "output",
            "dstnat - 10",
            &output_chain_rules(ctx),
        );
    }
    out.push_str("}\n");
    out
}

fn nft_table_exists(ctx: &Ctx) -> bool {
    run_ok(&ctx.nft(), &["list", "table", "inet", TABLE])
}

/// `nft -c -f` a candidate ruleset without touching the live table. Kept
/// separate from `nft_apply` so callers can validate BEFORE tearing down the
/// running rules: on snapshot kernels a set/chain syntax the current nft does
/// not accept would otherwise leave the router with no proxy rules at all.
fn nft_validate(ctx: &Ctx, ruleset: &str) -> bool {
    if dryrun() || std::env::var("FLCLASH_NFT_VALIDATE").map(|v| v == "0").unwrap_or(false) {
        // dry-run and the explicit development escape hatch skip validation.
        return true;
    }
    match run_stdin(&ctx.nft(), &["-c", "-f", "-"], ruleset.as_bytes()) {
        Some(output) if output.status.success() => true,
        Some(output) => {
            log(&format!(
                "nft dry-run FAILED; refusing to apply ruleset: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
            false
        }
        None => {
            log("cannot execute nft; is kmod-nftables installed?");
            false
        }
    }
}

fn nft_apply(ctx: &Ctx, ruleset: &str) -> bool {
    if dryrun() {
        return true;
    }
    match run_stdin(&ctx.nft(), &["-f", "-"], ruleset.as_bytes()) {
        Some(output) if output.status.success() => true,
        Some(output) => {
            log(&format!(
                "nft apply failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
            false
        }
        None => false,
    }
}

/// Public IPv4 only: private/CGNAT/multicast destinations must never be
/// pulled into the proxy escape set.
fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let shared = octets[0] == 100 && (64..=127).contains(&octets[1]);
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || shared
        || octets[0] == 0
        || octets[0] >= 224)
}

/// Last time each IPv4 was pushed into the nft `failed_direct_v4` set, so a
/// burst of identical timeout lines does not fork nft for every packet.
/// Module-level so `clear_failed_direct_ips` can reset it when the set is
/// flushed on a DNS cache clear or an upstream-outage storm.
static FAILED_DIRECT_MARKED: OnceLock<Mutex<std::collections::HashMap<Ipv4Addr, Instant>>> =
    OnceLock::new();

/// Empties the nft `failed_direct_v4` escape set and forgets the refresh
/// cache, so a subsequent failure of the same IP is re-added immediately.
pub fn clear_failed_direct_ips() {
    if dryrun() {
        return;
    }
    let _ = run(
        &nft_bin(),
        &["flush", "set", "inet", TABLE, "failed_direct_v4"],
    );
    if let Some(marked) = FAILED_DIRECT_MARKED.get() {
        if let Ok(mut map) = marked.lock() {
            map.clear();
        }
    }
}

/// Steers LAN connections to a DIRECT-dial timeout IP into the `escape-in`
/// inbound for `ttl_secs`. The nft set element expires automatically, so a
/// recovered route takes over again without an explicit cleanup.
pub fn mark_failed_direct_ip(ip: IpAddr, ttl_secs: u64) {
    let IpAddr::V4(v4) = ip else {
        return;
    };
    if ttl_secs == 0 || dryrun() || !is_public_ipv4(v4) {
        return;
    }
    let marked = FAILED_DIRECT_MARKED.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
    let now = Instant::now();
    // A burst of identical timeout lines must not fork nft per packet; refresh
    // just before the element expires so an ongoing failure stays escaped.
    let refresh_after = Duration::from_secs(ttl_secs.saturating_sub(10).max(1));
    {
        let Ok(map) = marked.lock() else {
            return;
        };
        if let Some(last) = map.get(&v4) {
            if now.duration_since(*last) < refresh_after {
                return;
            }
        }
    }
    let timeout = format!("{ttl_secs}s");
    let address = v4.to_string();
    let ok = run(
        &nft_bin(),
        &[
            "add",
            "element",
            "inet",
            TABLE,
            "failed_direct_v4",
            "{",
            &address,
            "timeout",
            &timeout,
            "}",
        ],
    )
    .map(|output| output.status.success())
    .unwrap_or(false);
    if let Ok(mut map) = marked.lock() {
        if map.len() >= 4096 {
            map.clear();
        }
        map.insert(v4, now);
    }
    if !ok {
        log(&format!("failed to escape direct-timeout IP {address}"));
    }
}

fn rules_signature(ctx: &Ctx, kind: NftKind, ruleset: &str) -> String {
    let mut hasher = DefaultHasher::new();
    kind.hash(&mut hasher);
    ctx.mode.hash(&mut hasher);
    ctx.ipv6_mode.hash(&mut hasher);
    ctx.quic.hash(&mut hasher);
    ctx.acl.mode.hash(&mut hasher);
    ctx.acl.ips.hash(&mut hasher);
    ctx.acl.ips6.hash(&mut hasher);
    ctx.acl.macs.hash(&mut hasher);
    ctx.acl.bypass_cidrs.hash(&mut hasher);
    ctx.acl.bypass_ports.hash(&mut hasher);
    ctx.lan_ifs.hash(&mut hasher);
    ctx.lan_v6_cidrs.hash(&mut hasher);
    ruleset.hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

fn apply_plan(ctx: &Ctx, kind: NftKind) -> bool {
    let ruleset = render_nft(ctx, kind);
    let signature = rules_signature(ctx, kind, &ruleset);
    let table_exists = nft_table_exists(ctx);
    if table_exists {
        let current = fs::read_to_string(ctx.rules_sig_path()).unwrap_or_default();
        if current.trim() == signature {
            return true;
        }
    }
    // Validate first, then tear down. A candidate that the local nft rejects
    // must never cost us the running table: otherwise a bad render (or an
    // older snapshot nft without a syntax we emit) drops all proxy rules with
    // nothing to replace them.
    if !nft_validate(ctx, &ruleset) {
        return false;
    }
    if table_exists {
        let _ = run(&ctx.nft(), &["delete", "table", "inet", TABLE]);
    }
    if !nft_apply(ctx, &ruleset) {
        return false;
    }
    let _ = write_atomic(&ctx.rules_sig_path(), &signature, 0o600);
    true
}

fn clear_fwmark_rules() {
    for family in [&["rule"][..], &["-6", "rule"][..]] {
        for _ in 0..16 {
            let mut args = family.to_vec();
            args.extend_from_slice(&["del", "fwmark", FWMARK, "table", "100"]);
            if !run_ok("ip", &args) {
                break;
            }
        }
    }
}

/// Installs the fwmark policy route TPROXY needs. Returns false when the rule
/// could not be added (an existing rule is cleared first, so this is a real
/// failure and not a duplicate).
fn setup_policy_routing(ctx: &Ctx) -> bool {
    clear_fwmark_rules();
    let ok = run("ip", &["rule", "add", "fwmark", FWMARK, "table", "100"])
        .map(|out| out.status.success())
        .unwrap_or(false);
    let _ = run(
        "ip",
        &["route", "replace", "local", "default", "dev", "lo", "table", "100"],
    );
    if ctx.ipv6_mode == "proxy" {
        let _ = run(
            "ip",
            &["-6", "rule", "add", "fwmark", FWMARK, "table", "100"],
        );
        let _ = run(
            "ip",
            &[
                "-6", "route", "replace", "local", "default", "dev", "lo", "table", "100",
            ],
        );
    }
    if !ok {
        log("failed to add the TPROXY fwmark rule; refusing to half-apply the takeover");
    }
    ok
}

fn rules_off(ctx: &Ctx) {
    let _ = run(&ctx.nft(), &["delete", "table", "inet", TABLE]);
    clear_fwmark_rules();
    let _ = run(
        "ip",
        &["route", "del", "local", "default", "dev", "lo", "table", "100"],
    );
    let _ = run(
        "ip",
        &[
            "-6", "route", "del", "local", "default", "dev", "lo", "table", "100",
        ],
    );
    let _ = fs::remove_file(ctx.lan_sig_path());
    let _ = fs::remove_file(ctx.rules_sig_path());
    let _ = fs::remove_file(tun_fallback_path(ctx));
    fw4_input_off(ctx);
}

/// Removes only artifacts this plugin owns. The old purge returned early when
/// any mihomo/sing-box process existed (including another addon's), so a
/// stopped core could leave `inet flclash` and fwmark policy rules behind
/// forever. Owned objects are always deleted; shared identifiers are left to
/// a running foreign core.
fn purge_own_artifacts(ctx: &Ctx) {
    let _ = run(&ctx.nft(), &["delete", "table", "inet", TABLE]);
    clear_fwmark_rules();
    let _ = run(
        "ip",
        &["route", "del", "local", "default", "dev", "lo", "table", "100"],
    );
    let _ = run(
        "ip",
        &[
            "-6", "route", "del", "local", "default", "dev", "lo", "table", "100",
        ],
    );
    if !core_other_running(ctx) && !core_alive(ctx) && !core_proc_ours(ctx) {
        for _ in 0..4 {
            if !run_ok("ip", &["rule", "del", "fwmark", CORE_MARK, "table", "2022"]) {
                break;
            }
        }
        for _ in 0..4 {
            if !run_ok(
                "ip",
                &["-6", "rule", "del", "fwmark", CORE_MARK, "table", "2022"],
            ) {
                break;
            }
        }
        let _ = run("ip", &["route", "flush", "table", "2022"]);
        let _ = run("ip", &["-6", "route", "flush", "table", "2022"]);
        // 1.x could have installed `inet mihomo`; removing it here is a
        // migration step, not a supported code path.
        let _ = run(&ctx.nft(), &["delete", "table", "inet", "mihomo"]);
        // sing-box's auto_redirect table. Only removed when no core at all is
        // running (the guard above), so another addon's sing-box is safe.
        let _ = run(&ctx.nft(), &["delete", "table", "inet", "sing-box"]);
        // mihomo's explicit TUN device; sing-box removes its own tun when the
        // process dies, so it is deliberately not touched here.
        let _ = run("ip", &["link", "del", "Meta"]);
        // Stale sing-box document: core_dns_target() must not report a DNS
        // listener from a stopped core.
        let _ = fs::remove_file("/tmp/flclash-singbox.json");
    }
    let _ = fs::remove_file(ctx.rules_sig_path());
    let _ = fs::remove_file(ctx.lan_sig_path());
    let _ = fs::remove_file(core_down_marker(ctx));
}

// ------------------------------------------------------------------- fw4

/// Renders the fw4 include. Returns `(changed, ok)`: `ok` is false only when the
/// file could not be brought to the desired content.
fn fw4_input_render(ctx: &Ctx, on: bool) -> (bool, bool) {
    let lan = nft_if_list(&ctx.lan_ifs);
    let mut content = String::new();
    if on {
        content.push_str(&format!(
            "meta mark {FWMARK} accept comment \"FlClash TPROXY Accept\"\n\
             iifname {{ {lan} }} ct status dnat meta l4proto {{ tcp, udp }} th dport {{ {}, {}, {} }} accept comment \"FlClash Redirect Accept\"\n",
            ctx.redir_port, ctx.dns_port, ESCAPE_PORT_DEFAULT
        ));
    }
    // Owned proxy/DNS/guard ports must never be reachable from WAN, whether
    // the takeover is on or off: the DNS guard listens even while the proxy is
    // disabled, so an `input ACCEPT` WAN zone would otherwise expose an open
    // resolver. Only the WebUI/API port follows the explicit WAN switch.
    let mut ports = vec![
        ctx.mixed_port.to_string(),
        ctx.redir_port.to_string(),
        ctx.tproxy_port.to_string(),
        ESCAPE_PORT_DEFAULT.to_string(),
        ctx.dns_port.to_string(),
    ];
    if ctx.guard_port != ctx.dns_port {
        ports.push(ctx.guard_port.to_string());
    }
    if !ctx.webui_wan {
        ports.push(ctx.api_port.to_string());
    }
    content.push_str(&format!(
        "iifname != {{ {lan} }} iifname != \"lo\" meta l4proto {{ tcp, udp }} th dport {{ {} }} reject comment \"FlClash WAN Proxy Guard\"\n",
        ports.join(", ")
    ));
    let path = ctx.fw4_include();
    if write_if_changed(&path, &content, 0o600) {
        return (true, true);
    }
    // write_if_changed() also returns false when the file already holds this
    // exact content — the normal steady state of the 60 s converge loop. That
    // is success, not a failure.
    let ok = fs::read_to_string(&path)
        .map(|current| current == content)
        .unwrap_or(false);
    (false, ok)
}

fn fw4_reload() -> bool {
    if dryrun() {
        return true;
    }
    if Command::new("fw4").arg("-h").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok() {
        if Path::new("/var/run/fw4.state").exists() && run_ok("fw4", &["reload"]) {
            return true;
        }
        if run_ok("fw4", &["restart"]) {
            return true;
        }
    }
    if Path::new("/etc/init.d/firewall").exists()
        && run_ok("/etc/init.d/firewall", &["restart"])
    {
        return true;
    }
    log("could not reload fw4; WAN proxy guard may be missing");
    false
}

/// Marker set when the include changed but its fw4 reload did not succeed.
/// While it exists the converge loop retries the reload: a failed reload after
/// a port change leaves the OLD guard rule live (same comment, stale ports),
/// so "guard comment present" alone cannot mean the latest include is applied.
fn fw4_reload_pending(ctx: &Ctx) -> PathBuf {
    ctx.run_dir.join(".fw4-reload-pending")
}

/// Decide whether this tick must (re)load fw4. `guard_live` is lazy so the nft
/// probe is skipped once `changed` or `pending` already forces a reload.
fn fw4_should_reload(changed: bool, pending: bool, guard_live: impl FnOnce() -> bool) -> bool {
    changed || pending || !guard_live()
}

/// Reload fw4 and persist the outcome via the pending marker. The marker is
/// cleared only after a successful reload, so a failure is retried on the next
/// converge tick instead of degrading into a "guard is live" false positive.
fn fw4_reload_with_pending(pending: &Path) -> bool {
    if fw4_reload() {
        let _ = fs::remove_file(pending);
        true
    } else {
        if let Some(parent) = pending.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(pending, "");
        false
    }
}

/// Returns false when the fw4 include or its reload failed: the takeover still
/// works, but the WAN-side guard (proxy/DNS/API ports) is not installed and the
/// caller must surface that.
fn fw4_input_on(ctx: &Ctx) -> bool {
    fw4_legacy_cleanup(ctx);
    let (changed, ok) = fw4_input_render(ctx, true);
    if !ok {
        return false;
    }
    let pending = fw4_reload_pending(ctx);
    if fw4_should_reload(changed, pending.exists(), || fw4_guard_live(ctx)) {
        return fw4_reload_with_pending(&pending);
    }
    // Steady state: include unchanged, no failed reload pending, guard live.
    // Skipping the reload here removes the 60 s "WAN guard is missing" false
    // alarm without hiding a genuinely missing guard.
    true
}

fn fw4_input_off(ctx: &Ctx) {
    fw4_legacy_cleanup(ctx);
    let (changed, _ok) = fw4_input_render(ctx, false);
    let pending = fw4_reload_pending(ctx);
    // Keep the off-state "reload only when the include changed" behaviour, but
    // still retry a reload that failed earlier (its guard-port rules may be
    // stale). Success clears the marker; steady state never reloads.
    if changed || pending.exists() {
        fw4_reload_with_pending(&pending);
    }
}

/// True when the "FlClash WAN Proxy Guard" rule is live in fw4's input chain.
/// NOTE: this only checks the comment, not the rule's ports. It must not be
/// used alone to conclude the latest include is applied — a failed reload
/// leaves the stale (old-port) rule with the same comment in place.
fn fw4_guard_live(ctx: &Ctx) -> bool {
    run(&ctx.nft(), &["list", "chain", "inet", "fw4", "input"])
        .map(|output| {
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains("FlClash WAN Proxy Guard")
        })
        .unwrap_or(false)
}

fn fw4_legacy_cleanup(ctx: &Ctx) {
    let marker = ctx.run_dir.join(".legacy-cleaned");
    if marker.exists() {
        return;
    }
    let _ = fs::create_dir_all(&ctx.run_dir);
    if let Some(output) = run(&ctx.nft(), &["-a", "list", "chain", "inet", "fw4", "input"]) {
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                if !(line.contains("FlClash Redirect Accept")
                    || line.contains("FlClash TPROXY Accept")
                    || line.contains("FlClash WAN Proxy Guard"))
                {
                    continue;
                }
                if let Some(handle) = line.split_whitespace().last() {
                    let _ = run(
                        &ctx.nft(),
                        &["delete", "rule", "inet", "fw4", "input", "handle", handle],
                    );
                }
            }
        }
    }
    // The persistent include must never disappear while /etc/config/firewall
    // still references it (service stop, package upgrade). Truncate it into a
    // valid empty nftables file instead of unlinking it.
    let include = ctx.fw4_include();
    if !write_atomic(&include, "", 0o600) {
        let _ = fs::create_dir_all(include.parent().unwrap_or(Path::new("/etc/flclash")));
        let _ = fs::write(&include, "");
    }
    let _ = fs::write(&marker, "");
}

/// mihomo inserts `!mihomo: Accept traffic from tun` into fw4's input chain.
/// Those rules survive a normal stop and must be removed once TUN is gone.
fn fw4_cleanup_core_rules(ctx: &Ctx) {
    let Some(output) = run(&ctx.nft(), &["-a", "list", "chain", "inet", "fw4", "input"]) else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        if !line.contains("!mihomo:") {
            continue;
        }
        if let Some(handle) = line.split_whitespace().last() {
            let _ = run(
                &ctx.nft(),
                &["delete", "rule", "inet", "fw4", "input", "handle", handle],
            );
        }
    }
}

// --------------------------------------------------------------- offload

fn offload_guard(ctx: &Ctx) -> bool {
    if ctx
        .flclash
        .get("proxy", "auto_disable_offload")
        .map(|v| v == "0")
        .unwrap_or(false)
    {
        return false;
    }
    if ctx
        .flclash
        .get("proxy", "offload_disabled_by_us")
        .map(|v| v == "1")
        .unwrap_or(false)
    {
        return false;
    }
    if ctx
        .flclash
        .get("proxy", "offload_saved")
        .map(|v| v == "1")
        .unwrap_or(false)
        == false
    {
        let _ = uci_set("flclash.proxy.offload_saved", "1");
        for opt in ["flow_offloading", "flow_offloading_hw"] {
            let _ = uci_delete(&format!("flclash.proxy.saved_{opt}"));
            if let Some(value) = ctx.firewall.get("@defaults[0]", opt) {
                if !value.trim().is_empty() {
                    let _ = uci_set(&format!("flclash.proxy.saved_{opt}"), value.trim());
                }
            }
        }
        uci_commit("flclash");
    }
    let mut changed = false;
    for opt in ["flow_offloading", "flow_offloading_hw"] {
        if let Some(current) = ctx.firewall.get("@defaults[0]", opt) {
            if !current.trim().is_empty() && current.trim() != "0" {
                changed |= uci_set(&format!("firewall.@defaults[0].{opt}"), "0");
            }
        }
    }
    if changed {
        let _ = uci_set("flclash.proxy.offload_disabled_by_us", "1");
        uci_commit("firewall");
        uci_commit("flclash");
        fw4_reload();
        log("flow offloading disabled while transparent proxy is active");
    }
    changed
}

fn offload_restore(ctx: &Ctx) {
    if ctx
        .flclash
        .get("proxy", "offload_saved")
        .map(|v| v == "1")
        .unwrap_or(false)
        == false
    {
        return;
    }
    let mut changed = false;
    for opt in ["flow_offloading", "flow_offloading_hw"] {
        let saved = ctx.flclash.get("proxy", &format!("saved_{opt}")).unwrap_or_default();
        let current = ctx.firewall.get("@defaults[0]", opt).unwrap_or_default();
        if current.is_empty() || current == "0" || current == saved {
            if !saved.is_empty() && current != saved {
                changed |= uci_set(&format!("firewall.@defaults[0].{opt}"), &saved);
            } else if saved.is_empty() && !current.is_empty() {
                changed |= uci_delete(&format!("firewall.@defaults[0].{opt}"));
            }
        } else {
            log(&format!("keeping user-selected {opt}={current}"));
        }
        let _ = uci_delete(&format!("flclash.proxy.saved_{opt}"));
    }
    let _ = uci_delete("flclash.proxy.offload_saved");
    let _ = uci_delete("flclash.proxy.offload_disabled_by_us");
    if ctx
        .flclash
        .get("proxy", "bridger_saved")
        .map(|v| v == "1")
        .unwrap_or(false)
    {
        let _ = uci_delete("flclash.proxy.bridger_saved");
        if Path::new("/etc/init.d/bridger").exists() {
            let _ = run("/etc/init.d/bridger", &["enable"]);
            let _ = run("/etc/init.d/bridger", &["start"]);
            log("bridger restored after proxy stop");
        }
    }
    uci_commit("flclash");
    if changed {
        uci_commit("firewall");
        fw4_reload();
        log("flow offloading restored after proxy stop");
    }
}

// ---------------------------------------------------------------- lifecycle

fn tun_enabled(ctx: &Ctx) -> bool {
    yaml_top_bool(&ctx.config_path, "tun", false)
}

fn tun_active(ctx: &Ctx) -> bool {
    // The interface name is configurable, so honour the generated document
    // before falling back to the two sing-box defaults.
    let mut names = vec!["sing-box".to_string(), "singtun0".to_string()];
    for path in [PathBuf::from("/tmp/flclash-singbox.json"), ctx.run_dir.join("singbox.json")] {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        if let Some(inbounds) = value.get("inbounds").and_then(Value::as_array) {
            for inbound in inbounds {
                if inbound.get("type").and_then(Value::as_str) != Some("tun") {
                    continue;
                }
                if let Some(name) = inbound.get("interface_name").and_then(Value::as_str) {
                    if valid_ifname(name) {
                        names.push(name.to_string());
                    }
                }
            }
        }
    }
    for name in names {
        if Path::new(&format!("/sys/class/net/{name}")).exists() {
            return true;
        }
    }
    // `auto_redirect` installs its own nftables table; if the device exists but
    // sysfs is slow, the table is the second witness.
    run_ok(&ctx.nft(), &["list", "table", "inet", "sing-box"])
}

fn tun_fallback_path(ctx: &Ctx) -> PathBuf {
    ctx.run_dir.join("tun-fallback")
}

/// A recent failed TUN attempt suppresses another core restart for 5 minutes.
/// Without it a kernel without `kmod-tun` would be restarted every 20 s.
fn tun_fallback_recent(ctx: &Ctx) -> bool {
    let path = tun_fallback_path(ctx);
    fs::metadata(&path)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|modified| SystemTime::now().duration_since(modified).ok())
        .map(|age| age < Duration::from_secs(300))
        .unwrap_or(false)
}

fn wait_tun(ctx: &Ctx, seconds: u64) -> bool {
    let mut waited = 0;
    while waited < seconds {
        if tun_active(ctx) {
            return true;
        }
        std::thread::sleep(Duration::from_secs(1));
        waited += 1;
    }
    tun_active(ctx)
}

fn teardown(ctx: &Ctx, restart_core: bool) {
    if tun_enabled(ctx) || tun_active(ctx) {
        let changed = prepare_config(ctx);
        if changed && restart_core && core_alive(ctx) {
            let _ = core_restart(ctx);
        }
    }
    rules_off(ctx);
    dns_off(ctx);
    fw4_cleanup_core_rules(ctx);
    offload_restore(ctx);
    set_state("off");
}

fn redirect_on(ctx: &Ctx) -> i32 {
    let offload_changed = offload_guard(ctx);
    let _ = offload_changed;
    if dns_on(ctx).is_err() {
        // Never leave a hijack table behind when DNS cannot be handed off:
        // the LAN would keep resolving through a dead listener.
        rules_off(ctx);
        set_state("off");
        return 1;
    }
    if ctx.mode == "tproxy" && !setup_policy_routing(ctx) {
        // Without the fwmark rule TPROXY silently drops the intercepted flow,
        // which looks like a total outage. Roll back instead of half-applying.
        dns_off(ctx);
        rules_off(ctx);
        set_state("off");
        return 1;
    }
    let kind = if ctx.mode == "tproxy" {
        NftKind::Tproxy
    } else {
        NftKind::Redirect
    };
    if apply_plan(ctx, kind) {
        if !fw4_input_on(ctx) {
            log("takeover is up but the WAN guard is missing (fw4 include/reload failed)");
        }
        set_state("on");
        0
    } else {
        dns_off(ctx);
        rules_off(ctx);
        set_state("off");
        1
    }
}

fn core_down_marker(ctx: &Ctx) -> PathBuf {
    ctx.run_dir.join("core-down-since")
}

/// True when our core process exists but its controller has been unreachable
/// for longer than `limit`. A hung core must not keep stale nft/DNS rules
/// alive forever just because its PID is still present.
fn core_hung(ctx: &Ctx, limit: Duration) -> bool {
    let path = core_down_marker(ctx);
    if let Ok(meta) = fs::metadata(&path) {
        if let Ok(modified) = meta.modified() {
            if let Ok(age) = SystemTime::now().duration_since(modified) {
                return age >= limit;
            }
        }
    }
    let _ = fs::write(&path, format!("{}\n", now_secs()));
    false
}

fn clear_core_down_marker(ctx: &Ctx) {
    let _ = fs::remove_file(core_down_marker(ctx));
}

fn sync_inner() -> i32 {
    let ctx = Ctx::load();
    let state = read_state();
    let alive = core_alive(&ctx);

    if !alive {
        // Another addon's core must not keep our stale table alive. Only *our*
        // process (identified by argv) may postpone cleanup while starting,
        // and only for a bounded time.
        if core_proc_ours(&ctx) && !core_hung(&ctx, Duration::from_secs(90)) {
            return 0;
        }
        clear_core_down_marker(&ctx);
        rules_off(&ctx);
        dns_off(&ctx);
        purge_own_artifacts(&ctx);
        set_state("off");
        return 0;
    }
    clear_core_down_marker(&ctx);

    match ctx.mode.as_str() {
        "off" => {
            let changed = prepare_config(&ctx);
            if changed && tun_active(&ctx) {
                let _ = core_restart(&ctx);
            }
            rules_off(&ctx);
            dns_off(&ctx);
            purge_own_artifacts(&ctx);
            set_state("off");
            0
        }
        "tun" => {
            let changed = prepare_config(&ctx);
            if changed {
                if !core_restart(&ctx) {
                    rules_off(&ctx);
                    dns_off(&ctx);
                    set_state("off");
                    return 1;
                }
                wait_core(&ctx, 15);
            }
            if !tun_active(&ctx) && !tun_fallback_recent(&ctx) && !core_restart(&ctx) {
                rules_off(&ctx);
                dns_off(&ctx);
                set_state("off");
                return 1;
            }
            if !tun_active(&ctx) && !wait_tun(&ctx, 15) {
                log("tun requested but no TUN device is active; falling back to REDIRECT");
                let _ = fs::write(tun_fallback_path(&ctx), format!("{}\n", now_secs()));
                let mut fallback = ctx.clone();
                fallback.mode = "redirect".to_string();
                // redirect_on() owns the live state ("on"); do not relabel the
                // fallback as "tun" or the next sync would skip restarting the
                // core forever.
                return redirect_on(&fallback);
            }
            if offload_guard(&ctx) {
                let _ = core_restart(&ctx);
                wait_core(&ctx, 15);
                wait_tun(&ctx, 10);
            }
            if state != "tun" {
                rules_off(&ctx);
            }
            if dns_on(&ctx).is_err() {
                rules_off(&ctx);
                set_state("off");
                return 1;
            }
            if !apply_plan(&ctx, NftKind::Tun) {
                dns_off(&ctx);
                set_state("off");
                return 1;
            }
            fw4_input_on(&ctx);
            set_state("tun");
            let _ = fs::remove_file(tun_fallback_path(&ctx));
            0
        }
        _ => {
            // redirect_on() → dns_on() forces tun.enable=false and restarts a
            // live core once, which drops the TUN device. Never purge shared
            // TUN artifacts (Meta / table 2022) underneath a running core.
            wait_core_if_starting(&ctx);
            redirect_on(&ctx)
        }
    }
}

// ------------------------------------------------------------- service-core

/// Deletes only the core instance and cleans every owned artifact
/// synchronously. This is the fix for "关闭内核后陈旧规则不清理": the old
/// helper scheduled a detached sync 2 s later and bailed out whenever any
/// mihomo/sing-box process existed, so a stopped core could leave `inet
/// flclash`, fwmark policy rules and the dnsmasq hand-off behind.
fn service_core_stop() -> i32 {
    let ctx = Ctx::load();
    set_state("off");
    gen_bump();
    let _ = run(
        "ubus",
        &[
            "call",
            "service",
            "delete",
            r#"{"name":"flclash","instance":"core"}"#,
        ],
    );
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(8) {
        if !core_proc_ours(&ctx) && !core_alive(&ctx) {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    // procd's term_timeout may not have fired yet. If our process is still
    // alive the shared-artifact purge would refuse to remove table 2022 / the
    // `inet sing-box` table / the Meta device until the next convergence, so
    // finish the stop deterministically here.
    if core_proc_ours(&ctx) {
        let markers = our_core_markers(&ctx);
        let self_pid = std::process::id();
        for force in [false, true] {
            for entry in proc_entries() {
                if entry.pid == self_pid {
                    continue;
                }
                if matches!(entry.comm.as_str(), "mihomo" | "sing-box")
                    && markers.iter().any(|marker| entry.cmdline.contains(marker))
                {
                    terminate_process(entry.pid, force);
                }
            }
            std::thread::sleep(Duration::from_millis(800));
            if !core_proc_ours(&ctx) {
                break;
            }
        }
    }
    // Even if the process is still exiting, tear the interception down now:
    // DNS must not keep pointing at a socket that is about to disappear.
    teardown(&ctx, false);
    purge_own_artifacts(&ctx);
    set_state("off");
    0
}

fn service_core_start() -> i32 {
    let _ = uci_set("flclash.main.enabled", "1");
    uci_commit("flclash");
    let status = Command::new("/etc/init.d/flclash")
        .arg("start")
        .env("FLCLASH_RELOAD", "1")
        .env("FLCLASH_LOCK_HELD", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if !status.map(|s| s.success()).unwrap_or(false) {
        return 1;
    }
    let ctx = Ctx::load();
    wait_core(&ctx, 20);
    sync_inner()
}

fn service_core_restart() -> i32 {
    let _ = service_core_stop();
    service_core_start()
}

// ---------------------------------------------------------------- stop-all

fn terminate_process(pid: u32, force: bool) {
    #[cfg(unix)]
    unsafe {
        libc::kill(
            pid as i32,
            if force { libc::SIGKILL } else { libc::SIGTERM },
        );
    }
    #[cfg(not(unix))]
    {
        // Windows has no POSIX signals; the updater/stop-all path is only
        // exercised on OpenWrt in production. Keep the code compilable so the
        // crate still builds on a developer workstation.
        let _ = (pid, force);
    }
}

fn stop_all() -> i32 {
    let guard = PathBuf::from(env_or("FLCLASH_STOP_ALL_GUARD", "/tmp/flclash-stop-all.guard"));
    if let Ok(meta) = fs::metadata(&guard) {
        if let Ok(modified) = meta.modified() {
            if let Ok(age) = SystemTime::now().duration_since(modified) {
                if age < Duration::from_secs(120) {
                    log(&format!(
                        "another stop-all is running ({}s old); skipping",
                        age.as_secs()
                    ));
                    return 0;
                }
            }
        }
        let _ = fs::remove_file(&guard);
    }
    let _ = fs::write(&guard, "");

    log("stopping full stack (backend + core + proxy)");
    let _ = run("/etc/init.d/flclash", &["stop"]);
    let _ = uci_set("flclash.proxy.enabled", "0");
    let _ = uci_set("flclash.proxy.mode", "off");
    uci_commit("flclash");

    let ctx = Ctx::load();
    teardown(&ctx, false);
    purge_own_artifacts(&ctx);

    // Sweep only our own processes. mihomo/sing-box may belong to another
    // proxy addon and must never be killed by a flclash uninstall. Never
    // signal the updater/stop-all process itself.
    let self_pid = std::process::id();
    let markers = our_core_markers(&ctx);
    for entry in proc_entries() {
        if entry.pid == self_pid {
            continue;
        }
        let owned = matches!(
            entry.comm.as_str(),
            "flclash-api" | "flclash-core-bridge"
        ) || entry.comm.starts_with("flclash-core-br")
            || (matches!(entry.comm.as_str(), "mihomo" | "sing-box")
                && markers.iter().any(|marker| entry.cmdline.contains(marker)));
        if owned {
            terminate_process(entry.pid, false);
        }
    }
    std::thread::sleep(Duration::from_secs(1));
    for entry in proc_entries() {
        if entry.pid == self_pid {
            continue;
        }
        let owned = matches!(
            entry.comm.as_str(),
            "flclash-api" | "flclash-core-bridge"
        ) || entry.comm.starts_with("flclash-core-br")
            || (matches!(entry.comm.as_str(), "mihomo" | "sing-box")
                && markers.iter().any(|marker| entry.cmdline.contains(marker)));
        if owned {
            terminate_process(entry.pid, true);
        }
    }
    set_state("off");
    let _ = fs::remove_file(ctx.run_dir.join("core.sock"));
    let _ = fs::remove_file(ctx.run_dir.join("singbox.json"));
    let _ = fs::remove_file(&guard);
    log("full stack stopped; proxy state cleared");
    0
}

// -------------------------------------------------------------- loops/hooks

fn converge_loop() -> i32 {
    let started = Instant::now();
    loop {
        if let Some(_lock) = FileLock::acquire(&lock_path(), Duration::from_secs(5), false) {
            let _ = sync_inner();
        }
        // Self-heal LAN DHCP outside the nft/converge lock: only checks local
        // files and /proc on healthy ticks, and is rate-limited when broken.
        guard_lan_dhcpv4_health();
        // Right after boot or a service restart, sing-box can be live before
        // the in-process DNS engine binds 127.0.0.1:1055; the first sync then
        // leaves takeover off. Retry every 3 s for the first 30 s so the
        // transparent proxy recovers in seconds instead of waiting for the
        // 60 s steady-state interval.
        let interval = if started.elapsed() < Duration::from_secs(30) {
            Duration::from_secs(3)
        } else {
            Duration::from_secs(60)
        };
        std::thread::sleep(interval);
    }
}

fn proxy_sync() -> i32 {
    let code = {
        let Some(_lock) = FileLock::acquire(&lock_path(), Duration::ZERO, true) else {
            return 0;
        };
        sync_inner()
    };
    guard_lan_dhcpv4_health();
    code
}

// ----------------------------------------------------------- runtime init

fn chmod_path(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

fn runtime_init() -> i32 {
    let ctx = Ctx::load();
    let _ = fs::create_dir_all(&ctx.data_dir);
    let _ = fs::create_dir_all(&ctx.run_dir);
    chmod_path(&ctx.data_dir, 0o700);
    chmod_path(&ctx.run_dir, 0o700);

    let cache_link = ctx.data_dir.join("cache.db");
    let cache_file = ctx.run_dir.join("cache.db");
    if fs::symlink_metadata(&cache_link)
        .map(|meta| !meta.file_type().is_symlink())
        .unwrap_or(false)
    {
        let _ = fs::remove_file(&cache_link);
    }
    if fs::symlink_metadata(&cache_link).is_err() {
        #[cfg(unix)]
        let _ = std::os::unix::fs::symlink(&cache_file, &cache_link);
    }
    // Never truncate an existing database: mihomo keeps cache.db mmap'd
    // (bbolt) and shrinking it under a live core faults the mapping (SIGBUS).
    if !cache_file.exists() {
        let _ = fs::File::create(&cache_file);
    }
    chmod_path(&cache_file, 0o600);

    for name in [
        "config.yaml",
        "mixin.yaml",
        "index.json",
        "profiles.json",
        "api.secret",
    ] {
        chmod_path(&ctx.data_dir.join(name), 0o600);
    }
    if let Ok(entries) = fs::read_dir(ctx.data_dir.join("profiles")) {
        for entry in entries.flatten() {
            chmod_path(&entry.path(), 0o600);
        }
    }
    0
}

// --------------------------------------------------------------- preflight

fn module_present(name: &str) -> bool {
    Path::new(&format!("/sys/module/{name}")).exists()
        || fs::read_to_string("/proc/modules")
            .map(|text| {
                text.lines()
                    .any(|line| line.split_whitespace().next() == Some(name))
            })
            .unwrap_or(false)
}

fn probe_module(name: &str) -> u8 {
    if module_present(name) {
        return 1;
    }
    if run_ok("modprobe", &[name]) {
        if module_present(name) {
            return 1;
        }
    }
    log(&format!("module {name} unavailable"));
    0
}

fn statvfs_free_kb(path: &str) -> u64 {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::mem::MaybeUninit;
        let Ok(cpath) = CString::new(path) else {
            return 0;
        };
        let mut stat = MaybeUninit::<libc::statvfs>::uninit();
        let rc = unsafe { libc::statvfs(cpath.as_ptr(), stat.as_mut_ptr()) };
        if rc == 0 {
            let stat = unsafe { stat.assume_init() };
            return (stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64) / 1024;
        }
        0
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        0
    }
}

fn statfs_is_tmpfs(path: &str) -> bool {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::mem::MaybeUninit;
        const TMPFS_MAGIC: i64 = 0x0102_1994;
        let Ok(cpath) = CString::new(path) else {
            return false;
        };
        let mut stat = MaybeUninit::<libc::statfs>::uninit();
        let rc = unsafe { libc::statfs(cpath.as_ptr(), stat.as_mut_ptr()) };
        if rc == 0 {
            let stat = unsafe { stat.assume_init() };
            return stat.f_type as i64 == TMPFS_MAGIC;
        }
        false
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn preflight() -> i32 {
    let ctx = Ctx::load();
    if fs::create_dir_all(&ctx.run_dir).is_err() {
        return 1;
    }
    chmod_path(&ctx.run_dir, 0o700);

    let kmod_nat = probe_module("nft_nat");
    let kmod_tproxy = probe_module("nft_tproxy");
    let kmod_tun = probe_module("tun");
    let tun_dev = if Path::new("/dev/net/tun").exists() { 1 } else { 0 };
    let ipv6_disabled = fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6")
        .map(|v| if v.trim() == "1" { 1 } else { 0 })
        .unwrap_or(0);
    let fw4 = if ["/sbin/fw4", "/usr/sbin/fw4"].iter().any(|p| Path::new(p).exists()) {
        1
    } else {
        0
    };
    let ca = if ["/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem"]
        .iter()
        .any(|p| fs::metadata(p).map(|m| m.len() > 0).unwrap_or(false))
    {
        1
    } else {
        0
    };
    let year = (now_secs() / 31_557_600 + 1970) as i32;
    let clock_ok = if year >= 2024 { 1 } else { 0 };
    let mem_total = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|text| {
            text.lines()
                .find(|line| line.starts_with("MemTotal:"))
                .and_then(|line| line.split_whitespace().nth(1)?.parse::<u64>().ok())
        })
        .unwrap_or(0);
    let mut flash_free = statvfs_free_kb("/overlay");
    if flash_free == 0 {
        flash_free = statvfs_free_kb("/");
    }
    let dnsmasq = if Path::new("/etc/init.d/dnsmasq").exists() { 1 } else { 0 };
    let nft = if Path::new(&nft_bin()).exists() { 1 } else { 0 };
    let tmpfs = if statfs_is_tmpfs(&ctx.run_dir.to_string_lossy()) { 1 } else { 0 };

    let report = format!(
        "KMOD_NFT_NAT={kmod_nat}\nKMOD_NFT_TPROXY={kmod_tproxy}\nKMOD_TUN={kmod_tun}\n\
TUN_DEV={tun_dev}\nIPV6_DISABLED={ipv6_disabled}\nFW4={fw4}\nNFT={nft}\nCA={ca}\n\
CLOCK_OK={clock_ok}\nMEM_TOTAL_KB={mem_total}\nFLASH_FREE_KB={flash_free}\n\
DNSMASQ={dnsmasq}\nTMPFS={tmpfs}\nUPDATED_AT={}\n",
        now_secs()
    );
    let _ = write_atomic(&ctx.run_dir.join("preflight.env"), &report, 0o600);

    if kmod_nat == 0 {
        log("缺少内核模块 kmod-nft-nat：REDIRECT 模式不可用");
    }
    if kmod_tproxy == 0 {
        log("缺少内核模块 kmod-nft-tproxy：TPROXY 模式不可用");
    }
    if tun_dev == 0 {
        log("缺少 /dev/net/tun：TUN 模式不可用");
    }
    if ipv6_disabled == 1 {
        log("设备已禁用 IPv6：内核将以 IPv4-only 运行");
    }
    if ca == 0 {
        log("未找到 CA 证书包：内核在线更新/Geo 下载可能因 TLS 校验失败");
    }
    if clock_ok == 0 {
        log("系统时间未同步：TLS 下载可能失败，请等待 NTP");
    }
    if flash_free < 4096 {
        log(&format!("overlay 剩余空间 {flash_free}KB，低于 4MB"));
    }
    0
}

// --------------------------------------------------------- deploy watchdog

fn watchdog_log(message: &str) {
    let path = PathBuf::from(env_or("FLCLASH_WATCHDOG_LOG", "/tmp/flclash_watchdog.log"));
    let stamp = now_secs();
    if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(file, "{stamp} {message}");
    }
    log(message);
}

fn read_arm(path: &Path) -> (u64, String, String) {
    let mut timeout = 120u64;
    let mut backup = String::new();
    let mut mode = String::new();
    if let Ok(text) = fs::read_to_string(path) {
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key {
                "TIMEOUT" => {
                    if let Ok(parsed) = value.parse::<u64>() {
                        timeout = parsed.clamp(30, 600);
                    }
                }
                "BACKUP" => backup = value.to_string(),
                "MODE" => mode = value.to_string(),
                _ => {}
            }
        }
    }
    (timeout, backup, mode)
}

fn watchdog_rollback(backup: &str, mode: &str) {
    watchdog_log("ROLLBACK triggered");
    let _ = service_core_stop();
    let _ = run("/etc/init.d/flclash", &["stop"]);
    let ctx = Ctx::load();
    let _ = run(&ctx.nft(), &["delete", "table", "inet", TABLE]);
    clear_fwmark_rules();
    let _ = run(
        "ip",
        &["route", "del", "local", "default", "dev", "lo", "table", "100"],
    );
    let _ = run(
        "ip",
        &[
            "-6", "route", "del", "local", "default", "dev", "lo", "table", "100",
        ],
    );
    let _ = uci_set("flclash.proxy.mode", "off");
    let _ = uci_set("flclash.proxy.enabled", "0");
    uci_commit("flclash");
    if !mode.is_empty() && matches!(mode, "off" | "redirect" | "tproxy" | "tun") {
        let _ = uci_set("flclash.proxy.mode", mode);
        let _ = uci_set(
            "flclash.proxy.enabled",
            if mode == "off" { "0" } else { "1" },
        );
        uci_commit("flclash");
    }
    if !backup.is_empty() {
        let manifest = Path::new(backup).join("restore.list");
        if let Ok(text) = fs::read_to_string(manifest) {
            for line in text.lines() {
                let Some((src, dst)) = line.split_once('|') else {
                    continue;
                };
                if src.contains("..") || src.starts_with('/') {
                    watchdog_log(&format!("SKIPPED {dst} (invalid backup path)"));
                    continue;
                }
                let owned = dst.starts_with("/usr/bin/")
                    || dst.starts_with("/usr/libexec/flclash/")
                    || dst.starts_with("/usr/share/rpcd/")
                    || dst.starts_with("/www/flclash/")
                    || dst == "/etc/init.d/flclash"
                    || dst == "/etc/config/flclash";
                if !owned || dst.contains("..") {
                    watchdog_log(&format!("SKIPPED {dst} (outside plugin paths)"));
                    continue;
                }
                if let Ok(bytes) = fs::read(Path::new(backup).join(src)) {
                    if let Some(parent) = Path::new(dst).parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let _ = fs::write(dst, bytes);
                    watchdog_log(&format!("restored {dst} <= {src}"));
                }
            }
        }
        let _ = run("/etc/init.d/flclash", &["reload"]);
    }
    if Path::new("/var/run/fw4.state").exists() {
        let _ = run_ok("fw4", &["reload"]);
    }
    watchdog_log("ROLLBACK complete");
    let arm = PathBuf::from(env_or("FLCLASH_WATCHDOG_ARM", "/tmp/flclash_watchdog.arm"));
    let _ = fs::remove_file(arm);
}

fn deploy_watchdog(args: &[String]) -> i32 {
    let arm_path = PathBuf::from(env_or("FLCLASH_WATCHDOG_ARM", "/tmp/flclash_watchdog.arm"));
    let mark = PathBuf::from(env_or("FLCLASH_WATCHDOG_MARK", "/tmp/flclash_verify_ok"));
    match args.first().map(String::as_str).unwrap_or("") {
        "--arm" => {
            let mut timeout = 120u64;
            let mut backup = String::new();
            let mut mode = String::new();
            let mut index = 1;
            while index < args.len() {
                match args[index].as_str() {
                    "--timeout" => {
                        timeout = args
                            .get(index + 1)
                            .and_then(|v| v.parse::<u64>().ok())
                            .unwrap_or(120);
                        index += 2;
                    }
                    "--backup" => {
                        backup = args.get(index + 1).cloned().unwrap_or_default();
                        index += 2;
                    }
                    "--mode" => {
                        mode = args.get(index + 1).cloned().unwrap_or_default();
                        index += 2;
                    }
                    _ => index += 1,
                }
            }
            timeout = timeout.clamp(30, 600);
            if !backup.starts_with('/') {
                backup.clear();
            }
            if !matches!(mode.as_str(), "off" | "redirect" | "tproxy" | "tun") {
                mode.clear();
            }
            let _ = fs::remove_file(&mark);
            let text = format!("TIMEOUT={timeout}\nBACKUP={backup}\nMODE={mode}\n");
            let _ = write_atomic(&arm_path, &text, 0o600);
            watchdog_log(&format!(
                "ARMED: timeout={timeout}s backup={} mode={}",
                if backup.is_empty() { "none" } else { &backup },
                if mode.is_empty() { "unchanged" } else { &mode }
            ));
            let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/bin/flclash-api"));
            let _ = Command::new(exe)
                .args(["--deploy-watchdog", "--wait"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
            0
        }
        "--ok" => {
            let _ = fs::write(&mark, "");
            watchdog_log("verification OK marker written");
            0
        }
        "--status" => {
            println!(
                "{}",
                if arm_path.exists() { "ARMED" } else { "DISARMED" }
            );
            if mark.exists() {
                println!("CONFIRMED");
            }
            0
        }
        "--wait" => {
            let (timeout, backup, mode) = read_arm(&arm_path);
            std::thread::sleep(Duration::from_secs(timeout));
            if mark.exists() {
                watchdog_log("CONFIRMED: verification marker present, no rollback");
                return 0;
            }
            watchdog_rollback(&backup, &mode);
            0
        }
        _ => {
            eprintln!("usage: --arm [--timeout N] [--backup DIR] [--mode MODE] | --ok | --status");
            1
        }
    }
}

// --------------------------------------------------------------------- CLI

fn print_state(ctx: &Ctx) {
    println!(
        "transparent proxy: {} (nftables, lan={})",
        read_state(),
        ctx.lan_if
    );
}

fn set_mode(mode: &str) {
    let mode = match mode {
        "off" | "redirect" | "tproxy" | "tun" => mode,
        _ => "off",
    };
    let _ = uci_set("flclash.proxy.mode", mode);
    let _ = uci_set(
        "flclash.proxy.enabled",
        if mode == "off" { "0" } else { "1" },
    );
    let _ = uci_set("flclash.proxy.backend", "nftables");
    uci_commit("flclash");
}

pub fn cli(args: &[String]) -> i32 {
    let action = args.first().map(String::as_str).unwrap_or("");
    let needs_lock = matches!(
        action,
        "start"
            | "stop"
            | "teardown"
            | "sync"
            | "boot"
            | "reapply"
            | "prepare"
            | "purge"
            | "service-core"
    );
    let _lock = if needs_lock {
        let wait = if action == "start" { 30 } else { 10 };
        match FileLock::acquire(&lock_path(), Duration::from_secs(wait), false) {
            Some(lock) => Some(lock),
            None => {
                log(&format!("another operation holds the proxy lock; skipping {action}"));
                if action == "start" {
                    return 1;
                }
                return 0;
            }
        }
    } else {
        None
    };

    match action {
        "backend" => {
            println!("nftables");
            0
        }
        "lan" => {
            let ctx = Ctx::load();
            println!("{}", ctx.lan_if);
            0
        }
        "deactivate" => {
            set_state("off");
            gen_bump();
            0
        }
        "prepare" => {
            let ctx = Ctx::load();
            let _ = prepare_config(&ctx);
            0
        }
        "purge" => {
            let ctx = Ctx::load();
            purge_own_artifacts(&ctx);
            0
        }
        "start" => {
            let mut mode = proxy_mode(&Ctx::load().flclash);
            if mode == "off" {
                mode = "tproxy".into();
            }
            set_mode(&mode);
            let code = service_core_start();
            print_state(&Ctx::load());
            code
        }
        "stop" => {
            set_mode("off");
            let ctx = Ctx::load();
            teardown(&ctx, true);
            print_state(&ctx);
            0
        }
        "teardown" => {
            let ctx = Ctx::load();
            teardown(&ctx, false);
            println!("transparent proxy: torn down (uci wish preserved)");
            0
        }
        "sync" => {
            wait_core_if_starting(&Ctx::load());
            let code = sync_inner();
            print_state(&Ctx::load());
            code
        }
        "boot" => {
            wait_core_if_starting(&Ctx::load());
            sync_inner()
        }
        "reapply" => {
            let state = read_state();
            match state.as_str() {
                "on" => {
                    let ctx = Ctx::load();
                    rules_off(&ctx);
                    let code = redirect_on(&ctx);
                    println!("transparent proxy: {} (rules rebuilt)", read_state());
                    code
                }
                "tun" => {
                    println!("transparent proxy: tun (LAN ACL not applicable in TUN mode)");
                    0
                }
                _ => {
                    println!("transparent proxy: off (nothing to rebuild)");
                    0
                }
            }
        }
        "status" => {
            let ctx = Ctx::load();
            let state = read_state();
            if state == "tun" && tun_active(&ctx) {
                println!("ACTIVE-TUN ({state})");
                return 0;
            }
            if nft_table_exists(&ctx) {
                println!("ACTIVE (nftables)");
                return 0;
            }
            println!("INACTIVE (nftables)");
            1
        }
        "fw4-webui" => {
            let ctx = Ctx::load();
            let on = matches!(read_state().as_str(), "on" | "tun");
            let (changed, _ok) = fw4_input_render(&ctx, on);
            let pending = fw4_reload_pending(&ctx);
            if changed || pending.exists() {
                fw4_reload_with_pending(&pending);
            }
            0
        }
        "converge" => converge_loop(),
        "proxy-sync" => proxy_sync(),
        "runtime-init" => runtime_init(),
        "preflight" => preflight(),
        "stop-all" => stop_all(),
        "deploy-watchdog" => deploy_watchdog(&args[1..]),
        "service-core" => match args.get(1).map(String::as_str).unwrap_or("") {
            "start" => service_core_start(),
            "stop" => service_core_stop(),
            "restart" => service_core_restart(),
            _ => {
                eprintln!("usage: --rules service-core start|stop|restart");
                1
            }
        },
        _ => {
            eprintln!(
                "usage: flclash-api --rules start|stop|status|backend|prepare|sync|teardown|purge|boot|reapply|fw4-webui|lan|deactivate|converge|proxy-sync|runtime-init|preflight|stop-all|deploy-watchdog|service-core"
            );
            2
        }
    }
}

/// `flclash-api start|stop|restart` (the old `-init` helper contract used by
/// procd and profiles.rs). Kept as a thin alias so the shim can disappear.
pub fn service_core_alias(action: &str) -> i32 {
    match action {
        "start" => service_core_start(),
        "stop" => service_core_stop(),
        "restart" => service_core_restart(),
        _ => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx_for_test() -> Ctx {
        let flclash = Uci::parse(&format!(
            "config flclash 'main'\n\toption mixed_port '7892'\n\toption external_controller '127.0.0.1:9097'\n\
config flclash 'proxy'\n\toption mode 'redirect'\n\toption ipv6 'proxy'\n\toption quic 'proxy'\n\toption acl_mode 'all'\n\
config flclash 'dns'\n\toption mode 'redir-host'\n\toption guard_port '1055'\n\
config flclash 'api'\n\toption listen '0.0.0.0:9098'\n"
        ));
        let dhcp = Uci::parse(
            "config dnsmasq\n\toption noresolv '0'\n\tlist server '223.5.5.5'\n",
        );
        Ctx {
            run_dir: PathBuf::from("/tmp/flclash-test-run"),
            data_dir: PathBuf::from("/tmp/flclash-test-data"),
            config_path: PathBuf::from("/tmp/flclash-test.yaml"),
            uci_dir: PathBuf::from("/tmp"),
            flclash,
            dhcp,
            firewall: Uci::default(),
            mode: "redirect".into(),
            ipv6_mode: "proxy".into(),
            quic: "proxy".into(),
            port_mode: "all".into(),
            port_list: Vec::new(),
            controller: "127.0.0.1:9097".into(),
            mixed_port: 7892,
            redir_port: 7893,
            tproxy_port: 7894,
            dns_port: 1053,
            guard_port: 1055,
            api_port: 9098,
            webui_wan: false,
            local_takeover: true,
            lan_ifs: vec!["br-lan".into()],
            lan_if: "br-lan".into(),
            lan_v6_cidrs: Vec::new(),
            ssh_port: 22,
            acl: Acl {
                mode: "all".into(),
                ..Default::default()
            },
            dns_ips: vec!["223.5.5.5".into()],
            dns_ips6: Vec::new(),
        }
    }


    #[test]
    fn dns_server_ips_from_config_and_pool() {
        let dir = std::env::temp_dir().join(format!("flclash-dnsips-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.yaml");
        std::fs::write(&path, "dns:\n  enable: true\n  nameserver:\n    - https://223.5.5.5/dns-query\n    - tls://dot.pub\n  default-nameserver:\n    - 119.29.29.29\n  fallback:\n    - https://1.1.1.1/dns-query\n").unwrap();
        let (v4, _v6) = dns_server_ips(&path);
        assert!(v4.contains(&"223.5.5.5".to_string()), "{v4:?}");
        assert!(v4.contains(&"119.29.29.29".to_string()), "{v4:?}");
        assert!(v4.contains(&"1.1.1.1".to_string()), "fallback IPs are collected too: {v4:?}");
        // public UDP pool appended after the configured entries
        assert!(v4.contains(&"180.184.1.1".to_string()), "{v4:?}");
    }

    #[test]
    fn nft_bypasses_dns_server_traffic() {
        let ctx = ctx_for_test();
        let rules = intercept_rules(&ctx, "tcp");
        assert!(rules
            .iter()
            .any(|rule| rule.contains("ip daddr @dns_servers accept")), "{rules:?}");
        let rendered = render_nft(&ctx, NftKind::Tproxy);
        assert!(rendered.contains("set dns_servers"), "set must exist");
    }

    #[test]
    fn validates_ip_port_and_mac_forms() {
        assert!(valid_ipv4_cidr("192.168.1.0/24"));
        assert!(!valid_ipv4_cidr("192.168.1.256/24"));
        assert!(!valid_ipv4_cidr("192.168.1.1/33"));
        assert!(valid_ipv6_cidr("fd00::/64"));
        assert!(!valid_ipv6_cidr("fd00::/129"));
        assert!(valid_mac("aa:bb:cc:dd:ee:ff"));
        assert!(!valid_mac("aa:bb:cc:dd:ee"));
    }

    #[test]
    fn ipv6_interface_address_is_normalized_to_prefix() {
        assert_eq!(
            ipv6_interface_network("2409:db8:1:2:9e54:40ff:fe02:34c4/64").as_deref(),
            Some("2409:db8:1:2::/64")
        );
        assert_eq!(ipv6_interface_network("fe80::1/64").as_deref(), Some("fe80::/64"));
        assert_eq!(ipv6_interface_network("not-an-ip/64"), None);
    }

    #[test]
    fn split_host_port_handles_v4_v6_and_defaults() {
        assert_eq!(split_host_port("127.0.0.1:1053"), Some(("127.0.0.1".into(), 1053)));
        assert_eq!(split_host_port("[::1]:53"), Some(("::1".into(), 53)));
        assert_eq!(split_host_port("223.5.5.5"), Some(("223.5.5.5".into(), 53)));
    }

    #[test]
    fn native_server_parser_keeps_only_ip_upstreams() {
        assert_eq!(
            parse_native_server("127.0.0.1#5335").as_deref(),
            Some("127.0.0.1:5335")
        );
        assert_eq!(
            parse_native_server("/example.com/223.5.5.5").as_deref(),
            Some("223.5.5.5:53")
        );
        assert_eq!(
            parse_native_server("[::1]#5335").as_deref(),
            Some("[::1]:5335")
        );
        assert_eq!(parse_native_server("dns.example.com"), None);
        assert_eq!(parse_native_server("0.0.0.0"), None);
    }

    #[test]
    fn dnsmasq_conf_puts_guard_first_and_native_after() {
        let text = dnsmasq_conf_text(
            "127.0.0.1:1055",
            &["223.5.5.5:53".to_string(), "[::1]:5335".to_string()],
        );
        assert!(text.contains("strict-order"));
        assert!(text.contains("no-resolv"));
        assert!(text.find("server=127.0.0.1#1055").unwrap() < text.find("server=223.5.5.5").unwrap());
        assert!(text.contains("server=[::1]#5335"));
    }

    #[test]
    fn prepare_config_sets_router_owned_scalars_idempotently() {
        let dir = std::env::temp_dir().join(format!("flclash-yaml-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("config.yaml");
        let original = "mixed-port: 7892\nallow-lan: false\nipv6: false\ndns:\n  enable: true\n  listen: 0.0.0.0:1053\n  enhanced-mode: fake-ip\n";
        fs::write(&path, original).unwrap();
        let mut ctx = ctx_for_test();
        ctx.config_path = path.clone();

        assert!(prepare_config(&ctx));
        let first = fs::read_to_string(&path).unwrap();
        assert!(first.contains("allow-lan: true"));
        assert!(first.contains("ipv6: true"));
        assert!(first.contains("enhanced-mode: redir-host"));
        assert!(first.contains("routing-mark: 333"));

        // Second run must be a no-op (no flash write, no core restart).
        assert!(!prepare_config(&ctx));
        assert_eq!(first, fs::read_to_string(&path).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prepare_config_keeps_non_empty_flow_mapping() {
        let dir = std::env::temp_dir().join(format!("flclash-yaml-flow-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("config.yaml");
        let original = "mixed-port: 7892\ndns: {enable: true, nameserver: [1.1.1.1]}\n";
        fs::write(&path, original).unwrap();
        let mut ctx = ctx_for_test();
        ctx.config_path = path.clone();
        prepare_config(&ctx);
        let text = fs::read_to_string(&path).unwrap();
        // The flow mapping must not be replaced with an empty block.
        assert!(text.contains("dns: {enable: true, nameserver: [1.1.1.1]}"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prepare_config_enables_tun_only_in_tun_mode() {
        let dir = std::env::temp_dir().join(format!("flclash-yaml-tun-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("config.yaml");
        fs::write(
            &path,
            "tun:\n  enable: false\n  stack: mixed\ndns:\n  listen: 0.0.0.0:1053\n",
        )
        .unwrap();
        let mut ctx = ctx_for_test();
        ctx.config_path = path.clone();
        ctx.mode = "tun".into();
        assert!(prepare_config(&ctx));
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("enable: true"));
        assert!(text.contains("route-exclude-address"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn redirect_plan_contains_hijack_and_lan_acl() {
        let ctx = ctx_for_test();
        let plan = render_nft(&ctx, NftKind::Redirect);
        assert!(plan.contains("table inet flclash"));
        assert!(plan.contains("chain prerouting_dns"));
        assert!(plan.contains("udp dport 53 redirect to :1053"));
        // DNS over TCP must not bypass the local resolver.
        assert!(plan.contains("tcp dport 53 redirect to :1053"));
        assert!(plan.contains("iifname { \"br-lan\" }"));
        assert!(plan.contains("chain output_tcp"));
        assert!(plan.contains("FlClash SSH bypass"));
    }

    #[test]
    fn tproxy_plan_uses_mangle_and_marks_packets() {
        let mut ctx = ctx_for_test();
        ctx.mode = "tproxy".into();
        let plan = render_nft(&ctx, NftKind::Tproxy);
        assert!(plan.contains("chain prerouting_tcp_tproxy"));
        assert!(plan.contains("meta mark set 0x162 tproxy ip to 127.0.0.1:7894"));
        assert!(plan.contains("type filter hook prerouting priority mangle - 10"));
    }

    #[test]
    fn redirect_plan_routes_failed_direct_ips_to_escape_inbound() {
        let mut ctx = ctx_for_test();
        ctx.port_mode = "common".into();
        let plan = render_nft(&ctx, NftKind::Redirect);
        assert!(plan.contains("set failed_direct_v4 { type ipv4_addr; flags timeout; }"), "{plan}");
        let escape = "iifname { \"br-lan\" } ip daddr @failed_direct_v4 tcp dport { 80, 443, 8080, 8443 } redirect to :7895";
        assert!(plan.contains(escape), "{plan}");
        let normal = "iifname { \"br-lan\" } ip daddr != @private_v4 tcp dport { 80, 443, 8080, 8443 } redirect to :7893";
        assert!(
            plan.find(escape).unwrap() < plan.find(normal).unwrap(),
            "escape rule must precede the generic redirect"
        );

        // ACL allow mode keeps the escape rule scoped to allowed clients.
        let mut acl_ctx = ctx_for_test();
        acl_ctx.port_mode = "common".into();
        acl_ctx.acl.mode = "allow".into();
        acl_ctx.acl.ips = vec!["192.168.1.50".into()];
        let acl_plan = render_nft(&acl_ctx, NftKind::Redirect);
        assert!(
            acl_plan.contains(
                "iifname { \"br-lan\" } ip saddr 192.168.1.50 ip daddr @failed_direct_v4"
            ),
            "{acl_plan}"
        );

        // TPROXY is a filter chain and cannot emit redirect itself; the same
        // escape rule lives in the companion nat chain and the tproxy rule
        // skips the failed-IP set so those packets reach it.
        let mut tctx = ctx_for_test();
        tctx.mode = "tproxy".into();
        tctx.port_mode = "common".into();
        let tplan = render_nft(&tctx, NftKind::Tproxy);
        assert!(tplan.contains("chain prerouting_escape"), "{tplan}");
        let tescape = "iifname { \"br-lan\" } ip daddr @failed_direct_v4 tcp dport { 80, 443, 8080, 8443 } redirect to :7895";
        assert!(tplan.contains(tescape), "{tplan}");
        assert!(
            tplan.contains("ip daddr != @private_v4 ip daddr != @failed_direct_v4 tcp dport { 80, 443, 8080, 8443 } meta mark set 0x162 tproxy ip to 127.0.0.1:7894 accept"),
            "{tplan}"
        );
    }

    #[test]
    fn escape_set_accepts_public_ipv4_only() {
        assert!(is_public_ipv4("58.60.9.47".parse().unwrap()));
        assert!(!is_public_ipv4("10.0.0.1".parse().unwrap()));
        assert!(!is_public_ipv4("192.168.1.1".parse().unwrap()));
        assert!(!is_public_ipv4("100.64.1.1".parse().unwrap()));
        assert!(!is_public_ipv4("127.0.0.1".parse().unwrap()));
        assert!(!is_public_ipv4("224.0.0.1".parse().unwrap()));
    }

    #[test]
    fn dns_upstream_direct_is_marked_before_output_takeover() {
        let mut ctx = ctx_for_test();
        ctx.dns_ips = vec!["223.5.5.5".into(), "120.53.53.53".into()];
        ctx.dns_ips6.clear();
        let plan = render_nft(&ctx, NftKind::Tproxy);
        assert!(plan.contains("chain output_dns_direct"), "{plan}");
        assert!(plan.contains("type filter hook output priority mangle - 10"), "{plan}");
        assert!(plan.contains(
            "ip daddr @dns_servers tcp dport { 443, 853 } meta mark set 0x14d comment \"FlClash DNS upstream direct\""
        ));
        // The OUTPUT mangle chain must be declared before the nat OUTPUT chain
        // so CORE_MARK is visible when output_tcp accepts marked packets.
        assert!(plan.find("chain output_dns_direct").unwrap() < plan.find("chain output_tcp").unwrap());
    }

    #[test]
    fn dns_upstream_direct_v6_follows_ipv6_mode() {
        let mut ctx = ctx_for_test();
        ctx.dns_ips.clear();
        ctx.dns_ips6 = vec!["2400:3200::1".into()];
        ctx.ipv6_mode = "proxy".into();
        let plan = render_nft(&ctx, NftKind::Tproxy);
        assert!(plan.contains("ip6 daddr @dns_servers6 tcp dport { 443, 853 } meta mark set 0x14d"), "{plan}");
        assert!(!plan.contains("ip daddr @dns_servers tcp dport"), "{plan}");
    }

    #[test]
    fn dns_upstream_direct_marks_dot_by_port_without_ip() {
        // Domain-based DoT (tls://hostname) resolves to an IP absent from the
        // static set; the :853 rule must still be emitted so it bypasses the
        // OUTPUT redirect and does not loop back into the proxy.
        let mut ctx = ctx_for_test();
        ctx.dns_ips = vec!["223.5.5.5".into()];
        ctx.dns_ips6.clear();
        let plan = render_nft(&ctx, NftKind::Tproxy);
        assert!(plan.contains("chain output_dns_direct"), "{plan}");
        assert!(
            plan.contains("tcp dport 853 meta mark set 0x14d comment \"FlClash DoT upstream direct\""),
            "{plan}"
        );
    }

    #[test]
    fn dns_upstream_direct_absent_without_servers() {
        let mut ctx = ctx_for_test();
        ctx.dns_ips.clear();
        ctx.dns_ips6.clear();
        let plan = render_nft(&ctx, NftKind::Tproxy);
        assert!(!plan.contains("chain output_dns_direct"), "{plan}");
    }

    #[test]
    fn ipv6_off_emits_leak_guards() {
        let mut ctx = ctx_for_test();
        ctx.ipv6_mode = "off".into();
        ctx.lan_v6_cidrs = vec!["2409:db8:1:2::/64".into()];
        let plan = render_nft(&ctx, NftKind::Redirect);
        assert!(plan.contains("chain v6_block"));
        assert!(plan.contains("chain v6_output_guard"));
        // Instant ICMPv6 reject (not silent drop) so clients fall back to IPv4 immediately.
        assert!(plan.contains("reject with icmpv6 type admin-prohibited"));
        assert!(plan.contains("2409:db8:1:2::/64"));
        // ICMPv6 health probes must not be blocked by the local leak guard.
        assert!(plan.contains("icmpv6 type { echo-request, echo-reply } accept"));
        assert!(!plan.contains("chain prerouting_tcp_tproxy"));
    }

    #[test]
    fn tun_plan_has_only_output_chain() {
        let mut ctx = ctx_for_test();
        ctx.mode = "tun".into();
        let plan = render_nft(&ctx, NftKind::Tun);
        assert!(plan.contains("chain output_tcp"));
        assert!(!plan.contains("chain prerouting_dns"));
        assert!(!plan.contains("chain prerouting_tcp"));
    }

    #[test]
    fn wildcard_and_loopback_listeners_count_for_handoff() {
        let wildcard = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port = wildcard.local_addr().unwrap().port();
        assert!(port_listening(port, true), "0.0.0.0:{port} must count");
        let loopback = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = loopback.local_addr().unwrap().port();
        assert!(port_listening(port, true), "127.0.0.1:{port} must count");
    }

    #[test]
    fn all_acl_plan_has_no_client_match() {
        let mut ctx = ctx_for_test();
        ctx.acl.mode = "allow".into();
        ctx.acl.ips = vec!["192.168.1.50".into()];
        let plan = render_nft(&ctx, NftKind::Redirect);
        assert!(plan.contains("ip saddr 192.168.1.50"));
    }

    #[test]
    fn fw4_reload_decision_handles_stale_guard_and_steady_state() {
        // Steady state: include unchanged, no pending reload, guard live —
        // skip the reload so we do not emit the 60 s false alarm.
        assert!(!fw4_should_reload(false, false, || true));

        // Guard really gone (e.g. externally flushed) — self-heal.
        assert!(fw4_should_reload(false, false, || false));

        // Include changed — always reload.
        assert!(fw4_should_reload(true, false, || true));

        // codex P1: include unchanged but a previous reload failed and is
        // still pending. The OLD guard rule (same comment, stale ports) is
        // live, so the guard probe alone would wrongly report success. The
        // pending marker must force a retry until a reload actually lands.
        assert!(fw4_should_reload(false, true, || true));
        assert!(fw4_should_reload(false, true, || false));

        // The nft guard probe is skipped once changed/pending already decides
        // a reload is required — no wasted `nft list chain` in those paths.
        let mut probed = 0;
        assert!(fw4_should_reload(true, false, || {
            probed += 1;
            true
        }));
        assert!(fw4_should_reload(false, true, || {
            probed += 1;
            true
        }));
        assert_eq!(probed, 0);
        // Only the steady-state path actually consults the live guard.
        assert!(fw4_should_reload(false, false, || {
            probed += 1;
            false
        }));
        assert_eq!(probed, 1);
    }

    #[test]
    fn managed_filter_flag_is_never_legacy_when_aaaa_filtering_wanted() {
        // Field incident: with proxy=off and ipv6=off, migrate_legacy_dns()
        // deleted dhcp.@dnsmasq[0].filter_aaaa (managed-flag branch) while
        // manage_filter_aaaa() re-set it in the same pass, because
        // ipv6_mode=="off" means AAAA filtering IS wanted. Two unconditional
        // `uci commit dhcp` per converge pass restarted dnsmasq every ~20s
        // through the procd reload trigger. The ownership guard must treat
        // the flag as live state whenever AAAA filtering is wanted.
        let mut ctx = ctx_for_test();

        ctx.ipv6_mode = "off".into();
        assert!(
            !managed_filter_is_legacy(&ctx),
            "ipv6=off: flag belongs to manage_filter_aaaa, migration must skip"
        );

        ctx.ipv6_mode = "proxy".into();
        assert!(
            managed_filter_is_legacy(&ctx),
            "ipv6=proxy: AAAA filtering is not wanted, the flag is legacy residue"
        );

        ctx.ipv6_mode = "direct".into();
        assert!(managed_filter_is_legacy(&ctx));
    }

    #[test]
    fn lan_dhcpv4_expected_respects_uci_flags() {
        let base = "config dnsmasq 'dnsmasq'\n\toption noresolv '0'\n";
        let cfg = Uci::parse(&format!(
            "{base}config dhcp 'lan'\n\toption interface 'lan'\n\toption start '100'\n\toption limit '150'\n"
        ));
        assert!(lan_dhcpv4_expected_in(&cfg));

        // force='0' must not make FlClash skip its guard: the guard never
        // changes `force`, it only detects a missing runtime DHCP service.
        let no_force = Uci::parse(&format!(
            "{base}config dhcp 'lan'\n\toption interface 'lan'\n\toption force '0'\n"
        ));
        assert!(lan_dhcpv4_expected_in(&no_force));

        let ignored = Uci::parse(&format!(
            "{base}config dhcp 'lan'\n\toption interface 'lan'\n\toption ignore '1'\n"
        ));
        assert!(!lan_dhcpv4_expected_in(&ignored));

        let v4_disabled = Uci::parse(&format!(
            "{base}config dhcp 'lan'\n\toption interface 'lan'\n\toption dhcpv4 'disabled'\n"
        ));
        assert!(!lan_dhcpv4_expected_in(&v4_disabled));

        let wan_only = Uci::parse(&format!(
            "{base}config dhcp 'wan'\n\toption interface 'wan'\n"
        ));
        assert!(!lan_dhcpv4_expected_in(&wan_only));

        // Unnamed section bound to lan via interface option.
        let anon = Uci::parse(&format!(
            "{base}config dhcp\n\toption interface 'lan'\n\toption dhcpv4 'server'\n"
        ));
        assert!(lan_dhcpv4_expected_in(&anon));
    }

    #[test]
    fn generated_config_dhcp_range_parser_ipv4_only() {
        let ok_real = "port=53\ndhcp-range=set:lan,192.168.88.100,192.168.88.249,255.255.255.0,12h\n";
        assert!(generated_config_has_dhcp_range(ok_real));
        assert!(generated_config_has_dhcp_range(
            "--dhcp-range=br-lan,192.168.88.100,192.168.88.249\n"
        ));
        assert!(!generated_config_has_dhcp_range(
            "#dhcp-range=set:lan,192.168.88.100,192.168.88.249\n"
        ));
        assert!(!generated_config_has_dhcp_range("port=53\nserver=223.5.5.5\n"));
        // IPv6-only DHCP range must not count as IPv4 DHCP.
        assert!(!generated_config_has_dhcp_range(
            "--dhcp-range=set:lan::,constructor:br-lan,ra-stateless,ra-names\n"
        ));
    }

    #[test]
    fn probe_marker_parsing_and_liveness() {
        // Format: "<start_uptime> <pid> <token>" (real format from upstream).
        assert_eq!(
            parse_probe_marker("442 16025 15883-442-30"),
            Some((442, Some(16025)))
        );
        let alive = |pid: u32| pid == 16025;
        assert!(probe_marker_running("442 16025 15883-442-30", 445, &alive));
        // Dead pid means not running.
        let dead = |_: u32| false;
        assert!(!probe_marker_running("442 16025 15883-442-30", 445, &dead));
        // Pre-fork marker "<start> - <token>" counts as running within window.
        let never = |_: u32| false;
        assert!(probe_marker_running("100 - tok-1", 103, &never));
        // Beyond DHCPPROBEMAX (6 s) an old marker is stale even with pid alive.
        // Exactly at DHCPPROBEMAX (6 s) still running; strictly beyond (7 s) stale.
        assert!(probe_marker_running("100 16025 tok", 106, &alive));
        assert!(!probe_marker_running("100 16025 tok", 107, &alive));
        assert_eq!(parse_probe_marker("garbage"), None);
        assert!(!probe_marker_running("garbage", 100, &alive));
    }

    #[test]
    fn runtime_config_name_ignores_backups() {
        assert!(is_dnsmasq_runtime_config_name("dnsmasq.conf"));
        assert!(is_dnsmasq_runtime_config_name("dnsmasq.conf.cfg01411c"));
        assert!(!is_dnsmasq_runtime_config_name("dnsmasq.conf.cfg01411c.bak"));
        assert!(!is_dnsmasq_runtime_config_name("dnsmasq.conf.new"));
        assert!(!is_dnsmasq_runtime_config_name("dnsmasq.conf."));
        assert!(!is_dnsmasq_runtime_config_name("flclash-dns.conf"));
    }

    #[test]
    fn restart_cooldown_logic() {
        assert!(!cooldown_active(None, 1000, 10));
        assert!(cooldown_active(Some(1000), 1005, 10));
        assert!(!cooldown_active(Some(1000), 1010, 10));
        // Backwards clock jump must not allow a burst of restarts.
        assert!(cooldown_active(Some(1000), 500, 10));
    }
}

