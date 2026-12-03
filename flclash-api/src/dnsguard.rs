//! DNS failover guard for dnsmasq.
//!
//! dnsmasq is pointed at this listener instead of directly at the core.
//! Queries are forwarded to the core's DNS port; when the core is down,
//! restarting, or its upstream returns SERVFAIL/REFUSED, the guard retries the
//! router's native upstreams. That removes the classic failure mode where a
//! crashed core left dnsmasq with `no-resolv` and a dead `127.0.0.1#1053`
//! socket, black-holing every lookup on the LAN until the next convergence.
//!
//! The guard is intentionally transport-transparent: it forwards raw DNS
//! messages (UDP and TCP) and only inspects the header for the response code.
//! EDNS0, DNSSEC records and large answers pass through untouched.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde_json::Value;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;

#[derive(Debug, Clone)]
struct Config {
    enabled: bool,
    core: String,
    fallbacks: Vec<String>,
    timeout: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: false,
            core: "127.0.0.1:1053".to_string(),
            fallbacks: vec!["223.5.5.5:53".into(), "119.29.29.29:53".into()],
            timeout: Duration::from_millis(1500),
        }
    }
}

#[derive(Default)]
struct Health {
    /// Wall-clock millis until which the core is considered down. Keeps a dead
    /// core from adding its full timeout to every query in a burst.
    core_down_until: AtomicI64,
    last_warn: AtomicI64,
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn run_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env_or("FLCLASH_RUN_DIR", "/var/run/flclash"))
}

fn state_path() -> std::path::PathBuf {
    std::path::PathBuf::from(env_or(
        "FLCLASH_DNS_GUARD_STATE",
        &run_dir().join("dns-guard.json").to_string_lossy(),
    ))
}

fn addr_path() -> std::path::PathBuf {
    std::path::PathBuf::from(env_or(
        "FLCLASH_DNS_GUARD_ADDR",
        &run_dir().join("dns-guard.addr").to_string_lossy(),
    ))
}

/// Listen address: `FLCLASH_DNS_GUARD_LISTEN`, then UCI `flclash.dns.guard_listen`,
/// then 0.0.0.0:1055. The rules engine reads the same UCI option so dnsmasq and
/// the guard can never drift apart.
fn listen_addr() -> String {
    if let Ok(value) = std::env::var("FLCLASH_DNS_GUARD_LISTEN") {
        if !value.trim().is_empty() {
            return value;
        }
    }
    let uci_dir = std::path::PathBuf::from(env_or("FLCLASH_UCI_DIR", "/etc/config"));
    let flclash = crate::uci::Uci::load(&uci_dir.join("flclash"));
    if let Some(value) = flclash.get("dns", "guard_listen") {
        if !value.trim().is_empty() {
            return value;
        }
    }
    let port = flclash
        .get("dns", "guard_port")
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|p| *p > 0)
        .unwrap_or(1055);
    format!("0.0.0.0:{port}")
}

fn normalize_server(raw: &str) -> Option<String> {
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
    let value = value.replace('#', ":");
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        (host.to_string(), tail.strip_prefix(':').unwrap_or("53").parse::<u16>().ok()?)
    } else if value.matches(':').count() > 1 {
        // Bare IPv6 without a port.
        (value.clone(), 53)
    } else if let Some((host, port)) = value.rsplit_once(':') {
        (host.to_string(), port.parse::<u16>().ok()?)
    } else {
        (value.clone(), 53)
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let host = host.split('%').next().unwrap_or(host);
    let ip: std::net::IpAddr = host.parse().ok()?;
    if ip.is_unspecified() {
        return None;
    }
    Some(match ip {
        std::net::IpAddr::V4(v4) => format!("{v4}:{port}"),
        std::net::IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    })
}

/// Bootstrap fallbacks from UCI for the window before the rules engine has
/// written its state file. Rules later overwrite this with the exact list.
fn uci_fallbacks() -> Vec<String> {
    let uci_dir = std::path::PathBuf::from(env_or("FLCLASH_UCI_DIR", "/etc/config"));
    let flclash = crate::uci::Uci::load(&uci_dir.join("flclash"));
    let dhcp = crate::uci::Uci::load(&uci_dir.join("dhcp"));
    let mut out = Vec::new();
    for raw in dhcp.list("@dnsmasq[0]", "server") {
        if let Some(server) = normalize_server(&raw) {
            // Skip the hand-off ports owned by this plugin.
            let loopback = server.starts_with("127.") || server.starts_with("[::1]");
            if loopback && (server.ends_with(":1053") || server.ends_with(":1055")) {
                continue;
            }
            out.push(server);
        }
    }
    for raw in flclash.list("dns", "bootstrap_dns") {
        if let Some(server) = normalize_server(&raw) {
            out.push(server);
        }
    }
    let mut seen = std::collections::HashSet::new();
    out.retain(|server| seen.insert(server.clone()));
    if out.is_empty() {
        out.push("223.5.5.5:53".into());
        out.push("119.29.29.29:53".into());
    }
    out.truncate(6);
    out
}

fn load_config() -> Config {
    let path = state_path();
    if let Ok(text) = std::fs::read_to_string(&path) {
        if let Ok(value) = serde_json::from_str::<Value>(&text) {
            let enabled = value
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let core = value
                .get("core")
                .and_then(Value::as_str)
                .map(str::to_string)
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "127.0.0.1:1053".into());
            let mut fallbacks: Vec<String> = value
                .get("fallbacks")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .filter_map(normalize_server)
                        .collect()
                })
                .unwrap_or_default();
            if fallbacks.is_empty() {
                fallbacks = uci_fallbacks();
            }
            let timeout = value
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(1500)
                .clamp(200, 5000);
            return Config {
                enabled,
                core,
                fallbacks,
                timeout: Duration::from_millis(timeout),
            };
        }
    }
    Config {
        // No state file yet (first boot, or the API starts before the rules
        // engine's first sync): forward to the core and fall back to native
        // upstreams instead of dropping queries. WAN access to the guard is
        // rejected by the fw4 include, so this is LAN-only.
        enabled: true,
        fallbacks: uci_fallbacks(),
        ..Config::default()
    }
}

/// Starts the guard on the Tokio runtime. Bind failures are retried every 5 s
/// instead of bringing the API down: during an upgrade the old API process may
/// still hold the port, and dnsmasq points at this listener. A long backoff
/// would turn that window into a LAN-wide DNS outage.
pub async fn run() {
    loop {
        match serve().await {
            Ok(()) => {
                eprintln!("flclash-dnsguard: listener closed; restarting");
            }
            Err(err) => {
                eprintln!("flclash-dnsguard: {err}; retrying in 5s");
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

fn is_lan_peer(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (a == 100 && (64..=127).contains(&b))
                || (a == 198 && (b == 18 || b == 19))
                || (a == 192 && b == 0)
        }
        std::net::IpAddr::V6(v6) => {
            // A LAN served by the ISP's GUA prefix sends DNS from a global
            // address; rejecting those peers broke IPv6 resolution on routers
            // without a ULA. WAN input to the guard port is rejected by the
            // fw4 include, so accepting global unicast here is not an open
            // resolver (it also matches the IPv4 behaviour, which only accepts
            // non-public sources as defence in depth).
            v6.is_loopback()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                // Global unicast (2000::/3); `Ipv6Addr::is_global` is still
                // unstable on the pinned toolchain.
                || (v6.segments()[0] & 0xe000) == 0x2000
        }
    }
}

/// Parses the UCI/env listen value into a socket address. `0.0.0.0` and `::`
/// are expanded to both families by `listen_targets()`.
fn parse_listen(spec: &str, default_port: u16) -> Option<SocketAddr> {
    let spec = spec.trim();
    if spec.is_empty() {
        return None;
    }
    if let Ok(addr) = spec.parse::<SocketAddr>() {
        return Some(addr);
    }
    // Bare host without a port ("192.168.1.1", "::1", "[::]").
    let host = spec.trim_start_matches('[').trim_end_matches(']');
    let port = default_port;
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    // host:port with an unbracketed IPv6 literal is ambiguous; only accept
    // the bracketed form handled above.
    spec.rsplit_once(':')
        .and_then(|(h, p)| {
            let ip = h.trim_start_matches('[').trim_end_matches(']');
            Some(SocketAddr::new(ip.parse::<std::net::IpAddr>().ok()?, p.parse::<u16>().ok()?))
        })
}

/// The guard must answer IPv6 clients too: the nft hijack redirects LAN :53
/// for both families, and an IPv4-only bind silently black-holed every AAAA
/// query. Wildcard binds are duplicated per family with IPV6_V6ONLY so the two
/// sockets can coexist even when the kernel's default is dual-stack.
fn listen_targets(spec: &str) -> Vec<SocketAddr> {
    let default_port = 1055;
    let Some(addr) = parse_listen(spec, default_port) else {
        return Vec::new();
    };
    if addr.ip().is_unspecified() {
        if addr.is_ipv4() {
            vec![
                addr,
                SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), addr.port()),
            ]
        } else {
            vec![
                SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), addr.port()),
                addr,
            ]
        }
    } else {
        vec![addr]
    }
}

fn bind_udp(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let domain = if addr.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        let _ = socket.set_only_v6(true);
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    UdpSocket::from_std(socket.into())
}

fn bind_tcp(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let domain = if addr.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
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

async fn serve() -> Result<(), String> {
    let listen = listen_addr();
    let targets = listen_targets(&listen);
    if targets.is_empty() {
        return Err(format!("invalid DNS guard listen address: {listen}"));
    }

    let mut udp_sockets = Vec::new();
    let mut tcp_listeners = Vec::new();
    let mut bound = Vec::new();
    let mut last_error = String::new();
    for requested in targets {
        match bind_udp(requested) {
            Ok(udp) => match bind_tcp(requested) {
                Ok(tcp) => {
                    udp_sockets.push(Arc::new(udp));
                    tcp_listeners.push(tcp);
                    bound.push(requested.to_string());
                }
                Err(err) => last_error = format!("bind tcp {requested}: {err}"),
            },
            Err(err) => last_error = format!("bind udp {requested}: {err}"),
        }
    }
    if udp_sockets.is_empty() || tcp_listeners.is_empty() {
        return Err(if last_error.is_empty() {
            format!("could not bind DNS guard on {listen}")
        } else {
            last_error
        });
    }

    let _ = std::fs::create_dir_all(run_dir());
    let advertised = bound.first().cloned().unwrap_or_else(|| listen.clone());
    let _ = std::fs::write(addr_path(), format!("{advertised}\n"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(addr_path(), std::fs::Permissions::from_mode(0o600));
    }
    eprintln!("flclash-dnsguard: listening on {}", bound.join(", "));

    let config = Arc::new(RwLock::new(load_config()));
    let health = Arc::new(Health::default());
    let permits = Arc::new(Semaphore::new(512));
    let mut tasks = tokio::task::JoinSet::new();

    {
        let config = config.clone();
        tasks.spawn(async move {
            loop {
                let next = load_config();
                if let Ok(mut guard) = config.write() {
                    *guard = next;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        });
    }

    for udp in udp_sockets {
        let health = health.clone();
        let config = config.clone();
        let permits = permits.clone();
        tasks.spawn(async move {
            // 64 KiB covers EDNS0 answers; a 4 KiB buffer silently truncated
            // large responses and made the client retry forever.
            let mut buf = vec![0u8; 65535];
            loop {
                let Ok((len, peer)) = udp.recv_from(&mut buf).await else {
                    break;
                };
                if len < 12 || !is_lan_peer(peer.ip()) {
                    continue;
                }
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    continue;
                };
                let query = buf[..len].to_vec();
                let socket = udp.clone();
                let health = health.clone();
                let config = config.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let snapshot = config.read().map(|c| c.clone()).unwrap_or_default();
                    if let Some(response) = resolve(&query, &snapshot, &health, Transport::Udp).await {
                        let _ = socket.send_to(&response, peer).await;
                    }
                });
            }
        });
    }

    for tcp in tcp_listeners {
        let health = health.clone();
        let config = config.clone();
        let permits = permits.clone();
        tasks.spawn(async move {
            loop {
                let Ok((stream, peer)) = tcp.accept().await else {
                    break;
                };
                if !is_lan_peer(peer.ip()) {
                    continue;
                }
                let health = health.clone();
                let config = config.clone();
                let permits = permits.clone();
                tokio::spawn(async move {
                    let Ok(permit) = permits.acquire_owned().await else {
                        return;
                    };
                    let _permit = permit;
                    handle_tcp(stream, config, health).await;
                });
            }
        });
    }

    // Any listener ending (socket error, panic) tears the guard down so the
    // supervisor rebinds instead of leaving a half-dead resolver behind.
    let _ = tasks.join_next().await;
    tasks.abort_all();
    Ok(())
}

#[derive(Clone, Copy)]
enum Transport {
    Udp,
    Tcp,
}

async fn resolve(
    query: &[u8],
    config: &Config,
    health: &Health,
    transport: Transport,
) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let query_started = std::time::Instant::now();
    let now = now_millis();
    let mut bad_core_response: Option<Vec<u8>> = None;

    // `enabled=false` only means the rules engine is not handing :53 to the
    // guard (proxy off or ACL mode). A stale dnsmasq drop-in or nft rule from
    // the previous generation may still send queries here; answering them from
    // the native upstreams is always better than black-holing the LAN.
    if config.enabled && now >= health.core_down_until.load(Ordering::Relaxed) {
        match exchange(&config.core, query, config.timeout, transport).await {
            Some(response) if !is_bad_response(&response) => {
                health.core_down_until.store(0, Ordering::Relaxed);
                return Some(response);
            }
            Some(response) => {
                // The core answered but its upstream failed: fall back for this
                // query without marking the core itself down.
                bad_core_response = Some(response);
            }
            None => {
                health.core_down_until.store(now + 2500, Ordering::Relaxed);
                if now - health.last_warn.load(Ordering::Relaxed) > 5000 {
                    health.last_warn.store(now, Ordering::Relaxed);
                    eprintln!(
                        "flclash-dnsguard: core {} unavailable; using native fallback",
                        config.core
                    );
                }
            }
        }
    }

    for fallback in config.fallbacks.iter().take(4) {
        if query_started.elapsed() > config.timeout * 3 {
            break;
        }
        if let Some(response) = exchange(fallback, query, config.timeout, transport).await {
            if !is_bad_response(&response) {
                return Some(response);
            }
        }
    }
    bad_core_response.or_else(|| Some(servfail(query)))
}

async fn exchange(
    server: &str,
    query: &[u8],
    timeout: Duration,
    transport: Transport,
) -> Option<Vec<u8>> {
    match transport {
        Transport::Udp => exchange_udp(server, query, timeout).await,
        Transport::Tcp => exchange_tcp(server, query, timeout).await,
    }
}

async fn exchange_udp(server: &str, query: &[u8], timeout: Duration) -> Option<Vec<u8>> {
    let bind = if server.starts_with('[') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind).await.ok()?;
    socket.connect(server).await.ok()?;
    socket.send(query).await.ok()?;
    let mut buffer = vec![0u8; 65535];
    let len = tokio::time::timeout(timeout, socket.recv(&mut buffer))
        .await
        .ok()?
        .ok()?;
    if len < 12 {
        return None;
    }
    buffer.truncate(len);
    Some(buffer)
}

async fn exchange_tcp(server: &str, query: &[u8], timeout: Duration) -> Option<Vec<u8>> {
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(server))
        .await
        .ok()?
        .ok()?;
    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(query);
    stream.write_all(&framed).await.ok()?;
    let mut len_buf = [0u8; 2];
    tokio::time::timeout(timeout, stream.read_exact(&mut len_buf))
        .await
        .ok()?
        .ok()?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len < 12 {
        return None;
    }
    let mut response = vec![0u8; len];
    tokio::time::timeout(timeout, stream.read_exact(&mut response))
        .await
        .ok()?
        .ok()?;
    Some(response)
}

fn is_bad_response(response: &[u8]) -> bool {
    if response.len() < 12 {
        return true;
    }
    let flags = u16::from_be_bytes([response[2], response[3]]);
    let is_response = flags & 0x8000 != 0;
    let rcode = (flags & 0x000f) as u8;
    !is_response || matches!(rcode, 2 | 5)
}

/// Minimal SERVFAIL that preserves the original question section.
fn servfail(query: &[u8]) -> Vec<u8> {
    let mut response = query.to_vec();
    if response.len() < 12 {
        return Vec::new();
    }
    let qflags = u16::from_be_bytes([response[2], response[3]]);
    let flags = 0x8000 | (qflags & 0x0100) | 0x0080 | 0x0002;
    response[2..4].copy_from_slice(&flags.to_be_bytes());
    // ANCOUNT/NSCOUNT/ARCOUNT = 0
    for offset in [6usize, 8, 10] {
        response[offset..offset + 2].copy_from_slice(&0u16.to_be_bytes());
    }
    let qdcount = u16::from_be_bytes([response[4], response[5]]) as usize;
    let mut offset = 12usize;
    for _ in 0..qdcount {
        match skip_name(&response, offset) {
            Some(next) => offset = next + 4,
            None => break,
        }
        if offset > response.len() {
            break;
        }
    }
    if offset >= 12 && offset <= response.len() {
        response.truncate(offset);
    } else {
        response.truncate(12);
    }
    response
}

fn skip_name(message: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        let len = *message.get(offset)?;
        match len & 0xc0 {
            0xc0 => return Some(offset + 2),
            0x00 => {
                offset += 1;
                if len == 0 {
                    return Some(offset);
                }
                offset = offset.checked_add(len as usize)?;
            }
            _ => return None,
        }
    }
}

async fn handle_tcp(mut stream: TcpStream, config: Arc<RwLock<Config>>, health: Arc<Health>) {
    let mut len_buf = [0u8; 2];
    if tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut len_buf))
        .await
        .is_err()
    {
        return;
    }
    let len = u16::from_be_bytes(len_buf) as usize;
    if len < 12 {
        return;
    }
    let mut query = vec![0u8; len];
    if tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut query))
        .await
        .is_err()
    {
        return;
    }
    let snapshot = config.read().map(|c| c.clone()).unwrap_or_default();
    let Some(response) = resolve(&query, &snapshot, &health, Transport::Tcp).await else {
        return;
    };
    let mut framed = Vec::with_capacity(response.len() + 2);
    framed.extend_from_slice(&(response.len() as u16).to_be_bytes());
    framed.extend_from_slice(&response);
    let _ = tokio::time::timeout(Duration::from_secs(3), stream.write_all(&framed)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str) -> Vec<u8> {
        let mut packet = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        packet
    }

    #[test]
    fn servfail_keeps_id_and_question() {
        let q = query("example.test");
        let resp = servfail(&q);
        assert_eq!(&resp[0..2], &q[0..2]);
        assert_eq!(resp[2] & 0x80, 0x80);
        assert_eq!(resp[3] & 0x0f, 2);
        assert_eq!(&resp[12..], &q[12..]);
    }

    #[test]
    fn classifies_responses() {
        assert!(is_bad_response(&[]));
        let mut servfail_packet = query("a.test");
        servfail_packet[2] = 0x81;
        servfail_packet[3] = 0x82;
        assert!(is_bad_response(&servfail_packet));
        let mut ok = query("a.test");
        ok[2] = 0x81;
        ok[3] = 0x80;
        assert!(!is_bad_response(&ok));
    }

    #[tokio::test]
    async fn falls_back_when_core_is_dead() {
        // A UDP socket that never answers plays the dead core; the fallback
        // echoes a valid NOERROR response.
        let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();

        let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((len, peer)) = fallback.recv_from(&mut buf).await {
                let mut response = buf[..len].to_vec();
                response[2] = 0x81;
                response[3] = 0x80;
                let _ = fallback.send_to(&response, peer).await;
            }
        });

        let config = Config {
            enabled: true,
            core: dead_addr.to_string(),
            fallbacks: vec![fallback_addr.to_string()],
            timeout: Duration::from_millis(120),
        };
        let health = Health::default();
        let q = query("fallback.test");
        let response = resolve(&q, &config, &health, Transport::Udp)
            .await
            .expect("fallback response");
        assert_eq!(&response[0..2], &q[0..2]);
        assert_eq!(response[3] & 0x0f, 0);
        assert!(health.core_down_until.load(Ordering::Relaxed) > 0);
    }

    #[tokio::test]
    async fn uses_core_first_when_alive() {
        let core = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let core_addr = core.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((len, peer)) = core.recv_from(&mut buf).await {
                let mut response = buf[..len].to_vec();
                response[2] = 0x81;
                response[3] = 0x80;
                let _ = core.send_to(&response, peer).await;
            }
        });
        let config = Config {
            enabled: true,
            core: core_addr.to_string(),
            fallbacks: vec!["127.0.0.1:9".into()],
            timeout: Duration::from_millis(200),
        };
        let health = Health::default();
        let response = resolve(
            &query("core.test"),
            &config,
            &health,
            Transport::Udp,
        )
        .await
        .expect("core response");
        assert_eq!(response[3] & 0x0f, 0);
        assert_eq!(health.core_down_until.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn only_lan_and_loopback_peers_are_served() {
        use std::net::IpAddr;
        for ok in [
            "127.0.0.1",
            "192.168.1.2",
            "10.0.0.5",
            "100.64.0.9",
            "fd00::1",
            "fe80::1",
            // A LAN numbered from the ISP's GUA prefix is still LAN.
            "2001:4860:4860::8888",
        ] {
            assert!(is_lan_peer(ok.parse::<IpAddr>().unwrap()), "{ok}");
        }
        for bad in ["8.8.8.8", "1.1.1.1", "ff02::1", "::"] {
            assert!(!is_lan_peer(bad.parse::<IpAddr>().unwrap()), "{bad}");
        }
    }

    #[test]
    fn normalizes_native_server_forms() {
        assert_eq!(
            normalize_server("127.0.0.1#5335").as_deref(),
            Some("127.0.0.1:5335")
        );
        assert_eq!(
            normalize_server("/lan/223.5.5.5").as_deref(),
            Some("223.5.5.5:53")
        );
        assert_eq!(normalize_server("dns.example"), None);
    }

    #[test]
    fn disabled_config_still_answers_from_native_fallbacks() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let fallback = runtime.block_on(async {
            let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = fallback.local_addr().unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                if let Ok((len, peer)) = fallback.recv_from(&mut buf).await {
                    let mut response = buf[..len].to_vec();
                    response[2] = 0x81;
                    response[3] = 0x80;
                    let _ = fallback.send_to(&response, peer).await;
                }
            });
            addr
        });
        let config = Config {
            enabled: false,
            core: "127.0.0.1:9".into(),
            fallbacks: vec![fallback.to_string()],
            timeout: Duration::from_millis(100),
        };
        let health = Health::default();
        let response = runtime
            .block_on(resolve(&query("disabled.test"), &config, &health, Transport::Udp))
            .expect("fallback response even while disabled");
        assert_eq!(response[3] & 0x0f, 0);
    }

    #[test]
    fn wildcard_listen_covers_both_families() {
        let targets = listen_targets("0.0.0.0:1055");
        assert!(targets.iter().any(|a| a.is_ipv4()));
        assert!(targets.iter().any(|a| a.is_ipv6()));
        let targets = listen_targets("[::]:1055");
        assert!(targets.iter().any(|a| a.is_ipv4()));
        assert!(targets.iter().any(|a| a.is_ipv6()));
        assert_eq!(listen_targets("127.0.0.1:1055").len(), 1);
    }

    #[test]
    fn socket_addr_type_is_used() {
        // keep the SocketAddr import meaningful for future bind changes
        let addr: std::net::SocketAddr = "127.0.0.1:53".parse().unwrap();
        assert_eq!(addr.port(), 53);
    }
}
