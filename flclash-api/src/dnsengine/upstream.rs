//! Upstream transports: UDP, TCP, DoT and DoH.
//!
//! AtomDNS's upstream set in the formats its WebUI accepts (`udp://`,
//! `tcp://`, `tls://`, `https://`) is mapped onto Tokio. A group issues the
//! first N requests concurrently and returns the first usable answer; the
//! losers are cancelled. Health (success/failure counts and latency) is
//! recorded per entry for the status page and for future ordering.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use super::wire;

const BOOTSTRAP_TTL_SECS: i64 = 600;

/// Circuit breaker: after this many consecutive failures an upstream stops
/// racing for COOLDOWN so a dead resolver (refused port, filtered DoT, a
/// node-less proxy group) neither delays every answer nor floods the log.
/// Queries still reach it as a last resort when every entry is cooling.
const FAIL_THRESHOLD: u64 = 5;
const COOLDOWN: Duration = Duration::from_secs(60);

/// Public UDP resolvers appended to the domestic group: plain :53 UDP is
/// immune to the 443/853 filtering and TLS breakage that kills DoH/DoT, so
/// they are what still answers once every configured domestic upstream is
/// cooling. Operators' own `fallbacks` stay ahead of this pool; these are
/// provider-independent recursion roots, not subscription DNS.
pub const PUBLIC_UDP_FALLBACK: [&str; 5] = [
    "udp://119.29.29.29:53",
    "udp://180.184.1.1:53",
    "udp://180.184.2.2:53",
    "udp://223.5.5.5:53",
    "udp://223.6.6.6:53",
];

/// Resolved bootstrap hostnames, kept process-wide so every upstream in a
/// group shares the answer. Entries are short-lived; DoH endpoints change IPs.
fn bootstrap_cache() -> &'static Mutex<HashMap<String, (IpAddr, i64)>> {
    static CACHE: OnceLock<Mutex<HashMap<String, (IpAddr, i64)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Default)]
pub struct Health {
    pub success: AtomicU64,
    pub failure: AtomicU64,
    pub total_ms: AtomicU64,
    pub last_ms: AtomicU64,
    pub last_error: Mutex<String>,
    /// Consecutive failures; drives the cooldown below.
    streak: AtomicU64,
    /// None while the upstream is eligible for racing.
    cooling: Mutex<Option<Instant>>,
}

impl Health {
    pub fn record_ok(&self, elapsed: Duration) {
        self.success.fetch_add(1, Ordering::Relaxed);
        let ms = elapsed.as_millis() as u64;
        self.total_ms.fetch_add(ms, Ordering::Relaxed);
        self.last_ms.store(ms, Ordering::Relaxed);
        self.streak.store(0, Ordering::Relaxed);
        if let Ok(mut slot) = self.last_error.lock() {
            slot.clear();
        }
        if let Ok(mut cooling) = self.cooling.lock() {
            *cooling = None;
        }
    }

    pub fn record_error(&self, error: &str) {
        self.failure.fetch_add(1, Ordering::Relaxed);
        if self
            .streak
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1)
            >= FAIL_THRESHOLD
        {
            if let Ok(mut cooling) = self.cooling.lock() {
                *cooling = Some(Instant::now() + COOLDOWN);
            }
        }
        if let Ok(mut slot) = self.last_error.lock() {
            *slot = error.chars().take(160).collect();
        }
    }

    /// True while the breaker is open; the caller may still race this upstream
    /// when every other entry of its group is cooling too.
    pub fn is_cooling(&self) -> bool {
        self.cooling
            .lock()
            .map(|cooling| cooling.map(|until| until > Instant::now()).unwrap_or(false))
            .unwrap_or(false)
    }

    pub fn snapshot(&self) -> serde_json::Value {
        let success = self.success.load(Ordering::Relaxed);
        let failure = self.failure.load(Ordering::Relaxed);
        let total = success + failure;
        let avg = if success > 0 {
            self.total_ms.load(Ordering::Relaxed) / success
        } else {
            0
        };
        let last_error = self
            .last_error
            .lock()
            .map(|value| value.clone())
            .unwrap_or_default();
        serde_json::json!({
            "success": success,
            "failure": failure,
            "total": total,
            "avg_ms": avg,
            "last_ms": self.last_ms.load(Ordering::Relaxed),
            "last_error": last_error,
        })
    }
}

#[derive(Clone)]
enum Kind {
    Udp,
    Tcp,
    Tls { sni: String },
    Https { url: reqwest::Url },
}

#[derive(Clone)]
pub struct Upstream {
    pub tag: String,
    /// The address as configured, for the status page.
    pub addr: String,
    kind: Kind,
    endpoint: Endpoint,
    timeout: Duration,
    pub health: Arc<Health>,
}

#[derive(Clone)]
enum Endpoint {
    /// No name resolution needed.
    Addr(SocketAddr),
    /// Resolve through the bootstrap upstreams before every fresh connect.
    Host { host: String, port: u16 },
}

/// Parses one UCI DNS entry. Returns a descriptive error for protocols the
/// engine does not implement (DoQ/DoH3), so the UI can show why an entry was
/// dropped instead of silently ignoring it.
pub fn parse_upstream(raw: &str, timeout_ms: u64) -> Result<Upstream, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("empty upstream".into());
    }
    let timeout = Duration::from_millis(timeout_ms.clamp(200, 10_000));
    let normalized = if raw.starts_with("udp://")
        || raw.starts_with("tcp://")
        || raw.starts_with("tls://")
        || raw.starts_with("dot://")
        || raw.starts_with("https://")
        || raw.starts_with("doh://")
        || raw.starts_with("h3://")
        || raw.starts_with("quic://")
        || raw.starts_with("doq://")
        || raw.starts_with("dhcp://")
    {
        raw.to_string()
    } else if let Some((host, port)) = raw.rsplit_once('#') {
        // dnsmasq syntax: 223.5.5.5#53
        format!("udp://{}:{}", host.trim(), port.trim())
    } else if raw.starts_with('[') {
        format!("udp://{raw}")
    } else if raw.matches(':').count() > 1 {
        // Bare IPv6 without a port.
        format!("udp://[{raw}]:53")
    } else if raw.contains(':') {
        format!("udp://{raw}")
    } else {
        // Bare IPv4 host or plain domain name: default DNS port.
        format!("udp://{raw}:53")
    };

    let scheme_end = normalized.find("://").ok_or("missing scheme")?;
    let scheme = normalized[..scheme_end].to_ascii_lowercase();
    let rest = &normalized[scheme_end + 3..];
    match scheme.as_str() {
        "h3" | "quic" | "doq" => Err(format!(
            "{} is not supported by the native engine (use tls:// or https://)",
            scheme
        )),
        "dhcp" => Err("dhcp:// upstreams are not supported".into()),
        "udp" | "tcp" | "tls" | "dot" => {
            let (host, port) = split_host_port(
                rest,
                if scheme == "udp" || scheme == "tcp" {
                    53
                } else {
                    853
                },
            )?;
            let (endpoint, display) = endpoint_for(&host, port)?;
            let kind = match scheme.as_str() {
                "udp" => Kind::Udp,
                "tcp" => Kind::Tcp,
                _ => Kind::Tls {
                    sni: host
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .to_string(),
                },
            };
            Ok(Upstream {
                tag: display.clone(),
                addr: normalized.clone(),
                kind,
                endpoint,
                timeout,
                health: Arc::new(Health::default()),
            })
        }
        "https" | "doh" => {
            let url_text = if scheme == "doh" {
                format!("https://{rest}")
            } else {
                normalized.clone()
            };
            let mut url = reqwest::Url::parse(&url_text)
                .map_err(|error| format!("invalid DoH URL: {error}"))?;
            if url.path().is_empty() || url.path() == "/" {
                url.set_path("/dns-query");
            }
            let host = url.host_str().ok_or("DoH URL without host")?.to_string();
            let port = url.port_or_known_default().unwrap_or(443);
            let (endpoint, display) = endpoint_for(&host, port)?;

            Ok(Upstream {
                tag: display,
                addr: normalized.clone(),
                kind: Kind::Https { url },
                endpoint,
                timeout,
                health: Arc::new(Health::default()),
            })
        }
        _ => Err(format!("unknown upstream scheme `{scheme}`")),
    }
}

fn endpoint_for(host: &str, port: u16) -> Result<(Endpoint, String), String> {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let bare = host.split('%').next().unwrap_or(host);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        let addr = SocketAddr::new(ip, port);
        return Ok((Endpoint::Addr(addr), addr.to_string()));
    }
    if host.is_empty() || host.contains('/') {
        return Err(format!("invalid upstream host `{host}`"));
    }
    Ok((
        Endpoint::Host {
            host: host.to_string(),
            port,
        },
        format!("{host}:{port}"),
    ))
}

fn split_host_port(value: &str, default_port: u16) -> Result<(String, u16), String> {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or("invalid IPv6 upstream")?;
        let port = tail
            .strip_prefix(':')
            .filter(|p| !p.is_empty())
            .map(|p| p.parse::<u16>().map_err(|_| "invalid port".to_string()))
            .transpose()?
            .unwrap_or(default_port);
        return Ok((format!("[{host}]"), port));
    }
    if value.matches(':').count() > 1 {
        return Ok((value.to_string(), default_port));
    }
    if let Some((host, port)) = value.rsplit_once(':') {
        if !host.is_empty() && !port.is_empty() {
            return Ok((
                host.to_string(),
                port.parse::<u16>()
                    .map_err(|_| "invalid port".to_string())?,
            ));
        }
    }
    Ok((value.to_string(), default_port))
}

// ------------------------------------------------------------------ groups

/// When `prioritize_first` is set on a group, the first upstream gets this
/// exclusive head start before the rest of the list is raced as fallback.
/// Short enough that a dead primary costs only a fraction of the query
/// timeout, long enough for a warm DoT handshake to answer first.
const PRIORITY_HEAD_START: Duration = Duration::from_millis(200);

pub struct Group {
    pub entries: Vec<Arc<Upstream>>,
    pub concurrent: usize,
    pub errors: Vec<String>,
    /// Try the first configured upstream alone for `PRIORITY_HEAD_START`
    /// before racing the remaining entries. Used for domestic DNS so the
    /// operator's primary resolver (e.g. Tencent DoT) is actually preferred
    /// instead of losing a race to a faster secondary DoH endpoint.
    pub prioritize_first: bool,
}

impl Group {
    pub fn new(specs: &[String], timeout_ms: u64, concurrent: usize) -> Group {
        let mut entries = Vec::new();
        let mut errors = Vec::new();
        for spec in specs {
            match parse_upstream(spec, timeout_ms) {
                Ok(upstream) => entries.push(Arc::new(upstream)),
                Err(error) => errors.push(format!("{spec}: {error}")),
            }
        }
        Group {
            entries,
            concurrent: concurrent.clamp(1, 4),
            errors,
            prioritize_first: false,
        }
    }

    pub fn with_priority_first(mut self) -> Group {
        self.prioritize_first = true;
        self
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Race the first `concurrent` entries; cancel the rest on the first
    /// usable answer. `ecs` is applied to every request (the caller only sets
    /// it for the foreign group).
    pub async fn query(
        &self,
        wire: &[u8],
        ecs: Option<(IpAddr, u8)>,
        bootstrap: &[SocketAddr],
    ) -> Result<(Vec<u8>, String), String> {
        if self.entries.is_empty() {
            return Err(self
                .errors
                .first()
                .cloned()
                .unwrap_or_else(|| "no upstream configured".into()));
        }
        let packet = match ecs {
            Some((ip, prefix)) => wire::with_ecs(wire, ip, prefix).unwrap_or_else(|| wire.to_vec()),
            None => wire.to_vec(),
        };
        // Race up to `concurrent` entries at a time and refill the window as
        // soon as ANY attempt finishes (failure, bad rcode or timeout). The
        // previous batch barrier only refilled when `in_flight` was empty, so
        // one stalled upstream held up fresh candidates for a whole timeout
        // period even after the other slots had already failed.
        //
        // The breaker skips upstreams mid-cooldown so a dead resolver
        // neither delays the batch nor multiplies its error across every
        // query; when every entry of the group is cooling there is nothing
        // better to try, so they are raced anyway (answering slowly beats
        // failing).
        let mut racing: Vec<Arc<Upstream>> = self
            .entries
            .iter()
            .filter(|entry| !entry.health.is_cooling())
            .cloned()
            .collect();
        if racing.is_empty() {
            racing = self.entries.clone();
        }
        let window = self.concurrent.max(1);
        let mut last_error = String::new();
        let mut next = 0usize;
        let mut in_flight: tokio::task::JoinSet<(String, Result<Vec<u8>, String>)> =
            tokio::task::JoinSet::new();
        let spawn_one = |in_flight: &mut tokio::task::JoinSet<(String, Result<Vec<u8>, String>)>, idx: usize| {
            let upstream = racing[idx].clone();
            let packet = packet.clone();
            let bootstrap = bootstrap.to_vec();
            in_flight.spawn(async move {
                (
                    upstream.tag.clone(),
                    upstream.query(&packet, &bootstrap).await,
                )
            });
        };
        let mut priority_deadline = if self.prioritize_first && racing.len() > 1 {
            spawn_one(&mut in_flight, 0);
            next = 1;
            Some(tokio::time::Instant::now() + PRIORITY_HEAD_START)
        } else {
            None
        };
        loop {
            if priority_deadline.is_none() {
                while in_flight.len() < window && next < racing.len() {
                    spawn_one(&mut in_flight, next);
                    next += 1;
                }
            }
            if in_flight.is_empty() {
                break;
            }
            let joined = if let Some(deadline) = priority_deadline {
                tokio::select! {
                    joined = in_flight.join_next() => joined,
                    _ = tokio::time::sleep_until(deadline) => None,
                }
            } else {
                in_flight.join_next().await
            };
            if priority_deadline.is_some() {
                // Preferred upstream either answered or its head start
                // elapsed: open the rest of the racing window immediately.
                priority_deadline = None;
                while in_flight.len() < window && next < racing.len() {
                    spawn_one(&mut in_flight, next);
                    next += 1;
                }
                if joined.is_none() {
                    continue;
                }
            }
            match joined {
                Some(Ok((tag, Ok(response)))) if !wire::is_bad_response(&response) => {
                    in_flight.abort_all();
                    return Ok((response, tag));
                }
                Some(Ok((_tag, Ok(_)))) => last_error = "upstream returned SERVFAIL/REFUSED".into(),
                Some(Ok((tag, Err(error)))) => last_error = format!("{tag}: {error}"),
                Some(Err(error)) => last_error = format!("task failed: {error}"),
                None => {}
            }
        }
        Err(if last_error.is_empty() {
            "all upstreams failed".into()
        } else {
            last_error
        })
    }

    pub fn snapshot(&self) -> Vec<serde_json::Value> {
        self.entries
            .iter()
            .map(|upstream| {
                let mut value = upstream.health.snapshot();
                value["tag"] = upstream.tag.clone().into();
                value["addr"] = upstream.addr.clone().into();
                value["cooling"] = upstream.health.is_cooling().into();
                value["streak"] = upstream.health.streak.load(Ordering::Relaxed).into();
                value
            })
            .collect()
    }
}

impl Upstream {
    async fn query(&self, wire: &[u8], bootstrap: &[SocketAddr]) -> Result<Vec<u8>, String> {
        let started = Instant::now();
        let result = match &self.kind {
            Kind::Udp => self.query_udp(wire, bootstrap).await,
            Kind::Tcp => self.query_tcp(wire, bootstrap, None).await,
            Kind::Tls { sni } => self.query_tcp(wire, bootstrap, Some(sni)).await,
            Kind::Https { url } => self.query_doh(wire, url, bootstrap).await,
        };
        match &result {
            // DNS-level SERVFAIL/REFUSED/FORMERR must trip the breaker too:
            // counting transport-Ok only left sick resolvers in the first
            // batch on every query even while they kept returning errors.
            Ok(reply) if !wire::is_bad_response(reply) => {
                self.health.record_ok(started.elapsed())
            }
            Ok(_) => self.health.record_error("DNS error rcode (SERVFAIL/REFUSED/FORMERR)"),
            Err(error) => self.health.record_error(error),
        }
        result
    }

    async fn resolve(&self, bootstrap: &[SocketAddr]) -> Result<SocketAddr, String> {
        match &self.endpoint {
            Endpoint::Addr(addr) => Ok(*addr),
            Endpoint::Host { host, port } => {
                let cached = {
                    let cache = bootstrap_cache().lock().ok();
                    cache
                        .and_then(|cache| cache.get(host).copied())
                        .filter(|(_, stamp)| now_secs() - *stamp < BOOTSTRAP_TTL_SECS)
                };
                if let Some((ip, _)) = cached {
                    return Ok(SocketAddr::new(ip, *port));
                }
                let ip = resolve_host(host, bootstrap, self.timeout).await?;
                if let Ok(mut cache) = bootstrap_cache().lock() {
                    if cache.len() > 128 {
                        cache.clear();
                    }
                    cache.insert(host.clone(), (ip, now_secs()));
                }
                Ok(SocketAddr::new(ip, *port))
            }
        }
    }

    async fn query_udp(&self, wire: &[u8], bootstrap: &[SocketAddr]) -> Result<Vec<u8>, String> {
        let addr = self.resolve(bootstrap).await?;
        transmit_udp(addr, wire, self.timeout).await
    }

    async fn query_tcp(
        &self,
        wire: &[u8],
        bootstrap: &[SocketAddr],
        sni: Option<&str>,
    ) -> Result<Vec<u8>, String> {
        let addr = self.resolve(bootstrap).await?;
        let Some(sni) = sni else {
            let mut stream = connect_tcp(addr, self.timeout).await?;
            return exchange_stream(&mut stream, wire, self.timeout).await;
        };
        let key = format!("{addr}|{sni}");
        // Reuse an idle DoT connection when one is pooled. A server-side idle
        // close shows up as a fast read/write EOF on the stale socket, so fall
        // through to one fresh connection instead of surfacing the failure.
        if let Some(mut stream) = dot_take(&key) {
            if let Ok(response) = exchange_stream(&mut stream, wire, self.timeout).await {
                dot_put(key, stream);
                return Ok(response);
            }
        }
        let stream = connect_tcp(addr, self.timeout).await?;
        let config = tls_config()?;
        let connector = tokio_rustls::TlsConnector::from(config);
        let server_name = match sni.parse::<IpAddr>() {
            Ok(ip) => tokio_rustls::rustls::pki_types::ServerName::IpAddress(ip.into()),
            Err(_) => tokio_rustls::rustls::pki_types::ServerName::try_from(sni.to_string())
                .map_err(|_| format!("invalid TLS server name `{sni}`"))?,
        };
        let mut tls = tokio::time::timeout(self.timeout, connector.connect(server_name, stream))
            .await
            .map_err(|_| "TLS handshake timeout".to_string())?
            .map_err(|error| format!("TLS handshake: {error}"))?;
        let response = exchange_stream(&mut tls, wire, self.timeout).await?;
        dot_put(key, tls);
        Ok(response)
    }

    async fn query_doh(
        &self,
        wire: &[u8],
        url: &reqwest::Url,
        bootstrap: &[SocketAddr],
    ) -> Result<Vec<u8>, String> {
        // Resolve the endpoint through the bootstrap upstreams and pin the
        // address in the HTTP client: the system resolver on the router is
        // dnsmasq, which points back at this engine. The client is cached per
        // (URL, address) so connection pooling still works.
        let addr = self.resolve(bootstrap).await?;
        let host = url.host_str().ok_or("DoH URL without host")?.to_string();
        let client = doh_client(url, &host, addr, self.timeout)?;
        let request = client
            .post(url.clone())
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(wire.to_vec());
        let response = tokio::time::timeout(self.timeout, request.send())
            .await
            .map_err(|_| "DoH timeout".to_string())?
            .map_err(|error| format!("DoH: {}", error_chain(&error)))?;
        if !response.status().is_success() {
            return Err(format!("DoH HTTP {}", response.status().as_u16()));
        }
        let bytes = tokio::time::timeout(self.timeout, response.bytes())
            .await
            .map_err(|_| "DoH body timeout".to_string())?
            .map_err(|error| format!("DoH body: {}", error_chain(&error)))?;
        if bytes.len() < 12 {
            return Err("DoH short response".into());
        }
        Ok(bytes.to_vec())
    }
}

/// Flattens reqwest/rustls error chains: the top-level message ("error
/// sending request") hides the actual TLS/connect failure.
fn error_chain(error: &dyn std::error::Error) -> String {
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

fn doh_client(
    url: &reqwest::Url,
    host: &str,
    addr: SocketAddr,
    timeout: Duration,
) -> Result<reqwest::Client, String> {
    static CACHE: OnceLock<Mutex<HashMap<String, reqwest::Client>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = format!("{url}|{addr}|{}", timeout.as_millis());
    if let Ok(map) = cache.lock() {
        if let Some(client) = map.get(&key) {
            return Ok(client.clone());
        }
    }
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout)
        // flclash-api runs with HTTP(S)_PROXY=http://127.0.0.1:7892 so its
        // subscription downloads use the core. DNS upstreams must never be
        // sent through that proxy: it may be down, and a proxied DNS query is
        // not the direct resolver the operator configured.
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("flclash-dnsengine/1");
    if host.parse::<IpAddr>().is_err() {
        builder = builder.resolve(host, addr);
    }
    let client = builder
        .build()
        .map_err(|error| format!("DoH client: {error}"))?;
    if let Ok(mut map) = cache.lock() {
        if map.len() > 64 {
            map.clear();
        }
        map.insert(key, client.clone());
    }
    Ok(client)
}

async fn transmit_udp(addr: SocketAddr, wire: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let bind = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind)
        .await
        .map_err(|error| format!("bind: {error}"))?;
    socket
        .connect(addr)
        .await
        .map_err(|error| format!("connect: {error}"))?;
    socket
        .send(wire)
        .await
        .map_err(|error| format!("send: {error}"))?;
    let want_id = u16::from_be_bytes([wire[0], wire[1]]);
    let mut buffer = vec![0u8; 65535];
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("UDP timeout".into());
        }
        let received = tokio::time::timeout(remaining, socket.recv(&mut buffer))
            .await
            .map_err(|_| "UDP timeout".to_string())?
            .map_err(|error| format!("recv: {error}"))?;
        if received < 12 {
            continue;
        }
        // A connected socket only sees this peer, but a stale transaction ID
        // from a previous query on a reused port must still be ignored.
        if u16::from_be_bytes([buffer[0], buffer[1]]) == want_id {
            buffer.truncate(received);
            return Ok(buffer);
        }
    }
}

async fn resolve_host(
    host: &str,
    bootstrap: &[SocketAddr],
    timeout: Duration,
) -> Result<IpAddr, String> {
    let servers: Vec<SocketAddr> = if bootstrap.is_empty() {
        vec![
            SocketAddr::from(([223, 5, 5, 5], 53)),
            SocketAddr::from(([119, 29, 29, 29], 53)),
        ]
    } else {
        bootstrap.to_vec()
    };
    let mut last_error = String::new();
    let id = (now_secs() as u16) ^ (host.len() as u16) ^ 0x5a5a;
    for query_type in [wire::TYPE_A, wire::TYPE_AAAA] {
        let packet = wire::make_query(id, host, query_type);
        for server in &servers {
            match transmit_udp(*server, &packet, timeout.min(Duration::from_millis(900))).await {
                Ok(response) => {
                    let addresses = wire::answer_addresses(&response);
                    if let Some(ip) = addresses.into_iter().next() {
                        return Ok(ip);
                    }
                }
                Err(error) => last_error = error,
            }
        }
    }
    Err(if last_error.is_empty() {
        format!("bootstrap couldn't resolve {host}")
    } else {
        format!("bootstrap {host}: {last_error}")
    })
}

type DotStream = tokio_rustls::client::TlsStream<TcpStream>;

const DOT_IDLE: Duration = Duration::from_secs(25);
const DOT_POOL_PER_KEY: usize = 4;

fn dot_pools() -> &'static Mutex<HashMap<String, Vec<(DotStream, Instant)>>> {
    static POOLS: OnceLock<Mutex<HashMap<String, Vec<(DotStream, Instant)>>>> = OnceLock::new();
    POOLS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn dot_take(key: &str) -> Option<DotStream> {
    let mut pools = dot_pools().lock().ok()?;
    let entries = pools.get_mut(key)?;
    while let Some((stream, idle_since)) = entries.pop() {
        if idle_since.elapsed() < DOT_IDLE {
            return Some(stream);
        }
    }
    None
}

fn dot_put(key: String, stream: DotStream) {
    let Ok(mut pools) = dot_pools().lock() else {
        return;
    };
    if pools.len() > 64 {
        pools.clear();
    }
    let entries = pools.entry(key).or_default();
    entries.retain(|(_, idle_since)| idle_since.elapsed() < DOT_IDLE);
    if entries.len() < DOT_POOL_PER_KEY {
        entries.push((stream, Instant::now()));
    }
}

async fn connect_tcp(addr: SocketAddr, timeout: Duration) -> Result<TcpStream, String> {
    let connect = TcpStream::connect(addr);
    let stream = tokio::time::timeout(timeout, connect)
        .await
        .map_err(|_| "connect timeout".to_string())?
        .map_err(|error| format!("connect: {error}"))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn exchange_stream<S>(
    stream: &mut S,
    wire: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut framed = Vec::with_capacity(wire.len() + 2);
    framed.extend_from_slice(&(wire.len() as u16).to_be_bytes());
    framed.extend_from_slice(wire);
    tokio::time::timeout(timeout, stream.write_all(&framed))
        .await
        .map_err(|_| "write timeout".to_string())?
        .map_err(|error| format!("write: {error}"))?;

    let mut len_buf = [0u8; 2];
    tokio::time::timeout(timeout, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| "read timeout".to_string())?
        .map_err(|error| format!("read: {error}"))?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len < 12 {
        return Err("short response".into());
    }
    let mut response = vec![0u8; len];
    tokio::time::timeout(timeout, stream.read_exact(&mut response))
        .await
        .map_err(|_| "read timeout".to_string())?
        .map_err(|error| format!("read: {error}"))?;
    Ok(response)
}

fn tls_config() -> Result<Arc<tokio_rustls::rustls::ClientConfig>, String> {
    static CONFIG: OnceLock<Arc<tokio_rustls::rustls::ClientConfig>> = OnceLock::new();
    if let Some(config) = CONFIG.get() {
        return Ok(config.clone());
    }
    // A provider may already be installed by reqwest; installing ring again
    // fails harmlessly.
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = tokio_rustls::rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let config = Arc::new(config);
    let _ = CONFIG.set(config.clone());
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_upstream_forms() {
        for (raw, needle) in [
            ("udp://223.5.5.5", "223.5.5.5:53"),
            ("223.5.5.5", "223.5.5.5:53"),
            ("223.5.5.5#5353", "223.5.5.5:5353"),
            ("tls://dot.pub", "dot.pub:853"),
            ("tcp://1.1.1.1:53", "1.1.1.1:53"),
            ("https://dns.google/dns-query", "dns.google:443"),
            ("https://223.5.5.5/custom/path", "223.5.5.5:443"),
        ] {
            let upstream = parse_upstream(raw, 1500).unwrap();
            assert_eq!(upstream.tag, needle, "{raw}");
        }
    }

    #[test]
    fn rejects_unimplemented_transports() {
        for raw in [
            "h3://dns.google/dns-query",
            "quic://dns.google",
            "doq://dns.google",
            "dhcp://eth0",
        ] {
            assert!(parse_upstream(raw, 1500).is_err(), "{raw}");
        }
    }

    #[test]
    fn preserves_doh_path() {
        let upstream = parse_upstream("https://dns.example/custom/dns-query", 1500).unwrap();
        match upstream.kind {
            Kind::Https { url, .. } => assert_eq!(url.path(), "/custom/dns-query"),
            _ => panic!("expected DoH"),
        }
    }

    #[test]
    fn breaker_cools_down_after_consecutive_failures() {
        let health = Health::default();
        assert!(!health.is_cooling());
        for _ in 0..FAIL_THRESHOLD {
            health.record_error("connect: connection refused");
        }
        assert!(health.is_cooling(), "breaker opens at the threshold");
        // A single success closes it again.
        health.record_ok(Duration::from_millis(10));
        assert!(!health.is_cooling());
        // And repeated failures re-open it.
        for _ in 0..FAIL_THRESHOLD {
            health.record_error("connect: timeout");
        }
        assert!(health.is_cooling());
    }

    #[test]
    fn stale_cooling_entry_is_eligible_again() {
        let health = Health::default();
        for _ in 0..FAIL_THRESHOLD {
            health.record_error("connect: refused");
        }
        // Simulate the cooldown window elapsing.
        if let Ok(mut cooling) = health.cooling.lock() {
            *cooling = Some(Instant::now() - Duration::from_secs(1));
        }
        assert!(!health.is_cooling());
    }

    async fn local_udp_server(mode: u8) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        // mode 0: never answer (blackhole); mode 1: instant SERVFAIL;
        // mode 2: NOERROR after 25 ms.
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                if mode == 0 {
                    continue;
                }
                let req = buf[..n].to_vec();
                if mode == 2 {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                let reply = wire::build_reply(&req, wire::RCODE_SERVFAIL);
                let good = wire::build_reply(&req, wire::RCODE_NOERROR);
                let pkt = if mode == 1 { reply } else { good };
                if !pkt.is_empty() {
                    let _ = sock.send_to(&pkt, peer).await;
                }
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn servfail_replies_count_as_failures_for_breaker() {
        let (addr, handle) = local_udp_server(1).await;
        let upstream = Arc::new(parse_upstream(&format!("udp://{addr}"), 500).unwrap());
        let query = wire::make_query(7, "example.com", wire::TYPE_A);
        for _ in 0..FAIL_THRESHOLD {
            assert!(upstream.query(&query, &[]).await.is_ok());
        }
        assert!(upstream.health.is_cooling(), "SERVFAIL replies must open the breaker");
        assert_eq!(upstream.health.failure.load(Ordering::Relaxed), FAIL_THRESHOLD);
        handle.abort();
    }

    #[tokio::test]
    async fn failed_slot_refills_immediately_without_batch_barrier() {
        let (blackhole, h0) = local_udp_server(0).await;
        let (servfail, h1) = local_udp_server(1).await;
        let (good, h2) = local_udp_server(2).await;
        let entries = vec![
            Arc::new(parse_upstream(&format!("udp://{blackhole}"), 400).unwrap()),
            Arc::new(parse_upstream(&format!("udp://{servfail}"), 400).unwrap()),
            Arc::new(parse_upstream(&format!("udp://{good}"), 400).unwrap()),
        ];
        let tags = (entries[2].tag.clone(), entries[0].tag.clone());
        let group = Group {
            entries,
            concurrent: 2,
            errors: Vec::new(),
            prioritize_first: false,
        };
        let query = wire::make_query(11, "example.com", wire::TYPE_A);
        let started = Instant::now();
        let (_reply, tag) = group.query(&query, None, &[]).await.unwrap();
        let elapsed = started.elapsed();
        assert_eq!(tag, tags.0, "fast good third upstream should win once slot frees");
        assert!(
            elapsed < Duration::from_millis(180),
            "third upstream must start before the 400 ms blackhole timeout, took {elapsed:?}"
        );
        h0.abort();
        h1.abort();
        h2.abort();
    }
}
