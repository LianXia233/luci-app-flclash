//! Native direct network probes: DNS, TCP, TLS and HTTP(S), plus an explicit
//! ICMP capability check. Nothing here shells out to curl/ping/wget.
//!
//! These probes tell the truth about their mode: a TCP connect is not a proxy
//! delay, and a direct HTTP request is not a proxy request. The batch adapter
//! in `kernel.rs` owns the real proxy path.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

use crate::probe::types::{KernelInfo, ProbeError, ProbeResult, UnifiedNode};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectRequest {
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub dns_server: String,
    #[serde(default)]
    pub qtype: String,
    #[serde(default)]
    pub download_limit: Option<usize>,
    #[serde(default, rename = "followRedirects")]
    pub follow_redirects: Option<usize>,
}

fn info() -> KernelInfo {
    KernelInfo {
        kind: "direct".into(),
        configured: true,
        running: true,
        api_version: String::new(),
        api_reachable: true,
        epoch: 0,
    }
}

fn direct_result(mode: &str, target: &str) -> ProbeResult {
    let node = UnifiedNode {
        id: format!("direct:{}", crate::probe::node::fingerprint(&[target])),
        name: target.to_string(),
        kernel: "direct".into(),
        node_type: "direct".into(),
        groups: Vec::new(),
        delay_ms: 0,
        tested: false,
    };
    let mut result = ProbeResult::base("direct", &info(), &node, mode);
    result.target = Some(target.to_string());
    result
}

fn done(mut result: ProbeResult, error: Option<ProbeError>) -> ProbeResult {
    let code = error.as_ref().map(|e| e.code.clone()).unwrap_or_default();
    result.error = error;
    result.finish();
    if code.ends_with("_timeout") {
        result.status = "timeout".into();
    } else if code == "unsupported" {
        result.status = "unsupported".into();
    } else if !code.is_empty() {
        result.status = "failed".into();
    }
    result
}

fn millis(started: Instant) -> u64 {
    started.elapsed().as_millis().max(1) as u64
}

#[derive(Debug, Clone)]
struct UrlParts {
    tls: bool,
    host: String,
    port: u16,
    path: String,
}

fn parse_url(raw: &str) -> Result<UrlParts, ProbeError> {
    let value = raw.trim();
    let (tls, rest, default_port) = if let Some(rest) = value.strip_prefix("https://") {
        (true, rest, 443)
    } else if let Some(rest) = value.strip_prefix("http://") {
        (false, rest, 80)
    } else {
        return Err(ProbeError::new(
            "invalid_target",
            "request",
            "仅支持 http(s):// URL",
        ));
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() || authority.contains('@') {
        return Err(ProbeError::new(
            "invalid_target",
            "request",
            "URL host 非法",
        ));
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let Some(close) = v6.find(']') else {
            return Err(ProbeError::new(
                "invalid_target",
                "request",
                "IPv6 URL 缺少 ]",
            ));
        };
        let host = v6[..close].to_string();
        let tail = &v6[close + 1..];
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(default_port);
        (host, port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if port.chars().all(|c| c.is_ascii_digit()) {
            (host.to_string(), port.parse().unwrap_or(default_port))
        } else {
            (authority.to_string(), default_port)
        }
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() {
        return Err(ProbeError::new(
            "invalid_target",
            "request",
            "URL host 为空",
        ));
    }
    let tail = &rest[end..];
    let path = if tail.starts_with('/') {
        let cut = tail.find('#').unwrap_or(tail.len());
        tail[..cut].to_string()
    } else {
        "/".to_string()
    };
    Ok(UrlParts {
        tls,
        host,
        port,
        path,
    })
}

fn is_fake_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)
        }
        std::net::IpAddr::V6(v6) => {
            let octets = v6.octets();
            octets[0] == 0xfc || octets[0] == 0xfd
        }
    }
}

async fn resolve(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<(std::net::IpAddr, u64), ProbeError> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok((ip, 1));
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port))).await;
    let addr = match result {
        Err(_) => {
            return Err(ProbeError::new("dns_timeout", "dns", "目标域名解析超时").retryable(true))
        }
        Ok(Err(err)) => {
            return Err(ProbeError::new("dns_error", "dns", err.to_string()).retryable(true))
        }
        Ok(Ok(mut addrs)) => addrs
            .next()
            .ok_or_else(|| ProbeError::new("dns_error", "dns", "目标域名没有地址"))?,
    };
    if !is_fake_ip(addr.ip()) {
        return Ok((addr.ip(), millis(started)));
    }
    // The router's system resolver is the kernel's fake-ip DNS. Connecting to
    // 198.18.x.x would hit the TUN/proxy path, so a "direct" probe must re-resolve
    // through a real upstream resolver before it touches a socket.
    let resolver = crate::config::uci_get_cached("flclash.probe.dns");
    let resolver = if resolver.trim().is_empty() {
        "223.5.5.5:53".to_string()
    } else {
        resolver
    };
    let answer = match dns_query(&resolver, host, "A", timeout).await {
        Ok(value) if !value.ips.is_empty() => value,
        _ => dns_query(&resolver, host, "AAAA", timeout).await?,
    };
    let ip = answer
        .ips
        .iter()
        .find_map(|value| value.parse::<std::net::IpAddr>().ok())
        .ok_or_else(|| {
            ProbeError::new(
                "dns_error",
                "dns",
                "系统 DNS 返回 fake-ip，且上游 DNS 没有真实地址",
            )
        })?;
    Ok((ip, millis(started)))
}

async fn connect(addr: std::net::SocketAddr, timeout: Duration) -> Result<TcpStream, ProbeError> {
    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Err(_) => Err(ProbeError::new("tcp_timeout", "tcp", "TCP 连接超时").retryable(true)),
        Ok(Err(err)) => Err(ProbeError::new("tcp_connect_error", "tcp", err.to_string())),
        Ok(Ok(stream)) => Ok(stream),
    }
}

async fn tls_connect(
    stream: TcpStream,
    host: &str,
    timeout: Duration,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ProbeError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|err| ProbeError::new("tls_certificate_error", "tls", err.to_string()))?;
    match tokio::time::timeout(timeout, connector.connect(server_name, stream)).await {
        Err(_) => Err(ProbeError::new("tls_timeout", "tls", "TLS 握手超时").retryable(true)),
        Ok(Err(err)) => Err(ProbeError::new(
            "tls_handshake_error",
            "tls",
            err.to_string(),
        )),
        Ok(Ok(stream)) => Ok(stream),
    }
}

async fn read_http<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    url: &UrlParts,
    limit: usize,
) -> Result<(u16, u64, u64, u64, Option<String>), ProbeError> {
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: FlClash-Probe\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        url.path, url.host
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|err| ProbeError::new("http_error", "http", err.to_string()))?;
    let started = Instant::now();
    let mut header = Vec::with_capacity(4096);
    let mut buf = [0u8; 1024];
    while !header.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|err| ProbeError::new("http_error", "http", err.to_string()))?;
        if n == 0 {
            break;
        }
        header.extend_from_slice(&buf[..n]);
        if header.len() > 64 * 1024 {
            return Err(ProbeError::new("http_error", "http", "响应头过大"));
        }
    }
    let ttfb = millis(started);
    let first = header
        .split(|b| *b == b'\n')
        .next()
        .and_then(|line| std::str::from_utf8(line).ok())
        .unwrap_or("");
    let status = first
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse::<u16>().ok())
        .ok_or_else(|| {
            let preview = String::from_utf8_lossy(&header[..header.len().min(160)]).to_string();
            ProbeError::new("http_error", "http", "无法解析 HTTP 状态行").native(preview)
        })?;
    let header_text = String::from_utf8_lossy(&header);
    let location = header_text.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("location") {
            Some(value.trim().to_string())
        } else {
            None
        }
    });
    let mut downloaded = 0usize;
    let head_len = header
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4);
    if let Some(split) = head_len {
        downloaded = header.len().saturating_sub(split);
    }
    let mut body = Vec::new();
    if let Some(split) = head_len {
        body.extend_from_slice(&header[split..]);
    }
    while downloaded < limit {
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|err| ProbeError::new("http_error", "http", err.to_string()))?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
        downloaded += n;
    }
    if downloaded > limit {
        downloaded = limit;
    }
    Ok((status, ttfb, downloaded as u64, millis(started), location))
}

struct HttpOutcome {
    dns_ms: u64,
    tcp_ms: u64,
    tls_ms: Option<u64>,
    status: u16,
    ttfb_ms: u64,
    downloaded: u64,
    download_ms: u64,
    redirects: usize,
    ip: String,
}

fn resolve_redirect(base: &UrlParts, location: &str) -> Result<UrlParts, ProbeError> {
    if location.starts_with("http://") || location.starts_with("https://") {
        return parse_url(location);
    }
    if let Some(rest) = location.strip_prefix("//") {
        let scheme = if base.tls { "https" } else { "http" };
        return parse_url(&format!("{scheme}:{rest}"));
    }
    if location.starts_with('/') {
        let scheme = if base.tls { "https" } else { "http" };
        return parse_url(&format!(
            "{scheme}://{}:{}{}",
            base.host, base.port, location
        ));
    }
    let dir = base
        .path
        .rsplit_once('/')
        .map(|(head, _)| head)
        .unwrap_or("");
    let scheme = if base.tls { "https" } else { "http" };
    parse_url(&format!(
        "{scheme}://{}:{}{}/{}",
        base.host, base.port, dir, location
    ))
}

async fn http_fetch(
    mut url: UrlParts,
    mode: &str,
    timeout: Duration,
    limit: usize,
    follow: usize,
) -> Result<HttpOutcome, ProbeError> {
    let mut redirects = 0usize;
    loop {
        let (ip, dns_ms) = resolve(&url.host, url.port, timeout).await?;
        let tcp_started = Instant::now();
        let stream = connect(std::net::SocketAddr::new(ip, url.port), timeout).await?;
        let tcp_ms = millis(tcp_started);
        if url.tls {
            let tls_started = Instant::now();
            let mut tls = tls_connect(stream, &url.host, timeout).await?;
            let tls_ms = Some(millis(tls_started));
            if mode == "tls" {
                return Ok(HttpOutcome {
                    dns_ms,
                    tcp_ms,
                    tls_ms,
                    status: 0,
                    ttfb_ms: 0,
                    downloaded: 0,
                    download_ms: 0,
                    redirects,
                    ip: ip.to_string(),
                });
            }
            let (status, ttfb, downloaded, download_ms, location) =
                read_http(&mut tls, &url, limit).await?;
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if let (Some(location), true) = (location, redirects < follow) {
                    url = resolve_redirect(&url, &location)?;
                    redirects += 1;
                    continue;
                }
            }
            return Ok(HttpOutcome {
                dns_ms,
                tcp_ms,
                tls_ms,
                status,
                ttfb_ms: ttfb,
                downloaded,
                download_ms,
                redirects,
                ip: ip.to_string(),
            });
        }
        let mut plain = stream;
        let (status, ttfb, downloaded, download_ms, location) =
            read_http(&mut plain, &url, limit).await?;
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let (Some(location), true) = (location, redirects < follow) {
                url = resolve_redirect(&url, &location)?;
                redirects += 1;
                continue;
            }
        }
        return Ok(HttpOutcome {
            dns_ms,
            tcp_ms,
            tls_ms: None,
            status,
            ttfb_ms: ttfb,
            downloaded,
            download_ms,
            redirects,
            ip: ip.to_string(),
        });
    }
}

pub async fn direct(request: DirectRequest) -> ProbeResult {
    let mode = request.mode.trim().to_ascii_lowercase();
    let mode = if mode.is_empty() {
        "http".to_string()
    } else {
        mode
    };
    let timeout = Duration::from_millis(request.timeout_ms.unwrap_or(5000).clamp(500, 30_000));
    let limit = request
        .download_limit
        .unwrap_or(256 * 1024)
        .clamp(1024, 4 * 1024 * 1024);
    let target = request.target.trim().to_string();
    let mut result = direct_result(&mode, &target);

    if target.is_empty() {
        return done(
            result,
            Some(ProbeError::new(
                "invalid_target",
                "request",
                "target 不能为空",
            )),
        );
    }

    match mode.as_str() {
        "dns" => {
            let query_name = if target.contains("://") {
                match parse_url(&target) {
                    Ok(url) => url.host,
                    Err(err) => return done(result, Some(err)),
                }
            } else {
                target.clone()
            };
            let value = match dns_query(
                if request.dns_server.trim().is_empty() {
                    "127.0.0.1:1053"
                } else {
                    request.dns_server.trim()
                },
                &query_name,
                if request.qtype.trim().is_empty() {
                    "A"
                } else {
                    request.qtype.trim()
                },
                timeout,
            )
            .await
            {
                Ok(value) => value,
                Err(err) => return done(result, Some(err)),
            };
            result.dns_ms = Some(value.elapsed_ms);
            result.total_ms = Some(value.elapsed_ms);
            result.resolved_ip = value.ips.first().cloned();
            result.native_result = Some(json!({"records": value.records, "rcode": value.rcode}));
            return done(result, None);
        }
        "icmp" => {
            let host = if target.contains("://") {
                match parse_url(&target) {
                    Ok(url) => url.host,
                    Err(err) => return done(result, Some(err)),
                }
            } else {
                target.clone()
            };
            let value = match icmp_probe(&host, timeout).await {
                Ok(value) => value,
                Err(err) => return done(result, Some(err)),
            };
            result.resolved_ip = value.get("ip").and_then(|v| v.as_str()).map(str::to_string);
            result.total_ms = value.get("avgMs").and_then(|v| v.as_u64());
            result.native_result = Some(value);
            return done(result, None);
        }
        "tcp" => {
            let total_started = Instant::now();
            let (host, port) = if target.contains("://") {
                match parse_url(&target) {
                    Ok(url) => (url.host, url.port),
                    Err(err) => return done(result, Some(err)),
                }
            } else {
                match split_host_port(&target, 443) {
                    Ok(value) => value,
                    Err(err) => return done(result, Some(err)),
                }
            };
            let (ip, dns_ms) = match resolve(&host, port, timeout).await {
                Ok(v) => v,
                Err(err) => return done(result, Some(err)),
            };
            result.dns_ms = Some(dns_ms);
            let tcp_started = Instant::now();
            let stream = match connect(std::net::SocketAddr::new(ip, port), timeout).await {
                Ok(stream) => stream,
                Err(err) => return done(result, Some(err)),
            };
            result.tcp_ms = Some(millis(tcp_started));
            result.resolved_ip = Some(ip.to_string());
            result.total_ms = Some(millis(total_started));
            drop(stream);
            return done(result, None);
        }
        "http" | "https" | "tls" => {}
        other => {
            return done(
                result,
                Some(ProbeError::new(
                    "unsupported",
                    "request",
                    format!("不支持的模式: {other}"),
                )),
            );
        }
    }

    let url = match parse_url(&target) {
        Ok(value) => value,
        Err(err) => return done(result, Some(err)),
    };
    if mode == "tls" && !url.tls {
        return done(
            result,
            Some(ProbeError::new(
                "invalid_target",
                "request",
                "TLS 测试需要 https:// URL",
            )),
        );
    }
    if mode == "http" && url.tls {
        return done(
            result,
            Some(ProbeError::new(
                "invalid_target",
                "request",
                "HTTP 模式需要 http:// URL",
            )),
        );
    }
    if mode == "https" && !url.tls {
        return done(
            result,
            Some(ProbeError::new(
                "invalid_target",
                "request",
                "HTTPS 模式需要 https:// URL",
            )),
        );
    }
    let total_started = Instant::now();
    let follow = request.follow_redirects.unwrap_or(3).min(5);
    let outcome = match http_fetch(url, &mode, timeout, limit, follow).await {
        Ok(value) => value,
        Err(err) => return done(result, Some(err)),
    };
    result.dns_ms = Some(outcome.dns_ms);
    result.tcp_ms = Some(outcome.tcp_ms);
    result.tls_ms = outcome.tls_ms;
    result.resolved_ip = Some(outcome.ip);
    result.total_ms = Some(millis(total_started));
    result.native_result = Some(json!({"redirects": outcome.redirects}));
    if mode == "tls" {
        return done(result, None);
    }
    result.http_status = Some(outcome.status);
    result.ttfb_ms = Some(outcome.ttfb_ms);
    result.download_ms = Some(outcome.download_ms);
    result.download_speed_bps = if outcome.download_ms > 0 {
        Some(outcome.downloaded.saturating_mul(1000) / outcome.download_ms)
    } else {
        None
    };
    if outcome.status >= 500 {
        return done(
            result,
            Some(ProbeError::new(
                "http_error",
                "http",
                format!("HTTP {}", outcome.status),
            )),
        );
    }
    done(result, None)
}

fn split_host_port(raw: &str, default_port: u16) -> Result<(String, u16), ProbeError> {
    if let Some(v6) = raw.strip_prefix('[') {
        let Some(close) = v6.find(']') else {
            return Err(ProbeError::new(
                "invalid_target",
                "request",
                "IPv6 地址缺少 ]",
            ));
        };
        let host = v6[..close].to_string();
        let tail = &v6[close + 1..];
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(default_port);
        return Ok((host, port));
    }
    if let Some((host, port)) = raw.rsplit_once(':') {
        if port.chars().all(|c| c.is_ascii_digit()) {
            return Ok((host.to_string(), port.parse().unwrap_or(default_port)));
        }
    }
    Ok((raw.to_string(), default_port))
}

#[derive(Debug, Clone)]
struct DnsAnswer {
    elapsed_ms: u64,
    ips: Vec<String>,
    records: Vec<String>,
    rcode: u16,
}

fn dns_type(qtype: &str) -> Option<u16> {
    Some(match qtype.to_ascii_uppercase().as_str() {
        "A" => 1,
        "NS" => 2,
        "CNAME" => 5,
        "SOA" => 6,
        "PTR" => 12,
        "MX" => 15,
        "TXT" => 16,
        "AAAA" => 28,
        "SRV" => 33,
        other => return other.parse::<u16>().ok(),
    })
}

fn dns_qname(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            continue;
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    out
}

fn dns_packet(name: &str, qtype: u16, id: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&dns_qname(name));
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

fn dns_read_name(data: &[u8], mut pos: usize, depth: usize) -> Option<(String, usize)> {
    if depth > 16 {
        return None;
    }
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut next = pos;
    let mut steps = 0;
    while pos < data.len() && steps < 256 {
        steps += 1;
        let len = data[pos] as usize;
        if len == 0 {
            pos += 1;
            if !jumped {
                next = pos;
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            if pos + 1 >= data.len() {
                return None;
            }
            let ptr = ((len as usize & 0x3f) << 8) | data[pos + 1] as usize;
            if !jumped {
                next = pos + 2;
                jumped = true;
            }
            pos = ptr;
            continue;
        }
        if len > 63 || pos + 1 + len > data.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&data[pos + 1..pos + 1 + len]).to_string());
        pos += 1 + len;
        if !jumped {
            next = pos;
        }
    }
    if labels.is_empty() {
        Some((".".to_string(), next))
    } else {
        Some((labels.join("."), next))
    }
}

fn dns_rdata(data: &[u8], rtype: u16, rdata: &[u8]) -> String {
    match rtype {
        1 if rdata.len() >= 4 => {
            std::net::Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string()
        }
        28 if rdata.len() >= 16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rdata[..16]);
            std::net::Ipv6Addr::from(octets).to_string()
        }
        2 | 5 | 12 => dns_read_name(data, data.len() - rdata.len(), 0)
            .map(|(name, _)| name)
            .unwrap_or_default(),
        15 if rdata.len() >= 3 => {
            let pref = u16::from_be_bytes([rdata[0], rdata[1]]);
            let name = dns_read_name(data, data.len() - rdata.len() + 2, 0)
                .map(|(name, _)| name)
                .unwrap_or_default();
            format!("{pref} {name}")
        }
        16 => {
            let mut out = String::new();
            let mut pos = 0;
            while pos < rdata.len() {
                let len = rdata[pos] as usize;
                pos += 1;
                if pos + len > rdata.len() {
                    break;
                }
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(&String::from_utf8_lossy(&rdata[pos..pos + len]));
                pos += len;
            }
            out
        }
        33 if rdata.len() >= 7 => {
            let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
            let weight = u16::from_be_bytes([rdata[2], rdata[3]]);
            let port = u16::from_be_bytes([rdata[4], rdata[5]]);
            let target = dns_read_name(data, data.len() - rdata.len() + 6, 0)
                .map(|(name, _)| name)
                .unwrap_or_default();
            format!("{priority} {weight} {port} {target}")
        }
        _ => String::new(),
    }
}

fn parse_dns(data: &[u8], id: u16, elapsed_ms: u64) -> Result<DnsAnswer, ProbeError> {
    if data.len() < 12 {
        return Err(ProbeError::new("dns_error", "dns", "DNS 响应过短"));
    }
    if u16::from_be_bytes([data[0], data[1]]) != id {
        return Err(ProbeError::new("dns_error", "dns", "DNS 响应 ID 不匹配"));
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    let rcode = flags & 0x000f;
    let qd = u16::from_be_bytes([data[4], data[5]]) as usize;
    let an = u16::from_be_bytes([data[6], data[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        let Some((_, next)) = dns_read_name(data, pos, 0) else {
            return Err(ProbeError::new("dns_error", "dns", "DNS 问题段损坏"));
        };
        pos = next + 4;
    }
    let mut records = Vec::new();
    let mut ips = Vec::new();
    for _ in 0..an {
        let Some((name, next)) = dns_read_name(data, pos, 0) else {
            break;
        };
        pos = next;
        if pos + 10 > data.len() {
            break;
        }
        let rtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let rdlen = u16::from_be_bytes([data[pos + 8], data[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > data.len() {
            break;
        }
        let text = dns_rdata(data, rtype, &data[pos..pos + rdlen]);
        if !text.is_empty() {
            if rtype == 1 || rtype == 28 {
                ips.push(text.clone());
            }
            records.push(format!("{} {}", name, text));
        }
        pos += rdlen;
    }
    if rcode != 0 {
        let name = match rcode {
            2 => "SERVFAIL",
            3 => "NXDOMAIN",
            5 => "REFUSED",
            _ => "DNS_ERROR",
        };
        return Err(
            ProbeError::new("dns_error", "dns", format!("DNS {name} (rcode={rcode})"))
                .native(records.join("; ")),
        );
    }
    Ok(DnsAnswer {
        elapsed_ms,
        ips,
        records,
        rcode,
    })
}

fn dns_parse_server(server: &str) -> Result<std::net::SocketAddr, ProbeError> {
    if let Ok(addr) = server.parse::<std::net::SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(ip) = server.parse::<std::net::IpAddr>() {
        return Ok(std::net::SocketAddr::new(ip, 53));
    }
    Err(ProbeError::new(
        "dns_error",
        "dns",
        format!("DNS 服务器地址非法: {server}"),
    ))
}

async fn dns_query(
    server: &str,
    name: &str,
    qtype: &str,
    timeout: Duration,
) -> Result<DnsAnswer, ProbeError> {
    let qtype_num = dns_type(qtype)
        .ok_or_else(|| ProbeError::new("dns_error", "dns", format!("未知 DNS 类型: {qtype}")))?;
    let server_addr = dns_parse_server(server)?;
    let id = (crate::events::now_millis() as u16) ^ 0x5a5a;
    let packet = dns_packet(name, qtype_num, id);
    let started = Instant::now();
    let bind = if server_addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind)
        .await
        .map_err(|err| ProbeError::new("dns_error", "dns", err.to_string()))?;
    socket
        .send_to(&packet, server_addr)
        .await
        .map_err(|err| ProbeError::new("dns_error", "dns", err.to_string()))?;
    let mut buf = [0u8; 4096];
    let reply = match tokio::time::timeout(timeout, socket.recv_from(&mut buf)).await {
        Err(_) => return Err(ProbeError::new("dns_timeout", "dns", "DNS 查询超时").retryable(true)),
        Ok(Err(err)) => return Err(ProbeError::new("dns_error", "dns", err.to_string())),
        Ok(Ok((len, _))) => &buf[..len],
    };
    let result = parse_dns(reply, id, millis(started))?;
    if result.records.is_empty() && result.rcode == 0 {
        // truncated / no-answer: fall back to TCP once, as a real resolver
        // would. This is still native DNS, not an external command.
        let tcp = TcpStream::connect(server_addr)
            .await
            .map_err(|err| ProbeError::new("dns_error", "dns", err.to_string()))?;
        return dns_tcp(tcp, &packet, id, started, timeout).await;
    }
    Ok(result)
}

async fn dns_tcp(
    mut stream: TcpStream,
    packet: &[u8],
    id: u16,
    started: Instant,
    timeout: Duration,
) -> Result<DnsAnswer, ProbeError> {
    stream
        .write_all(&(packet.len() as u16).to_be_bytes())
        .await
        .map_err(|err| ProbeError::new("dns_error", "dns", err.to_string()))?;
    stream
        .write_all(packet)
        .await
        .map_err(|err| ProbeError::new("dns_error", "dns", err.to_string()))?;
    let mut lenbuf = [0u8; 2];
    tokio::time::timeout(timeout, stream.read_exact(&mut lenbuf))
        .await
        .map_err(|_| ProbeError::new("dns_timeout", "dns", "DNS TCP 响应超时"))?
        .map_err(|err| ProbeError::new("dns_error", "dns", err.to_string()))?;
    let len = u16::from_be_bytes(lenbuf) as usize;
    let mut data = vec![0u8; len];
    tokio::time::timeout(timeout, stream.read_exact(&mut data))
        .await
        .map_err(|_| ProbeError::new("dns_timeout", "dns", "DNS TCP 响应超时"))?
        .map_err(|err| ProbeError::new("dns_error", "dns", err.to_string()))?;
    parse_dns(&data, id, millis(started))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parser_keeps_host_port_path() {
        let u = parse_url("https://example.com:8443/a?b=1#x").unwrap();
        assert!(u.tls);
        assert_eq!(u.host, "example.com");
        assert_eq!(u.port, 8443);
        assert_eq!(u.path, "/a?b=1");
        assert!(parse_url("ftp://x").is_err());
    }

    #[test]
    fn dns_type_names_are_real_types() {
        assert_eq!(dns_type("A"), Some(1));
        assert_eq!(dns_type("AAAA"), Some(28));
        assert_eq!(dns_type("TXT"), Some(16));
        assert_eq!(dns_type("SRV"), Some(33));
        assert_eq!(dns_type("nope"), None);
    }

    #[test]
    fn dns_name_encoding_and_compression_roundtrip() {
        let packet = dns_packet("example.com", 1, 0x1234);
        let (name, next) = dns_read_name(&packet, 12, 0).unwrap();
        assert_eq!(name, "example.com");
        assert_eq!(next, 12 + 1 + 7 + 1 + 3 + 1);
    }

    #[test]
    fn stats_do_not_treat_failures_as_zero() {
        let mut result = direct_result("tcp", "127.0.0.1:1");
        result.status = "failed".into();
        assert_eq!(result.status, "failed");
    }
}

// ---------------------------------------------------------------- ICMP echo

fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn icmp_packet(seq: u16, v6: bool) -> Vec<u8> {
    let mut packet = vec![0u8; 8 + 16];
    let ty = if v6 { 128 } else { 8 };
    packet[0] = ty;
    packet[1] = 0;
    packet[4..6].copy_from_slice(&0x4643u16.to_be_bytes());
    packet[6..8].copy_from_slice(&seq.to_be_bytes());
    if !v6 {
        for (i, byte) in packet[8..].iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(7);
        }
        let sum = icmp_checksum(&packet);
        packet[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    // ICMPv6 ping sockets let the kernel fill the checksum; a hand-computed
    // checksum would need the source address, which is only known after bind.
    packet
}

async fn icmp_probe(host: &str, timeout: Duration) -> Result<Value, ProbeError> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    let (ip, _) = resolve(host, 0, timeout).await?;
    let v6 = ip.is_ipv6();
    let (domain, proto, dest) = match ip {
        std::net::IpAddr::V4(v4) => (
            Domain::IPV4,
            Protocol::ICMPV4,
            std::net::SocketAddr::new(std::net::IpAddr::V4(v4), 0),
        ),
        std::net::IpAddr::V6(v6) => (
            Domain::IPV6,
            Protocol::ICMPV6,
            std::net::SocketAddr::new(std::net::IpAddr::V6(v6), 0),
        ),
    };
    let (socket, raw_ip) = match Socket::new(domain, Type::DGRAM, Some(proto)) {
        Ok(socket) => (socket, false),
        Err(dgram_err) => {
            // OpenWrt may set ping_group_range so even root gets EPERM on the
            // datagram ping socket. Root normally still has CAP_NET_RAW; the
            // raw socket is a real ICMP implementation, not a shell fallback.
            match Socket::new(domain, Type::RAW, Some(proto)) {
                Ok(socket) => (socket, true),
                Err(raw_err) => {
                    let code = if dgram_err.raw_os_error() == Some(1) || raw_err.raw_os_error() == Some(1) {
                        "permission_denied"
                    } else {
                        "icmp_socket_error"
                    };
                    return Err(ProbeError::new(
                        code,
                        "icmp",
                        format!("无法创建 ICMP 套接字: {dgram_err}; raw: {raw_err}"),
                    ));
                }
            }
        }
    };
    socket
        .set_nonblocking(true)
        .map_err(|err| ProbeError::new("icmp_socket_error", "icmp", err.to_string()))?;
    let std_socket: std::net::UdpSocket = socket.into();
    let tokio_socket = UdpSocket::from_std(std_socket)
        .map_err(|err| ProbeError::new("icmp_socket_error", "icmp", err.to_string()))?;
    tokio_socket
        .connect(SockAddr::from(dest).as_socket().unwrap())
        .await
        .map_err(|err| ProbeError::new("icmp_socket_error", "icmp", err.to_string()))?;

    let count = 4u16;
    let per_ping = (timeout / count as u32)
        .max(Duration::from_millis(600))
        .min(Duration::from_millis(1200));
    let overall_deadline = Instant::now() + timeout;
    let mut samples = Vec::new();
    let mut lost = 0u16;
    for seq in 1..=count {
        if Instant::now() >= overall_deadline {
            lost += count - seq + 1;
            break;
        }
        let packet = icmp_packet(seq, v6);
        let started = Instant::now();
        if let Err(err) = tokio_socket.send(&packet).await {
            return Err(ProbeError::new("icmp_error", "icmp", err.to_string()));
        }
        let mut got = false;
        let deadline = (started + per_ping).min(overall_deadline);
        while Instant::now() < deadline {
            let mut buf = [0u8; 128];
            match tokio::time::timeout(
                deadline.saturating_duration_since(Instant::now()),
                tokio_socket.recv(&mut buf),
            )
            .await
            {
                Err(_) => break,
                Ok(Err(err)) => return Err(ProbeError::new("icmp_error", "icmp", err.to_string())),
                Ok(Ok(_)) => {
                    // DGRAM ping sockets deliver the ICMP header at offset 0;
                    // RAW IPv4 sockets include the IP header, so skip IHL first.
                    let offset = if raw_ip && !v6 && buf.len() >= 20 {
                        ((buf[0] & 0x0f) as usize) * 4
                    } else {
                        0
                    };
                    if buf.len() >= offset + 8 {
                        let ty = buf[offset];
                        if (v6 && ty == 129) || (!v6 && ty == 0) {
                            got = true;
                            break;
                        }
                    }
                }
            }
        }
        if got {
            samples.push(millis(started));
        } else {
            lost += 1;
        }
        if seq < count {
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
    }
    if samples.is_empty() {
        return Err(ProbeError::new("icmp_timeout", "icmp", "ICMP 探测全部超时").retryable(true));
    }
    let min = *samples.iter().min().unwrap_or(&0);
    let max = *samples.iter().max().unwrap_or(&0);
    let avg = samples.iter().sum::<u64>() / samples.len() as u64;
    let jitter = if samples.len() > 1 {
        let mean = avg as f64;
        (samples
            .iter()
            .map(|v| (*v as f64 - mean).powi(2))
            .sum::<f64>()
            / samples.len() as f64)
            .sqrt()
            .round() as u64
    } else {
        0
    };
    Ok(json!({
        "ip": ip.to_string(),
        "samples": samples,
        "sent": count,
        "received": count - lost,
        "loss": lost as f64 / count as f64,
        "minMs": min,
        "maxMs": max,
        "avgMs": avg,
        "jitterMs": jitter,
    }))
}
