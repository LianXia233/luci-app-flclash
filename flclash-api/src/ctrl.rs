//! Minimal HTTP/1.1 client for the local mihomo controller plus curl-backed
//! helpers for TLS resources (subscriptions, outbound lookup) and long-lived
//! JSON streams. Everything else in the backend talks plain HTTP on loopback,
//! so no TLS crate is needed and the binary stays statically linkable with
//! rust-lld on musl.

use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub struct CtrlReply {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Percent-decodes a string (share-link fragments / userinfo). Note `+` is
/// kept literal: unlike form-encoding, base64 in share links uses `+` as a
/// real character and only `%XX` sequences need unfolding.
pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Form-encoding variant: `%XX` unfolding plus `+` → space, matching Go's
/// url.QueryUnescape (used for query pairs and share-link names).
pub fn percent_decode_plus(s: &str) -> String {
    percent_decode(&s.replace('+', " "))
}

/// `http://` / `https://` 在 `text[i..]` 处的长度（大小写不敏感），否则 None。
fn scheme_at(bytes: &[u8], i: usize) -> Option<usize> {
    let tail = bytes.get(i..)?;
    const HTTPS: &[u8] = b"https://";
    const HTTP: &[u8] = b"http://";
    if tail.len() >= HTTPS.len() && tail[..HTTPS.len()].eq_ignore_ascii_case(HTTPS) {
        return Some(HTTPS.len());
    }
    if tail.len() >= HTTP.len() && tail[..HTTP.len()].eq_ignore_ascii_case(HTTP) {
        return Some(HTTP.len());
    }
    None
}

/// 把 URL 收缩为 `scheme://host[:port]/path`，剥掉 userinfo / query / fragment。
/// 订阅链接常把 token 放在 query 或 fragment 里，错误信息不能把它们回显到 UI
/// 或日志。非 URL 输入统一返回 `<url>`。
pub fn redact_url(url: &str) -> String {
    let bytes = url.as_bytes();
    let Some(scheme_len) = scheme_at(bytes, 0) else {
        return "<url>".to_string();
    };
    let scheme = &url[..scheme_len - 3]; // "http" / "https"，去掉 "://"
    let rest = &url[scheme_len..];
    let authority_end = rest
        .find(|c| matches!(c, '/' | '?' | '#'))
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    // `https://user:token@host/path` 的 userinfo 必须整段丢掉，否则 token 仍在。
    let host = authority.rsplit('@').next().unwrap_or("");
    if host.is_empty() {
        return "<url>".to_string();
    }
    let tail = &rest[authority_end..];
    let path = tail
        .split('?')
        .next()
        .unwrap_or("")
        .split('#')
        .next()
        .unwrap_or("");
    format!("{scheme}://{host}{path}")
}

/// 把自由文本里出现的每个 http(s) URL 替换成脱敏形式，其余文字原样保留。
/// 用于 `task.error` / `last_error` 这类由下游拼装、可能夹带订阅地址的字段。
pub fn redact_error(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if scheme_at(bytes, i).is_some() {
            let rest = &text[i..];
            let end = rest
                .char_indices()
                .find(|(_, c)| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ',' | ';' | ')' | ']' | '}')
                })
                .map(|(idx, _)| idx)
                .unwrap_or(rest.len());
            let mut url = &rest[..end];
            let mut suffix = "";
            // `fetch <url>: ...` 里的冒号属于句子而非 URL，剥掉再还原。
            while let Some(last) = url.chars().last() {
                if matches!(last, '.' | ',' | ';' | ':' | '!' | ')' | ']' | '}' | '"' | '\'') {
                    let cut = url.len() - last.len_utf8();
                    suffix = &url[cut..];
                    url = &url[..cut];
                } else {
                    break;
                }
            }
            out.push_str(&redact_url(url));
            out.push_str(suffix);
            i += end;
        } else {
            let ch = text[i..].chars().next().expect("char boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Dechunks a chunked-transfer body.
fn dechunk(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    loop {
        let Some(line_end) = find_crlf(data) else { break };
        let size_str = std::str::from_utf8(&data[..line_end]).unwrap_or("");
        let size = match usize::from_str_radix(size_str.trim().split(';').next().unwrap_or(""), 16) {
            Ok(v) => v,
            Err(_) => break,
        };
        data = &data[line_end + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size {
            out.extend_from_slice(data);
            break;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size..];
        // consume CRLF after chunk
        if data.len() >= 2 && &data[..2] == b"\r\n" {
            data = &data[2..];
        }
    }
    out
}

fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|w| w == b"\r\n")
}

/// Performs one request against the controller. Reads until EOF because we
/// always send `Connection: close`; handles both identity and chunked bodies.
pub async fn ctrl_req(
    controller: &str,
    secret: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&str>,
    timeout: Duration,
) -> Result<CtrlReply, String> {
    let fut = ctrl_req_inner(controller, secret, method, path, body);
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| format!("controller {} {}: timeout", method, path))?
}

async fn ctrl_req_inner(
    controller: &str,
    secret: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<CtrlReply, String> {
    let mut req = format!("{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: */*\r\n", method, path, controller);
    if let Some(s) = secret {
        req.push_str(&format!("Authorization: Bearer {}\r\n", s));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");

    let mut stream = TcpStream::connect(controller)
        .await
        .map_err(|e| format!("dial tcp {}: {}", controller, e))?;
    stream.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    if let Some(b) = body {
        stream.write_all(b.as_bytes()).await.map_err(|e| e.to_string())?;
    }

    let mut raw = Vec::with_capacity(16 * 1024);
    stream.read_to_end(&mut raw).await.map_err(|e| e.to_string())?;
    parse_reply(&raw)
}

pub fn parse_reply(raw: &[u8]) -> Result<CtrlReply, String> {
    // The header/body boundary is CRLFCRLF, not the first CRLF (which only
    // ends the status line). Splitting on the first CRLF glued response
    // headers into the body and broke JSON parsing for every endpoint.
    let split = find_subslice(raw, b"\r\n\r\n")
        .map(|i| i + 4)
        .ok_or_else(|| "malformed controller reply".to_string())?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("bad status line: {}", status_line))?;
    let mut chunked = false;
    for line in lines {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
            chunked = true;
        }
    }
    let body_part = &raw[split..];
    let body = if chunked { dechunk(body_part) } else { body_part.to_vec() };
    Ok(CtrlReply { status, body })
}

/// GET a controller path and parse the body as JSON. Mirrors apiJSON().
pub async fn ctrl_json(
    st: &crate::state::AppState,
    method: &str,
    path: &str,
    body: Option<&str>,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    let reply = ctrl_req(&st.controller, st.secret.as_deref(), method, path, body, timeout).await?;
    if reply.status >= 400 {
        let text = String::from_utf8_lossy(&reply.body);
        return Err(format!("controller {} {}: {}", method, path, text.trim()));
    }
    if reply.body.is_empty() {
        return Ok(serde_json::Value::Null);
    }
    serde_json::from_slice(&reply.body).map_err(|e| format!("bad controller json: {}", e))
}

/// True when the controller answers a quick /version.
pub async fn core_reachable(st: &crate::state::AppState) -> bool {
    matches!(
        ctrl_req(&st.controller, st.secret.as_deref(), "GET", "/version", None, Duration::from_secs(2)).await,
        Ok(reply) if reply.status < 500
    )
}

/// Global native HTTP client (rustls + webpki-roots baked in): no external
/// curl binary dependency, works for http:// and https:// alike.
/// IPv4-only on purpose: the transparent proxy takeover hooks the v4 path,
/// so queries must follow the actual takeover egress — a happy-eyeballs v6
/// socket would bypass it and always report the router's direct address.
fn http_client() -> &'static reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            // Airports key their response off the User-Agent: a meta client gets
            // the full config (their own DoH servers in dns:), an unknown UA
            // gets a degraded one with public resolvers — which resolves node
            // domains to walled IPs and makes every node "timeout".
            .user_agent("clash.meta/v1.19.0")
            .redirect(redirect_policy())
            .local_address(Some(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)))
            .build()
            .expect("reqwest client")
    })
}

/// Direct client with the proxy environment ignored. The API process is
/// started with HTTP(S)_PROXY pointing at the local core so subscription
/// downloads can use the proxy when it is up; when `enabled=0` that port is
/// closed, and the same import otherwise fails with "error sending request".
fn http_client_direct() -> &'static reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .user_agent("clash.meta/v1.19.0")
            .redirect(redirect_policy())
            .local_address(Some(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)))
            .no_proxy()
            .build()
            .expect("direct reqwest client")
    })
}

async fn fetch_once(
    client: &reqwest::Client,
    url: &str,
    timeout_secs: u64,
    user_agent: Option<&str>,
) -> Result<(Vec<String>, Vec<u8>), String> {
    use futures_util::StreamExt;

    let mut request = client.get(url).timeout(Duration::from_secs(timeout_secs));
    if let Some(agent) = user_agent {
        request = request.header(reqwest::header::USER_AGENT, agent);
    }
    let safe_url = redact_url(url);
    let resp = request
        .send()
        .await
        .map_err(|e| format!("fetch {}: {}", safe_url, e))?;
    if let Some(length) = resp.content_length() {
        if length as usize > MAX_FETCH_BYTES {
            return Err(format!(
                "fetch {}: response too large ({} bytes)",
                safe_url, length
            ));
        }
    }
    let headers: Vec<String> = resp
        .headers()
        .iter()
        .map(|(k, v)| format!("{}: {}", k.as_str(), v.to_str().unwrap_or("<binary>")))
        .collect();
    let mut body = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| format!("body {}: {}", safe_url, e))?;
        if body.len() + chunk.len() > MAX_FETCH_BYTES {
            return Err(format!(
                "fetch {}: response exceeds {} MiB",
                safe_url,
                MAX_FETCH_BYTES >> 20
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok((headers, body))
}

/// Redirect policy shared by every client: each hop re-passes the same host
/// checks the initial URL faced. Policy::limited() alone let a hostile
/// subscription server 302 the fetch at 127.0.0.1:9098/... (or any
/// cloud-metadata endpoint) and smuggle the response back as profile content.
pub fn redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 8 {
            return attempt.error("too many redirects");
        }
        let url = attempt.url();
        let scheme_ok = url.scheme() == "http" || url.scheme() == "https";
        let host = url.host_str().unwrap_or("");
        if !scheme_ok || host.is_empty() || crate::profiles::host_blocked(host) {
            return attempt.error("redirect target is not a public http(s) address");
        }
        attempt.follow()
    })
}

/// Hard cap for a downloaded body (subscriptions, outbound lookup). Without it
/// a hostile or broken URL could make the API allocate until the router OOMs.
pub const MAX_FETCH_BYTES: usize = 8 << 20;

/// Fetches a URL natively (TLS via rustls/webpki-roots) and returns
/// (headers, body). Never fails on non-2xx: callers inspect the payload
/// themselves (the profile converter looks at content-type headers).
pub async fn curl_fetch_ua(
    url: &str,
    timeout_secs: u64,
    user_agent: Option<&str>,
) -> Result<(Vec<String>, Vec<u8>), String> {
    // When the core is disabled the local proxy port is closed. Try the
    // direct client first in that case; otherwise keep using the proxy (the
    // whole point of routing airport downloads through the selected core) and
    // fall back to direct if the controller is down or the proxy rejects it.
    let (first, second) = if crate::core::proxy_enabled() {
        (http_client(), http_client_direct())
    } else {
        (http_client_direct(), http_client())
    };
    let mut last_err = String::new();
    for client in [first, second] {
        match fetch_once(client, url, timeout_secs, user_agent).await {
            Ok(value) => return Ok(value),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

/// Backwards-compatible wrapper with the built-in clash.meta UA.
pub async fn curl_fetch(url: &str, timeout_secs: u64) -> Result<(Vec<String>, Vec<u8>), String> {
    curl_fetch_ua(url, timeout_secs, None).await
}

/// Extracts a header value (case-insensitive) from curl-dumped header lines.
pub fn header_value(headers: &[String], name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    headers.iter().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().to_ascii_lowercase() == lower {
            Some(v.trim().to_string())
        } else {
            None
        }
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Fetches the Cloudflare trace over IPv6 by pinning www.cloudflare.com to a
/// CF anycast v6 address — no DNS involved, so it works even when the hijack
/// DNS answers no AAAA (dns.ipv6: false). Returns the raw trace body.
pub async fn cf_trace_v6(timeout_secs: u64) -> Result<Vec<u8>, String> {
    static CLIENT6: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    let client = CLIENT6.get_or_init(|| {
        reqwest::Client::builder()
            .user_agent("clash.meta/v1.19.0")
            .redirect(redirect_policy())
            // 2606:4700:4700::1111 — Cloudflare anycast v6, stable for years;
            // the cert carries the www.cloudflare.com name so TLS verifies.
            .resolve(
                "www.cloudflare.com",
                std::net::SocketAddr::new(
                    "2606:4700:4700::1111".parse().expect("cf v6 addr"),
                    443,
                ),
            )
            .build()
            .expect("reqwest v6 client")
    });
    let resp = client
        .get("https://www.cloudflare.com/cdn-cgi/trace")
        .timeout(Duration::from_secs(timeout_secs))
        .send()
        .await
        .map_err(|e| format!("cf v6 trace: {}", e))?;
    let body = resp
        .bytes()
        .await
        .map_err(|e| format!("cf v6 trace body: {}", e))?
        .to_vec();
    Ok(body)
}

/// Runs a short curl fetch whose body is JSON.
pub async fn curl_json<T: serde::de::DeserializeOwned>(url: &str, timeout_secs: u64) -> Result<T, String> {
    let (_headers, body) = curl_fetch(url, timeout_secs).await?;
    serde_json::from_slice(&body).map_err(|e| format!("bad json from {}: {}", redact_url(url), e))
}

#[cfg(test)]
mod redact_tests {
    use super::*;

    #[test]
    fn redact_url_strips_userinfo_query_and_fragment() {
        assert_eq!(
            redact_url("https://user:tok@sub.example.com:8443/sub/file?token=abc#frag"),
            "https://sub.example.com:8443/sub/file"
        );
        assert_eq!(
            redact_url("http://example.com/a?token=abc"),
            "http://example.com/a"
        );
        assert_eq!(redact_url("not a url"), "<url>");
    }

    #[test]
    fn redact_error_keeps_prose_but_hides_embedded_urls() {
        let text = "fetch https://u:p@h.example/sub?token=SECRET: timeout";
        let out = redact_error(text);
        assert!(!out.contains("SECRET"));
        assert!(!out.contains("u:p@"));
        assert!(out.contains("https://h.example/sub"));
        assert!(out.ends_with(": timeout"));
        assert_eq!(redact_error("配置预检失败: 缺少字段"), "配置预检失败: 缺少字段");
    }
}
