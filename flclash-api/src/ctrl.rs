//! Minimal HTTP/1.1 client for the local sing-box Clash-API controller plus
//! curl-backed helpers for TLS resources (subscriptions, outbound lookup) and
//! long-lived JSON streams. Everything else in the backend talks plain HTTP on
//! loopback, so no TLS crate is needed and the binary stays statically linkable
//! with rust-lld on musl.

use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// The plugin binary itself implements the native rules/DNS state machine.
/// Calling it directly avoids one `/bin/sh` fork per status poll / reconcile.
pub const RULES_BIN: &str = "/usr/bin/flclash-api";

pub async fn rules_action(
    action: &str,
    timeout: Duration,
) -> Result<std::process::Output, String> {
    run_command_timeout(RULES_BIN, &["--rules", action], timeout).await
}

pub struct CtrlReply {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Runs an external command or shell script with a hard wall-clock timeout and
/// `kill_on_drop(true)` so a hung script cannot pin an HTTP handler or leak an
/// orphan child process.
pub async fn run_command_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<std::process::Output, String> {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args).kill_on_drop(true);
    match tokio::time::timeout(timeout, cmd.output()).await {
        Ok(Ok(out)) => Ok(out),
        Ok(Err(err)) => Err(format!("{program}: {err}")),
        Err(_) => Err(format!("{program} 执行超时（>{}s）", timeout.as_secs())),
    }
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
///
/// 节点凭据（`password` / `uuid` / `token` / `psk` …）也会被抹掉：mihomo 与
/// sing-box 的校验报错经常把出错的节点配置片段整段打印出来。
pub fn redact_error(text: &str) -> String {
    let out = redact_urls(text);
    redact_secrets(&out)
}

/// Removes `key: value` pairs whose key looks like a credential. The value is
/// replaced with `REDACTED`, the key is kept so the message stays readable.
fn redact_secrets(text: &str) -> String {
    const SECRET_KEYS: [&str; 10] = [
        "password",
        "passwd",
        "uuid",
        "token",
        "secret",
        "psk",
        "auth",
        "apikey",
        "api-key",
        "private-key",
    ];
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let lower = line.to_ascii_lowercase();
        let mut pos = 0usize;
        while pos < line.len() {
            // Pick the earliest valid key=value / key: value match from `pos`
            // so every credential on the line is redacted, not just the first.
            let mut best: Option<(usize, usize)> = None;
            for key in SECRET_KEYS {
                let mut search_from = pos;
                while let Some(found) = lower[search_from..].find(key) {
                    let start = search_from + found;
                    let key_end = start + key.len();
                    search_from = key_end;
                    if start > 0 {
                        let prev = line[..start].chars().next_back().unwrap_or(' ');
                        if prev.is_alphanumeric() || prev == '-' || prev == '_' {
                            continue;
                        }
                    }
                    // The separator must immediately follow the key (with only
                    // optional closing quote and horizontal spaces), so prose
                    // like "password missing, server: 1.2.3.4" never matches.
                    let rest = &line[key_end..];
                    let trimmed = rest.trim_start_matches(['"', '\'', ' ', '\t']);
                    let sep_offset = rest.len() - trimmed.len();
                    let Some(sep_ch) = trimmed.chars().next().filter(|&c| c == ':' || c == '=')
                    else {
                        continue;
                    };
                    let after_sep = key_end + sep_offset + sep_ch.len_utf8();
                    let after_ws = line[after_sep..].trim_start_matches([' ', '\t']);
                    let value_start = after_sep + (line[after_sep..].len() - after_ws.len());
                    let value_end = if let Some(q) = line[value_start..]
                        .chars()
                        .next()
                        .filter(|&c| c == '"' || c == '\'')
                    {
                        line[value_start + q.len_utf8()..]
                            .find(|c| c == q || c == '\n' || c == '\r')
                            .map(|i| {
                                let end = value_start + q.len_utf8() + i;
                                if line[end..].starts_with(q) {
                                    end + q.len_utf8()
                                } else {
                                    end
                                }
                            })
                            .unwrap_or(line.len())
                    } else {
                        line[value_start..]
                            .find(|c: char| c.is_whitespace() || c == ',' || c == '}' || c == ']')
                            .map(|i| value_start + i)
                            .unwrap_or(line.len())
                    };
                    let value = line[value_start..value_end].trim();
                    if value.is_empty() || value.eq_ignore_ascii_case("null") || value == "REDACTED"
                    {
                        continue;
                    }
                    if best.map_or(true, |(b_start, _)| value_start < b_start) {
                        best = Some((value_start, value_end));
                    }
                    break;
                }
            }
            let Some((value_start, value_end)) = best else {
                break;
            };
            out.push_str(&line[pos..value_start]);
            out.push_str("REDACTED");
            pos = value_end;
        }
        out.push_str(&line[pos..]);
    }
    out
}

/// Replaces every http(s) URL in the text with its redacted form.
fn redact_urls(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if scheme_at(bytes, i).is_some() {
            let rest = &text[i..];
            let end = rest
                .char_indices()
                .find(|(_, c)| {
                    c.is_whitespace()
                        || matches!(c, '"' | '\'' | '<' | '>' | ',' | ';' | ')' | ']' | '}')
                })
                .map(|(idx, _)| idx)
                .unwrap_or(rest.len());
            let mut url = &rest[..end];
            let mut suffix = "";
            // `fetch <url>: ...` 里的冒号属于句子而非 URL，剥掉再还原。
            while let Some(last) = url.chars().last() {
                if matches!(
                    last,
                    '.' | ',' | ';' | ':' | '!' | ')' | ']' | '}' | '"' | '\''
                ) {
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
            let ch = text[i..].chars().next().unwrap_or('\u{FFFD}');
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
        let Some(line_end) = find_crlf(data) else {
            break;
        };
        let size_str = std::str::from_utf8(&data[..line_end]).unwrap_or("");
        let size = match usize::from_str_radix(size_str.trim().split(';').next().unwrap_or(""), 16)
        {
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
    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: */*\r\n",
        method, path, controller
    );
    if let Some(s) = secret {
        req.push_str(&format!("Authorization: Bearer {}\r\n", s));
    }
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        ));
    }
    req.push_str("\r\n");

    let mut stream = TcpStream::connect(controller)
        .await
        .map_err(|e| format!("dial tcp {}: {}", controller, e))?;
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    if let Some(b) = body {
        stream
            .write_all(b.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
    }

    let raw = read_reply_body(&mut stream, method, path).await?;
    parse_reply(&raw)
}

/// Reads one HTTP reply without assuming the peer closes the socket.
///
/// mihomo answers `Connection: close` but some builds keep the socket open
/// until the client reads `Content-Length`; a blind `read_to_end` then burns
/// the entire request timeout and makes a healthy core look unreachable. The
/// helper honours Content-Length and chunked framing, and only falls back to
/// EOF for a reply with neither.
async fn read_reply_body(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
) -> Result<Vec<u8>, String> {
    let mut raw = Vec::with_capacity(16 * 1024);
    let mut buf = [0u8; 4096];
    let mut header_end = None;
    while header_end.is_none() {
        let n = stream.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.len() > MAX_CTRL_BYTES {
            return Err(format!(
                "controller {} {}: response too large (>{MAX_CTRL_BYTES} bytes)",
                method, path
            ));
        }
        header_end = find_subslice(&raw, b"\r\n\r\n").map(|i| i + 4);
    }
    let Some(split) = header_end else {
        return Err(format!("controller {} {}: malformed reply", method, path));
    };
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let content_length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|value| value.trim().parse::<usize>().ok());
    let chunked = head
        .lines()
        .any(|line| line.starts_with("transfer-encoding:") && line.contains("chunked"));
    if let Some(length) = content_length {
        if split.saturating_add(length) > MAX_CTRL_BYTES {
            return Err(format!(
                "controller {} {}: response too large (>{MAX_CTRL_BYTES} bytes)",
                method, path
            ));
        }
        // `raw[split..]` may already contain part of the body.
        let already = raw.len().saturating_sub(split);
        let need = length.saturating_sub(already);
        if need > 0 {
            let mut rest = vec![0u8; need];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| e.to_string())?;
            raw.extend_from_slice(&rest);
        }
    } else if chunked {
        // Read until the terminal zero-length chunk. Cap the total buffer.
        while !raw[split..].windows(5).any(|w| w == b"0\r\n\r\n")
            && !raw[split..].windows(7).any(|w| w == b"\r\n0\r\n\r\n")
        {
            let n = stream.read(&mut buf).await.map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if raw.len() > MAX_CTRL_BYTES {
                return Err(format!(
                    "controller {} {}: response too large (>{MAX_CTRL_BYTES} bytes)",
                    method, path
                ));
            }
        }
    } else {
        // No framing: the only safe terminator is EOF (bounded by the cap).
        loop {
            let n = stream.read(&mut buf).await.map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if raw.len() > MAX_CTRL_BYTES {
                return Err(format!(
                    "controller {} {}: response too large (>{MAX_CTRL_BYTES} bytes)",
                    method, path
                ));
            }
        }
    }
    Ok(raw)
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
    let body = if chunked {
        dechunk(body_part)
    } else {
        body_part.to_vec()
    };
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
    let reply = ctrl_req(
        &st.controller,
        st.secret.as_deref(),
        method,
        path,
        body,
        timeout,
    )
    .await?;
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
            // A client build failure (e.g. the bundled root store cannot be
            // loaded) must not abort the whole process: the release profile
            // uses `panic = "abort"`, which would take the API down with it.
            .unwrap_or_else(|err| {
                eprintln!("flclash: reqwest client 构建失败: {err}");
                reqwest::Client::builder()
                    .user_agent("clash.meta/v1.19.0")
                    .redirect(redirect_policy())
                    .local_address(Some(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)))
                    .no_proxy()
                    .build()
                    .unwrap_or_default()
            })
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
            .unwrap_or_else(|err| {
                eprintln!("flclash: 直连 reqwest client 构建失败: {err}");
                reqwest::Client::new()
            })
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

/// Hard cap for a single reply from the local controller. `/connections`,
/// `/proxies` and `/logs` are legitimately large, but they must stay bounded:
/// the router has 128 MiB of usable RAM at best.
pub const MAX_CTRL_BYTES: usize = 16 << 20;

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
    static CLIENT6: std::sync::OnceLock<Result<reqwest::Client, String>> = std::sync::OnceLock::new();
    let client = CLIENT6
        .get_or_init(|| {
            let addr = std::net::SocketAddr::new(
                std::net::IpAddr::V6(std::net::Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
                443,
            );
            reqwest::Client::builder()
                .user_agent("clash.meta/v1.19.0")
                .redirect(redirect_policy())
                // 2606:4700:4700::1111 — Cloudflare anycast v6, stable for years;
                // the cert carries the www.cloudflare.com name so TLS verifies.
                .resolve("www.cloudflare.com", addr)
                .build()
                .map_err(|e| format!("reqwest v6 client: {}", e))
        })
        .as_ref()
        .map_err(Clone::clone)?;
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
pub async fn curl_json<T: serde::de::DeserializeOwned>(
    url: &str,
    timeout_secs: u64,
) -> Result<T, String> {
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
        assert_eq!(
            redact_error("配置预检失败: 缺少字段"),
            "配置预检失败: 缺少字段"
        );
    }

    #[test]
    fn redact_error_hides_node_credentials() {
        let text = "proxy vm1: password: hunter2 server: 1.2.3.4:443";
        let out = redact_error(text);
        assert!(!out.contains("hunter2"), "{}", out);
        assert!(out.contains("REDACTED"), "{}", out);
        // The server address is not a credential and must survive.
        assert!(out.contains("1.2.3.4:443"), "{}", out);
    }

    #[test]
    fn redact_error_keeps_words_that_only_contain_a_key() {
        // "tokenizer" must not be treated as the "token" key.
        let out = redact_error("tokenizer enabled");
        assert_eq!(out, "tokenizer enabled");
    }

    #[test]
    fn redact_error_hides_multiple_credentials_on_one_line_without_false_positives() {
        let text = "proxy vm1: {password: \"hunter 2\", uuid: 1234-5678} password missing, server: 1.2.3.4:443";
        let out = redact_error(text);
        assert!(!out.contains("hunter 2"), "{}", out);
        assert!(!out.contains("1234-5678"), "{}", out);
        assert!(out.contains("1.2.3.4:443"), "{}", out);
    }
}
