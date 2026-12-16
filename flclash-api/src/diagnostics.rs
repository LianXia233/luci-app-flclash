//! One-shot, redacted diagnostic bundle.
//!
//! Everything is collected with read-only commands. Credentials (secrets,
//! passwords, UUIDs, tokens, subscription URLs) are replaced before the text
//! leaves the process; the output is plain text so it can be pasted into an
//! issue without a second export step.

use std::collections::HashSet;
use std::process::Command;
use std::sync::OnceLock;

use regex::Regex;

use crate::state::AppState;

const MAX_OUTPUT: usize = 256 * 1024;

fn run(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .output()
        .ok()
        .map(|out| {
            let text = if out.stdout.is_empty() {
                String::from_utf8_lossy(&out.stderr).into_owned()
            } else {
                String::from_utf8_lossy(&out.stdout).into_owned()
            };
            text
        })
        .unwrap_or_default()
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// Read-only IPv6 egress probe for the diagnostics bundle. A subscription with
/// `ipv6-prefer` nodes resolves them to IPv6 literals; if the router has no
/// working IPv6 egress every node times out and looks "dead" in the UI.
/// Uses a public anycast resolver over IPv6 with a short timeout, and binds
/// curl's connect time so the one-shot report can never hang.
fn ipv6_egress_probe() -> String {
    let result = run(
        "timeout",
        &[
            "5",
            "curl",
            "-6",
            "-sS",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "--max-time",
            "4",
            "https://[2606:4700:4700::1111]/",
        ],
    );
    let code = result.trim();
    if ipv6_code_reachable(code) {
        format!("ipv6_egress=reachable http={code}")
    } else {
        format!(
            "ipv6_egress=unreachable detail={code} hint=ipv6-prefer 节点会解析为 IPv6 字面量，本机 IPv6 出口不可达会导致所有此类节点超时"
        )
    }
}

fn ipv6_code_reachable(code: &str) -> bool {
    matches!(code, "200" | "301" | "302" | "204" | "403")
}

fn has_key_token(text: &str, key: &str) -> bool {
    let bytes = text.as_bytes();
    let mut start = 0usize;
    while let Some(pos) = text[start..].find(key) {
        let at = start + pos;
        let boundary = at == 0 || {
            let prev = bytes[at - 1];
            !prev.is_ascii_alphanumeric() && prev != b'_'
        };
        if boundary {
            return true;
        }
        start = at + 1;
    }
    false
}

fn looks_like_path_secret(segment: &str) -> bool {
    if segment.len() >= 36
        && segment.len() <= 64
        && segment.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
        && segment.matches('-').count() >= 4
    {
        return true;
    }

    // Airport DoH paths often put a 32-hex/Base64 token directly in the path,
    // e.g. /dns-query/0123456789abcdef0123456789abcdef. Keep ordinary path
    // segments such as `dns-query`, `subscribe` and versioned filenames.
    segment.len() >= 24
        && segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '=' | '.'))
        && segment.chars().any(|c| c.is_ascii_digit())
        && segment.chars().any(|c| c.is_ascii_alphabetic())
}

fn query_key_is_sensitive(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "token",
        "secret",
        "password",
        "passwd",
        "auth",
        "signature",
        "sign",
        "key",
        "uuid",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn redact_query(query: &str) -> String {
    query
        .split('&')
        .map(|pair| {
            let key = pair.split('=').next().unwrap_or(pair);
            if query_key_is_sensitive(key) && pair.contains('=') {
                format!("{key}=<redacted>")
            } else {
                pair.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn url_regex() -> &'static Regex {
    static URL_RE: OnceLock<Regex> = OnceLock::new();
    URL_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:https?|wss?|tls|quic|hysteria2?|tuic|ss|vmess|vless|trojan)://[^\s"'<>)\]}]+"#,
        )
        .expect("diagnostics URL regex is valid")
    })
}

fn host_from_url(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    normalize_endpoint_host(hostport)
}

fn normalize_endpoint_host(value: &str) -> Option<String> {
    let value = value.trim().trim_matches(['"', '\'']);
    let value = value.split(['/', '?', '#']).next().unwrap_or(value);
    let hostport = value.rsplit('@').next().unwrap_or(value);

    let host = if let Some(rest) = hostport.strip_prefix('[') {
        rest.split_once(']')?.0
    } else if let Some((host, port)) = hostport.rsplit_once(':') {
        if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            host
        } else {
            hostport
        }
    } else {
        hostport
    };

    let host = host.trim().to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

fn is_public_dns_host(host: &str) -> bool {
    const EXACT: &[&str] = &[
        "223.5.5.5",
        "223.6.6.6",
        "119.29.29.29",
        "119.28.28.28",
        "180.76.76.76",
        "114.114.114.114",
        "1.1.1.1",
        "1.0.0.1",
        "8.8.8.8",
        "8.8.4.4",
        "9.9.9.9",
        "149.112.112.112",
    ];
    const SUFFIXES: &[&str] = &[
        "dot.pub",
        "doh.pub",
        "alidns.com",
        "dns.google",
        "cloudflare-dns.com",
        "one.one.one.one",
        "quad9.net",
    ];

    EXACT.contains(&host)
        || SUFFIXES
            .iter()
            .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
}

fn url_has_embedded_secret(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.contains('@') {
        return true;
    }

    let tail = &rest[authority_end..];
    let (path_and_query, fragment) = match tail.split_once('#') {
        Some((main, frag)) => (main, Some(frag)),
        None => (tail, None),
    };
    let (path, query) = match path_and_query.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (path_and_query, None),
    };

    if path
        .split('/')
        .any(|segment| looks_like_path_secret(segment))
    {
        return true;
    }
    if fragment.is_some_and(looks_like_path_secret) {
        return true;
    }
    query.is_some_and(|query| {
        query.split('&').any(|pair| {
            let key = pair.split('=').next().unwrap_or(pair);
            query_key_is_sensitive(key) && pair.contains('=')
        })
    })
}

fn yaml_key_value(trimmed: &str) -> Option<(&str, &str)> {
    let body = trimmed.strip_prefix("- ").unwrap_or(trimmed);
    let (key, value) = body.split_once(':')?;
    let key = key.trim();
    if key.is_empty()
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return None;
    }
    Some((key, value.trim()))
}

/// Collects airport/private endpoint hosts that should be masked everywhere,
/// including later log lines that only refer to an already-seen node IP/domain.
fn extract_secret_hosts(text: &str) -> HashSet<String> {
    static SERVER_RE: OnceLock<Regex> = OnceLock::new();
    let server_re = SERVER_RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:^|[\s{,])(?:server):\s*["']?([^"'\s,}#]+)"#)
            .expect("server regex is valid")
    });

    let mut hosts = HashSet::new();
    let mut in_private_dns_block = false;
    let mut private_dns_indent = 0usize;

    for raw_line in text.lines() {
        let indent = raw_line
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if let Some((key, value)) = yaml_key_value(trimmed) {
            if key == "proxy-server-nameserver" {
                in_private_dns_block = value.is_empty();
                private_dns_indent = indent;
                for url in url_regex().find_iter(value).map(|m| m.as_str()) {
                    if let Some(host) = host_from_url(url) {
                        if !is_public_dns_host(&host) {
                            hosts.insert(host);
                        }
                    }
                }
            } else if in_private_dns_block && indent <= private_dns_indent {
                in_private_dns_block = false;
            }
        }

        if in_private_dns_block && trimmed.starts_with('-') {
            for url in url_regex().find_iter(trimmed).map(|m| m.as_str()) {
                if let Some(host) = host_from_url(url) {
                    if !is_public_dns_host(&host) {
                        hosts.insert(host);
                    }
                }
            }
        }

        for caps in server_re.captures_iter(trimmed) {
            if let Some(host) = caps.get(1).and_then(|m| normalize_endpoint_host(m.as_str())) {
                hosts.insert(host);
            }
        }

        for url in url_regex().find_iter(trimmed).map(|m| m.as_str()) {
            if url_has_embedded_secret(url) {
                if let Some(host) = host_from_url(url) {
                    hosts.insert(host);
                }
            }
        }
    }

    hosts
}

fn mask_known_hosts(text: &str, hosts: &HashSet<String>) -> String {
    let mut sorted: Vec<&String> = hosts.iter().collect();
    sorted.sort_by_key(|host| std::cmp::Reverse(host.len()));

    let mut result = text.to_string();
    for host in sorted {
        let pattern = format!(
            r"(?i)(^|[^A-Za-z0-9_.-])({})([^A-Za-z0-9_.-]|$)",
            regex::escape(host)
        );
        if let Ok(re) = Regex::new(&pattern) {
            result = re
                .replace_all(&result, "${1}<redacted-host>${3}")
                .into_owned();
        }
    }
    result
}

/// Redacts credentials embedded in an otherwise non-sensitive URL line.
/// The whole-line rules below catch `url: ...`; this handles YAML lists such
/// as `- https://dns.example/dns-query/<uuid>` and URLs inside log messages.
fn redact_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let tail = &rest[authority_end..];

    // user:pass@host / base64 node credentials in ss://userinfo@host.
    let authority = if let Some(at) = authority.rfind('@') {
        format!("<redacted-userinfo>@{}", &authority[at + 1..])
    } else {
        authority.to_string()
    };

    let (path_and_query, fragment) = match tail.split_once('#') {
        Some((main, frag)) => (main, Some(frag)),
        None => (tail, None),
    };
    let (path, query) = match path_and_query.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (path_and_query, None),
    };

    let path = path
        .split('/')
        .map(|segment| {
            if looks_like_path_secret(segment) {
                "<redacted-token>"
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/");

    let mut result = format!("{scheme}://{authority}{path}");
    if let Some(query) = query {
        result.push('?');
        result.push_str(&redact_query(query));
    }
    if let Some(fragment) = fragment {
        result.push('#');
        if looks_like_path_secret(fragment) {
            result.push_str("<redacted-token>");
        } else {
            result.push_str(fragment);
        }
    }
    result
}

fn redact_urls_in_line(line: &str) -> String {
    url_regex()
        .replace_all(line, |caps: &regex::Captures<'_>| {
            redact_url(caps.get(0).map(|m| m.as_str()).unwrap_or_default())
        })
        .into_owned()
}

fn redact_value(line: &str) -> String {
    let trimmed = line.trim_start();
    let lower = trimmed.to_ascii_lowercase();
    // Configs contain both block (`uuid: x`) and flow (`- { name: n, uuid: x }`)
    // forms. Matching only the line start leaked uuid/url from flow-style
    // proxy entries; any line carrying a credential key is replaced whole.
    // has_key_token avoids treating the `url:` substring of `curl:` as a key.
    const INLINE_KEYS: [&str; 12] = [
        "password:",
        "uuid:",
        "secret:",
        "token=",
        "token:",
        "url:",
        "auth:",
        "auth-str:",
        "auth_str:",
        "obfs-password:",
        "private-key:",
        "subscription-url:",
    ];
    if INLINE_KEYS.iter().any(|key| has_key_token(&lower, key)) {
        return "<redacted: sensitive line>".to_string();
    }
    // UCI export style: `option secret '...'`
    if lower.starts_with("option secret ") || lower.starts_with("list secret ") {
        let prefix = trimmed.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
        return format!("{prefix} <redacted>");
    }
    redact_urls_in_line(line)
}

pub fn redact(text: &str) -> String {
    let secret_hosts = extract_secret_hosts(text);
    let line_redacted = text
        .lines()
        .map(redact_value)
        .collect::<Vec<_>>()
        .join("\n");
    mask_known_hosts(&line_redacted, &secret_hosts)
}

/// Returns the diagnostic text (already redacted and size-capped).
pub fn generate(st: &AppState) -> String {
    let mut parts: Vec<String> = Vec::new();
    parts.push("== system ==".into());
    parts.push(read("/etc/openwrt_release"));
    parts.push(run("uname", &["-a"]));
    parts.push("== uci (redacted) ==".into());
    parts.push(run("uci", &["export", "flclash"]));
    parts.push("== runtime config (redacted) ==".into());
    parts.push(read(&format!(
        "{}/config.yaml",
        st.data_dir.trim_end_matches('/')
    )));
    parts.push("== nft table inet flclash ==".into());
    parts.push(run("nft", &["list", "table", "inet", "flclash"]));
    parts.push("== ip rule / route ==".into());
    parts.push(run("ip", &["rule"]));
    parts.push(run("ip", &["-6", "rule"]));
    parts.push(run("ip", &["route", "show", "table", "100"]));
    parts.push("== listeners ==".into());
    parts.push(run("netstat", &["-lntup"]));
    parts.push("== recent log ==".into());
    parts.push(run("sh", &["-c", "logread 2>/dev/null | tail -n 200"]));
    parts.push("== ipv6 egress ==".into());
    parts.push(ipv6_egress_probe());

    let text = redact(&parts.join("\n"));
    if text.len() > MAX_OUTPUT {
        let mut start = text.len() - MAX_OUTPUT;
        while start < text.len() && !text.is_char_boundary(start) {
            start += 1;
        }
        format!("[truncated]\n{}", &text[start..])
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::{ipv6_code_reachable, redact};

    #[test]
    fn ipv6_egress_codes_are_classified() {
        for ok in ["200", "204", "301", "302", "403"] {
            assert!(ipv6_code_reachable(ok), "{ok} should count as reachable");
        }
        for bad in ["000", "500", "", "curl: (28) timeout", "028"] {
            assert!(!ipv6_code_reachable(bad), "{bad} should count as unreachable");
        }
    }

    #[test]
    fn credentials_are_redacted() {
        let text = "mixed-port: 7892\npassword: hunter2\nuuid: 1234\nurl: https://x/y?token=1\noption secret 'deadbeef'\n";
        let out = redact(text);
        assert!(!out.contains("hunter2"));
        assert!(!out.contains("1234"));
        assert!(!out.contains("token=1"));
        assert!(!out.contains("deadbeef"));
        assert!(out.contains("mixed-port: 7892"));
        // `curl:` must not be mistaken for a `url:` key.
        let log = redact("curl: (7) Failed to connect");
        assert!(log.contains("curl:") && !log.contains("redacted"));
    }

    #[test]
    fn public_dns_endpoints_remain_readable() {
        let text = "\
nameserver:
  - https://223.5.5.5/dns-query
  - https://1.1.1.1/dns-query
  - https://8.8.8.8/dns-query
  - tls://dot.pub
";
        let out = redact(text);
        assert!(out.contains("https://223.5.5.5/dns-query"));
        assert!(out.contains("https://1.1.1.1/dns-query"));
        assert!(out.contains("https://8.8.8.8/dns-query"));
        assert!(out.contains("tls://dot.pub"));
    }

    #[test]
    fn private_dns_and_airport_hosts_are_redacted_globally() {
        let text = "\
dns:
  nameserver:
  - https://223.5.5.5/dns-query
  proxy-server-nameserver:
  - https://private-dns.airport.example/dns-query/0123456789abcdef0123456789abcdef
proxies:
- name: hkg
  server: node.airport.example
  port: 30001
- server: 203.0.113.45
  port: 30002
log: dial tcp node.airport.example:30001 and 203.0.113.45:30002 failed
public: https://1.1.1.1/dns-query
";
        let out = redact(text);

        assert!(!out.contains("private-dns.airport.example"));
        assert!(!out.contains("0123456789abcdef0123456789abcdef"));
        assert!(!out.contains("node.airport.example"));
        assert!(!out.contains("203.0.113.45"));
        assert!(out.contains("<redacted-host>:30001"));
        assert!(out.contains("<redacted-host>:30002"));
        assert!(out.contains("https://223.5.5.5/dns-query"));
        assert!(out.contains("https://1.1.1.1/dns-query"));
    }

    #[test]
    fn bare_url_query_and_userinfo_secrets_redact_host() {
        let text = "\
  - https://sub.example/api/v1/client/subscribe?access_token=abcdef123456&flag=clash
node: ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@node.example:8388
";
        let out = redact(text);
        assert!(!out.contains("abcdef123456"));
        assert!(!out.contains("cGFzc3dvcmQ"));
        assert!(!out.contains("sub.example"));
        assert!(!out.contains("node.example"));
        assert!(out.contains("flag=clash"));
        assert!(out.contains(":8388"));
    }
}
