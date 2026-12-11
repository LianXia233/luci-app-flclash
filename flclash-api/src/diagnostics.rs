//! One-shot, redacted diagnostic bundle.
//!
//! Everything is collected with read-only commands. Credentials (secrets,
//! passwords, UUIDs, tokens, subscription URLs) are replaced before the text
//! leaves the process; the output is plain text so it can be pasted into an
//! issue without a second export step.

use std::process::Command;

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
    line.to_string()
}

pub fn redact(text: &str) -> String {
    text.lines().map(redact_value).collect::<Vec<_>>().join("\n")
}

/// Returns the diagnostic text (already redacted and size-capped).
pub fn generate(st: &AppState) -> String {
    let mut parts: Vec<String> = Vec::new();
    parts.push("== system ==".into());
    parts.push(read("/etc/openwrt_release"));
    parts.push(run("uname", &["-a"]));
    parts.push("== uci (redacted) ==".into());
    parts.push(redact(&run("uci", &["export", "flclash"])));
    parts.push("== runtime config (redacted) ==".into());
    parts.push(redact(&read(&format!(
        "{}/config.yaml",
        st.data_dir.trim_end_matches('/')
    ))));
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
}
