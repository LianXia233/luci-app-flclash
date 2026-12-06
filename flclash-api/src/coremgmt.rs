//! Core binary discovery for the feed-provided sing-box.
//!
//! sing-box is a package dependency (`+sing-box`, `>=1.15.0_alpha13`), so this
//! module never installs or replaces it. It only answers "where is the binary,
//! is it runnable, which version is it" for the status panels and the
//! preflight gate.

use serde_json::{json, Value};
use std::path::PathBuf;

pub const SINGBOX_JSON: &str = "/tmp/flclash-singbox.json";

/// Minimum core version this plugin's generated documents target. The
/// generated route uses the `bypass` action (sing-box 1.13+) and the
/// `services.api` dashboard block, so an older feed core is refused instead of
/// silently dropping rules.
pub const MIN_CORE_VERSION: (u32, u32, u32) = (1, 15, 0);

pub fn bin_dir() -> PathBuf {
    std::env::var("FLCLASH_CORE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/usr/bin"))
}

pub fn bin_path(core: &str) -> PathBuf {
    // The only supported core; the argument is kept for legacy call sites and
    // must not silently resolve to a second binary.
    let _ = core;
    bin_dir().join("sing-box")
}

pub fn installed(core: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(bin_path(core))
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// First line of `sing-box version`, empty when not runnable.
pub fn version(core: &str) -> String {
    if !installed(core) {
        return String::new();
    }
    let bin = bin_path(core);
    for args in [["version"], ["-v"]] {
        if let Ok(out) = std::process::Command::new(&bin).args(args).output() {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !text.is_empty() {
                return text.lines().next().unwrap_or("").trim().to_string();
            }
        }
    }
    String::new()
}

/// Parses `sing-box version 1.15.0-alpha.13` / `sing-box version 1.15.0` into a
/// comparable tuple. Pre-release suffixes are ignored for the gate: the feed
/// version this plugin targets is itself an alpha, so `1.15.0-alpha.13` must
/// satisfy `>= 1.15.0`.
pub fn parse_version(text: &str) -> Option<(u32, u32, u32)> {
    let token = text
        .split_whitespace()
        .find(|part| part.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false))?;
    let mut numbers = token.split(['-', '+']).next()?.split('.');
    let major = numbers.next()?.parse().ok()?;
    let minor = numbers.next()?.parse().ok()?;
    let patch = numbers
        .next()
        .and_then(|value| {
            value
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse()
                .ok()
        })
        .unwrap_or(0);
    Some((major, minor, patch))
}

/// `Err` carries a Chinese, user-facing message so the LuCI health panel and
/// the init log show the actual requirement.
pub fn check_core_version() -> Result<String, String> {
    let text = version("sing-box");
    if text.is_empty() {
        return Err("未检测到 sing-box，请先安装 feed 中的 sing-box 包".into());
    }
    match parse_version(&text) {
        Some(found) if found >= MIN_CORE_VERSION => Ok(text),
        Some((major, minor, patch)) => Err(format!(
            "sing-box {major}.{minor}.{patch} 过低，本插件要求 >= {}.{}.{}-alpha13",
            MIN_CORE_VERSION.0, MIN_CORE_VERSION.1, MIN_CORE_VERSION.2
        )),
        None => Err(format!("无法解析 sing-box 版本: {text}")),
    }
}

pub fn info() -> Value {
    let core = "sing-box";
    let feed_version = check_core_version();
    json!({
        "active": core,
        // The core is owned by the package manager; the UI shows "feed" so
        // nobody looks for an in-app updater that no longer exists.
        "source": "feed",
        "singbox_installed": installed(core),
        "singbox_version": version(core),
        "min_version": format!("{}.{}.{}-alpha13", MIN_CORE_VERSION.0, MIN_CORE_VERSION.1, MIN_CORE_VERSION.2),
        "version_ok": feed_version.is_ok(),
        "version_note": feed_version.err().unwrap_or_default(),
        "mirror": std::process::Command::new("uci")
            .args(["-q", "get", "flclash.update.mirror"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default(),
        "channel": std::process::Command::new("uci")
            .args(["-q", "get", "flclash.update.channel"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "stable".into()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_paths_resolve_to_singbox() {
        assert!(bin_path("sing-box").ends_with("sing-box"));
        // A stale core_type in UCI must not resolve to a second binary.
        assert!(bin_path("mihomo").ends_with("sing-box"));
    }

    #[test]
    fn version_parsing_accepts_stable_and_alpha() {
        assert_eq!(
            parse_version("sing-box version 1.15.0-alpha.13"),
            Some((1, 15, 0))
        );
        assert_eq!(parse_version("sing-box version 1.12.9"), Some((1, 12, 9)));
        assert_eq!(parse_version("sing-box version 1.15.0-rc.1"), Some((1, 15, 0)));
        assert_eq!(parse_version("no version here"), None);
    }

    #[test]
    fn version_gate_rejects_old_core() {
        assert!((1, 12, 9) < MIN_CORE_VERSION);
        assert!((1, 15, 0) >= MIN_CORE_VERSION);
    }

    #[test]
    fn info_reports_feed_source() {
        let value = info();
        assert_eq!(value["source"], "feed");
        assert!(value.get("version_ok").is_some());
    }
}
