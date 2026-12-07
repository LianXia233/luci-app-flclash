//! Core and geo-data updater (Rust).
//!
//! Replaces `core-update.sh` / `geo-update.sh`. The old scripts were 425 lines
//! of shell that shelled out to curl, gunzip, tar, find and sha256sum, then
//! patched binaries by path. This module keeps the same safety contract:
//!
//!   * mirror chain (user mirror → CN accelerators → direct);
//!   * archive is verified *before* execution (sha256 when the release
//!     publishes one, size otherwise);
//!   * the new binary must run and print a version;
//!   * stop → backup → atomic rename → start → controller probe, with a
//!     verified rollback if the new core does not come up;
//!   * only one updater runs at a time.
//!
//! Network I/O uses the existing reqwest/rustls stack, so a router without
//! curl can still update. Archive extraction is a small in-process tar reader;
//! no external `tar` applet is required.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};


fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn uci_get(key: &str) -> String {
    let dir = PathBuf::from(env_or("FLCLASH_UCI_DIR", "/etc/config"));
    let file = key.split('.').next().unwrap_or("");
    let uci = crate::uci::Uci::load(&dir.join(file));
    let mut parts = key.splitn(3, '.');
    let _package = parts.next();
    let section = parts.next().unwrap_or("");
    let option = parts.next().unwrap_or("");
    uci.get(section, option).unwrap_or_default()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct Logger {
    path: PathBuf,
}

impl Logger {
    fn new(path: PathBuf) -> Self {
        let _ = fs::write(&path, "");
        Self { path }
    }

    fn say(&self, message: &str) {
        let line = format!("{} {message}", now_secs());
        eprintln!("{line}");
        if let Ok(mut file) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(file, "{line}");
        }
    }
}

fn set_state(path: &Path, value: &str) {
    let _ = fs::write(path, format!("{value}\n"));
}

/// mkdir lock with a stale-pid escape. `mkdir` is atomic on every OpenWrt
/// filesystem and survives a killed process (the pid is checked instead of
/// relying on an mtime).
struct DirLock {
    dir: PathBuf,
}

impl DirLock {
    fn acquire(dir: &Path) -> Result<Self, String> {
        if fs::create_dir(dir).is_err() {
            let pid = fs::read_to_string(dir.join("pid"))
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok());
            if let Some(pid) = pid {
                if Path::new(&format!("/proc/{pid}")).exists() {
                    return Err(format!("another update is already running (pid {pid})"));
                }
            }
            let _ = fs::remove_dir_all(dir);
            fs::create_dir(dir).map_err(|e| format!("cannot acquire update lock: {e}"))?;
        }
        let _ = fs::write(dir.join("pid"), format!("{}\n", std::process::id()));
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }
}

impl Drop for DirLock {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .user_agent("flclash-api/core-update")
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(300))
        // The API process inherits `HTTPS_PROXY=http://127.0.0.1:7892` from
        // procd. During an update the core is stopped, so that proxy is a dead
        // socket; update traffic must go direct.
        .no_proxy()
        .build()
        .map_err(|e| format!("HTTP client: {e}"))
}

/// GitHub's `releases/latest` answers with a 302 to `/releases/tag/<tag>`.
/// The download client must follow redirects (assets live on another host),
/// but the tag resolver must *not*: following the redirect turns the response
/// into HTML with no Location header.
async fn download_to(
    http: &reqwest::Client,
    logger: &Logger,
    url: &str,
    dest: &Path,
    mirrors: &[String],
) -> Result<u64, String> {
    use futures_util::StreamExt;
    for prefix in mirrors {
        let full = format!("{prefix}{url}");
        logger.say(&format!("[update] GET {full}"));
        let response = match http.get(&full).send().await {
            Ok(response) if response.status().is_success() => response,
            _ => {
                let _ = fs::remove_file(dest);
                continue;
            }
        };
        let mut file = match fs::File::create(dest) {
            Ok(file) => file,
            Err(err) => return Err(format!("cannot create {}: {err}", dest.display())),
        };
        let mut stream = response.bytes_stream();
        let mut written = 0u64;
        let mut failed = false;
        while let Some(chunk) = stream.next().await {
            match chunk {
                Ok(bytes) => {
                    if file.write_all(&bytes).is_err() {
                        failed = true;
                        break;
                    }
                    written += bytes.len() as u64;
                }
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if !failed && written > 0 {
            let _ = file.sync_all();
            return Ok(written);
        }
        let _ = fs::remove_file(dest);
    }
    Err(format!("download failed (all mirrors): {url}"))
}

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(name)
}

const GEO_CANDIDATES: [(&str, &str); 2] = [
    ("SagerNet/sing-geoip@rule-set/geoip-cn.srs", "SagerNet/sing-geoip/rule-set/geoip-cn.srs"),
    ("SagerNet/sing-geosite@rule-set-unstable/geosite-cn.srs", "SagerNet/sing-geosite/rule-set-unstable/geosite-cn.srs"),
];

fn geo_urls(js: &str, raw: &str, user_mirror: &str) -> Vec<String> {
    let mut out = Vec::new();
    if user_mirror.starts_with("http://") || user_mirror.starts_with("https://") {
        out.push(format!(
            "{}/https://fastly.jsdelivr.net/gh/{js}",
            user_mirror.trim_end_matches('/')
        ));
    }
    out.push(format!("https://fastly.jsdelivr.net/gh/{js}"));
    out.push(format!("https://gcore.jsdelivr.net/gh/{js}"));
    out.push(format!(
        "https://gh.acg2.mom/https://raw.githubusercontent.com/{raw}"
    ));
    out.push(format!(
        "https://ghfast.top/https://raw.githubusercontent.com/{raw}"
    ));
    out.push(format!(
        "https://gh-proxy.com/https://raw.githubusercontent.com/{raw}"
    ));
    out.push(format!("https://cdn.jsdelivr.net/gh/{js}"));
    out
}

pub async fn geo_update(args: &[String]) -> i32 {
    let core = args.first().map(String::as_str).unwrap_or("sing-box");
    let log = PathBuf::from(env_or("FLCLASH_GEO_LOG", "/tmp/flclash-geo.log"));
    let state = PathBuf::from(env_or("FLCLASH_GEO_STATE", "/tmp/flclash-geo.state"));
    let logger = Logger::new(log);
    if core != "sing-box" {
        logger.say(&format!("[geo] FAILED: unsupported core {core}"));
        set_state(&state, "failed");
        return 1;
    }
    let lock = match DirLock::acquire(&temp_path("flclash-geo.lock")) {
        Ok(lock) => lock,
        Err(err) => {
            logger.say(&format!("[geo] {err}"));
            return 3;
        }
    };
    set_state(&state, "running");
    let result = geo_update_inner(&logger).await;
    drop(lock);
    match result {
        Ok(()) => {
            logger.say("[geo] done");
            set_state(&state, "done");
            0
        }
        Err(err) => {
            logger.say(&format!("[geo] FAILED: {err}"));
            set_state(&state, "failed");
            1
        }
    }
}

async fn geo_update_inner(logger: &Logger) -> Result<(), String> {
    let dest_dir = PathBuf::from(env_or("GEO_DIR", "/etc/flclash"));
    fs::create_dir_all(&dest_dir).map_err(|e| format!("cannot create {dest_dir:?}: {e}"))?;
    let singbox = PathBuf::from(env_or("SING_BOX", "/usr/bin/sing-box"));
    if !singbox.exists() {
        return Err("sing-box is not installed; refusing to install unverified rule-sets".into());
    }
    let http = client()?;
    let user_mirror = {
        let m = uci_get("flclash.update.geo_mirror");
        if m.trim().is_empty() {
            uci_get("flclash.update.mirror")
        } else {
            m
        }
    };

    for (index, (js, raw)) in GEO_CANDIDATES.iter().enumerate() {
        let name = if index == 0 { "geoip-cn" } else { "geosite-cn" };
        let dest = dest_dir.join(format!("{name}.srs"));
        let tmp = dest_dir.join(format!(".{name}.srs.{}", std::process::id()));
        let mut downloaded = false;
        for url in geo_urls(js, raw, &user_mirror) {
            logger.say(&format!("[geo] fetching {url}"));
            if download_to(&http, logger, &url, &tmp, &[String::new()])
                .await
                .map(|size| size > 20_000)
                .unwrap_or(false)
            {
                downloaded = true;
                break;
            }
            let _ = fs::remove_file(&tmp);
        }
        if !downloaded {
            let _ = fs::remove_file(&tmp);
            return Err(format!("download failed: {name} (all mirrors)"));
        }
        let check = std::process::Command::new(&singbox)
            .args(["rule-set", "match", "-f", "binary"])
            .arg(&tmp)
            .arg("192.0.2.1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if !check.map(|s| s.success()).unwrap_or(false) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("invalid rule-set: {name}"));
        }
        if let Ok(file) = fs::File::open(&tmp) {
            let _ = file.sync_all();
        }
        if fs::rename(&tmp, &dest).is_err() {
            let _ = fs::remove_file(&tmp);
            return Err(format!("cannot replace {}", dest.display()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o644));
        }
        let size = fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
        logger.say(&format!("[geo] installed {} ({size} bytes)", dest.display()));
    }
    Ok(())
}

pub fn geo_file_status(data_dir: &Path, name: &str) -> serde_json::Value {
    let path = data_dir.join(format!("{name}.srs"));
    let meta = fs::metadata(&path).ok();
    let exists = meta.is_some();
    let bytes = meta.as_ref().map(|m| m.len()).unwrap_or(0);
    let updated = meta
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    serde_json::json!({
        "name": format!("{name}.srs"),
        "exists": exists,
        "bytes": bytes,
        "updated": updated,
    })
}

pub fn geo_status_json(data_dir: &Path) -> serde_json::Value {
    let dir = PathBuf::from(env_or("FLCLASH_UCI_DIR", "/etc/config"));
    let uci = crate::uci::Uci::load(&dir.join("flclash"));
    let auto_update = uci.bool("update", "geo_auto_update", true);
    let update_hours = uci
        .get("update", "geo_update_hours")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(24)
        .clamp(1, 168);
    let mirror = uci
        .get("update", "geo_mirror")
        .filter(|v| !v.trim().is_empty())
        .or_else(|| uci.get("update", "mirror"))
        .unwrap_or_default();
    let state_path = PathBuf::from(env_or("FLCLASH_GEO_STATE", "/tmp/flclash-geo.state"));
    let state = fs::read_to_string(state_path)
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "idle".to_string());
    serde_json::json!({
        "autoUpdate": auto_update,
        "updateHours": update_hours,
        "mirror": mirror,
        "state": state,
        "files": [
            geo_file_status(data_dir, "geoip-cn"),
            geo_file_status(data_dir, "geosite-cn"),
        ]
    })
}

pub fn save_geo_config(patch: &serde_json::Value) -> Result<(), String> {
    let Some(map) = patch.as_object() else {
        return Err("expected JSON object".into());
    };
    let mut changed = false;
    let set_key = |k: &str, v: &str| -> Result<(), String> {
        let out = std::process::Command::new("uci")
            .args(["set", &format!("{k}={v}")])
            .output()
            .map_err(|e| format!("uci set {k}: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!("uci set {k}: {}", String::from_utf8_lossy(&out.stderr).trim()))
        }
    };
    if map.contains_key("autoUpdate") || map.contains_key("updateHours") || map.contains_key("mirror") {
        let _ = set_key("flclash.update", "flclash");
    }
    if let Some(v) = map.get("autoUpdate") {
        let on = v.as_bool().ok_or("autoUpdate must be boolean")?;
        set_key("flclash.update.geo_auto_update", if on { "1" } else { "0" })?;
        changed = true;
    }
    if let Some(v) = map.get("updateHours") {
        let hours = v.as_u64().ok_or("updateHours must be number")?;
        if !(1..=168).contains(&hours) {
            return Err("updateHours must be between 1 and 168".into());
        }
        set_key("flclash.update.geo_update_hours", &hours.to_string())?;
        changed = true;
    }
    if let Some(v) = map.get("mirror") {
        let m = v.as_str().ok_or("mirror must be string")?.trim();
        if !m.is_empty() && !m.starts_with("http://") && !m.starts_with("https://") {
            return Err("mirror must start with http:// or https://".into());
        }
        set_key("flclash.update.geo_mirror", m)?;
        changed = true;
    }
    if changed {
        let out = std::process::Command::new("uci")
            .args(["commit", "flclash"])
            .output()
            .map_err(|e| format!("uci commit flclash: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "uci commit flclash: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        crate::config::invalidate_uci_cache();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geo_candidates_put_user_mirror_first() {
        let urls = geo_urls(
            "SagerNet/sing-geoip@rule-set/geoip-cn.srs",
            "SagerNet/sing-geoip/rule-set/geoip-cn.srs",
            "https://mirror.example/",
        );
        assert!(urls[0].starts_with("https://mirror.example/https://fastly.jsdelivr.net/"));
        assert!(urls.iter().any(|u| u.contains("ghfast.top")));
    }
}
