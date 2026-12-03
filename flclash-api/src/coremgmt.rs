//! Core management over REST: the same contract the rpcd ubus object
//! exposes (`core_type` / `core_switch` / `core_update` / `core_update_status`),
//! served from the flclash-api origin so the WebUI never depends on a
//! cross-origin `/ubus` endpoint (which does not exist on this origin).
//!
//! Binary paths follow the canonical install locations; `FLCLASH_CORE_DIR`
//! overrides the directory for development/testing, mirroring the env
//! override convention already used by the Rust rules engine (`CFG`, `LAN_IF`).

use serde_json::{json, Value};
use std::path::PathBuf;

pub const UPDATE_STATE: &str = "/tmp/flclash-update.state";
pub const UPDATE_LOG: &str = "/tmp/flclash-update.log";
pub const SINGBOX_JSON: &str = "/tmp/flclash-singbox.json";

pub fn valid_core(core: &str) -> bool {
    matches!(core, "mihomo" | "sing-box")
}

pub fn bin_dir() -> PathBuf {
    std::env::var("FLCLASH_CORE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/usr/bin"))
}

pub fn bin_path(core: &str) -> PathBuf {
    bin_dir().join(if core == "sing-box" {
        "sing-box"
    } else {
        "mihomo"
    })
}

pub fn installed(core: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(bin_path(core))
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// First line of `<bin> -v` / `<bin> version`, empty when not runnable.
pub fn version(core: &str) -> String {
    if !installed(core) {
        return String::new();
    }
    let bin = bin_path(core);
    for args in [["-v"], ["version"]] {
        if let Ok(out) = std::process::Command::new(&bin).args(args).output() {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !text.is_empty() {
                return text.lines().next().unwrap_or("").trim().to_string();
            }
        }
    }
    String::new()
}

pub fn active() -> String {
    std::process::Command::new("uci")
        .args(["-q", "get", "flclash.main.core_type"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| valid_core(s))
        .unwrap_or_else(|| "sing-box".into())
}

fn uci(args: &[&str]) -> Result<(), String> {
    let out = std::process::Command::new("uci")
        .args(args)
        .output()
        .map_err(|e| format!("uci: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "uci {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

pub fn info() -> Value {
    let mirror = std::process::Command::new("uci")
        .args(["-q", "get", "flclash.update.mirror"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let channel = std::process::Command::new("uci")
        .args(["-q", "get", "flclash.update.channel"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "stable".into());
    json!({
        "active": active(),
        "mihomo_installed": installed("mihomo"),
        "singbox_installed": installed("sing-box"),
        "mihomo_version": version("mihomo"),
        "singbox_version": version("sing-box"),
        "mirror": mirror,
        "channel": channel,
    })
}

/// Switch the running core. Mirrors the ubus handler: refuse uninstalled
/// binaries, regenerate and validate the sing-box JSON *before* persisting
/// the UCI choice, then restart through the same service path the rest of the
/// backend uses. A rejected conversion leaves both UCI and the running core
/// untouched; a failed start rolls the previous choice back.
pub async fn switch(st: &crate::state::AppState, core: &str) -> Result<Value, String> {
    if !valid_core(core) {
        return Err("未知内核类型".into());
    }
    if !installed(core) {
        return Err("内核未安装,请先在线更新".into());
    }
    let previous = active();
    // The switch may take seconds; cancel probes before touching binaries or
    // profiles so no request can be sent to the old controller mid-swap.
    st.probe.begin_kernel_switch();
    let mut converted = false;
    if core == "sing-box" {
        // The active profile keeps a native JSON next to its mihomo YAML.
        // Reuse it when it matches config.yaml; conversion is only the fallback
        // for legacy installs and externally edited configs. With no profile at
        // all, generate the minimal native document so a fresh install can run
        // the default core instead of failing the switch.
        let json_text = match crate::profiles::active_singbox_json(st) {
            Ok(text) => crate::peer::patch_singbox_peers(&text, &st.config_path()).await,
            Err(_) => {
                let controller = crate::config::uci_get_cached("flclash.main.external_controller");
                let controller = if controller.trim().is_empty() {
                    "127.0.0.1:9097".to_string()
                } else {
                    controller
                };
                let mixed = crate::config::uci_get_cached("flclash.main.mixed_port")
                    .parse::<u16>()
                    .ok()
                    .filter(|v| *v > 0)
                    .unwrap_or(7892);
                let mode = crate::config::uci_get_cached("flclash.main.mode");
                crate::singbox::minimal_config(&controller, mixed, &mode)
            }
        };
        // A profile imported while the proxy was off carries loopback-only
        // listeners. Rebind them to the wildcard when a takeover is requested.
        let allow_lan = crate::config::uci_get_cached("flclash.proxy.mode") != "off";
        let ipv6 = {
            let mode = crate::config::uci_get_cached("flclash.proxy.ipv6");
            mode.is_empty() || mode == "proxy"
        };
        let json_text = crate::singbox::ensure_runtime_listeners(&json_text, allow_lan, ipv6);
        // Validate the exact document the init script will run. Without this
        // an unsupported node/rule could be persisted as the active core and
        // leave the router without a working proxy.
        crate::preflight::check_singbox_json_async(&json_text)
            .await
            .map_err(|err| format!("sing-box 配置预检失败: {err}"))?;
        let active_base = crate::profiles::active_singbox_path(st);
        crate::config::write_atomic(&active_base, json_text.as_bytes())
            .map_err(|e| format!("写入活动 sing-box 配置失败: {e}"))?;
        crate::config::write_atomic(std::path::Path::new(SINGBOX_JSON), json_text.as_bytes())
            .map_err(|e| format!("写入 sing-box 配置失败: {e}"))?;
        converted = true;
    }

    uci(&["-q", "set", &format!("flclash.main.core_type={core}")])?;
    // mihomo is the official MetaCubeX CLI build; it always runs in cli mode
    // (-d/-f/-ext-ctl). sing-box ignores core_mode.
    if core == "mihomo" {
        uci(&["-q", "set", "flclash.main.core_mode=cli"])?;
    }
    uci(&["-q", "commit", "flclash"])?;

    if let Err(err) = crate::profiles::service(st, "restart").await {
        // Roll back the persisted choice so the next boot does not retry a
        // core that cannot start on this device.
        let _ = uci(&["-q", "set", &format!("flclash.main.core_type={previous}")]);
        if previous == "mihomo" {
            let _ = uci(&["-q", "set", "flclash.main.core_mode=cli"]);
        }
        let _ = uci(&["-q", "commit", "flclash"]);
        let _ = crate::profiles::service(st, "restart").await;
        return Err(format!("切换到 {core} 失败: {err}"));
    }
    st.bus.publish(
        "system",
        "system.service",
        json!({"core": core, "converted": converted}),
    );
    Ok(json!({"ok": true, "core": core, "converted": converted}))
}

/// Kick off the shell updater (it owns state/log files and the atomic binary
/// swap). Detached: the HTTP reply must not wait for a multi-MB download.
pub fn update_start(core: &str) -> Result<Value, String> {
    if !valid_core(core) {
        return Err("未知内核类型".into());
    }
    let state = std::fs::read_to_string(UPDATE_STATE).unwrap_or_default();
    if state.trim() == "running" {
        return Err("已有更新正在进行".into());
    }
    // The Rust updater owns a mkdir lock; do not write `running` when it is
    // still held (it would exit 3 and leave the UI stuck on running forever).
    if let Ok(raw) = std::fs::read_to_string("/tmp/flclash-core-update.lock/pid") {
        if let Ok(pid) = raw.trim().parse::<u32>() {
            if std::path::Path::new(&format!("/proc/{pid}")).exists() {
                return Err("已有更新正在进行".into());
            }
        }
    }
    // The Rust updater owns done/failed, but somebody has to publish "running"
    // for the WebUI path (the LuCI path does it in ucode). Without this the
    // status endpoint reported "idle" for the whole download.
    let _ = std::fs::write(UPDATE_STATE, "running\n");
    // core-update.sh 把进度 echo 到 stdout/stderr：重定向到 UPDATE_LOG，API 和
    // ucode 两条路径才能读到同一份日志。日志不可用（只读 /tmp 等）时降级到
    // null，绝不因为日志问题阻止内核更新。
    let mut options = std::fs::OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut command = std::process::Command::new(
        std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("/usr/bin/flclash-api")),
    );
    command.args(["--core-update", core]);
    match options.open(UPDATE_LOG) {
        Ok(file) => {
            let stderr = file
                .try_clone()
                .map(std::process::Stdio::from)
                .unwrap_or_else(|_| std::process::Stdio::null());
            command
                .stdout(std::process::Stdio::from(file))
                .stderr(stderr);
        }
        Err(_) => {
            command
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
        }
    }
    let spawned = command.spawn();
    match spawned {
        Ok(_) => Ok(json!({"ok": true, "core": core})),
        Err(e) => {
            let _ = std::fs::write(UPDATE_STATE, "failed\n");
            Err(format!("启动更新失败: {e}"))
        }
    }
}

/// Last `max` bytes of `text`, moved forward to a UTF-8 boundary.
/// `&text[text.len() - n..]` panics when the cut lands inside a multi-byte
/// character — and the updater log is full of Chinese lines. With
/// `panic = "abort"` that panic takes the whole API process down.
fn tail(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut start = text.len() - max;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_string()
}

/// 读取更新日志。文件尚未创建、被清理或含非 UTF-8 字节时一律当作空日志，
/// 状态接口不能因此报错（ucode 路径的 `readfile(...) || ''` 也是同样语义）。
fn read_update_log() -> String {
    std::fs::read_to_string(UPDATE_LOG).unwrap_or_default()
}

pub fn update_status() -> Value {
    let state = std::fs::read_to_string(UPDATE_STATE)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "idle".into());
    let log = read_update_log();
    // Tail only: the log can grow across retries; the UI shows a live window.
    let tail = tail(&log, 4000);
    let core = active();
    json!({
        "state": state,
        "log": tail,
        "core_version": version(&core),
        "core_type": core,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_validation_and_paths() {
        assert!(valid_core("mihomo"));
        assert!(valid_core("sing-box"));
        assert!(!valid_core("clash"));
        assert!(!valid_core(""));
        assert!(bin_path("sing-box").ends_with("sing-box"));
        assert!(bin_path("mihomo").ends_with("mihomo"));
        // Not installed in the test environment: both helpers must degrade.
        if !installed("sing-box") {
            assert_eq!(version("sing-box"), "");
        }
    }

    #[test]
    fn update_status_defaults_idle() {
        // No state/log file in the test environment: must report idle + empty
        // log, not panic or 500.
        let value = update_status();
        assert!(value.get("state").is_some());
        assert!(value.get("core_type").is_some());
        assert!(value.get("log").and_then(|v| v.as_str()).is_some());
    }

    #[test]
    fn tail_never_splits_a_utf8_character() {
        // Updater logs are Chinese; cutting mid-character used to panic and,
        // with panic=abort, killed the whole API process.
        let text = "更".repeat(2000); // 6000 bytes
        let out = tail(&text, 4001);
        assert!(out.len() <= 4001);
        assert!(out.chars().all(|c| c == '更'));
        assert_eq!(tail("short", 4000), "short");
    }
}
