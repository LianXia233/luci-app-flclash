//! Profile store: import / update / apply / edit / delete plus the payload
//! rendering with real counters. All writes go through the conversion engine,
//! so every stored profile is core-loadable.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};

use crate::config::write_atomic;
use crate::convert::{convert_subscription, count_top_level_list, fetch_profile};
use crate::state::{human_age, human_bytes, now_secs, AppState};

/// A collision-free suffix for temporary files (candidate configs, …).
///
/// Combines the wall clock with the process id and a monotonic counter so two
/// concurrent writers can never pick the same name, even inside the same
/// nanosecond.
fn unique_suffix() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{}-{}", std::process::id(), nanos, seq)
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Profile {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type", default)]
    pub ptype: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub updated_at: i64,
    #[serde(default)]
    pub interval: i64,
    #[serde(default)]
    pub used: i64,
    #[serde(default)]
    pub total: i64,
    #[serde(default)]
    pub expire: i64,
    /// Subscription request options (FlClash-compatible).
    #[serde(default)]
    pub user_agent: String,
    #[serde(default)]
    pub timeout: i64,
    #[serde(default)]
    pub retry: i64,
    #[serde(default)]
    pub last_error: String,
    #[serde(default)]
    pub last_success: i64,
    #[serde(default)]
    pub active: bool,
}

pub fn load_profiles(st: &AppState) -> Vec<Profile> {
    match std::fs::read(&st.index_path()) {
        Ok(data) => serde_json::from_slice(&data).unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

pub fn save_profiles(st: &AppState, list: &[Profile]) -> Result<(), String> {
    std::fs::create_dir_all(st.profiles_dir()).map_err(|e| format!("mkdir profiles: {}", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(st.profiles_dir(), std::fs::Permissions::from_mode(0o700));
    }
    let data = serde_json::to_vec_pretty(list).map_err(|e| e.to_string())?;
    // Atomic: a power cut mid-write must not leave an unparseable index (which
    // load_profiles would silently treat as "no profiles").
    write_atomic(&st.index_path(), &data)
}

/// Runs a read-modify-write cycle on `index.json` under the profile lock.
///
/// Every mutation of the profile index goes through here: without it two
/// concurrent writers (an import next to the auto-update cron, or two
/// parallel PATCH requests) each loaded their own snapshot and the second
/// `save` silently discarded the first one's change.
pub fn update_profiles<F>(st: &AppState, mutate: F) -> Result<Vec<Profile>, String>
where
    F: FnOnce(&mut Vec<Profile>) -> Result<(), String>,
{
    let _guard = st
        .profiles_lock
        .lock()
        .map_err(|_| "profile store lock poisoned".to_string())?;
    let mut list = load_profiles(st);
    mutate(&mut list)?;
    save_profiles(st, &list)?;
    Ok(list)
}

/// Shared host check for subscription URLs and every redirect hop: blocks
/// loopback / link-local / multicast / unspecified literals and localhost
/// names. Private LAN hosts stay allowed (self-hosted subscriptions are a
/// real use case); DNS names that *resolve* into a blocked range are not
/// caught — the import runs as the router itself, so this is a guard against
/// cloud-metadata-style probes, not a full SSRF sandbox.
pub fn host_blocked(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") || host.to_ascii_lowercase().ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_unspecified()
                    || v4.is_link_local()
                    || v4.is_broadcast()
                    || v4.is_multicast()
            }
            std::net::IpAddr::V6(v6) => {
                // `::ffff:127.0.0.1` is an IPv4 address wearing an IPv6 hat:
                // `is_loopback()` is false for it, so the mapped form has to
                // be unwrapped explicitly.
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return v4.is_loopback()
                        || v4.is_unspecified()
                        || v4.is_link_local()
                        || v4.is_broadcast()
                        || v4.is_multicast();
                }
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
            }
        };
    }
    // Decimal integer form of an IPv4 address ("http://2130706433/" is
    // 127.0.0.1). `str::parse::<IpAddr>` rejects it, so it is decoded here.
    if let Ok(number) = host.parse::<u32>() {
        let v4 = std::net::Ipv4Addr::from(number);
        return v4.is_loopback()
            || v4.is_unspecified()
            || v4.is_link_local()
            || v4.is_broadcast()
            || v4.is_multicast();
    }
    false
}

/// Rejects subscription URLs that point at loopback / link-local addresses.
pub fn validate_subscription_url(url: &str) -> Result<(), String> {
    let url = url.trim();
    // Subscription managers append long base64/token query strings; 2 KiB
    // rejected real-world links. 8 KiB stays far below the RPC message limits
    // while leaving room for those parameters.
    if url.len() > 8192 {
        return Err("订阅地址过长（上限 8192 字节）".into());
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .or_else(|| url.strip_prefix("HTTPS://"))
        .or_else(|| url.strip_prefix("HTTP://"))
        .ok_or_else(|| "订阅地址必须是 http(s)://".to_string())?;
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('@') // drop userinfo
        .next()
        .unwrap_or("");
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err("订阅地址缺少主机名".into());
    }
    if host_blocked(host) {
        return Err("不允许订阅回环/链路本地地址".into());
    }
    Ok(())
}

/// Profile ids are generated by `import_profile` as `p<nanos>`. Anything else
/// reaches the store through a URL path segment, which is user-controlled (and
/// percent-decoded by axum), so it must never be joined into a filesystem path.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Safe absolute path for a profile YAML, or `None` for an invalid id.
pub fn profile_path(st: &AppState, id: &str) -> Option<PathBuf> {
    valid_id(id).then(|| profile_file(st, id))
}

/// Native sing-box config next to the mihomo YAML. Keeping both files in the
/// profile directory makes switching cores a copy/validate step instead of a
/// second conversion of the live config.
pub fn profile_singbox_path(st: &AppState, id: &str) -> Option<PathBuf> {
    valid_id(id).then(|| profile_singbox_file(st, id))
}

fn profile_file(st: &AppState, id: &str) -> PathBuf {
    if !valid_id(id) {
        // Unreachable through the API (handlers reject first); fail closed for
        // a tampered index.json instead of escaping the profiles directory.
        return st.profiles_dir().join("__invalid__");
    }
    st.profiles_dir().join(format!("{}.yaml", id))
}

fn profile_singbox_file(st: &AppState, id: &str) -> PathBuf {
    if !valid_id(id) {
        return st.profiles_dir().join("__invalid__.singbox.json");
    }
    st.profiles_dir().join(format!("{}.singbox.json", id))
}

/// Active sing-box document consumed by init.d. Keeping it beside config.yaml
/// lets a core switch reuse the last prebuilt document instead of converting
/// (and potentially failing) while the proxy is disabled.
pub fn active_singbox_path(st: &AppState) -> PathBuf {
    active_singbox_path_for(std::path::Path::new(&st.data_dir))
}

pub fn active_singbox_path_for(data_dir: &std::path::Path) -> PathBuf {
    data_dir.join("config.yaml.singbox.json")
}

fn enforce_router_layer(yaml: &str) -> Result<String, String> {
    crate::config::enforce_invariants(yaml).map_err(|e| format!("应用路由器不变式失败: {e}"))
}

fn validate_rendered_yaml(yaml: &str) -> Result<(), String> {
    let (errors, _warnings) = crate::mixin::validate(yaml);
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("；"))
    }
}

/// Applies user mixin + router invariants and returns the exact YAML that
/// mihomo would run. Both the mihomo file and its sing-box sibling are built
/// from this same document, so the two cores cannot drift apart.
///
/// This strict path is used when a profile is actually applied. A global mixin
/// may intentionally reference policy groups that only exist in the active
/// subscription, so it must not block background updates of other profiles.
fn render_core_yaml(st: &AppState, yaml: &str) -> Result<(String, Vec<String>), String> {
    let (merged, touched, dropped) = crate::mixin::apply_mixin_for_switch(&st.data_dir, yaml)
        .map_err(|e| format!("应用 mixin 失败: {e}"))?;
    if !dropped.is_empty() {
        // Never block a subscription switch on a global mixin that was written
        // for another airport's policy groups; mixin.yaml is left intact.
        eprintln!(
            "flclash: 全局混入出口（{}）不存在于当前订阅，本次应用已跳过对应混入规则",
            dropped.join("、")
        );
        st.bus.publish(
            "system",
            "config.mixin.skipped",
            serde_json::json!({"droppedTargets": dropped}),
        );
    }
    let final_yaml = enforce_router_layer(&merged)?;
    validate_rendered_yaml(&final_yaml).map_err(|errors| format!("配置校验失败: {errors}"))?;
    Ok((final_yaml, touched))
}

/// Every subscription's node names for group-less pickers, so users can tell
/// which subscription a node belongs to while still picking directly.
pub fn node_catalog(st: &AppState) -> Value {
    let mut active_profile = String::new();
    let mut sources = Vec::new();
    for item in load_profiles(st) {
        if item.active {
            active_profile = item.id.clone();
        }
        let mut nodes: Vec<String> = Vec::new();
        if let Ok(text) = std::fs::read_to_string(profile_file(st, &item.id)) {
            if let Ok(doc) = serde_yaml::from_str::<Value>(&text) {
                if let Some(list) = doc.get("proxies").and_then(|v| v.as_array()) {
                    for entry in list {
                        let Some(name) = entry.get("name").and_then(|n| n.as_str()) else {
                            continue;
                        };
                        if name.is_empty() || nodes.iter().any(|n| n == name) {
                            continue;
                        }
                        nodes.push(name.to_string());
                    }
                }
            }
        }
        sources.push(serde_json::json!({
            "id": item.id,
            "name": item.name,
            "active": item.active,
            "nodes": nodes,
        }));
    }
    serde_json::json!({
        "activeProfile": active_profile,
        "sources": sources,
    })
}

/// Builds the offline cached sing-box document for a stored profile.
///
/// The global mixin is deliberately not baked into inactive profiles: its
/// rule targets belong to the currently selected airport, while each stored
/// subscription has its own group names. [`render_core_yaml`] still applies
/// the mixin atomically when the user switches to or updates the active
/// profile. Router-owned DNS/listener invariants are independent of policy
/// groups and remain in this cache.
fn render_stored_profile_yaml(yaml: &str) -> Result<String, String> {
    let final_yaml = enforce_router_layer(yaml)?;
    validate_rendered_yaml(&final_yaml).map_err(|errors| format!("配置校验失败: {errors}"))?;
    Ok(final_yaml)
}

/// Converts a normalized subscription YAML to a native sing-box JSON document.
/// This is offline: it never starts or checks a core, so importing still
/// works while the proxy is disabled.
pub fn singbox_for_profile(_st: &AppState, yaml: &str) -> Result<String, String> {
    let final_yaml = render_stored_profile_yaml(yaml)?;
    crate::singbox::convert(&final_yaml).map_err(|e| format!("sing-box 配置生成失败: {e}"))
}

/// Async twin of `singbox_for_profile`.
///
/// The conversion may resolve every node domain through the airport DoH and
/// TCP-probe the answers, so it is CPU/IO bound and must never run on a
/// Tokio worker thread (on a 1-2 core router that stalls the whole API).
pub async fn singbox_for_profile_async(_st: &AppState, yaml: &str) -> Result<String, String> {
    let final_yaml = render_stored_profile_yaml(yaml)?;
    let owned = final_yaml.clone();
    let json = tokio::task::spawn_blocking(move || crate::singbox::convert(&owned))
        .await
        .map_err(|e| format!("sing-box 转换任务失败: {e}"))?
        .map_err(|e| format!("sing-box 配置生成失败: {e}"))?;
    Ok(json)
}

/// Async twin of `singbox::convert` for a raw YAML document.
pub async fn convert_to_singbox_async(yaml: &str) -> Result<String, String> {
    let owned = yaml.to_string();
    tokio::task::spawn_blocking(move || crate::singbox::convert(&owned))
        .await
        .map_err(|e| format!("sing-box 转换任务失败: {e}"))?
        .map_err(|e| format!("sing-box 配置生成失败: {e}"))
}

/// Writes both core configs for one profile. The YAML stays the normalized
/// subscription (raw editing contract); the JSON is a runnable sing-box doc
/// generated from the same YAML + mixin + router invariants.
fn write_profile_files(
    st: &AppState,
    id: &str,
    yaml: &str,
    singbox_json: &str,
) -> Result<(), String> {
    std::fs::create_dir_all(st.profiles_dir()).map_err(|e| format!("mkdir profiles: {e}"))?;
    write_atomic(&profile_file(st, id), yaml.as_bytes())
        .map_err(|e| format!("write profile yaml: {e}"))?;
    write_atomic(&profile_singbox_file(st, id), singbox_json.as_bytes())
        .map_err(|e| format!("write profile sing-box: {e}"))
}

/// Rebuilds the active profile's sing-box file and the active init.d base from
/// the current config.yaml. Called after settings saves / applies, so a core
/// switch can use the prebuilt document directly.
/// Reads config.yaml and re-applies the router invariants. The stored file may
/// predate a plugin upgrade, so the live sing-box document must not be built
/// from stale bypass rules; when invariants change the file it is rewritten
/// atomically so mihomo and sing-box stay in step.
fn read_enforced_active_config(st: &AppState) -> Result<String, String> {
    let config =
        std::fs::read_to_string(st.config_path()).map_err(|e| format!("read config.yaml: {e}"))?;
    match crate::config::enforce_invariants(&config) {
        Ok(enforced) => {
            if enforced != config {
                let _ = crate::config::write_atomic(&st.config_path(), enforced.as_bytes());
            }
            Ok(enforced)
        }
        Err(_) => Ok(config),
    }
}

pub fn refresh_active_singbox(st: &AppState) -> Result<(), String> {
    let config = read_enforced_active_config(st)?;
    let json =
        crate::singbox::convert(&config).map_err(|e| format!("sing-box 配置生成失败: {e}"))?;
    // A document generated while the proxy was off binds loopback only; keep
    // the mixed/DNS listeners aligned with the current takeover wish so a
    // later switch does not leave dnsmasq/redir pointed at a closed LAN socket.
    let allow_lan = crate::config::uci_get_cached("flclash.proxy.mode") != "off";
    let ipv6 = runtime_ipv6();
    let json = crate::singbox::ensure_runtime_listeners(&json, allow_lan, ipv6);
    let active = load_profiles(st)
        .into_iter()
        .find(|item| item.active)
        .map(|item| item.id);
    if let Some(id) = active {
        if valid_id(&id) {
            let _ = write_atomic(&profile_singbox_file(st, &id), json.as_bytes());
        }
    }
    write_atomic(&active_singbox_path(st), json.as_bytes())
        .map_err(|e| format!("write active sing-box: {e}"))
}

/// Returns a runnable active sing-box document, preferring the prebuilt base
/// when it is at least as new as config.yaml; otherwise converts the live
/// config (external edits / first boot / legacy installs).
pub fn active_singbox_json(st: &AppState) -> Result<String, String> {
    let allow_lan = crate::config::uci_get_cached("flclash.proxy.mode") != "off";
    let ipv6 = runtime_ipv6();
    let config_path = st.config_path();
    let base_path = active_singbox_path(st);
    let config_time = std::fs::metadata(&config_path)
        .and_then(|m| m.modified())
        .ok();
    let base_time = std::fs::metadata(&base_path)
        .and_then(|m| m.modified())
        .ok();
    let fresh = match (base_time, config_time) {
        (Some(base), Some(config)) => base >= config,
        _ => false,
    };
    if fresh {
        if let Ok(text) = std::fs::read_to_string(&base_path) {
            if !text.trim().is_empty() {
                let text = crate::singbox::ensure_runtime_listeners(&text, allow_lan, ipv6);
                return Ok(text);
            }
        }
    }
    let config = read_enforced_active_config(st)?;
    crate::singbox::convert(&config)
        .map(|json| crate::singbox::ensure_runtime_listeners(&json, allow_lan, ipv6))
        .map_err(|e| format!("sing-box 配置生成失败: {e}"))
}

/// IPv6 interception is enabled unless the user selected off/direct. The UCI
/// schema default is `proxy`, so a missing key also means dual-stack.
fn runtime_ipv6() -> bool {
    let mode = crate::config::uci_get_cached("flclash.proxy.ipv6");
    mode.is_empty() || mode == "proxy"
}

/// Counts (proxies, groups, rules) for a stored profile, cached by mtime.
///
/// `/status` rebuilds the active profile payload every two seconds. Re-reading
/// a multi-megabyte subscription each time was pure waste; the counts only
/// change when the file is rewritten (import/update/edit all replace it).
fn profile_counts(path: &Path) -> (usize, usize, usize) {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    static CACHE: OnceLock<Mutex<HashMap<String, (u64, (usize, usize, usize))>>> = OnceLock::new();
    let stamp = std::fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let key = path.to_string_lossy().into_owned();
    if stamp != 0 {
        let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Some((cached_stamp, counts)) = cache.lock().unwrap().get(&key) {
            if *cached_stamp == stamp {
                return *counts;
            }
        }
    }
    let counts = match std::fs::read_to_string(path) {
        Ok(text) => (
            count_top_level_list(&text, "proxies"),
            count_top_level_list(&text, "proxy-groups"),
            count_top_level_list(&text, "rules"),
        ),
        Err(_) => (0, 0, 0),
    };
    if stamp != 0 {
        CACHE
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap()
            .insert(key, (stamp, counts));
    }
    counts
}

/// Renders one profile payload with real counters from its file.
/// Subscriptions that sniff on a well-known client UA reject an empty one, so
/// an unset user agent means "behave like the core" (`clash.meta`) instead of
/// sending no UA at all and getting a 403 / an HTML error page back.
pub const DEFAULT_UA: &str = "clash.meta";

pub fn profile_payload(st: &AppState, item: &Profile) -> Value {
    let expire_days = if item.expire > 0 {
        let remaining = (item.expire - now_secs()) / 86400;
        remaining.max(0)
    } else {
        0
    };
    let (used_share, used, total) = if item.total > 0 {
        let share = (item.used as f64 / item.total as f64).clamp(0.0, 1.0);
        (share, human_bytes(item.used), human_bytes(item.total))
    } else {
        (0.0, "0 B".to_string(), "0 B".to_string())
    };
    let path = profile_file(st, &item.id);
    let (proxies, groups, rules) = profile_counts(&path);
    let singbox_ready = profile_singbox_file(st, &item.id).is_file();
    json!({
        "id": item.id,
        "name": item.name,
        "type": item.ptype,
        "url": item.url,
        "updatedAt": human_age(item.updated_at),
        "interval": item.interval,
        "userAgent": item.user_agent,
        "timeout": item.timeout,
        "retry": item.retry,
        "lastError": item.last_error,
        "lastSuccess": item.last_success,
        "active": item.active,
        "expireDays": expire_days,
        "usedShare": used_share,
        "used": used,
        "total": total,
        "proxies": proxies,
        "groups": groups,
        "rules": rules,
        "singboxReady": singbox_ready,
    })
}

/// Derives a profile name from its URL (mirrors the Go import).
fn name_from_url(url: &str) -> String {
    let without_query = url.split('?').next().unwrap_or(url);
    let base = Path::new(without_query)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let name = base
        .trim_end_matches(|c| c == '.')
        .rsplit_once('.')
        .map(|(stem, _)| stem)
        .unwrap_or(base);
    if name.is_empty() {
        "订阅".to_string()
    } else {
        name.to_string()
    }
}

/// 订阅里带 `skip-cert-verify` / `tls.insecure` 的节点需要「允许不安全连接」。
/// 若用户从未显式设置过 `main.allow_insecure`（UCI 里为空），导入/更新后
/// 自动置 1，并写一条日志；显式设过 0 的用户不会被覆盖。
fn maybe_enable_insecure(st: &AppState, singbox_json: &str) {
    let needs_insecure =
        singbox_json.contains("\"insecure\": true") || singbox_json.contains("\"insecure\":true");
    if !needs_insecure {
        return;
    }
    let current = crate::uci::Uci::load(std::path::Path::new("/etc/config/flclash"))
        .get("main", "allow_insecure")
        .unwrap_or_default();
    if !current.trim().is_empty() {
        return;
    }
    let set_ok = std::process::Command::new("uci")
        .args(["set", "flclash.main.allow_insecure=1"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !set_ok {
        return;
    }
    let _ = std::process::Command::new("uci")
        .args(["commit", "flclash"])
        .status();
    st.log_ring.lock().unwrap().push(
        "[flclash-api] 订阅节点要求跳过证书校验，已自动开启「允许不安全连接」".to_string(),
    );
}

/// Downloads (via curl) and stores a new profile. The stored file is always
/// converted YAML, never the raw subscription body.
pub async fn import_profile(
    st: &AppState,
    url: &str,
    user_agent: Option<&str>,
) -> Result<Profile, String> {
    let url = url.trim();
    validate_subscription_url(url)?;
    let (yaml, meta) = fetch_profile(&st.config_path(), url, user_agent, 45, 1).await?;
    let singbox_json = singbox_for_profile_async(st, &yaml).await?;
    let id = format!(
        "p{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );

    write_profile_files(st, &id, &yaml, &singbox_json)?;
    maybe_enable_insecure(st, &singbox_json);

    let item = Profile {
        id: id.clone(),
        name: name_from_url(url),
        ptype: "url".into(),
        url: url.to_string(),
        updated_at: now_secs(),
        interval: meta.update_interval,
        used: meta.used,
        total: meta.total,
        expire: meta.expire,
        user_agent: user_agent.unwrap_or(DEFAULT_UA).to_string(),
        timeout: 45,
        retry: 1,
        last_error: String::new(),
        last_success: now_secs(),
        active: false,
    };
    update_profiles(st, |list| {
        list.push(item.clone());
        Ok(())
    })?;
    Ok(item)
}

/// Re-downloads a URL profile; re-applies it when active (core is reloaded
/// or started, whichever the situation needs).
pub async fn update_profile(st: &AppState, id: &str) -> Result<Value, String> {
    if !valid_id(id) {
        return Err(format!("配置不存在: {}", id));
    }
    let list = load_profiles(st);
    let target = list
        .iter()
        .find(|p| p.id == id)
        .ok_or_else(|| format!("配置不存在: {}", id))?
        .clone();
    if target.url.is_empty() {
        return Err("该配置不是订阅,无法在线更新".into());
    }
    validate_subscription_url(&target.url)?;
    let ua = if target.user_agent.trim().is_empty() {
        Some(DEFAULT_UA)
    } else {
        Some(target.user_agent.as_str())
    };
    let timeout = if target.timeout >= 5 {
        target.timeout as u64
    } else {
        45
    };
    let retry = if target.retry >= 0 { target.retry } else { 1 };
    let fetched = fetch_profile(&st.config_path(), &target.url, ua, timeout, retry).await;
    let (yaml, meta) = match fetched {
        Ok(value) => value,
        Err(err) => {
            // Keep the old body and record the failure for the UI/cron.
            let _ = update_profiles(st, |list| {
                for item in list.iter_mut() {
                    if item.id == id {
                        item.last_error = crate::ctrl::redact_error(&err);
                    }
                }
                Ok(())
            });
            return Err(err);
        }
    };
    let singbox_json = match singbox_for_profile_async(st, &yaml).await {
        Ok(json) => json,
        Err(err) => {
            let _ = update_profiles(st, |list| {
                for item in list.iter_mut() {
                    if item.id == id {
                        item.last_error = crate::ctrl::redact_error(&err);
                    }
                }
                Ok(())
            });
            return Err(err);
        }
    };
    write_profile_files(st, id, &yaml, &singbox_json)?;
    maybe_enable_insecure(st, &singbox_json);

    let mut was_active = false;
    update_profiles(st, |list| {
        for item in list.iter_mut() {
            if item.id == id {
                item.updated_at = now_secs();
                item.used = meta.used;
                item.total = meta.total;
                item.expire = meta.expire;
                if meta.update_interval > 0 {
                    item.interval = meta.update_interval;
                }
                item.last_error.clear();
                item.last_success = now_secs();
                was_active = item.active;
            }
        }
        Ok(())
    })?;

    if was_active {
        // Route through the same candidate + preflight + atomic rename path as
        // a manual apply; a bad subscription must not overwrite a working one.
        if let Err(err) = apply_profile(st, id).await {
            let redacted = crate::ctrl::redact_error(&err);
            let _ = update_profiles(st, |list| {
                for item in list.iter_mut() {
                    if item.id == id {
                        item.last_error = redacted.clone();
                    }
                }
                Ok(())
            });
            return Err(err);
        }
    }
    Ok(
        json!({"id": id, "updatedAt": now_secs(), "used": meta.used, "total": meta.total, "expire": meta.expire}),
    )
}

/// Stores a user-provided YAML/share-link body as a local profile (no URL).
pub fn import_local(st: &AppState, name: &str, text: &str) -> Result<Profile, String> {
    if text.trim().is_empty() {
        return Err("配置内容为空".into());
    }
    if text.len() > 4 << 20 {
        return Err("配置内容过大".into());
    }
    // The WebUI also advertises "a sing-box JSON" for local import. A native
    // sing-box config has no `proxies:` section, so the YAML normalizer would
    // reject it; translate it back to mihomo YAML first and keep the rest of
    // the import pipeline (and the YAML source of truth) unchanged.
    let trimmed = text.trim();
    let is_singbox_json = trimmed.starts_with('{')
        && serde_json::from_str::<Value>(trimmed)
            .map(|v| v.get("outbounds").and_then(|o| o.as_array()).is_some())
            .unwrap_or(false);
    let yaml = if is_singbox_json {
        crate::singbox::to_clash_yaml(trimmed)?
    } else {
        convert_subscription(&st.config_path(), text)?
    };
    let (errors, _) = crate::mixin::validate(&yaml);
    if !errors.is_empty() {
        return Err(format!("配置校验失败: {}", errors.join("；")));
    }
    let singbox_json = singbox_for_profile(st, &yaml)?;
    let id = format!(
        "p{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    write_profile_files(st, &id, &yaml, &singbox_json)?;
    let item = Profile {
        id: id.clone(),
        name: if name.trim().is_empty() {
            "本地配置".to_string()
        } else {
            name.trim().to_string()
        },
        ptype: "local".into(),
        url: String::new(),
        updated_at: now_secs(),
        interval: 0,
        user_agent: String::new(),
        timeout: 45,
        retry: 1,
        last_error: String::new(),
        last_success: now_secs(),
        ..Default::default()
    };
    update_profiles(st, |list| {
        list.push(item.clone());
        Ok(())
    })?;
    Ok(item)
}

/// Edits profile metadata (name / url / auto-update interval in seconds).
pub fn patch_profile(st: &AppState, id: &str, patch: &Value) -> Result<(), String> {
    if !valid_id(id) {
        return Err(format!("配置不存在: {}", id));
    }
    update_profiles(st, |list| {
        let mut found = false;
        for item in list.iter_mut() {
            if item.id == id {
                found = true;
                if let Some(v) = patch.get("name").and_then(|v| v.as_str()) {
                    let v = v.trim();
                    if !v.is_empty() {
                        item.name = v.to_string();
                    }
                }
                if let Some(v) = patch.get("url").and_then(|v| v.as_str()) {
                    let v = v.trim();
                    if !v.is_empty() {
                        validate_subscription_url(v)?;
                    }
                    item.url = v.to_string();
                    if !item.url.is_empty() {
                        item.ptype = "url".into();
                    }
                }
                if let Some(v) = patch.get("interval").and_then(|v| v.as_i64()) {
                    item.interval = v.max(0);
                }
                if let Some(v) = patch.get("userAgent").and_then(|v| v.as_str()) {
                    if v.len() > 512 || v.chars().any(|c| c.is_control()) {
                        return Err("User-Agent 非法".into());
                    }
                    item.user_agent = v.trim().to_string();
                }
                if let Some(v) = patch.get("timeout").and_then(|v| v.as_i64()) {
                    item.timeout = v.clamp(5, 300);
                }
                if let Some(v) = patch.get("retry").and_then(|v| v.as_i64()) {
                    item.retry = v.clamp(0, 5);
                }
            }
        }
        if !found {
            return Err(format!("配置不存在: {}", id));
        }
        Ok(())
    })
    .map(|_| ())
}

/// Activates a profile: converts (legacy raw profiles are healed here),
/// writes config.yaml atomically, then reloads or starts the core.
pub async fn apply_profile(st: &AppState, id: &str) -> Result<(), String> {
    if !valid_id(id) {
        return Err(format!("配置不存在: {}", id));
    }
    let path = profile_file(st, id);
    let data = std::fs::read_to_string(&path).map_err(|_| format!("配置不存在: {}", id))?;
    let converted = crate::convert::convert_subscription(&st.config_path(), &data)
        .map_err(|e| format!("应用失败: {}", e))?;
    // User mixin + router invariants produce the one document both cores are
    // rendered from: mihomo gets config.yaml, sing-box gets native JSON.
    let (final_yaml, touched) =
        render_core_yaml(st, &converted).map_err(|e| format!("应用失败: {e}"))?;
    let singbox_json = convert_to_singbox_async(&final_yaml).await?;

    // Never replace the live config until the core itself accepts the
    // candidate. The bundled IPC core has no `-t`, so preflight drives the
    // bridge's core.init/config.setup against a sanitised copy.
    //
    // The candidate file name carries a unique suffix: two concurrent applies
    // (a double click, or an apply racing the auto-update cron) used to share
    // one fixed "config.yaml.candidate" name, so the second writer overwrote
    // the file the first was preflighting — the first then renamed a config
    // it had never validated.
    let config_path = st.config_path();
    let unique = unique_suffix();
    let candidate = config_path.with_file_name(format!("config.yaml.candidate.{unique}"));
    let last_good = config_path.with_file_name("config.yaml.last-good");
    crate::config::write_atomic(&candidate, final_yaml.as_bytes())?;
    if let Err(err) = crate::preflight::validate_config(candidate.clone()).await {
        let _ = std::fs::remove_file(&candidate);
        return Err(format!("配置预检失败: {err}"));
    }
    if let Ok(previous) = std::fs::read(&config_path) {
        let _ = crate::config::write_atomic(&last_good, &previous);
    }
    std::fs::rename(&candidate, &config_path).map_err(|e| format!("应用配置失败: {e}"))?;
    if let Err(err) = write_atomic(&profile_singbox_file(st, id), singbox_json.as_bytes()) {
        return Err(format!("写入 sing-box 配置失败: {err}"));
    }
    if let Err(err) = write_atomic(&active_singbox_path(st), singbox_json.as_bytes()) {
        return Err(format!("写入活动 sing-box 配置失败: {err}"));
    }
    let _ = write_atomic(
        std::path::Path::new("/tmp/flclash-singbox.json"),
        singbox_json.as_bytes(),
    );
    if !touched.is_empty() {
        st.bus.publish(
            "system",
            "config.mixin",
            serde_json::json!({"profile": id, "keys": touched}),
        );
    }

    update_profiles(st, |list| {
        for item in list.iter_mut() {
            item.active = item.id == id;
        }
        Ok(())
    })?;

    // An explicit subscription switch must win over a slow core start; a
    // manual recovery point (config.yaml.last-good) is kept on disk.
    reload_core_forced(st).await;
    // Verify the new profile actually reaches the internet. Never rolls back:
    // a forced switch stays applied, but a failure is logged with the manual
    // recovery path so the operator is not left guessing why the proxy is dead.
    let _ = probe_egress_after_switch(st).await;
    Ok(())
}

pub fn delete_profile(st: &AppState, id: &str) -> Result<(), String> {
    if !valid_id(id) {
        return Err(format!("配置不存在: {}", id));
    }
    let mut was_active = false;
    update_profiles(st, |list| {
        was_active = list.iter().any(|item| item.id == id && item.active);
        list.retain(|item| item.id != id);
        Ok(())
    })?;
    let _ = std::fs::remove_file(profile_file(st, id));
    let _ = std::fs::remove_file(profile_singbox_file(st, id));
    if was_active {
        let _ = std::fs::remove_file(active_singbox_path(st));
    }
    Ok(())
}

/// Waits for the controller to answer, then rolls back to
/// `config.yaml.last-good` if the freshly applied config never comes up.
/// The preflight rejects most bad configs, but a runtime-only failure (port
/// already in use, provider download, TUN permission) still needs a safety net.
///
/// `force` is used for an explicit subscription switch: the operator asked for
/// this profile, so a slow controller start (49-node plans routinely need
/// more than 15 s to warm up DNS rule sets) must not silently undo it. In that
/// mode we wait longer, keep the `last-good` snapshot for manual recovery, and
/// leave the newly applied config in place even if the controller is still
/// warming up. Other reload paths keep the conservative auto-rollback.
/// Controller warm-up budget. An explicit subscription switch gets a longer
/// window because 49-node plans compile DNS rule sets on first start.
fn core_wait_secs(force: bool) -> u64 {
    if force { 45 } else { 15 }
}

async fn ensure_core(st: &AppState, force: bool) {
    let wait_secs = core_wait_secs(force);
    if wait_core(st, wait_secs).await {
        return;
    }
    let config_path = st.config_path();
    let last_good = config_path.with_file_name("config.yaml.last-good");
    if !last_good.is_file() {
        if force {
            eprintln!(
                "flclash: 强制切换：内核未在 {wait_secs}s 内就绪，保持新配置（无 last-good 可回退）"
            );
        }
        return;
    }
    if force {
        // Keep the rollback point on disk but do not auto-revert: an explicit
        // subscription switch wins over a slow/wounded controller start.
        eprintln!(
            "flclash: 强制切换：内核未在 {wait_secs}s 内就绪，保持新配置；如需回退可使用 {}",
            last_good.display()
        );
        return;
    }
    let Ok(previous) = std::fs::read(&last_good) else {
        return;
    };
    if crate::config::write_atomic(&config_path, &previous).is_err() {
        return;
    }
    eprintln!("flclash: new config did not come up; rolled back to config.yaml.last-good");
    let _ = service(st, "restart").await;
    let _ = wait_core(st, 10).await;
}

pub(crate) async fn wait_core(st: &AppState, seconds: u64) -> bool {
    for _ in 0..seconds * 2 {
        if crate::ctrl::core_reachable(st).await {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    false
}

/// After an explicit subscription switch, verify the proxy path actually
/// reaches the internet through the new profile. A controller that answers
/// /version is not enough: the old IPv6-literal node problem produced a healthy
/// controller with every proxied request timing out. This probe is best-effort
/// and NEVER rolls back (the switch is forced); it only emits a clearly
/// classified log line naming the manual recovery point.
pub(crate) async fn probe_egress_after_switch(st: &AppState) -> bool {
    let port = crate::config::file_config(&st.config_path()).mixed_port;
    let port = if port > 0 { port } else { 7892 };
    let proxy = format!("http://127.0.0.1:{port}");
    let out = crate::ctrl::run_command_timeout(
        "curl",
        &[
            "-sS",
            "-m",
            "12",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "-x",
            &proxy,
            "https://www.gstatic.com/generate_204",
        ],
        std::time::Duration::from_secs(15),
    )
    .await;
    let body = out
        .as_ref()
        .map(|r| String::from_utf8_lossy(&r.stdout).into_owned())
        .unwrap_or_default();
    let ok = egress_probe_succeeded(
        out.as_ref().map(|r| r.status.success()).unwrap_or(false),
        &body,
    );
    let last_good = st.config_path().with_file_name("config.yaml.last-good");
    if ok {
        crate::logring::push_app_log(
            st,
            "profile.apply",
            "info",
            "订阅切换后出口探测通过（经 mixed 端口访问外网正常）",
        );
    } else {
        crate::logring::push_app_log(
            st,
            "profile.apply",
            "error",
            &format!(
                "订阅切换后出口探测失败：新配置已强制保留，未自动回滚。若确需回退，请恢复 {}（节点若解析为 IPv6 字面量，请检查本机 IPv6 出口）",
                last_good.display()
            ),
        );
        st.bus.publish(
            "system",
            "profile.apply",
            json!({"ok": false, "egress": "failed", "recovery": last_good.display().to_string()}),
        );
    }
    ok
}

/// Pure verdict for the post-switch egress probe: curl must exit successfully
/// and the generate_204 endpoint must answer exactly 204.
fn egress_probe_succeeded(curl_ok: bool, body: &str) -> bool {
    curl_ok && body.trim() == "204"
}

/// Applies config.yaml to a running core, or starts the core. This is why
/// "启用配置" works while the proxy is stopped.
pub async fn reload_core(st: &AppState) {
    reload_core_inner(st, false).await;
}

/// Subscription-switch variant: keep the new profile even when the core is
/// slow to expose its controller. The caller has already preflighted the
/// candidate and saved `config.yaml.last-good`, so auto-rolling-back here only
/// produced the 4x rollback oscillation seen on 49-node plans.
pub async fn reload_core_forced(st: &AppState) {
    reload_core_inner(st, true).await;
}

async fn reload_core_inner(st: &AppState, force: bool) {
    let cfg_path = st.config_path();
    if crate::core::configured_core() == "sing-box" {
        // Reuse the prebuilt document when it matches config.yaml. If it is
        // stale or missing, fall back to converting the live config; a failed
        // conversion keeps the previous working JSON.
        match active_singbox_json(st) {
            Ok(json) => match crate::preflight::check_singbox_json_async(&json).await {
                Ok(()) => {
                    let _ = crate::config::write_atomic(
                        std::path::Path::new("/tmp/flclash-singbox.json"),
                        json.as_bytes(),
                    );
                }
                Err(err) => {
                    eprintln!("flclash: sing-box preflight failed, keeping previous JSON: {err}");
                }
            },
            Err(err) => eprintln!("flclash: sing-box config unavailable: {err}"),
        }
        // sing-box's clash_api has no reload endpoint: listeners, route rules,
        // DNS and TUN only change with a process restart.
        let _ = service(st, "restart").await;
        ensure_core(st, force).await;
    } else if crate::config::file_config(&cfg_path).tun {
        // The native IPC core can drop TUN on controller PATCH/PUT updates.
        // Re-run listener.start with the complete config instead.
        let _ = service(st, "restart").await;
        ensure_core(st, force).await;
    } else {
        let reachable = crate::ctrl::ctrl_req(
            &st.controller,
            st.secret.as_deref(),
            "GET",
            "/version",
            None,
            std::time::Duration::from_secs(2),
        )
        .await;
        match reachable {
            Ok(reply) if reply.status < 500 => {
                let body = serde_json::json!({"path": st.config_path().display().to_string()});
                let put = crate::ctrl::ctrl_req(
                    &st.controller,
                    st.secret.as_deref(),
                    "PUT",
                    "/configs",
                    Some(&body.to_string()),
                    std::time::Duration::from_secs(15),
                )
                .await;
                if !matches!(&put, Ok(r) if r.status < 400) {
                    let _ = service(st, "restart").await;
                }
            }
            _ => {
                let _ = service(st, "start").await;
            }
        }
        ensure_core(st, force).await;
    }

    // A node chosen while the core was stopped is staged in UCI; this is the
    // first moment a controller exists to receive it.
    if let Err(err) = crate::api::apply_pending_selection(st).await {
        eprintln!("flclash: pending node not applied: {err}");
    }

    // A reload/restart swaps mihomo's fake-ip pool, but dnsmasq keeps serving
    // the old 198.18.x answers from its cache — LAN clients get RSTs for the
    // cache lifetime after every profile switch (looks like "switching broke
    // the network"). Flush both sides.
    let _ = crate::ctrl::ctrl_req(
        &st.controller,
        st.secret.as_deref(),
        "POST",
        "/cache/fakeip/flush",
        None,
        std::time::Duration::from_secs(5),
    )
    .await;
    // Flush dnsmasq's cache through the shared restart lock + cooldown in
    // rules.rs instead of a raw `/etc/init.d/dnsmasq restart` under a 15 s
    // kill_on_drop timeout: a restart triggered by rules convergence within
    // the last few seconds already emptied the cache, and killing a restart
    // mid-run can strand upstream's background DHCP probe and break LAN IPv4.
    crate::rules::flush_dnsmasq_cache_coordinated().await;

    // A config apply / core switch rebuilds the listeners and swaps the
    // selector, but mihomo keeps every connection opened before the reload
    // alive on the OLD node/path. The router's own OUTPUT flows are re-created
    // on the next request and look healthy, while LAN clients keep their
    // long-lived sessions (browser keep-alive,IM,downloads) pinned to the
    // pre-switch path and appear to "lose the proxy". Close in-flight flows
    // best-effort so the new profile takes effect for already-open sessions
    // too. proxy_toggle / proxy_mode_set / proxies_select do the same; this
    // covers the remaining reload paths (apply_profile / switch_core / config
    // save) that previously skipped it. Never fails the parent operation:
    // the reload itself already succeeded.
    let closed = crate::api::close_all_connections(st).await.unwrap_or(0);
    st.bus.publish(
        "system",
        "system.proxy",
        json!({"staleConnectionsClosed": closed, "reason": "core_reload"}),
    );
}

/// Invokes the core init script (start/stop/restart).
pub async fn service(st: &AppState, action: &str) -> Result<(), String> {
    if !matches!(action, "start" | "stop" | "restart") {
        return Err(format!("未知操作: {}", action));
    }
    // A kernel restart invalidates every in-flight probe; late answers from
    // the old process must not be written into the new kernel's node list.
    if action != "start" {
        st.probe.begin_kernel_switch();
    }
    let output = crate::ctrl::run_command_timeout(
        &st.init_script,
        &[action],
        std::time::Duration::from_secs(30),
    )
    .await
    .map_err(|e| format!("{}: {}", action, e))?;
    // Keep interception, DNS and core liveness in the same state. stop uses
    // teardown so it works even while the old process is still exiting;
    // start/restart waits briefly and then rebuilds the requested mode.
    let proxy_action = if action == "stop" { "teardown" } else { "sync" };
    let _ = crate::ctrl::rules_action(proxy_action, std::time::Duration::from_secs(30)).await;
    if !output.status.success() {
        let text = format!(
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return Err(format!("{}: {}", action, text.trim()));
    }
    Ok(())
}

/// Aggregated payload used by GET /profiles.
pub fn list_payload(st: &AppState) -> Value {
    let list = load_profiles(st);
    Value::Array(list.iter().map(|item| profile_payload(st, item)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn egress_probe_verdict_requires_204_and_success() {
        assert!(egress_probe_succeeded(true, "204"));
        assert!(egress_probe_succeeded(true, " 204\n"));
        assert!(!egress_probe_succeeded(false, "204"), "curl failure must fail");
        assert!(!egress_probe_succeeded(true, "000"));
        assert!(!egress_probe_succeeded(true, "200"));
        assert!(!egress_probe_succeeded(true, ""));
    }

    #[test]
    fn subscription_switch_waits_longer_and_keeps_the_new_config() {
        // A forced switch must tolerate a slow 49-node core start instead of
        // reverting to last-good after the old 15 s budget.
        assert_eq!(core_wait_secs(false), 15);
        assert_eq!(core_wait_secs(true), 45);
        assert!(core_wait_secs(true) > core_wait_secs(false));
    }

    #[test]
    fn profile_ids_reject_path_segments() {
        assert!(valid_id("p1712345678901234567"));
        assert!(!valid_id(""));
        assert!(!valid_id("../config"));
        assert!(!valid_id("a/b"));
        assert!(!valid_id("p1.yaml"));
        assert!(!valid_id("p1\0"));
        assert!(!valid_id(&"x".repeat(65)));
    }

    #[test]
    fn subscription_urls_block_loopback_and_link_local() {
        assert!(validate_subscription_url("https://example.com/sub").is_ok());
        assert!(validate_subscription_url("http://192.168.1.10:8080/sub").is_ok());
        assert!(validate_subscription_url("http://127.0.0.1:9098/x").is_err());
        assert!(validate_subscription_url("https://localhost/x").is_err());
        assert!(validate_subscription_url("http://[::1]/x").is_err());
        assert!(validate_subscription_url("http://169.254.169.254/latest").is_err());
        assert!(validate_subscription_url("http://0.0.0.0/x").is_err());
        assert!(validate_subscription_url("ftp://example.com/x").is_err());
        assert!(validate_subscription_url("not a url").is_err());
        assert!(validate_subscription_url("  HTTPS://example.com/sub\n").is_ok());
        assert!(validate_subscription_url("  https://example.com/sub  ").is_ok());
    }

    #[test]
    fn subscription_urls_allow_long_query_strings_up_to_8k() {
        let long = format!("https://example.com/sub?token={}", "a".repeat(4000));
        assert!(validate_subscription_url(&long).is_ok());
        let too_long = format!("https://example.com/sub?token={}", "a".repeat(8200));
        assert!(validate_subscription_url(&too_long).is_err());
    }

    #[test]
    fn subscription_urls_block_mapped_and_decimal_loopback() {
        // ::ffff:127.0.0.1 is 127.0.0.1 wearing an IPv6 hat.
        assert!(validate_subscription_url("http://[::ffff:127.0.0.1]/x").is_err());
        assert!(validate_subscription_url("http://[::ffff:169.254.169.254]/x").is_err());
        // Decimal integer form of 127.0.0.1.
        assert!(validate_subscription_url("http://2130706433/x").is_err());
        // The metadata address in decimal form.
        assert!(validate_subscription_url("http://2852039166/x").is_err());
    }

    #[test]
    fn stored_profile_cache_does_not_apply_another_profiles_mixin_targets() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "flclash-profile-test-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("mixin.yaml"),
            "rules:\n  - DOMAIN-SUFFIX,example.com,节点选择☁\n",
        )
        .unwrap();

        let st = AppState::new(
            String::new(),
            String::new(),
            dir.to_string_lossy().into_owned(),
            String::new(),
            None,
        );
        let yaml = "\
proxies: []
proxy-groups:
  - name: 选择节点
    type: select
    proxies: [DIRECT]
rules:
  - MATCH,选择节点
";

        let (applied, touched) = render_core_yaml(&st, yaml)
            .expect("global mixin groups missing from the target subscription must not block switching");
        assert_eq!(touched, vec!["rules".to_string()]);
        assert!(applied.contains("MATCH,选择节点"), "{applied}");
        assert!(
            !applied.contains("example.com"),
            "unresolved mixin rule must be skipped: {applied}"
        );
        // Original mixin file is untouched so other subscriptions keep it.
        let saved = std::fs::read_to_string(dir.join("mixin.yaml")).unwrap();
        assert!(saved.contains("节点选择☁"));

        let cached = render_stored_profile_yaml(yaml)
            .expect("background cache generation must not require another profile's group");
        assert!(cached.contains("选择节点"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
