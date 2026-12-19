//! Background loops: traffic/log samplers, totals polling, transparent-proxy
//! reconciliation and subscription auto-update. The outbound IP profile
//! lookup lives in its own module (`ipinfo.rs`).
//!
//! Every sampler is the single producer for its topic: REST readers and
//! WebSocket subscribers consume the same snapshot/event, so N browser tabs
//! no longer mean N controller polls.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::AsyncBufReadExt;

use crate::state::{now_secs, AppState, LogEntry, MAX_HISTORY, MAX_LOGS};

fn controller_url(controller: &str, path: &str) -> String {
    format!("http://{}{}", controller, path)
}

/// Classify a core log line into a stable category so the log page can filter
/// by failure type. The field case this addresses: every node times out with
/// `dial tcp [2406:...]:30001: i/o timeout`, which used to look like a generic
/// node failure — the real cause was an unreachable IPv6 egress. Categories:
///   dial-ipv6 / dial-ipv4 / dns-ipv6 / dns-ipv4 / node-error / other
fn classify_core_log(payload: &str) -> &'static str {
    let lower = payload.to_ascii_lowercase();
    let is_ipv6 = lower.contains("dial tcp [") || lower.contains("tcp [");
    let is_dns = lower.contains("dns:") || lower.contains("exchange failed") || lower.contains("lookup failed");
    let is_dial = lower.contains("dial tcp") || lower.contains("i/o timeout") || lower.contains("connection refused");
    let is_error = lower.contains("error") || lower.contains("timeout") || lower.contains("failed");
    if is_dns && is_ipv6 {
        "dns-ipv6"
    } else if is_dns && lower.contains("ipv4") {
        "dns-ipv4"
    } else if is_dns {
        "dns"
    } else if is_dial && is_ipv6 {
        "dial-ipv6"
    } else if is_dial && lower.contains("dial tcp") {
        "dial-ipv4"
    } else if is_error {
        "node-error"
    } else {
        "other"
    }
}

/// Routine per-connection DIRECT dial failures are normal CDN edge retries,
/// not service faults. LuCI already demotes them when rendering syslog; mirror
/// the same rule in the API stream so the built-in WebUI, history snapshots and
/// log statistics use the same severity.
fn is_routine_direct_dial(payload: &str) -> bool {
    let lower = payload.to_ascii_lowercase();
    lower.contains("connection: open connection to ")
        && lower.contains("using outbound/direct[")
        && (lower.contains("i/o timeout")
            || lower.contains("connection refused")
            || lower.contains("network is unreachable")
            || lower.contains("connection reset by peer"))
}

/// Normalize sing-box log levels to the vocabulary used by both frontends.
fn normalize_core_level(payload: &str, level: &str) -> String {
    let lower = level.to_ascii_lowercase();
    if (lower == "error" || lower == "err") && is_routine_direct_dial(payload) {
        "warning".into()
    } else if lower == "warn" || lower == "warning" {
        "warning".into()
    } else {
        level.to_string()
    }
}

/// curl 的鉴权头写进 0600 临时配置文件，再用 `-K` 传入，避免 secret 出现在
/// argv（`ps` / `/proc/<pid>/cmdline` 对同机进程可见）。文件随 CurlStream 一起
/// 消亡：curl 在启动阶段读取配置，流结束前文件一直存在，没有"写完就删"的竞态。
struct AuthConfig(PathBuf);

impl AuthConfig {
    fn new(secret: &str) -> Option<Self> {
        use std::io::Write;
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let path = PathBuf::from(format!(
            "/tmp/flclash-curl-{}-{}.cfg",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path).ok()?;
        // curl 配置里双引号内的 `"` 与 `\` 必须转义。secret 由 main.rs 限定为
        // ASCII 可打印字符（无换行），因此无法注入额外配置行。
        let escaped = secret.replace('\\', "\\\\").replace('"', "\\\"");
        writeln!(file, "header = \"Authorization: Bearer {escaped}\"").ok()?;
        Some(Self(path))
    }

    fn add_arg(&self, cmd: &mut tokio::process::Command) {
        cmd.arg("-K").arg(&self.0);
    }
}

impl Drop for AuthConfig {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// curl 子进程 + 其鉴权配置，保证配置文件的生命周期覆盖整个流。
struct CurlStream {
    child: tokio::process::Child,
    _auth: Option<AuthConfig>,
}

impl std::ops::Deref for CurlStream {
    type Target = tokio::process::Child;
    fn deref(&self) -> &Self::Target {
        &self.child
    }
}

impl std::ops::DerefMut for CurlStream {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.child
    }
}

/// Cap for the exponential reconnect delay of the streaming samplers.
const MAX_STREAM_BACKOFF: u64 = 15;

/// Recomputes `/status` and publishes it when it actually changed. This is
/// the authoritative status source for both `GET /status` and WS `status`.
pub async fn refresh_snapshot(st: &AppState) {
    let value = crate::api::status_payload(st).await;
    st.publish_snapshot(value);
}

pub async fn sample_status(st: std::sync::Arc<AppState>) {
    loop {
        let value = crate::api::status_payload(&st).await;
        // generatedAt changes on every sample even when nothing else did;
        // comparing it makes the equality check always false and pushes a
        // full snapshot to every client every two seconds.
        let running = value.get("running").and_then(|v| v.as_bool()).unwrap_or(false);
        let unstable = {
            let mut prev = (*st.snapshot()).clone();
            let mut next = value.clone();
            if let Some(obj) = prev.as_object_mut() {
                obj.remove("generatedAt");
            }
            if let Some(obj) = next.as_object_mut() {
                obj.remove("generatedAt");
            }
            prev != next
        };
        if !unstable {
            // Same state: keep the REST cache fresh without emitting a redundant
            // event (clients already hold this state).
            st.touch_snapshot();
        } else {
            st.publish_snapshot(value);
        }
        if running && !st.core_was_running.swap(true, std::sync::atomic::Ordering::Relaxed) {
            // The core just came up (service action, profile reload, reboot or
            // an out-of-band init restart): apply any node staged offline.
            let bg = st.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if let Err(err) = crate::api::apply_pending_selection(&bg).await {
                    eprintln!("flclash: pending node not applied: {err}");
                }
            });
        } else if !running {
            st.core_was_running.store(false, std::sync::atomic::Ordering::Relaxed);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}


/// Spawns the long-lived `curl` stream against the controller with stderr
/// discarded. curl inherits stderr by default, which made every failed
/// reconnect write "curl: (7) Failed to connect ..." straight into syslog
/// (the two streams even interleaved into lines like "curl: (curl: (7)").
async fn spawn_stream(st: &AppState, path: &str) -> Option<CurlStream> {
    let mut cmd = tokio::process::Command::new("curl");
    cmd.args(["-sS", "-N", "-m", "86400", &controller_url(&st.controller, path)]);
    cmd.stderr(std::process::Stdio::null())
        .stdin(std::process::Stdio::null());
    let auth = st.secret.as_deref().and_then(AuthConfig::new);
    if let Some(auth) = &auth {
        auth.add_arg(&mut cmd);
    }
    let child = cmd.stdout(std::process::Stdio::piped()).spawn().ok()?;
    Some(CurlStream { child, _auth: auth })
}

/// Exponential reconnect delay: a stopped core must not turn into a 1 Hz
/// spawn loop that also spams the log.
fn next_backoff(backoff: &mut u64, got_data: bool) {
    if got_data {
        *backoff = 1;
    } else {
        *backoff = (*backoff * 2).min(MAX_STREAM_BACKOFF);
    }
}

/// `/proxies` snapshots for the proxies page, only while someone is listening.
pub async fn sample_proxies(st: std::sync::Arc<AppState>) {
    loop {
        if st.bus.receivers() > 0 {
            if let Ok(mut payload) = crate::api::proxies_payload(&st).await {
                // Offline config data must not be advertised as a live core.
                if payload.get("offline").and_then(|v| v.as_bool()) != Some(true) {
                    payload["running"] = serde_json::json!(true);
                }
                st.bus.publish("proxies", "proxies", payload);
            }
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

/// `/connections` is the single source for the connection list, the dashboard
/// counter and the traffic totals. It runs even without WebSocket clients
/// because /status reads the cached count instead of re-querying the core.
pub async fn sample_connections(st: std::sync::Arc<AppState>) {
    loop {
        if let Some(raw) = crate::api::connections_snapshot(&st).await {
            let payload = serde_json::Value::Array(crate::api::connections_from(&raw));
            let up = raw.get("uploadTotal").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let down = raw
                .get("downloadTotal")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let count = payload.as_array().map(|list| list.len()).unwrap_or(0);
            {
                let mut hist = st.hist.lock().unwrap();
                hist.total_up = up;
                hist.total_dn = down;
                hist.conn_count = count;
            }
            st.bus.publish("connections", "connections", payload);
        }
        tokio::time::sleep(Duration::from_millis(1500)).await;
    }
}

/// /traffic → rate history for the dashboard charts.
pub async fn sample_traffic(st: std::sync::Arc<AppState>) {
    let mut backoff = 1u64;
    loop {
        let Some(mut child) = spawn_stream(&st, "/traffic").await else {
            next_backoff(&mut backoff, false);
            tokio::time::sleep(Duration::from_secs(backoff)).await;
            continue;
        };
        let Some(stdout) = child.stdout.take() else {
            // 没有 stdout 也要回收子进程，否则每次失败都留下一个僵尸进程。
            let _ = child.kill().await;
            next_backoff(&mut backoff, false);
            tokio::time::sleep(Duration::from_secs(backoff)).await;
            continue;
        };
        let mut got_data = false;
        let reader = tokio::io::BufReader::new(stdout);
        let mut lines = reader.lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) else {
                continue;
            };
            got_data = true;
            let up = value.get("up").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let down = value.get("down").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let snapshot = {
                let mut hist = st.hist.lock().unwrap();
                hist.up.push(up);
                hist.down.push(down);
                if hist.up.len() > MAX_HISTORY {
                    let excess = hist.up.len() - MAX_HISTORY;
                    hist.up.drain(..excess);
                    hist.down.drain(..excess);
                }
                if up > hist.peak_up {
                    hist.peak_up = up;
                }
                if down > hist.peak_down {
                    hist.peak_down = down;
                }
                serde_json::json!({
                    "up": hist.up.last().copied().unwrap_or(0.0),
                    "down": hist.down.last().copied().unwrap_or(0.0),
                    "upRate": hist.up.last().copied().unwrap_or(0.0),
                    "downRate": hist.down.last().copied().unwrap_or(0.0),
                    "peakUp": hist.peak_up,
                    "peakDown": hist.peak_down,
                    "totalUp": hist.total_up,
                    "totalDown": hist.total_dn,
                    "history": {"up": hist.up.clone(), "down": hist.down.clone()},
                })
            };
            // Live chart data without waiting for the next status snapshot.
            st.bus.publish("traffic", "traffic", snapshot);
        }
        let _ = child.kill().await;
        next_backoff(&mut backoff, got_data);
        tokio::time::sleep(Duration::from_secs(backoff)).await;
    }
}

/// Appends one coalesced core log line to the structured history and the
/// pending WebSocket batch.
fn record_core_log(
    st: &AppState,
    pending: &mut Vec<serde_json::Value>,
    line: crate::logstorm::EmittedLine,
    now: i64,
) {
    let entry = LogEntry {
        time: now,
        level: line.level.clone(),
        message: line.message.clone(),
    };
    {
        let mut hist = st.hist.lock().unwrap();
        hist.logs.push(entry);
        if hist.logs.len() > MAX_LOGS {
            let excess = hist.logs.len() - MAX_LOGS;
            hist.logs.drain(..excess);
        }
    }
    pending.push(serde_json::json!({
        "time": now,
        "level": line.level,
        "message": line.message,
        "category": line.category,
        "collapsed": line.collapsed,
    }));
}

/// /logs?level=info → ring buffer for the logs page + batched WS pushes.
pub async fn sample_logs(st: std::sync::Arc<AppState>) {
    let mut backoff = 1u64;
    loop {
        let Some(mut child) = spawn_stream(&st, "/logs?level=info").await else {
            next_backoff(&mut backoff, false);
            tokio::time::sleep(Duration::from_secs(backoff)).await;
            continue;
        };
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill().await;
            next_backoff(&mut backoff, false);
            tokio::time::sleep(Duration::from_secs(backoff)).await;
            continue;
        };
        let mut got_data = false;
        let reader = tokio::io::BufReader::new(stdout);
        let mut lines = reader.lines();
        let mut pending: Vec<serde_json::Value> = Vec::new();
        // Fold repeated connection dial errors (5 s window) so an upstream
        // blip cannot flood history/WebSocket clients with hundreds of
        // near-identical rows. Failure-IP tracking still sees every line
        // before coalescing.
        let mut coalescer = crate::logstorm::Coalescer::new(5_000);
        let mut ticker = tokio::time::interval(Duration::from_millis(300));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                line = lines.next_line() => {
                    let Ok(Some(line)) = line else { break };
                    let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
                    got_data = true;
                    let payload = value.get("payload").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    if payload.is_empty() { continue; }
                    let level = normalize_core_level(
                        &payload,
                        value.get("type").and_then(|v| v.as_str()).unwrap_or("info"),
                    );
                    // A timed-out DIRECT dial marks its destination so the DNS engine drops
                    // that address from later multi-A answers, and so nft steers
                    // LAN connections to it through the proxy escape inbound.
                    let notes = crate::dnsengine::note_core_log(&payload);
                    if notes.outage_started {
                        // Dozens of distinct destinations timing out at once mean the
                        // uplink itself is down: drop the polluted escape set instead of
                        // steering every LAN flow into a dead/unreachable proxy path.
                        crate::rules::clear_failed_direct_ips();
                        crate::logring::push_app_log(
                            &st,
                            "dns",
                            "warning",
                            "检测到上游网络瞬断，已清空直连失败 IP 集合并暂停记录 60 秒",
                        );
                    }
                    if !notes.recorded.is_empty() {
                        let ttl = crate::dnsengine::failed_ip_ttl_secs();
                        for ip in notes.recorded {
                            crate::rules::mark_failed_direct_ip(ip, ttl);
                        }
                    }
                    let category = classify_core_log(&payload);
                    let now = now_secs();
                    let now_ms = crate::events::now_millis();
                    for emitted in coalescer.ingest(&payload, &level, category, now_ms) {
                        record_core_log(&st, &mut pending, emitted, now);
                    }
                }
                _ = ticker.tick() => {
                    let now = now_secs();
                    let now_ms = crate::events::now_millis();
                    for emitted in coalescer.flush_due(now_ms) {
                        record_core_log(&st, &mut pending, emitted, now);
                    }
                    if !pending.is_empty() {
                        let batch = std::mem::take(&mut pending);
                        st.bus.publish("logs", "logs.append", serde_json::json!({"lines": batch}));
                    }
                }
            }
        }
        if !pending.is_empty() {
            let batch = std::mem::take(&mut pending);
            st.bus.publish("logs", "logs.append", serde_json::json!({"lines": batch}));
        }
        let _ = child.kill().await;
        next_backoff(&mut backoff, got_data);
        tokio::time::sleep(Duration::from_secs(backoff)).await;
    }
}

/// Reconcile transparent proxy after firewall restarts, core crashes and IPC
/// reloads. The shell state machine is idempotent and repairs partial chains.
/// converge.sh runs the same sync every 60 s; this faster pass only exists to
/// shorten the repair window, so 20 s is enough and stops it from fighting
/// converge/hotplug for the lock on every stakeout.
pub async fn sync_proxy(_st: std::sync::Arc<AppState>) {
    loop {
        tokio::time::sleep(Duration::from_secs(20)).await;
        let _ = crate::ctrl::rules_action("sync", Duration::from_secs(30)).await;
    }
}

/// Subscription auto-update: refreshes URL profiles past their interval and
/// re-applies the active one.
///
/// Native Rust scheduler (no cron/ucode involvement):
///   * stable per-profile jitter (±2 min) so every router does not refresh the
///     same airport at the same minute;
///   * exponential back-off on failure (5 min → 6 h) instead of retrying a
///     dead subscription every tick;
///   * one log line per attempt into the shared log ring (visible on the
///     status page) in addition to stderr.
pub async fn auto_update(st: std::sync::Arc<AppState>) {
    use std::collections::HashMap;

    /// Stable offset derived from the profile id; 0..120s.
    fn jitter(id: &str) -> i64 {
        let mut h: u64 = 0xcbf29ce484222325;
        for b in id.as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        (h % 120) as i64
    }

    // id -> (next_attempt, failures). Kept in memory: a restart simply resets
    // the back-off, which is the safe direction.
    let mut schedule: HashMap<String, (i64, u32)> = HashMap::new();
    let mut geo_next_attempt: i64 = 0;
    let mut geo_failures: u32 = 0;

    loop {
        tokio::time::sleep(Duration::from_secs(30)).await;
        let list = crate::profiles::load_profiles(&st);
        let now = now_secs();
        for item in list {
            if item.url.is_empty() || item.interval < 60 {
                continue;
            }
            let due = match schedule.get(&item.id) {
                Some((next, _)) => *next,
                None => item
                    .updated_at
                    .saturating_add(item.interval)
                    .saturating_add(jitter(&item.id)),
            };
            if now < due {
                continue;
            }
            match crate::profiles::update_profile(&st, &item.id).await {
                Ok(_) => {
                    schedule.remove(&item.id);
                    let line = format!(
                        "{} 更新成功（间隔 {}s）",
                        item.name, item.interval
                    );
                    crate::logring::push_app_log(&st, "profile.auto", "info", &line);
                }
                Err(err) => {
                    let entry = schedule.entry(item.id.clone()).or_insert((0, 0));
                    entry.1 = entry.1.saturating_add(1);
                    // 5 min, 10, 20, ... capped at 6 h.
                    let backoff = 300i64
                        .saturating_mul(1i64 << entry.1.min(7))
                        .min(21_600);
                    entry.0 = now.saturating_add(backoff);
                    let line = format!(
                        "{} 更新失败（第 {} 次，{}s 后重试）：{}",
                        item.name, entry.1, backoff, err
                    );
                    crate::logring::push_app_log(&st, "profile.auto", "error", &line);
                }
            }
        }

        // GeoIP / GeoSite (.srs) auto-update.
        if now >= geo_next_attempt {
            let uci_dir = std::env::var("FLCLASH_UCI_DIR").unwrap_or_else(|_| "/etc/config".into());
            let uci = crate::uci::Uci::load(&PathBuf::from(uci_dir).join("flclash"));
            if uci.bool("update", "geo_auto_update", true) {
                let hours = uci
                    .get("update", "geo_update_hours")
                    .and_then(|v| v.trim().parse::<i64>().ok())
                    .unwrap_or(24)
                    .clamp(1, 168);
                let interval = hours * 3600;
                let data_dir = PathBuf::from(&st.data_dir);
                let stale = ["geoip-cn.srs", "geosite-cn.srs"].iter().any(|name| {
                    let p = data_dir.join(name);
                    match std::fs::metadata(&p).and_then(|m| m.modified()) {
                        Ok(t) => {
                            let mtime = t
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs() as i64)
                                .unwrap_or(0);
                            now.saturating_sub(mtime) >= interval
                        }
                        Err(_) => true,
                    }
                });
                if stale {
                    match crate::ctrl::run_command_timeout(
                        crate::ctrl::RULES_BIN,
                        &["--geo-update", "sing-box"],
                        Duration::from_secs(180),
                    )
                    .await
                    {
                        Ok(out) if out.status.success() => {
                            geo_failures = 0;
                            geo_next_attempt = now.saturating_add(interval);
                            let _ = crate::profiles::refresh_active_singbox(&st);
                            if crate::ctrl::core_reachable(&st).await {
                                let _ = crate::profiles::service(&st, "restart").await;
                            }
                            if let Some(engine) = crate::dnsengine::engine() {
                                engine.reload();
                            }
                            let line = format!("GeoIP/GeoSite 更新成功（间隔 {}h）", hours);
                            crate::logring::push_app_log(&st, "geo.auto", "info", &line);
                        }
                        Ok(out) => {
                            geo_failures = geo_failures.saturating_add(1);
                            let backoff = 300i64.saturating_mul(1i64 << geo_failures.min(7)).min(21_600);
                            geo_next_attempt = now.saturating_add(backoff);
                            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                            let line = format!("GeoIP/GeoSite 更新失败（{}s 后重试）：{}", backoff, err);
                            crate::logring::push_app_log(&st, "geo.auto", "error", &line);
                        }
                        Err(err) => {
                            geo_failures = geo_failures.saturating_add(1);
                            let backoff = 300i64.saturating_mul(1i64 << geo_failures.min(7)).min(21_600);
                            geo_next_attempt = now.saturating_add(backoff);
                            let line = format!("GeoIP/GeoSite 更新失败（{}s 后重试）：{}", backoff, err);
                            crate::logring::push_app_log(&st, "geo.auto", "error", &line);
                        }
                    }
                } else {
                    geo_next_attempt = now.saturating_add(300);
                }
            } else {
                geo_next_attempt = now.saturating_add(300);
            }
        }
    }
}

#[cfg(test)]
mod dns_log_tests {
    use super::*;

    #[test]
    fn classifies_dial_and_dns_failures_by_address_family() {
        // The field case: every node timed out dialing an IPv6 literal while
        // the router had no IPv6 egress. It must be filterable as dial-ipv6.
        assert_eq!(
            classify_core_log(
                "connection: open connection to 203.0.113.9:443 using outbound/vmess[n1]: dial tcp [2001:db8::1]:30001: i/o timeout"
            ),
            "dial-ipv6"
        );
        assert_eq!(
            classify_core_log("dns: exchange failed for example.com. IN A: dial tcp [2001:db8::1]:53: i/o timeout"),
            "dns-ipv6"
        );
        assert_eq!(
            classify_core_log("connection: dial tcp 203.0.113.9:443: connection refused"),
            "dial-ipv4"
        );
        assert_eq!(classify_core_log("inbound connection from 192.168.1.2:1234"), "other");
        assert_eq!(classify_core_log("health check failed for node-2"), "node-error");
    }

    #[test]
    fn routine_direct_dial_errors_are_demoted_to_warnings() {
        let single = "connection: open connection to 203.0.113.10:80 using outbound/direct[DIRECT]: dial tcp 203.0.113.10:80: connect: connection refused";
        assert_eq!(normalize_core_level(single, "error"), "warning");
        let dual = "connection: open connection to host.example:443 using outbound/direct[DIRECT]: (dial tcp 203.0.113.11:443: i/o timeout | dial tcp 203.0.113.12:443: connect: connection refused)";
        assert_eq!(normalize_core_level(dual, "error"), "warning");
        assert_eq!(normalize_core_level("flclash-api failed to bind", "error"), "error");
        assert_eq!(normalize_core_level("connection: open connection to 203.0.113.13:443 using outbound/vmess[n1]: i/o timeout", "error"), "error");
        assert_eq!(normalize_core_level(single, "warn"), "warning");
    }

    #[test]
    fn auth_config_is_0600_escaped_and_removed_on_drop() {
        use std::os::unix::fs::PermissionsExt;
        let cfg = AuthConfig::new("a\\b\"c").expect("auth config");
        let text = std::fs::read_to_string(&cfg.0).expect("read config");
        assert_eq!(text.trim(), "header = \"Authorization: Bearer a\\\\b\\\"c\"");
        let mode = std::fs::metadata(&cfg.0).expect("stat config").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "secret must not be world-readable");
        let path = cfg.0.clone();
        drop(cfg);
        assert!(!path.exists(), "config must be removed when the stream ends");
    }

}
