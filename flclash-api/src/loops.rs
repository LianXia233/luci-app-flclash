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

use crate::ctrl::ctrl_json;
use crate::state::{now_secs, AppState, DnsQueryEntry, LogEntry, MAX_HISTORY, MAX_LOGS};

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
                    let level = value.get("type").and_then(|v| v.as_str()).unwrap_or("info").to_string();
                    let category = classify_core_log(&payload);
                    let entry = LogEntry { time: now_secs(), level: level.clone(), message: payload.clone() };
                    {
                        let mut hist = st.hist.lock().unwrap();
                        hist.logs.push(entry);
                        if hist.logs.len() > MAX_LOGS {
                            let excess = hist.logs.len() - MAX_LOGS;
                            hist.logs.drain(..excess);
                        }
                    }
                    pending.push(serde_json::json!({"time": now_secs(), "level": level, "message": payload, "category": category}));
                }
                _ = ticker.tick() => {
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

// ---------------------------------------------------------------- DNS 查询日志

/// One observed mihomo DNS-debug line, already unescaped from the JSON log
/// envelope (`[DNS] …` payload).
pub(crate) enum DnsEvent {
    /// `resolve <domain> <TYPE> from <upstream>` — an upstream was asked.
    Query {
        domain: String,
        qtype: String,
        upstream: String,
    },
    /// `<domain> --> [ips] <TYPE> from <upstream>` — an upstream answered.
    Answer {
        domain: String,
        qtype: String,
        ips: String,
        upstream: String,
    },
    /// `cache hit <domain> --> [ips] <TYPE>` — served from the core cache.
    Hit {
        domain: String,
        qtype: String,
        ips: String,
    },
    /// sing-box `dns: lookup failed for <domain>: <error>`.
    Failed { domain: String, error: String },
}

/// sing-box prefixes every debug line with `[<trace-id> <elapsed>] `. Only
/// strip that shape; `[DNS] …` is the legacy mihomo tag and stays intact.
fn strip_trace_prefix(payload: &str) -> &str {
    let Some(rest) = payload.strip_prefix('[') else {
        return payload;
    };
    let Some(close) = rest.find("] ") else {
        return payload;
    };
    let mut parts = rest[..close].split_whitespace();
    let id_ok = parts
        .next()
        .map(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
        .unwrap_or(false);
    let elapsed_ok = parts
        .next()
        .map(|s| {
            s.trim_end_matches("ms")
                .trim_end_matches("µs")
                .trim_end_matches('s')
                .chars()
                .all(|c| c.is_ascii_digit() || c == '.')
        })
        .unwrap_or(false);
    if id_ok && elapsed_ok {
        &payload[close + 3..]
    } else {
        payload
    }
}

pub(crate) fn parse_dns_line(payload: &str) -> Option<DnsEvent> {
    // sing-box (the only core since 2.0) debug DNS lines carry a
    // "[<trace> <elapsed>] " prefix, e.g.
    //   "[316865484 9ms] dns: lookup succeed for example.org: 1.2.3.4 5.6.7.8"
    //   "[316865484 9ms] dns: lookup failed for x: (exchange4: EOF | …)"
    //   "[316865484 9ms] dns: cached A example.org. 46 IN A 1.2.3.4"
    // Strip it only when it really is that trace tag — mihomo's "[DNS] " tag
    // must survive for the legacy branches below.
    let payload = strip_trace_prefix(payload);
    if let Some(rest) = payload.strip_prefix("dns: lookup succeed for ") {
        let (name, ips) = rest.split_once(": ")?;
        return Some(DnsEvent::Answer {
            domain: name.trim().to_string(),
            qtype: String::new(),
            ips: ips.trim().to_string(),
            upstream: String::new(),
        });
    }
    if let Some(rest) = payload.strip_prefix("dns: lookup failed for ") {
        let (name, error) = rest.split_once(": ")?;
        return Some(DnsEvent::Failed {
            domain: name.trim().to_string(),
            error: error.trim().to_string(),
        });
    }
    if let Some(rest) = payload.strip_prefix("dns: cached ") {
        // Detail rows: "<TYPE> <name.> <ttl> IN <TYPE> <data …>". The summary
        // row ("example.org NOERROR 46") has no answer and is skipped.
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() >= 6 && parts[3] == "IN" {
            return Some(DnsEvent::Hit {
                domain: parts[1].trim_end_matches('.').to_string(),
                qtype: parts[4].to_string(),
                ips: parts[5..].join(" "),
            });
        }
        return None;
    }

    let rest = payload.strip_prefix("[DNS] ")?;
    if let Some(rest) = rest.strip_prefix("cache hit ") {
        let (domain, ips, qtype) = parse_dns_target(rest)?;
        return Some(DnsEvent::Hit { domain, qtype, ips });
    }
    if let Some(rest) = rest.strip_prefix("resolve ") {
        // "domain TYPE from upstream" — domains have no spaces.
        let (head, upstream) = rest.split_once(" from ")?;
        let idx = head.rfind(' ')?;
        return Some(DnsEvent::Query {
            domain: head[..idx].trim().to_string(),
            qtype: head[idx + 1..].trim().to_string(),
            upstream: upstream.trim().to_string(),
        });
    }
    let (target, upstream) = rest.split_once(" from ")?;
    let (domain, ips, qtype) = parse_dns_target(target)?;
    Some(DnsEvent::Answer {
        domain,
        qtype,
        ips,
        upstream: upstream.trim().to_string(),
    })
}

/// `domain --> [ip1 ip2 …] TYPE` (TYPE may carry a trailing `, expire at …`).
fn parse_dns_target(rest: &str) -> Option<(String, String, String)> {
    let (head, tail) = rest.split_once(" --> [")?;
    let close = tail.find(']')?;
    let ips = tail[..close].trim().to_string();
    let after = tail[close + 1..].trim();
    let qtype = after.split(',').next().unwrap_or("").trim().to_string();
    Some((head.trim().to_string(), ips, qtype))
}

/// The egress path the DNS query itself used, derived from the upstream:
/// encrypted transports (DoH / DoT / DoQ, and gRPC or QUIC pools) are
/// reached through the proxy chain ("代理"), the system resolver is neither
/// ("其他"), plain UDP goes straight out WAN ("直连").
fn dns_origin(upstream: &str) -> &'static str {
    if upstream.starts_with("system(") {
        return "其他";
    }
    let scheme = upstream.split("://").next().unwrap_or("");
    if upstream.contains("/dns-query") || matches!(scheme, "https" | "h3" | "tls" | "quic" | "grpc") {
        "代理"
    } else {
        "直连"
    }
}

fn record_dns_entry(st: &AppState, entry: DnsQueryEntry) {
    const DNS_LOG_MAX: usize = 500;
    let mut log = st.dns_log.lock().unwrap();
    log.insert(0, entry);
    log.truncate(DNS_LOG_MAX);
}

fn apply_dns_event(st: &AppState, event: DnsEvent, pending: &mut std::collections::HashMap<String, i64>) {
    let now = crate::events::now_millis();
    match event {
        DnsEvent::Query { domain, qtype, upstream } => {
            if pending.len() > 400 {
                pending.clear();
            }
            let key = format!("{}|{}|{}", domain, qtype, upstream);
            pending.entry(key).or_insert(now);
        }
        DnsEvent::Answer { domain, qtype, ips, upstream } => {
            let key = format!("{}|{}|{}", domain, qtype, upstream);
            let started = pending.remove(&key).unwrap_or(now);
            let entry = DnsQueryEntry {
                time: now_secs(),
                domain,
                qtype,
                origin: dns_origin(&upstream).to_string(),
                result: ips.replace(' ', ", "),
                source: upstream,
                elapsed: (now - started).max(0),
                cached: false,
            };
            record_dns_entry(st, entry);
        }
        DnsEvent::Hit { domain, qtype, ips } => {
            // Inherit the origin from the last real query of this name; a
            // first-seen cache hit for a node server domain is a proxy-chain
            // resolution (proxy-server-nameserver / proxy dial).
            let origin = st
                .dns_log
                .lock()
                .unwrap()
                .iter()
                .find(|e| e.domain == domain && e.qtype == qtype && !e.cached)
                .map(|e| e.origin.clone())
                .unwrap_or_else(|| {
                    if st.node_domains.lock().unwrap().contains(&domain) {
                        "代理".to_string()
                    } else {
                        "其他".to_string()
                    }
                });
            let entry = DnsQueryEntry {
                time: now_secs(),
                domain,
                qtype,
                origin,
                result: ips.replace(' ', ", "),
                source: String::new(),
                elapsed: 0,
                cached: true,
            };
            record_dns_entry(st, entry);
        }
        DnsEvent::Failed { domain, error } => {
            let entry = DnsQueryEntry {
                time: now_secs(),
                domain,
                qtype: String::new(),
                origin: "其他".to_string(),
                // Keep the row short: sing-box embeds the whole exchange error.
                result: if error.len() > 160 {
                    format!("…{}", &error[error.len() - 159..])
                } else {
                    error
                },
                source: String::new(),
                elapsed: 0,
                cached: false,
            };
            record_dns_entry(st, entry);
        }
    }
}

/// Node server domains from the live config.yaml (`server:` values inside the
/// proxies section). mihomo's /proxies payload does not expose `server`, so
/// the config file is the reliable source; refreshed lazily while the DNS
/// page is open so cache-hit rows can be tagged 代理 for node domains.
fn refresh_node_domains(st: &AppState) {
    let Ok(text) = std::fs::read_to_string(st.config_path()) else { return };
    let mut next_set = std::collections::HashSet::new();
    for line in text.lines() {
        // Match the `server:` KEY, not any substring: `nameserver:` and
        // `proxy-server-nameserver:` both contain "server:", which used to
        // feed DNS-resolver addresses into the node-domain set and mislabel
        // DNS servers' own queries as 代理 in the log.
        let mut scan = 0usize;
        let pos = loop {
            let found = match line[scan..].find("server:") {
                Some(p) => scan + p,
                None => break None,
            };
            if found == 0 || line.as_bytes()[found - 1] == b' ' || line.as_bytes()[found - 1] == b'\t' {
                break Some(found);
            }
            scan = found + 1;
        };
        let Some(pos) = pos else { continue };
        let rest = line[pos + 7..].trim();
        let end = rest.find(|c| c == ',' || c == '}').unwrap_or(rest.len());
        let server = rest[..end].trim().trim_matches('\'').trim_matches('"').to_string();
        if server.contains('.') && !server.contains(' ') && !server.contains(':') {
            next_set.insert(server);
            if next_set.len() > 5000 {
                next_set.clear();
                break;
            }
        }
    }
    *st.node_domains.lock().unwrap() = next_set;
}

/// Legacy core-debug-log -> query-ring sampler, retained for compatibility
/// with the `dns_log_active` hook. Since 2.x the DNS query view is served by
/// the native engine's audit ring (`/dns/queries`) and nothing arms this
/// sampler, so it stays dormant; the parser is still unit-tested below.
pub async fn sample_dns_log(st: std::sync::Arc<AppState>) {
    let mut debug_on = false;
    let mut last_domains_refresh: i64 = 0;
    loop {
        let active = crate::events::now_millis() - st.dns_log_active.load(Ordering::Relaxed) < 15_000;
        if active {
            if crate::events::now_millis() - last_domains_refresh > 30_000 {
                refresh_node_domains(&st);
                last_domains_refresh = crate::events::now_millis();
            }
        }
        if active != debug_on {
            // Restore the level the user actually configured — a hardcoded
            // "info" silently overrode warning/error/debug set in settings
            // whenever the DNS page was closed.
            let level = if active {
                "debug".to_string()
            } else {
                crate::config::file_config(&st.config_path()).log_level
            };
            let body = serde_json::json!({ "log-level": level }).to_string();
            let _ = ctrl_json(&st, "PATCH", "/configs", Some(&body), Duration::from_secs(5)).await;
            debug_on = active;
        }
        if !active {
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        }
        let mut cmd = tokio::process::Command::new("curl");
        cmd.args([
            "-sS",
            "-N",
            "-m",
            "86400",
            &controller_url(&st.controller, "/logs?level=debug"),
        ]);
        cmd.stderr(std::process::Stdio::null());
        let auth = st.secret.as_deref().and_then(AuthConfig::new);
        if let Some(auth) = &auth {
            auth.add_arg(&mut cmd);
        }
        let Ok(child) = cmd.stdout(std::process::Stdio::piped()).spawn() else {
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        };
        let mut child = CurlStream { child, _auth: auth };
        if let Some(stdout) = child.stdout.take() {
            let reader = tokio::io::BufReader::new(stdout);
            let mut lines = reader.lines();
            let mut pending: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
            while let Ok(Some(line)) = lines.next_line().await {
                let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
                let payload = value.get("payload").and_then(|v| v.as_str()).unwrap_or("");
                // mihomo legacy lines or sing-box's debug DNS lines.
                let is_dns = payload.starts_with("[DNS] ")
                    || payload.contains("dns: lookup succeed for ")
                    || payload.contains("dns: lookup failed for ")
                    || payload.contains("dns: cached ");
                if !is_dns {
                    continue;
                }
                if let Some(event) = parse_dns_line(payload) {
                    apply_dns_event(&st, event, &mut pending);
                }
                if crate::events::now_millis() - st.dns_log_active.load(Ordering::Relaxed) > 15_000 {
                    break; // page closed: drop the stream, the level flips back next tick
                }
            }
        }
        let _ = child.kill().await;
        tokio::time::sleep(Duration::from_secs(1)).await;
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

    #[test]
    fn parse_dns_debug_lines() {
        match parse_dns_line(
            "[DNS] resolve node-02.example.net AAAA from https://203.0.113.10:8443/dns-query/abcd",
        ) {
            Some(DnsEvent::Query { domain, qtype, upstream }) => {
                assert_eq!(domain, "node-02.example.net");
                assert_eq!(qtype, "AAAA");
                assert_eq!(dns_origin(&upstream), "代理");
            }
            _ => panic!("resolve not parsed"),
        }
        match parse_dns_line("[DNS] edge.example.org --> [2001:db8::f15] AAAA from udp://8.8.4.4:53") {
            Some(DnsEvent::Answer { domain, ips, qtype, upstream }) => {
                assert_eq!(domain, "edge.example.org");
                assert_eq!(ips, "2001:db8::f15");
                assert_eq!(qtype, "AAAA");
                assert_eq!(dns_origin(&upstream), "直连");
            }
            _ => panic!("answer not parsed"),
        }
        match parse_dns_line(
            "[DNS] cache hit node-02.example.net --> [203.0.113.20 203.0.113.21] A, expire at 2026-11-20 18:34:08",
        ) {
            Some(DnsEvent::Hit { domain, qtype, ips }) => {
                assert_eq!(domain, "node-02.example.net");
                assert_eq!(qtype, "A");
                assert_eq!(ips, "203.0.113.20 203.0.113.21");
            }
            _ => panic!("hit not parsed"),
        }
        match parse_dns_line(
            "[DNS] resolve edge.example.org AAAA from system(udp://127.0.0.1:53,udp://[::1]:53)",
        ) {
            Some(DnsEvent::Query { upstream, .. }) => assert_eq!(dns_origin(&upstream), "其他"),
            _ => panic!("system query not parsed"),
        }
        assert!(parse_dns_line("[TCP] dial something").is_none());
        // empty AAAA answer still parses
        match parse_dns_line("[DNS] edge.example.net --> [] AAAA from udp://8.8.4.4:53") {
            Some(DnsEvent::Answer { ips, .. }) => assert_eq!(ips, ""),
            _ => panic!("empty answer not parsed"),
        }
        // encrypted transports classify as 代理 by their scheme alone, so a
        // resolver whose path is not /dns-query is still attributed correctly
        assert_eq!(dns_origin("tls://8.8.8.8"), "代理");
        assert_eq!(dns_origin("quic://dns.example.net"), "代理");
        assert_eq!(dns_origin("https://203.0.113.10:8443/resolver"), "代理");
        assert_eq!(dns_origin("udp://8.8.4.4:53"), "直连");
        assert_eq!(dns_origin("system(udp://127.0.0.1:53,udp://[::1]:53)"), "其他");
    }
}
