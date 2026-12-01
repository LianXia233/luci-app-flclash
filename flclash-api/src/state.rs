//! Shared application state and small helpers used across modules.

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use crate::events::{now_millis, EventBus};
use crate::logring::LogRing;
use crate::tasks::TaskManager;

pub const MAX_HISTORY: usize = 60;
pub const MAX_LOGS: usize = 3000;
pub const MAX_BODY: usize = 32 << 20;

/// One parsed mihomo DNS-query log line pair (resolve → answer / cache hit).
/// `origin` groups the query by the egress its upstream uses:
///   代理 — the airport DoH pool from `proxy-server-nameserver`/`nameserver`
///   直连 — plain udp/tcp resolvers (default-nameserver bootstrap, direct-nameserver)
///   其他 — the `system` resolver
#[derive(Debug, Clone)]
pub struct DnsQueryEntry {
    pub time: i64,
    pub domain: String,
    pub qtype: String,
    pub origin: String,
    pub result: String,
    pub source: String,
    pub elapsed: i64,
    pub cached: bool,
}

impl DnsQueryEntry {
    pub fn to_json(&self) -> Value {
        json!({
            "time": self.time,
            "domain": self.domain,
            "qtype": self.qtype,
            "origin": self.origin,
            "result": self.result,
            "source": self.source,
            "elapsed": self.elapsed,
            "cached": self.cached,
        })
    }
}

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub time: i64,
    pub level: String,
    pub message: String,
}

/// Bridge-side caches: sampled traffic history, logs, totals and the cached
/// outbound lookup. Guarded by one mutex — contention is negligible at UI
/// polling rates.
/// Outbound lookup result (IP profile + quality flags), cached by the
/// background loop and rendered on the dashboard status card.
#[derive(Debug, Clone, Default)]
pub struct IpInfo {
    pub ip: String,
    pub country: String,
    pub country_code: String,
    pub city: String,
    /// Cloudflare `cdn-cgi/trace` edge PoP (`colo=`), kept separately from
    /// the geo `city` so the dashboard can show which CF edge saw the exit.
    pub colo: String,
    /// Every key=value line from the trace response, in wire order. The UI
    /// renders these as the raw detail with localized explanations.
    pub cf_trace: Vec<(String, String)>,
    pub isp: String,
    pub org: String,
    pub asn: String,
    pub proxy: bool,
    pub hosting: bool,
    pub mobile: bool,
}

impl IpInfo {
    /// IP quality classification mirroring the desktop client's badges:
    /// 住宅 (residential) / 机房 (datacenter) / 移动 (mobile network),
    /// plus a 干净/代理 trust level.
    pub fn quality_type(&self) -> &'static str {
        if self.mobile {
            "移动网络"
        } else if self.hosting {
            "机房/IDC"
        } else if !self.isp.is_empty() || !self.org.is_empty() {
            "住宅"
        } else {
            "未知"
        }
    }

    pub fn quality_level(&self) -> &'static str {
        if self.proxy {
            "风险:代理"
        } else {
            "干净"
        }
    }
}

#[derive(Default)]
pub struct History {
    pub up: Vec<f64>,
    pub down: Vec<f64>,
    pub peak_up: f64,
    pub peak_down: f64,
    pub total_up: f64,
    pub total_dn: f64,
    pub logs: Vec<LogEntry>,
    /// Live connection count, sampled once per connections poll and reused by
    /// /status (it used to issue a second /connections request just for this).
    pub conn_count: usize,
    pub outbound_ip: String,
    pub outbound_ip6: String,
    pub outbound_cc: String,
    pub outbound_org: String,
    pub outbound_ok: bool,
    pub ipinfo: Option<IpInfo>,
}

pub struct AppState {
    pub controller: String,
    pub ui_dir: String,
    pub data_dir: String,
    pub init_script: String,
    pub secret: Option<String>,
    pub hist: Mutex<History>,
    /// Raw syslog lines for the LuCI log page; byte-capped and file-backed.
    pub log_ring: Mutex<LogRing>,
    pub dns_log: Mutex<Vec<DnsQueryEntry>>,
    /// Millis of the last request to GET /dns/queries. The DNS sampler only
    /// flips the core to log-level=debug while this is recent (the page is
    /// open) — debug mode logs every connection and would flood syslog.
    pub dns_log_active: AtomicI64,
    /// True while an IP-profile lookup is in flight. The dashboard refresh
    /// button polls this instead of holding one HTTP request open for the
    /// whole multi-source lookup.
    pub ip_refreshing: AtomicBool,
    /// Unix seconds of the last IP-profile sample (0 = never sampled).
    pub ip_sampled_at: AtomicI64,
    /// Tracks the previous core liveness in the 2 s status sampler so a
    /// staged node can be applied on any false→true transition (including a
    /// reboot or a shell-driven core restart).
    pub core_was_running: AtomicBool,
    /// Server domains of the current subscription's proxies: DNS queries for
    /// these are node-domain resolutions, i.e. they ride the proxy chain.
    pub node_domains: Mutex<std::collections::HashSet<String>>,
    /// Cross-transport event bus (WebSocket fan-out + task progress).
    pub bus: EventBus,
    /// Long-running operation registry.
    pub tasks: TaskManager,
    /// Native async probe scheduler shared by both kernels.
    pub probe: crate::probe::ProbeEngine,
    /// Latest authoritative status snapshot. REST `/status` and the WebSocket
    /// `status`/`snapshot` events both read this, so no two views can disagree.
    latest: tokio::sync::watch::Sender<Arc<Value>>,
    snapshot_at: AtomicI64,
    /// Connected WebSocket clients (monitoring).
    pub ws_clients: AtomicUsize,
    pub started_at: i64,
    /// Random-ish identifier of this process, echoed in `hello` so clients can
    /// tell a restart (state must be re-synced) from a reconnect.
    pub boot_id: String,
    /// Serialises every read-modify-write cycle on `index.json`.
    ///
    /// The profile store is a plain JSON file, and several code paths (import,
    /// update, patch, delete, apply, and the auto-update cron) do
    /// load → modify → save without any mutual exclusion. Two concurrent
    /// writers therefore used to drop each other's changes — e.g. importing a
    /// subscription while the cron updated another one silently wiped the new
    /// profile.
    pub profiles_lock: Mutex<()>,
}

impl AppState {
    pub fn new(
        controller: String,
        ui_dir: String,
        data_dir: String,
        init_script: String,
        secret: Option<String>,
    ) -> Arc<Self> {
        let bus = EventBus::new();
        let tasks = TaskManager::new(bus.clone());
        let probe = crate::probe::ProbeEngine::new(
            controller.clone(),
            secret.clone(),
            std::path::PathBuf::from(&data_dir),
            bus.clone(),
            tasks.clone(),
        );
        let (latest, _initial_rx) = tokio::sync::watch::channel(Arc::new(json!({
            "running": false,
            "generatedAt": 0,
        })));
        Arc::new(Self {
            controller,
            ui_dir,
            data_dir,
            init_script,
            secret,
            hist: Mutex::default(),
            log_ring: Mutex::new(LogRing::load(
                std::env::var("FLCLASH_LOG_RING")
                    .ok()
                    .filter(|path| !path.is_empty())
                    .unwrap_or_else(|| crate::logring::LOG_RING_DEFAULT.to_string()),
            )),
            dns_log: Mutex::default(),
            dns_log_active: AtomicI64::new(0),
            ip_refreshing: AtomicBool::new(false),
            ip_sampled_at: AtomicI64::new(0),
            core_was_running: AtomicBool::new(false),
            node_domains: Mutex::default(),
            bus,
            tasks,
            probe,
            latest,
            snapshot_at: AtomicI64::new(0),
            ws_clients: AtomicUsize::new(0),
            started_at: now_millis(),
            boot_id: format!("{}-{}", now_millis(), std::process::id()),
            profiles_lock: Mutex::new(()),
        })
    }

    /// Current authoritative status snapshot (never blocks on the controller).
    pub fn snapshot(&self) -> Arc<Value> {
        self.latest.borrow().clone()
    }

    pub fn snapshot_age_ms(&self) -> i64 {
        let at = self.snapshot_at.load(Ordering::Relaxed);
        if at == 0 {
            i64::MAX
        } else {
            now_millis() - at
        }
    }

    /// Pushes the IP-refresh flag into the cached status immediately. REST
    /// /status serves that snapshot for up to 3 s; without this, a click on
    /// the refresh badge read the pre-click snapshot (false + old timestamp)
    /// and the dashboard declared a failure before the lookup even started.
    pub fn note_ip_refresh(&self, refreshing: bool) {
        let mut value = (*self.snapshot()).clone();
        if let Some(obj) = value.as_object_mut() {
            obj.insert("ipRefreshing".into(), serde_json::json!(refreshing));
            obj.insert(
                "ipSampledAt".into(),
                serde_json::json!(self.ip_sampled_at.load(Ordering::Relaxed)),
            );
        }
        self.publish_snapshot(value);
    }

    /// Marks the cached snapshot as just verified without re-publishing it.
    /// Used by the sampler when the payload is byte-identical.
    pub fn touch_snapshot(&self) {
        self.snapshot_at.store(now_millis(), Ordering::Relaxed);
    }

    /// Publishes a new snapshot to REST readers and WS subscribers simultaneously.
    pub fn publish_snapshot(&self, value: Value) {
        self.snapshot_at.store(now_millis(), Ordering::Relaxed);
        let value = Arc::new(value);
        let _ = self.latest.send_replace(value.clone());
        self.bus.publish("status", "status", (*value).clone());
    }

    pub fn index_path(&self) -> std::path::PathBuf {
        std::path::Path::new(&self.data_dir).join("index.json")
    }
    pub fn profiles_dir(&self) -> std::path::PathBuf {
        std::path::Path::new(&self.data_dir).join("profiles")
    }
    pub fn config_path(&self) -> std::path::PathBuf {
        std::path::Path::new(&self.data_dir).join("config.yaml")
    }
}

/// Formats a byte count the same way the Go bridge did ("1.5 MB").
pub fn human_bytes(v: i64) -> String {
    const UNIT: i64 = 1024;
    if v < UNIT {
        return format!("{} B", v);
    }
    let mut div: i64 = UNIT;
    let mut exp = 0usize;
    let mut n = v / UNIT;
    while n >= UNIT {
        div *= UNIT;
        exp += 1;
        n /= UNIT;
    }
    format!(
        "{:.1} {}B",
        v as f64 / div as f64,
        ['K', 'M', 'G', 'T', 'P', 'E'][exp]
    )
}

/// Relative-age label matching the Go bridge.
pub fn human_age(ts: i64) -> String {
    if ts == 0 {
        return "—".into();
    }
    let delta = now_secs() - ts;
    if delta < 60 {
        "刚刚".into()
    } else if delta < 3600 {
        format!("{} 分钟前", delta / 60)
    } else if delta < 86400 {
        format!("{} 小时前", delta / 3600)
    } else {
        format!("{} 天前", delta / 86400)
    }
}

pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Scans /proc for the running proxy core (`mihomo` or `sing-box`) and returns
/// its pid. Matching only "mihomo" made memory/uptime read 0 forever as soon
/// as the user switched to sing-box.
pub fn core_pid() -> u32 {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return 0;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) {
            let comm = comm.trim();
            if comm == "mihomo" || comm == "sing-box" {
                return name.parse().unwrap_or(0);
            }
        }
    }
    0
}

/// Core RSS in bytes from /proc/<pid>/status (VmRSS, kB).
pub fn rss_bytes(pid: u32) -> f64 {
    let Ok(data) = std::fs::read_to_string(format!("/proc/{}/status", pid)) else {
        return 0.0;
    };
    for line in data.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: f64 = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0.0);
            return kb * 1024.0;
        }
    }
    0.0
}

/// Core uptime in seconds from /proc/<pid>/stat starttime (CLK_TCK=100).
pub fn core_uptime(pid: u32) -> f64 {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{}/stat", pid)) else {
        return 0.0;
    };
    let Some(idx) = stat.rfind(')') else {
        return 0.0;
    };
    let fields: Vec<&str> = stat[idx + 1..].split_whitespace().collect();
    if fields.len() < 20 {
        return 0.0;
    }
    let start_ticks: f64 = fields[19].parse().unwrap_or(0.0);
    let Ok(uptime) = std::fs::read_to_string("/proc/uptime") else {
        return 0.0;
    };
    let up_sec: f64 = uptime
        .split_whitespace()
        .next()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0.0);
    (up_sec - start_ticks / 100.0).max(0.0)
}

/// First non-loopback IPv4 address, matching localIPv4() of the Go bridge.
/// std has no interface enumeration, so ask the routing table: a UDP
/// "connect" to a LAN address selects the source address without sending
/// any packet.
pub fn local_ipv4() -> String {
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("192.168.255.255:9").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                if let std::net::IpAddr::V4(v4) = addr.ip() {
                    if !v4.is_loopback() {
                        return v4.to_string();
                    }
                }
            }
        }
    }
    String::new()
}
