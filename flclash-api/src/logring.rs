//! 256 KiB file-backed ring shown by the LuCI raw-log page (`/logs/raw`).
//!
//! `logread` only keeps `system.log_size` (128 KiB by default), and procd's raw
//! core stdout/stderr floods it with uncoalesced duplicate sing-box lines when
//! an uplink blips. Core lines are therefore pushed here directly from the
//! controller `/logs` stream (`loops::record_core_log`), which already folded
//! them into 15 s buckets; `flclash-api`'s own log lines still arrive through a
//! `logread -f` tail. The ring keeps a restart-surviving window in memory and
//! mirrors it to `/var/run/flclash/logring.log`. The cap is deliberately fixed
//! at 256 KiB so a crash dump can never push storage past that budget.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

use crate::state::AppState;

pub const LOG_RING_BYTES: usize = 256 * 1024;
pub const LOG_RING_DEFAULT: &str = "/var/run/flclash/logring.log";

/// Set when core controller lines were pushed into the ring outside the syslog
/// tail loop; the single writer in `spawn` picks it up on its next 500 ms tick.
static CORE_RING_DIRTY: AtomicBool = AtomicBool::new(false);

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Beijing is UTC+8. procd does not export TZ to service processes, and
/// libc::localtime_r then falls back to UTC even though busybox `date` reads
/// /etc/TZ. Shifting the epoch before gmtime_r gives a deterministic CST
/// stamp that matches logread without depending on ambient TZ state.
const BEIJING_OFFSET_SECS: i64 = 8 * 3600;

/// Push an application log line with a real syslog prefix and a category tag.
///
/// Raw `[flclash-api] …` strings are parsed as continuations of the previous
/// syslog row by the LuCI log view, so they never appear as their own line and
/// cannot be filtered. Writing a full prefix makes update logs visible and
/// classifiable via the `profile` source filter.
pub fn push_app_log(st: &AppState, category: &str, level: &str, message: &str) {
    let message = crate::ctrl::redact_error(message);
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let raw = (secs + BEIJING_OFFSET_SECS) as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe {
        libc::gmtime_r(&raw, &mut tm);
    }
    let wday = (tm.tm_wday.max(0) as usize) % 7;
    let mon = (tm.tm_mon.max(0) as usize) % 12;
    let stamp = format!(
        "{} {} {:2} {:02}:{:02}:{:02} {}",
        WEEKDAYS[wday],
        MONTHS[mon],
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
        tm.tm_year + 1900
    );
    let facility = if level == "error" { "err" } else { "info" };
    let line = format!(
        "{} daemon.{} flclash-api[{}]: [{}] {}",
        stamp,
        facility,
        std::process::id(),
        category,
        message
    );
    st.log_ring.lock().unwrap().push(line);

    /* The built-in WebUI consumes structured `logs.append` events rather than
     * syslog text; mirror the same line there so both UIs show one entry. */
    let msg = format!("[{}] {}", category, message);
    let entry = crate::state::LogEntry {
        time: secs,
        level: level.to_string(),
        message: msg.clone(),
    };
    {
        let mut hist = st.hist.lock().unwrap();
        hist.logs.push(entry);
        if hist.logs.len() > crate::state::MAX_LOGS {
            let excess = hist.logs.len() - crate::state::MAX_LOGS;
            hist.logs.drain(..excess);
        }
    }
    st.bus.publish(
        "logs",
        "logs.append",
        serde_json::json!({"lines": [{"time": secs, "level": level, "message": msg}]}),
    );
}

/// Formats a unix timestamp as the same `Www Mmm dd HH:MM:SS YYYY` prefix
/// `logread` emits, using Beijing time (UTC+8).
fn beijing_stamp(secs: i64) -> String {
    let raw = (secs + BEIJING_OFFSET_SECS) as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe {
        libc::gmtime_r(&raw, &mut tm);
    }
    let wday = (tm.tm_wday.max(0) as usize) % 7;
    let mon = (tm.tm_mon.max(0) as usize) % 12;
    format!(
        "{} {} {:2} {:02}:{:02}:{:02} {}",
        WEEKDAYS[wday],
        MONTHS[mon],
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
        tm.tm_year + 1900
    )
}

/// Synthetic row written when a burst of identical sing-box dial errors was
/// folded by the syslog ring gate.
fn ring_summary_line(now: i64, signature: &str, count: u64) -> String {
    let signature: String = signature.chars().take(300).collect();
    format!(
        "{} daemon.warn flclash-api[{}]: [log] 5 秒内已折叠 {} 条同类 sing-box 错误: {}",
        beijing_stamp(now),
        std::process::id(),
        count,
        signature
    )
}

pub struct LogRing {
    path: PathBuf,
    lines: VecDeque<String>,
    bytes: usize,
    existed: bool,
}

impl LogRing {
    pub fn load(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let existed = path.exists();
        let mut ring = Self {
            path,
            lines: VecDeque::new(),
            bytes: 0,
            existed,
        };
        if let Ok(text) = fs::read_to_string(&ring.path) {
            for line in text.lines() {
                ring.push(line.to_string());
            }
        }
        ring
    }

    pub fn push(&mut self, line: String) {
        if line.is_empty() {
            return;
        }
        let mut line = line;
        if line.len() + 1 > LOG_RING_BYTES {
            line.truncate(LOG_RING_BYTES - 1);
        }
        let cost = line.len() + 1;
        while self.bytes + cost > LOG_RING_BYTES {
            let Some(front) = self.lines.pop_front() else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(front.len() + 1);
        }
        self.bytes += cost;
        self.lines.push_back(line);
    }

    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// True when a ring file existed at startup. An existing empty file is the
    /// "cleared by the user" marker, so it must not be re-seeded from `logread`.
    pub fn existed(&self) -> bool {
        self.existed
    }

    pub fn clear(&mut self) {
        self.lines.clear();
        self.bytes = 0;
        self.existed = true;
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn limit(&self) -> usize {
        LOG_RING_BYTES
    }

    /// Case-insensitive source and keyword filter over the newest lines.
    pub fn filtered_tail(&self, max: usize, keyword: &str, source: &str) -> Vec<String> {
        let keyword = keyword.to_ascii_lowercase();
        let mut out = Vec::new();
        for line in self.lines.iter().rev() {
            if !source_matches(line, source) {
                continue;
            }
            if !keyword.is_empty() && !line.to_ascii_lowercase().contains(&keyword) {
                continue;
            }
            out.push(line.clone());
            if out.len() >= max {
                break;
            }
        }
        out.reverse();
        out
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    pub fn snapshot(&self) -> (PathBuf, Vec<String>) {
        (self.path.clone(), self.lines.iter().cloned().collect())
    }

    #[allow(dead_code)] // kept for the ring snapshot tests
    pub fn persist(&self) -> std::io::Result<()> {
        let lines: Vec<String> = self.lines.iter().cloned().collect();
        write_snapshot(&self.path, &lines)
    }
}

pub(crate) fn write_snapshot(path: &std::path::Path, lines: &[String]) -> std::io::Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    fs::create_dir_all(parent)?;
    let tmp = path.with_extension("tmp");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    for line in lines {
        file.write_all(line.as_bytes())?;
        file.write_all(b"\n")?;
    }
    file.flush()?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn source_matches(line: &str, source: &str) -> bool {
    // `all` is the default and the common case. Do not allocate a lowercased
    // copy of every line in a 256 KiB ring just to answer "yes".
    if source == "all" {
        return true;
    }
    let lower = line.to_ascii_lowercase();
    match source {
        "api" => lower.contains("flclash-api"),
        "core" => {
            lower.contains("sing-box") || lower.contains("flclash-core") || lower.contains("flclash-api")
        }
        "profile" => lower.contains("[profile."),
        _ => true,
    }
}

fn accepted(line: &str) -> bool {
    // Syslog tail only carries flclash-api's own lines now. Raw sing-box lines
    // (if core_log_syslog=1 forwards procd stdout/stderr to syslog) are skipped
    // here because the controller stream already supplies them, folded.
    line.to_ascii_lowercase().contains("flclash")
}

fn format_core_ring_line(now: i64, level: &str, message: &str) -> String {
    let prio = match level.to_ascii_lowercase().as_str() {
        "error" | "err" | "fatal" | "critical" => "err",
        "warn" | "warning" => "warn",
        "info" => "info",
        "debug" => "debug",
        _ => "notice",
    };
    let message = crate::ctrl::redact_error(message.trim_end_matches('\r'));
    format!(
        "{} daemon.{} flclash-core[{}]: {}",
        beijing_stamp(now),
        prio,
        std::process::id(),
        message
    )
}

/// Append an already-coalesced controller core line into the log ring.
/// Keeps the LuCI raw-log page populated with folded sing-box logs even while
/// procd discards sing-box's duplicate stderr/stdout stream.
pub fn push_core_log(st: &AppState, now: i64, level: &str, message: &str) {
    let line = format_core_ring_line(now, level, message);
    st.log_ring.lock().unwrap().push(line);
    CORE_RING_DIRTY.store(true, Ordering::Relaxed);
}

#[allow(dead_code)] // kept for the ring snapshot tests
fn ring_path() -> PathBuf {
    std::env::var("FLCLASH_LOG_RING")
        .ok()
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(LOG_RING_DEFAULT))
}

async fn seed(st: &AppState) {
    let Some(output) = Command::new("logread")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .output()
        .await
        .ok()
    else {
        return;
    };
    let snap = {
        let mut ring = st.log_ring.lock().unwrap();
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if accepted(line) {
                ring.push(line.to_string());
            }
        }
        if ring.is_empty() {
            None
        } else {
            Some(ring.snapshot())
        }
    };
    if let Some((path, lines)) = snap {
        let _ = tokio::task::spawn_blocking(move || write_snapshot(&path, &lines)).await;
    }
}

/// Follow syslog forever: filter the pages we show, add to the byte ring and
/// mirror it at most every 500 ms so a crash loses no more than half a second.
pub fn spawn(st: Arc<AppState>) {
    tokio::spawn(async move {
        let should_seed = {
            let ring = st.log_ring.lock().unwrap();
            ring.is_empty() && !ring.existed()
        };
        if should_seed {
            seed(&st).await;
        }

        let mut gate = crate::logstorm::RingGate::new(15);
        loop {
            let mut cmd = Command::new("logread");
            cmd.arg("-f")
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .stdin(std::process::Stdio::null())
                .kill_on_drop(true);
            let Ok(mut child) = cmd.spawn() else {
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            };
            let Some(stdout) = child.stdout.take() else {
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            };
            let mut lines = BufReader::new(stdout).lines();
            let mut dirty = false;
            let mut ticker = tokio::time::interval(Duration::from_millis(500));
            loop {
                tokio::select! {
                    line = lines.next_line() => {
                        let Ok(Some(line)) = line else { break };
                        if !accepted(&line) {
                            continue;
                        }
                        let now = crate::state::now_secs();
                        if gate.admit(&line, now) {
                            st.log_ring.lock().unwrap().push(line);
                            dirty = true;
                        }
                    }
                    _ = ticker.tick() => {
                        let now = crate::state::now_secs();
                        let due = gate.flush_due(now);
                        if !due.is_empty() {
                            let mut ring = st.log_ring.lock().unwrap();
                            for (signature, count) in due {
                                ring.push(ring_summary_line(now, &signature, count));
                            }
                            dirty = true;
                        }
                        if CORE_RING_DIRTY.swap(false, Ordering::Relaxed) {
                            dirty = true;
                        }
                        if dirty {
                            let (path, snap) = st.log_ring.lock().unwrap().snapshot();
                            dirty = false;
                            let _ = tokio::task::spawn_blocking(move || write_snapshot(&path, &snap)).await;
                        }
                    }
                }
            }
            let _ = child.kill().await;
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beijing_stamp_is_eight_hours_ahead_of_utc() {
        let secs: i64 = 1_760_000_000;
        let mut utc: libc::tm = unsafe { std::mem::zeroed() };
        let mut bj: libc::tm = unsafe { std::mem::zeroed() };
        unsafe {
            libc::gmtime_r(&(secs as libc::time_t), &mut utc);
            libc::gmtime_r(&((secs + BEIJING_OFFSET_SECS) as libc::time_t), &mut bj);
        }
        let diff = (bj.tm_hour + bj.tm_mday * 24)
            .wrapping_sub(utc.tm_hour + utc.tm_mday * 24)
            .rem_euclid(24);
        assert_eq!(diff, 8, "log prefixes must use Beijing time (UTC+8)");
    }

    #[test]
    fn byte_cap_evicts_oldest_first() {
        let mut ring = LogRing::load("/tmp/flclash-logring-unit-missing");
        let line = "x".repeat(1024);
        for _ in 0..(LOG_RING_BYTES / 1024 + 2) {
            ring.push(line.clone());
        }
        assert!(ring.bytes() <= LOG_RING_BYTES);
        assert!(!ring.is_empty());
    }

    #[test]
    fn clear_survives_reload_as_an_empty_store() {
        let path = std::env::temp_dir().join(format!("flclash-logring-clear-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        let mut ring = LogRing::load(&path);
        ring.push("Sun Nov 29 13:00:00 2026 daemon.err sing-box[1]: ERROR old".into());
        ring.persist().unwrap();
        ring.clear();
        ring.persist().unwrap();
        let reloaded = LogRing::load(&path);
        assert!(reloaded.is_empty());
        assert!(reloaded.existed());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn filters_newest_tail() {
        let mut ring = LogRing::load("/tmp/flclash-logring-unit-missing");
        ring.push("Sun Nov 29 13:00:00 2026 daemon.err sing-box[1]: ERROR fakeip".into());
        ring.push("Sun Nov 29 13:00:01 2026 user.notice flclash-api[2]: started".into());
        let core = ring.filtered_tail(1, "fakeip", "core");
        assert_eq!(core.len(), 1);
        assert!(core[0].contains("sing-box"));
        let api = ring.filtered_tail(1, "started", "api");
        assert_eq!(api.len(), 1);
        assert!(api[0].contains("flclash-api"));
    }

    #[test]
    fn raw_sing_box_syslog_lines_are_skipped_by_tail() {
        assert!(accepted("Thu Dec 24 19:20:00 2026 daemon.err flclash-api[2]: [log] ok"));
        assert!(!accepted("Thu Dec 24 19:20:00 2026 daemon.err sing-box[1]: ERROR raw duplicate"));
        assert!(!accepted("Thu Dec 24 19:20:00 2026 daemon.err kernel: NET_RX softirq"));
    }

    #[test]
    fn core_ring_line_format_matches_luci_parser() {
        let line = format_core_ring_line(
            1_760_000_000,
            "warning",
            "ERROR outbound/vmess: dial tcp example.invalid:443: i/o timeout\r",
        );
        assert!(line.contains(" daemon.warn flclash-core["), "{line}");
        assert!(line.ends_with("dial tcp example.invalid:443: i/o timeout"), "{line}");
        let err_line = format_core_ring_line(1_760_000_000, "error", "outbound fatal");
        assert!(err_line.contains(" daemon.err flclash-core["), "{err_line}");
        assert!(source_matches(&line, "core"));
        assert!(!source_matches(&line, "api"));
    }
}
