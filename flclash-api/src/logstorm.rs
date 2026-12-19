//! Log-storm coalescing for sing-box connection errors.
//!
//! A short upstream outage makes every proxied and direct flow emit a
//! `connection: open connection to <ip>:<port> ... i/o timeout` line at once
//! (hundreds per minute). Left unfiltered this floods the WebSocket log stream
//! and fills the 256 KiB syslog ring with near-identical rows, evicting the
//! API/profile logs that actually explain what happened.
//!
//! Only repetitive dial errors are coalesced, keyed by a normalized signature
//! (IPs, ports, message IDs and durations stripped). The first occurrence of
//! each signature is emitted immediately; repeats inside the window are
//! counted, and a single summary line with the count is emitted when the
//! window closes. Rare errors (DNS exchange failures, TLS errors, API logs)
//! pass through untouched.

use std::collections::HashMap;
use std::sync::OnceLock;

use regex::Regex;

const DIAL_ERROR_MARKERS: [&str; 6] = [
    "i/o timeout",
    "connection refused",
    "connection reset",
    "no route to host",
    "network is unreachable",
    "unexpected eof",
];

fn ansi_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\x1b\[[0-9;]*m").unwrap())
}

fn syslog_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?:[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\d{4}\s+\S+\s+[^:]+:\s*)").unwrap()
    })
}

fn level_tag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:ERROR|WARN|WARNING|INFO|DEBUG)\[\d+\]\s*").unwrap())
}

fn msg_bracket_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\[\d+\s+[0-9.]+m?s\]\s*").unwrap())
}

fn ipv4_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap())
}

fn ipv6_port_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\[[0-9A-Fa-f:]{2,}\]:\d+").unwrap())
}

fn ipv6_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\[[0-9A-Fa-f:]{2,}\]").unwrap())
}

fn host_port_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b[A-Za-z0-9][A-Za-z0-9.-]*:\d{1,5}\b").unwrap())
}

fn whitespace_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s+").unwrap())
}

/// Strips syslog / sing-box line prefixes and normalizes volatile tokens so
/// repeated dial errors from one burst share a single signature. Returns
/// `None` for any line that is not a repetitive connection dial error.
pub fn connection_error_signature(payload: &str) -> Option<String> {
    let cleaned = ansi_re().replace_all(payload, "");
    let mut text = syslog_prefix_re().replace(&cleaned, "").trim().to_string();
    for _ in 0..4 {
        let after_tag = level_tag_re().replace(&text, "").to_string();
        let after_id = msg_bracket_re().replace(&after_tag, "").to_string();
        if after_id == text {
            break;
        }
        text = after_id;
    }
    let lower = text.to_ascii_lowercase();
    if !lower.contains("connection: open connection to ") {
        return None;
    }
    if !DIAL_ERROR_MARKERS.iter().any(|marker| lower.contains(marker)) {
        return None;
    }
    let normalized = ipv6_port_re().replace_all(&text, "[<ip>]:<port>");
    let normalized = ipv4_re().replace_all(&normalized, "<ip>");
    let normalized = ipv6_re().replace_all(&normalized, "[<ip>]");
    let normalized = host_port_re().replace_all(&normalized, "<host>:<port>");
    let normalized = whitespace_re().replace_all(&normalized, " ");
    Some(normalized.trim().to_string())
}

#[derive(Debug, Clone)]
pub struct EmittedLine {
    pub level: String,
    pub message: String,
    pub category: String,
    /// Number of repeats hidden behind this summary line (0 for raw lines).
    pub collapsed: u64,
}

struct Bucket {
    window_start_ms: i64,
    sample: String,
    level: String,
    category: String,
    count: u64,
}

const MAX_ACTIVE_SIGNATURES: usize = 128;

/// Stream coalescer used by the /logs sampler (structured history + WS).
pub struct Coalescer {
    window_ms: i64,
    active: HashMap<String, Bucket>,
}

impl Coalescer {
    pub fn new(window_ms: i64) -> Self {
        Self {
            window_ms: window_ms.max(500),
            active: HashMap::new(),
        }
    }

    fn summary(bucket: &Bucket, window_ms: i64) -> EmittedLine {
        let secs = window_ms as f64 / 1000.0;
        EmittedLine {
            level: bucket.level.clone(),
            message: format!(
                "{}（{}s 内同类错误共 {} 次，已折叠 {} 条）",
                bucket.sample,
                if (secs.fract() - 0.0).abs() < f64::EPSILON {
                    format!("{}", secs as i64)
                } else {
                    format!("{:.1}", secs)
                },
                bucket.count,
                bucket.count.saturating_sub(1)
            ),
            category: bucket.category.clone(),
            collapsed: bucket.count.saturating_sub(1),
        }
    }

    /// Feeds one log line. Returns the lines that should be shown now (empty
    /// when the line was folded into an active burst).
    pub fn ingest(
        &mut self,
        payload: &str,
        level: &str,
        category: &str,
        now_ms: i64,
    ) -> Vec<EmittedLine> {
        let Some(signature) = connection_error_signature(payload) else {
            return vec![EmittedLine {
                level: level.to_string(),
                message: payload.to_string(),
                category: category.to_string(),
                collapsed: 0,
            }];
        };
        let mut out = Vec::new();
        if let Some(bucket) = self.active.get_mut(&signature) {
            if now_ms.saturating_sub(bucket.window_start_ms) < self.window_ms {
                bucket.count += 1;
                return out;
            }
            if bucket.count > 1 {
                out.push(Self::summary(bucket, self.window_ms));
            }
            *bucket = Bucket {
                window_start_ms: now_ms,
                sample: payload.to_string(),
                level: level.to_string(),
                category: category.to_string(),
                count: 1,
            };
        } else {
            if self.active.len() >= MAX_ACTIVE_SIGNATURES {
                if let Some(oldest) = self
                    .active
                    .iter()
                    .min_by_key(|(_, bucket)| bucket.window_start_ms)
                    .map(|(key, _)| key.clone())
                {
                    self.active.remove(&oldest);
                }
            }
            self.active.insert(
                signature,
                Bucket {
                    window_start_ms: now_ms,
                    sample: payload.to_string(),
                    level: level.to_string(),
                    category: category.to_string(),
                    count: 1,
                },
            );
        }
        out.push(EmittedLine {
            level: level.to_string(),
            message: payload.to_string(),
            category: category.to_string(),
            collapsed: 0,
        });
        out
    }

    /// Emits summaries for bursts whose window has closed (called from the
    /// sampler ticker so the count appears even if no new error arrives).
    pub fn flush_due(&mut self, now_ms: i64) -> Vec<EmittedLine> {
        let window_ms = self.window_ms;
        let mut out = Vec::new();
        self.active.retain(|_, bucket| {
            if now_ms.saturating_sub(bucket.window_start_ms) >= window_ms {
                if bucket.count > 1 {
                    out.push(Self::summary(bucket, window_ms));
                }
                false
            } else {
                true
            }
        });
        out
    }
}

const MAX_RING_SIGNATURES: usize = 128;

/// Gate used by the syslog file ring: drops repeats of an active signature
/// inside the window and reports how many were folded once the window ends.
pub struct RingGate {
    window_secs: i64,
    last_kept: HashMap<String, i64>,
    suppressed: HashMap<String, u64>,
}

impl RingGate {
    pub fn new(window_secs: i64) -> Self {
        Self {
            window_secs: window_secs.max(1),
            last_kept: HashMap::new(),
            suppressed: HashMap::new(),
        }
    }

    /// Returns true when the raw line should be written to the ring.
    pub fn admit(&mut self, line: &str, now: i64) -> bool {
        let Some(signature) = connection_error_signature(line) else {
            return true;
        };
        match self.last_kept.get(&signature) {
            Some(&last) if now.saturating_sub(last) < self.window_secs => {
                *self.suppressed.entry(signature).or_insert(0) += 1;
                false
            }
            _ => {
                if self.last_kept.len() >= MAX_RING_SIGNATURES
                    && !self.last_kept.contains_key(&signature)
                {
                    if let Some(oldest) = self
                        .last_kept
                        .iter()
                        .min_by_key(|(_, ts)| **ts)
                        .map(|(key, _)| key.clone())
                    {
                        self.last_kept.remove(&oldest);
                        self.suppressed.remove(&oldest);
                    }
                }
                self.last_kept.insert(signature, now);
                true
            }
        }
    }

    /// Returns `(signature, folded_count)` pairs whose window has closed and
    /// should produce one synthetic summary line; clears their counters.
    pub fn flush_due(&mut self, now: i64) -> Vec<(String, u64)> {
        let mut due: Vec<String> = self
            .suppressed
            .iter()
            .filter(|(signature, _)| {
                self.last_kept
                    .get(*signature)
                    .map(|last| now.saturating_sub(*last) >= self.window_secs)
                    .unwrap_or(true)
            })
            .map(|(signature, _)| signature.clone())
            .collect();
        due.sort();
        let mut out = Vec::new();
        for signature in due {
            if let Some(count) = self.suppressed.remove(&signature) {
                self.last_kept.remove(&signature);
                if count > 0 {
                    out.push((signature, count));
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_ignores_ip_ids_and_duration() {
        let a = "Sat Dec 19 22:01:27 2026 daemon.err sing-box[22490]: \x1b[31mERROR\x1b[0m[4347] [354564707 5.3s] connection: open connection to 120.240.105.1:443 using outbound/vmess[🇭🇰HKG 01]: dial tcp 155.103.17.1:30001: i/o timeout";
        let b = "Sat Dec 19 22:01:28 2026 daemon.err sing-box[22490]: ERROR[4348] [2061034061 5.0s] connection: open connection to 183.232.169.181:443 using outbound/vmess[🇭🇰HKG 01]: dial tcp 155.103.17.1:30001: i/o timeout";
        let sa = connection_error_signature(a).expect("signature a");
        let sb = connection_error_signature(b).expect("signature b");
        assert_eq!(sa, sb);
        assert!(!sa.contains("120.240.105.1"));
        assert!(!sa.contains("155.103.17.1"));
        assert!(sa.contains("i/o timeout"));
    }

    #[test]
    fn non_connection_lines_are_not_coalesced() {
        assert!(connection_error_signature("dns: exchange failed for example.com. IN A: context deadline exceeded").is_none());
        assert!(connection_error_signature("[api] refreshed profile list").is_none());
        // A connection error outside the dial family also stays untouched.
        assert!(connection_error_signature("connection: inbound connection from 192.168.88.177:10598").is_none());
    }

    #[test]
    fn coalescer_emits_first_then_summary() {
        let mut c = Coalescer::new(5000);
        let line = "ERROR[1] [11 5.0s] connection: open connection to 1.2.3.4:443 using outbound/direct[DIRECT]: dial tcp 1.2.3.4:443: i/o timeout";
        let first = c.ingest(line, "warning", "dial-ipv4", 1_000);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].collapsed, 0);
        for i in 0..5 {
            assert!(c
                .ingest(line, "warning", "dial-ipv4", 1_100 + i * 100)
                .is_empty());
        }
        let due = c.flush_due(6_000);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].collapsed, 5);
        assert!(due[0].message.contains("已折叠 5 条"));
        assert!(due[0].message.contains("dial tcp 1.2.3.4:443"));
        // After the window the next line is emitted as a fresh first hit.
        let again = c.ingest(line, "warning", "dial-ipv4", 7_000);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].collapsed, 0);
    }

    #[test]
    fn coalescer_keeps_single_occurrences_invisible_to_summary() {
        let mut c = Coalescer::new(1000);
        let line = "ERROR[1] [11 5.0s] connection: open connection to 1.2.3.4:80 using outbound/direct[DIRECT]: dial tcp 1.2.3.4:80: connection refused";
        assert_eq!(c.ingest(line, "warning", "dial-ipv4", 0).len(), 1);
        assert!(c.flush_due(2_000).is_empty(), "one hit needs no summary");
    }

    #[test]
    fn ring_gate_drops_repeats_and_reports_folded_count() {
        let mut gate = RingGate::new(5);
        let line = "Sat Dec 19 22:01:27 2026 daemon.err sing-box[1]: ERROR[1] [1 5.0s] connection: open connection to 1.2.3.4:443 using outbound/vmess[HKG]: dial tcp 5.6.7.8:30001: i/o timeout";
        assert!(gate.admit(line, 100));
        for _ in 0..3 {
            assert!(!gate.admit(line, 101));
        }
        assert!(gate.flush_due(103).is_empty(), "window still open");
        let due = gate.flush_due(106);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].1, 3);
        // After flush a fresh occurrence is admitted again.
        assert!(gate.admit(line, 107));
    }
}