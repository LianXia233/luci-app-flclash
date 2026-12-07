//! Query audit ring and runtime counters.
//!
//! Kept in memory (a bounded ring) exactly like AtomDNS's audit buffer: the
//! engine is a DNS front-end, and writing a line per query to flash would
//! wear the overlay out. `/dns/queries` serves the ring; `/dns/engine/status`
//! serves the counters.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use serde::Serialize;

const MAX_RECORDS: usize = 4096;
const QPS_WINDOW_SECS: usize = 60;

#[derive(Clone, Serialize)]
pub struct QueryRecord {
    pub ts: i64,
    pub client: String,
    pub domain: String,
    pub qtype: String,
    #[serde(skip)]
    #[allow(dead_code)]
    pub qtype_num: u16,
    /// direct | proxy | block | error
    pub group: String,
    pub rule: String,
    pub upstream: String,
    pub latency_ms: u64,
    pub rcode: u8,
    pub cached: bool,
    pub stale: bool,
    pub transport: String,
    pub answers: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Default)]
pub struct Counters {
    pub total: AtomicU64,
    pub blocked: AtomicU64,
    pub domestic: AtomicU64,
    pub foreign: AtomicU64,
    pub cached: AtomicU64,
    pub stale: AtomicU64,
    pub failed: AtomicU64,
}

struct Inner {
    records: VecDeque<QueryRecord>,
    /// (unix_secs, count) buckets for the last minute.
    buckets: VecDeque<(i64, u64)>,
}

pub struct Audit {
    inner: Mutex<Inner>,
    pub counters: Counters,
    started: std::time::Instant,
}

impl Audit {
    pub fn new() -> Audit {
        Audit {
            inner: Mutex::new(Inner {
                records: VecDeque::new(),
                buckets: VecDeque::new(),
            }),
            counters: Counters::default(),
            started: std::time::Instant::now(),
        }
    }

    pub fn record(&self, record: QueryRecord) {
        self.counters.total.fetch_add(1, Ordering::Relaxed);
        if record.group == "block" {
            self.counters.blocked.fetch_add(1, Ordering::Relaxed);
        } else if record.group == "proxy" {
            self.counters.foreign.fetch_add(1, Ordering::Relaxed);
        } else if record.group == "direct" {
            self.counters.domestic.fetch_add(1, Ordering::Relaxed);
        }
        if record.cached {
            self.counters.cached.fetch_add(1, Ordering::Relaxed);
        }
        if record.stale {
            self.counters.stale.fetch_add(1, Ordering::Relaxed);
        }
        if record.group == "error" {
            self.counters.failed.fetch_add(1, Ordering::Relaxed);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if let Ok(mut inner) = self.inner.lock() {
            inner.records.push_front(record);
            if inner.records.len() > MAX_RECORDS {
                inner.records.pop_back();
            }
            if let Some((stamp, count)) = inner.buckets.back_mut() {
                if *stamp == now {
                    *count += 1;
                } else {
                    inner.buckets.push_back((now, 1));
                }
            } else {
                inner.buckets.push_back((now, 1));
            }
            while inner.buckets.len() > QPS_WINDOW_SECS {
                inner.buckets.pop_front();
            }
        }
    }

    pub fn queries(&self, limit: usize, filter: &str) -> Vec<QueryRecord> {
        let limit = limit.clamp(1, MAX_RECORDS);
        let filter = filter.trim().to_ascii_lowercase();
        let Ok(inner) = self.inner.lock() else {
            return Vec::new();
        };
        inner
            .records
            .iter()
            .filter(|record| {
                filter.is_empty()
                    || record.domain.to_ascii_lowercase().contains(&filter)
                    || record.client.contains(&filter)
                    || record.upstream.to_ascii_lowercase().contains(&filter)
                    || record.answers.iter().any(|answer| answer.contains(&filter))
            })
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn clear(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.records.clear();
        }
    }

    pub fn snapshot(&self) -> serde_json::Value {
        let (records, qps, recent) = {
            let Ok(inner) = self.inner.lock() else {
                return serde_json::json!({"records": 0});
            };
            let recent = inner.buckets.back().map(|(_, count)| *count).unwrap_or(0);
            let qps: u64 = inner.buckets.iter().map(|(_, count)| *count).sum::<u64>()
                / inner.buckets.len().max(1) as u64;
            (inner.records.len(), qps, recent)
        };
        serde_json::json!({
            "records": records,
            "capacity": MAX_RECORDS,
            "qps_avg": qps,
            "qps_last_second": recent,
            "uptime_seconds": self.started.elapsed().as_secs(),
            "total": self.counters.total.load(Ordering::Relaxed),
            "blocked": self.counters.blocked.load(Ordering::Relaxed),
            "domestic": self.counters.domestic.load(Ordering::Relaxed),
            "foreign": self.counters.foreign.load(Ordering::Relaxed),
            "cached": self.counters.cached.load(Ordering::Relaxed),
            "stale": self.counters.stale.load(Ordering::Relaxed),
            "failed": self.counters.failed.load(Ordering::Relaxed),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(domain: &str, group: &str) -> QueryRecord {
        QueryRecord {
            ts: 1,
            client: "127.0.0.1".into(),
            domain: domain.into(),
            qtype: "A".into(),
            qtype_num: 1,
            group: group.into(),
            rule: String::new(),
            upstream: "udp://1.1.1.1".into(),
            latency_ms: 5,
            rcode: 0,
            cached: false,
            stale: false,
            transport: "udp".into(),
            answers: vec!["1.2.3.4".into()],
            error: String::new(),
        }
    }

    #[test]
    fn ring_filters_and_counts() {
        let audit = Audit::new();
        audit.record(record("a.example", "direct"));
        audit.record(record("b.example", "proxy"));
        assert_eq!(audit.queries(10, "").len(), 2);
        assert_eq!(audit.queries(10, "b.example").len(), 1);
        assert_eq!(audit.queries(10, "1.2.3.4").len(), 2);
        let snapshot = audit.snapshot();
        assert_eq!(snapshot["total"], 2);
        assert_eq!(snapshot["domestic"], 1);
        assert_eq!(snapshot["foreign"], 1);
    }

    #[test]
    fn ring_is_bounded() {
        let audit = Audit::new();
        for index in 0..MAX_RECORDS + 100 {
            audit.record(record(&format!("h{index}.example"), "direct"));
        }
        assert_eq!(audit.queries(MAX_RECORDS + 999, "").len(), MAX_RECORDS);
    }
}
