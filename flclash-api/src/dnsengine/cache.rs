//! TTL cache with optimistic (stale-while-refresh) serving.
//!
//! Mirrors AtomDNS's "global cache + lazy cache" behaviour: a fresh entry is
//! answered directly, an expired entry inside the lazy window is answered
//! with its TTL aged down to zero while the caller refreshes it in the
//! background. Answers carry their original wire bytes; only TTLs are
//! adjusted, so EDNS0/DNSSEC payloads survive unchanged.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::wire;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// 0 = domestic, 1 = foreign. Answers from different groups never mix.
    pub group: u8,
}

#[derive(Clone)]
struct Entry {
    response: Vec<u8>,
    stored: Instant,
    expires: Instant,
    stale_until: Instant,
    seq: u64,
}

#[derive(Default)]
struct Inner {
    map: HashMap<Key, Entry>,
    order: BTreeMap<u64, Key>,
    next_seq: u64,
}

#[derive(Default)]
pub struct Stats {
    pub hits: AtomicU64,
    pub stale_hits: AtomicU64,
    pub misses: AtomicU64,
    pub inserts: AtomicU64,
    pub evictions: AtomicU64,
}

pub enum Lookup {
    /// Expired but inside the lazy window: serve and refresh in the caller.
    Stale(Vec<u8>),
    Fresh(Vec<u8>),
    Miss,
}

pub struct Cache {
    inner: Mutex<Inner>,
    capacity: AtomicUsize,
    pub stats: Stats,
}

impl Cache {
    pub fn new(capacity: usize) -> Cache {
        Cache {
            inner: Mutex::new(Inner::default()),
            capacity: AtomicUsize::new(capacity.clamp(64, 500_000)),
            stats: Stats::default(),
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity.load(Ordering::Relaxed)
    }

    pub fn set_capacity(&self, capacity: usize) {
        self.capacity
            .store(capacity.clamp(64, 500_000), Ordering::Relaxed);
    }

    pub fn len(&self) -> usize {
        self.inner.lock().map(|inner| inner.map.len()).unwrap_or(0)
    }

    // Used by unit tests and kept as the single-key public helper; the DNS
    // answer path calls `lookup_any` to count multi-group checks once.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn lookup(&self, key: &Key) -> Lookup {
        self.lookup_at(key, Instant::now(), true)
    }

    /// Look up several candidate keys for one DNS question and record a
    /// single cache outcome (one hit, one stale hit or one miss) regardless
    /// of how many candidate groups were checked internally.
    pub fn lookup_any(&self, keys: &[Key]) -> (Option<usize>, Lookup) {
        let now = Instant::now();
        for (index, key) in keys.iter().enumerate() {
            let found = self.lookup_at(key, now, false);
            if !matches!(found, Lookup::Miss) {
                match &found {
                    Lookup::Fresh(_) => {
                        self.stats.hits.fetch_add(1, Ordering::Relaxed);
                    }
                    Lookup::Stale(_) => {
                        self.stats.stale_hits.fetch_add(1, Ordering::Relaxed);
                    }
                    Lookup::Miss => {}
                }
                return (Some(index), found);
            }
        }
        self.stats.misses.fetch_add(1, Ordering::Relaxed);
        (None, Lookup::Miss)
    }

    fn lookup_at(&self, key: &Key, now: Instant, count_stats: bool) -> Lookup {
        let Ok(inner) = self.inner.lock() else {
            return Lookup::Miss;
        };
        let Some(entry) = inner.map.get(key) else {
            if count_stats {
                self.stats.misses.fetch_add(1, Ordering::Relaxed);
            }
            return Lookup::Miss;
        };
        let elapsed = now.saturating_duration_since(entry.stored);
        let mut response = entry.response.clone();
        wire::age_response(&mut response, elapsed.as_secs());
        if now < entry.expires {
            if count_stats {
                self.stats.hits.fetch_add(1, Ordering::Relaxed);
            }
            Lookup::Fresh(response)
        } else if now < entry.stale_until {
            if count_stats {
                self.stats.stale_hits.fetch_add(1, Ordering::Relaxed);
            }
            Lookup::Stale(response)
        } else {
            if count_stats {
                self.stats.misses.fetch_add(1, Ordering::Relaxed);
            }
            Lookup::Miss
        }
    }

    /// Upper bound for fresh TTL and, independently, for the stale-while-
    /// refresh window (`CACHE_TTL_CAP` = 120 s each, so an entry can live at
    /// most 240 s total). A short fresh cap still prevents dead CDN A records
    /// from being served as fresh for minutes.
    pub const CACHE_TTL_CAP: Duration = Duration::from_secs(120);

    /// TTL comes from the answer section; empty/NXDOMAIN answers get a short
    /// negative TTL so a temporary failure is not pinned for minutes.
    ///
    /// Fresh TTL is capped at `CACHE_TTL_CAP`; the lazy (stale) window is
    /// `lazy_ttl` clamped to `CACHE_TTL_CAP` measured AFTER expiry. Previously
    /// it was computed as `CAP - ttl`, which squeezed lazy to zero for every
    /// record with an upstream TTL >= 120 s and turned SWR into a hard miss.
    pub fn store(&self, key: Key, response: Vec<u8>, lazy_ttl: Duration) {
        let ttl = wire::min_ttl(&response)
            .map(|ttl| ttl as u64)
            .unwrap_or(30)
            .clamp(1, Self::CACHE_TTL_CAP.as_secs());
        let ttl = Duration::from_secs(ttl);
        let lazy = lazy_ttl.min(Self::CACHE_TTL_CAP);
        self.store_for(key, response, ttl, lazy);
    }

    fn store_for(&self, key: Key, response: Vec<u8>, ttl: Duration, lazy_ttl: Duration) {
        let capacity = self.capacity.load(Ordering::Relaxed);
        if capacity == 0 {
            return;
        }
        let now = Instant::now();
        // Defence in depth: store_for is also reachable from tests and future
        // callers with explicit durations, so clamp here as well.
        let ttl = ttl.min(Self::CACHE_TTL_CAP);
        let lazy = lazy_ttl.min(Self::CACHE_TTL_CAP);
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        // Replace: drop the old ordering slot so the key never occupies two.
        if let Some(old) = inner.map.remove(&key) {
            inner.order.remove(&old.seq);
        }
        let seq = inner.next_seq;
        inner.next_seq = inner.next_seq.wrapping_add(1);
        inner.map.insert(
            key.clone(),
            Entry {
                response,
                stored: now,
                expires: now + ttl,
                stale_until: now + ttl + lazy,
                seq,
            },
        );
        inner.order.insert(seq, key);
        self.stats.inserts.fetch_add(1, Ordering::Relaxed);

        // Keep the map at most ~10% over capacity to avoid an eviction scan on
        // every single insert once full.
        let hard_limit = capacity + capacity / 10 + 1;
        while inner.map.len() > hard_limit {
            let Some((seq, key)) = inner.order.pop_first() else {
                break;
            };
            inner.map.remove(&key);
            let _ = seq;
            self.stats.evictions.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn flush(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.map.clear();
            inner.order.clear();
        }
    }

    pub fn snapshot(&self) -> serde_json::Value {
        let entries = self.len();
        let hits = self.stats.hits.load(Ordering::Relaxed);
        let stale = self.stats.stale_hits.load(Ordering::Relaxed);
        let misses = self.stats.misses.load(Ordering::Relaxed);
        let total = hits + stale + misses;
        serde_json::json!({
            "entries": entries,
            "capacity": self.capacity(),
            "hits": hits,
            "stale_hits": stale,
            "misses": misses,
            "inserts": self.stats.inserts.load(Ordering::Relaxed),
            "evictions": self.stats.evictions.load(Ordering::Relaxed),
            "hit_rate": if total > 0 { (hits + stale) as f64 / total as f64 } else { 0.0 },
        })
    }

    #[cfg(test)]
    fn store_aged(
        &self,
        key: Key,
        response: Vec<u8>,
        stored_ago: Duration,
        ttl: Duration,
        lazy: Duration,
    ) {
        self.store_for(key.clone(), response, ttl, lazy);
        if let Ok(mut inner) = self.inner.lock() {
            if let Some(entry) = inner.map.get_mut(&key) {
                entry.stored = Instant::now() - stored_ago;
                entry.expires = entry.stored + ttl;
                entry.stale_until = entry.stored + ttl + lazy;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(ttl: u32) -> Vec<u8> {
        let mut packet = wire::make_query(1, "example.com", wire::TYPE_A);
        let question_end = wire::parse_query(&packet).unwrap().question_end;
        packet.truncate(question_end);
        packet[2] = 0x81;
        packet[3] = 0x80;
        packet[6..8].copy_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&[0xc0, 0x0c]);
        packet.extend_from_slice(&wire::TYPE_A.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&ttl.to_be_bytes());
        packet.extend_from_slice(&4u16.to_be_bytes());
        packet.extend_from_slice(&[1, 2, 3, 4]);
        packet
    }

    fn key() -> Key {
        Key {
            name: "example.com".into(),
            qtype: wire::TYPE_A,
            qclass: 1,
            group: 0,
        }
    }

    #[test]
    fn fresh_stale_and_expired_windows() {
        let cache = Cache::new(16);
        cache.store_aged(
            key(),
            response(60),
            Duration::ZERO,
            Duration::from_secs(60),
            Duration::from_secs(604_800),
        );
        assert!(matches!(cache.lookup(&key()), Lookup::Fresh(_)));

        cache.flush();
        cache.store_aged(
            key(),
            response(60),
            Duration::from_secs(120),
            Duration::from_secs(60),
            Duration::from_secs(3600),
        );
        match cache.lookup(&key()) {
            Lookup::Stale(packet) => assert_eq!(wire::min_ttl(&packet), Some(0)),
            _ => panic!("expected stale"),
        }

        cache.flush();
        cache.store_aged(
            key(),
            response(60),
            Duration::from_secs(10_000),
            Duration::from_secs(60),
            Duration::from_secs(3600),
        );
        assert!(matches!(cache.lookup(&key()), Lookup::Miss));
    }

    #[test]
    fn store_caps_fresh_and_lazy_windows_independently() {
        // Upstream advertises a 1-hour TTL; caller asks for a 7-day lazy window.
        // Fresh TTL stays capped at 120 s and the stale window gets its own
        // bounded 120 s after expiry (total <= 240 s), never squeezing lazy to 0.
        let cache = Cache::new(16);
        cache.store(key(), response(3600), Duration::from_secs(604_800));
        let inner = cache.inner.lock().unwrap();
        let entry = inner.map.get(&key()).unwrap();
        let fresh = entry.expires.saturating_duration_since(entry.stored);
        let total = entry.stale_until.saturating_duration_since(entry.stored);
        assert_eq!(fresh, Cache::CACHE_TTL_CAP, "fresh TTL clamped to the full cap");
        assert_eq!(
            total,
            Cache::CACHE_TTL_CAP * 2,
            "lazy window is independent of fresh TTL and bounded by CAP"
        );
        drop(inner);
        cache.store_aged(
            key(),
            response(3600),
            Duration::from_secs(150),
            Cache::CACHE_TTL_CAP,
            Cache::CACHE_TTL_CAP,
        );
        assert!(
            matches!(cache.lookup(&key()), Lookup::Stale(_)),
            "long-TTL record must serve stale inside the lazy window"
        );
    }

    #[test]
    fn lookup_any_counts_one_outcome_per_question() {
        let cache = Cache::new(16);
        let mut k1 = key();
        k1.group = 1;
        let miss_keys = vec![key(), k1.clone()];
        let (idx, res) = cache.lookup_any(&miss_keys);
        assert_eq!(idx, None);
        assert!(matches!(res, Lookup::Miss));
        assert_eq!(cache.stats.misses.load(Ordering::Relaxed), 1);
        cache.store(k1.clone(), response(60), Duration::from_secs(30));
        let (idx, res) = cache.lookup_any(&[key(), k1]);
        assert_eq!(idx, Some(1));
        assert!(matches!(res, Lookup::Fresh(_)));
        assert_eq!(cache.stats.hits.load(Ordering::Relaxed), 1);
        assert_eq!(cache.stats.misses.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn aging_decrements_ttl() {
        let cache = Cache::new(16);
        cache.store_aged(
            key(),
            response(120),
            Duration::from_secs(30),
            Duration::from_secs(120),
            Duration::ZERO,
        );
        match cache.lookup(&key()) {
            Lookup::Fresh(packet) => assert_eq!(wire::min_ttl(&packet), Some(90)),
            _ => panic!("expected fresh"),
        }
    }

    #[test]
    fn evicts_oldest_when_over_capacity() {
        let cache = Cache::new(64);
        for index in 0..200u16 {
            let key = Key {
                name: format!("host{index}.example"),
                qtype: wire::TYPE_A,
                qclass: 1,
                group: 0,
            };
            cache.store(key, response(60), Duration::ZERO);
        }
        assert!(cache.len() <= 64 + 64 / 10 + 1);
        assert!(cache.stats.evictions.load(Ordering::Relaxed) > 0);
    }
}
