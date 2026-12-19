//! Failed direct-dial IP registry.
//!
//! When sing-box times out opening a DIRECT connection it logs a line like
//! `connection: open connection to 120.204.207.74:80 using
//! outbound/direct[DIRECT]: dial tcp 120.204.207.74:80: i/o timeout`. An
//! upstream that still publishes that address in a multi-A answer makes
//! every lookup hand it out again, so the same dead node is dialled over and
//! over. Recording the address here lets the DNS engine drop it from later
//! answers while at least one healthy address remains, which ends the retry
//! loop at its source instead of just muting the log.
//!
//! Only `outbound/direct` dial timeouts are recorded: a failing proxy dial
//! targets a proxy node, and a `connection refused` means the host answered
//! (just not on that port), so neither identifies an unreachable address.
//!
//! A single dead CDN address is a per-IP problem, but dozens of different
//! destinations timing out inside a few seconds means the *upstream* is down.
//! During a real WAN/5G outage every direct dial fails, so recording each one
//! would (a) drop good addresses from DNS answers, (b) push hundreds of IPs
//! into the nft escape set, and (c) keep steering LAN traffic into the proxy
//! for minutes after the uplink recovers. A rolling distinct-IP detector
//! therefore trips a short storm cooldown: the registry and nft set are
//! cleared once, and new failures are ignored until the cooldown expires.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};

use super::wire;

/// Upper bound on tracked addresses. The map is pruned lazily, so a chatty
/// router cannot grow it without bound.
const MAX_ENTRIES: usize = 4096;
/// Entries older than this are always pruned, regardless of configured TTL.
const MAX_AGE_SECS: i64 = 3600;
/// Rolling window used to tell "one dead CDN edge" from "upstream outage".
const STORM_WINDOW_SECS: i64 = 30;
/// Distinct failing destinations inside the window that trip the breaker.
/// Normal browsing may have a handful of refused IPs but should not exceed
/// this many *timed-out* direct destinations in 30 s.
const STORM_DISTINCT_THRESHOLD: usize = 12;
/// How long the registry stays paused after an outage storm is detected.
const STORM_COOLDOWN_SECS: i64 = 60;

#[derive(Default)]
struct Registry {
    entries: HashMap<IpAddr, i64>,
    /// (address, last seen unix secs) of distinct destinations failing inside
    /// the rolling window. Deduplicated by address so one dead IP retried
    /// forever never trips the global storm breaker.
    recent: Vec<(IpAddr, i64)>,
    /// Unix seconds until which recording/filtering is paused.
    outage_until: i64,
}

fn registry() -> &'static Mutex<Registry> {
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(Registry::default()))
}

/// Outcome of recording one timed-out direct destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordOutcome {
    /// Added to the active failed-address registry.
    Recorded,
    /// Ignored because a global outage cooldown is active.
    Suppressed,
    /// This failure tripped the storm breaker; registry was cleared and the
    /// caller should drop the nft escape set as well.
    Outage,
}

const FAILURE_MARKERS: [&str; 3] = ["i/o timeout", "no route to host", "network is unreachable"];

/// Splits a `dial tcp <target>:<port>: <error>` segment into the target IP and
/// the error text.
fn dial_target(segment: &str) -> Option<(IpAddr, &str)> {
    let rest = segment.trim_start();
    let (host, tail) = if let Some(stripped) = rest.strip_prefix('[') {
        let end = stripped.find(']')?;
        (&stripped[..end], stripped.get(end + 1..)?)
    } else {
        let colon = rest.find(':')?;
        (&rest[..colon], &rest[colon..])
    };
    let tail = tail.strip_prefix(':')?;
    let digits = tail
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(tail.len());
    if digits == 0 {
        return None;
    }
    let error = tail[digits..].strip_prefix(':')?;
    Some((host.parse::<IpAddr>().ok()?, error))
}

/// Extracts every destination IP that timed out (or was unreachable) on a
/// DIRECT dial. Handles both shapes sing-box emits:
///   ... open connection to 1.2.3.4:80 using outbound/direct[DIRECT]: dial tcp 1.2.3.4:80: i/o timeout
///   ... open connection to host.example:443 using outbound/direct[DIRECT]: (dial tcp 1.2.3.4:443: i/o timeout | dial tcp 5.6.7.8:443: i/o timeout)
/// A `connection refused` result means the host answered; proxy outbound
/// dials target proxy nodes, so neither yields an address here.
pub fn parse_direct_timeouts(payload: &str) -> Vec<IpAddr> {
    let lower = payload.to_ascii_lowercase();
    if !lower.contains("open connection to ") || !lower.contains("outbound/direct") {
        return Vec::new();
    }
    let mut out: Vec<IpAddr> = Vec::new();
    let mut rest = lower.as_str();
    while let Some(position) = rest.find("dial tcp ") {
        let segment = &rest[position + "dial tcp ".len()..];
        let end = segment.find(" | dial tcp ").unwrap_or(segment.len());
        if let Some((ip, error)) = dial_target(&segment[..end]) {
            let unreachable = !error.contains("connection refused")
                && FAILURE_MARKERS.iter().any(|marker| error.contains(marker));
            if unreachable && !out.contains(&ip) {
                out.push(ip);
            }
        }
        rest = &segment[end..];
    }
    if out.is_empty() && FAILURE_MARKERS.iter().any(|marker| lower.contains(marker)) {
        // Fallback for a line whose error carries no `dial tcp <ip>` segment.
        if let Some(start) = lower.find("open connection to ") {
            let target = lower[start + "open connection to ".len()..]
                .split_whitespace()
                .next()
                .unwrap_or("");
            let host = if let Some(stripped) = target.strip_prefix('[') {
                stripped.split(']').next().unwrap_or("")
            } else {
                target.rsplit_once(':').map(|(h, _)| h).unwrap_or("")
            };
            if let Ok(ip) = host.parse::<IpAddr>() {
                out.push(ip);
            }
        }
    }
    out
}

/// Records a failed direct dial at `now` (unix seconds).
///
/// Returns `Outage` when this call tripped the storm breaker: the registry has
/// already been cleared and the caller must also flush the nft escape set.
pub fn record(ip: IpAddr, now: i64) -> RecordOutcome {
    let Ok(mut reg) = registry().lock() else {
        return RecordOutcome::Suppressed;
    };
    if reg.outage_until > now {
        return RecordOutcome::Suppressed;
    }
    if reg.outage_until != 0 {
        // Cooldown elapsed: resume normal per-IP tracking.
        reg.outage_until = 0;
    }
    let cutoff = now.saturating_sub(STORM_WINDOW_SECS);
    reg.recent.retain(|(_, ts)| *ts >= cutoff);
    if let Some(entry) = reg.recent.iter_mut().find(|(seen, _)| *seen == ip) {
        entry.1 = now;
    } else {
        reg.recent.push((ip, now));
    }
    if reg.recent.len() >= STORM_DISTINCT_THRESHOLD {
        reg.entries.clear();
        reg.recent.clear();
        reg.outage_until = now.saturating_add(STORM_COOLDOWN_SECS);
        return RecordOutcome::Outage;
    }
    if reg.entries.len() >= MAX_ENTRIES {
        let old_cutoff = now.saturating_sub(MAX_AGE_SECS);
        reg.entries.retain(|_, ts| *ts > old_cutoff);
        if reg.entries.len() >= MAX_ENTRIES {
            reg.entries.clear();
        }
    }
    reg.entries.insert(ip, now);
    RecordOutcome::Recorded
}

fn is_fresh(ts: i64, now: i64, ttl_secs: u64) -> bool {
    ttl_secs > 0 && now.saturating_sub(ts) < ttl_secs as i64
}

/// Drops failed addresses from a DNS answer when at least one healthy
/// address survives. Returns `None` when the packet needs no change or a
/// global outage cooldown is active (during an outage no address is healthy,
/// so filtering would only discard usable answers).
pub fn filter_reply(packet: &[u8], now: i64, ttl_secs: u64) -> Option<Vec<u8>> {
    if ttl_secs == 0 {
        return None;
    }
    let reg = registry().lock().ok()?;
    if reg.outage_until > now || reg.entries.is_empty() {
        return None;
    }
    wire::drop_failed_addresses(packet, |ip| {
        reg.entries
            .get(&ip)
            .is_some_and(|ts| is_fresh(*ts, now, ttl_secs))
    })
}

/// Currently active failures (IP, seconds since last failure), for status.
pub fn snapshot(now: i64, ttl_secs: u64) -> Vec<(String, i64)> {
    let Ok(reg) = registry().lock() else {
        return Vec::new();
    };
    if reg.outage_until > now {
        return Vec::new();
    }
    let mut rows: Vec<(String, i64)> = reg
        .entries
        .iter()
        .filter(|(_, ts)| is_fresh(**ts, now, ttl_secs))
        .map(|(ip, ts)| (ip.to_string(), now.saturating_sub(*ts)))
        .collect();
    rows.sort_by_key(|row| row.1);
    rows.truncate(64);
    rows
}

/// Seconds left in the outage cooldown (0 when not tripped).
pub fn outage_remaining(now: i64) -> i64 {
    registry()
        .lock()
        .map(|reg| (reg.outage_until - now).max(0))
        .unwrap_or(0)
}

/// Forget every recorded failure (tests, cache flush, storm trip).
pub fn clear() {
    if let Ok(mut reg) = registry().lock() {
        reg.entries.clear();
        reg.recent.clear();
        reg.outage_until = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tests share the process-wide registry and run in parallel.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([203, 0, 113, last])
    }

    #[test]
    fn parses_direct_timeout_lines_only() {
        let direct = "connection: open connection to 120.204.207.74:80 using outbound/direct[DIRECT]: dial tcp 120.204.207.74:80: i/o timeout";
        assert_eq!(
            parse_direct_timeouts(direct),
            vec!["120.204.207.74".parse::<IpAddr>().unwrap()]
        );
        let v6 = "connection: open connection to [2406:da00::1]:443 using outbound/direct[DIRECT]: dial tcp [2406:da00::1]:443: i/o timeout";
        assert_eq!(
            parse_direct_timeouts(v6),
            vec!["2406:da00::1".parse::<IpAddr>().unwrap()]
        );
        // Domain-form dial: every address attempt is reported inside the
        // parenthesised, pipe-separated error list.
        let dual = "connection: open connection to ied-tqos-tgp.qq.com:443 using outbound/direct[DIRECT]: (dial tcp 117.185.141.218:443: i/o timeout | dial tcp 120.204.207.74:443: i/o timeout)";
        assert_eq!(
            parse_direct_timeouts(dual),
            vec![
                "117.185.141.218".parse::<IpAddr>().unwrap(),
                "120.204.207.74".parse::<IpAddr>().unwrap()
            ]
        );
        let mixed = "connection: open connection to host.example:443 using outbound/direct[DIRECT]: (dial tcp 1.2.3.4:443: i/o timeout | dial tcp 5.6.7.8:443: connect: connection refused)";
        assert_eq!(
            parse_direct_timeouts(mixed),
            vec!["1.2.3.4".parse::<IpAddr>().unwrap()]
        );
        // Refused means the host answered; not an unreachable address.
        let refused = "connection: open connection to 120.204.207.74:80 using outbound/direct[DIRECT]: dial tcp 120.204.207.74:80: connect: connection refused";
        assert!(parse_direct_timeouts(refused).is_empty());
        // A proxy dial pointing at a node must never blacklist the node IP.
        let proxied = "connection: open connection to 1.2.3.4:443 using outbound/vmess[n1]: dial tcp 5.6.7.8:443: i/o timeout";
        assert!(parse_direct_timeouts(proxied).is_empty());
    }

    fn reply_with_two_a() -> Vec<u8> {
        let query = wire::make_query(1, "multi.example", wire::TYPE_A);
        let parsed = wire::parse_query(&query).unwrap();
        let mut packet = query[..parsed.question_end].to_vec();
        packet[2] = 0x81;
        packet[3] = 0x80;
        packet[6..8].copy_from_slice(&2u16.to_be_bytes());
        for octets in [[120u8, 204, 207, 74], [117, 185, 141, 218]] {
            packet.extend_from_slice(&[0xc0, 0x0c]);
            packet.extend_from_slice(&wire::TYPE_A.to_be_bytes());
            packet.extend_from_slice(&1u16.to_be_bytes());
            packet.extend_from_slice(&300u32.to_be_bytes());
            packet.extend_from_slice(&4u16.to_be_bytes());
            packet.extend_from_slice(&octets);
        }
        packet
    }

    #[test]
    fn filters_recorded_address_from_multi_a_reply() {
        let _guard = TEST_LOCK.lock().unwrap();
        clear();
        let bad: IpAddr = "120.204.207.74".parse().unwrap();
        assert_eq!(record(bad, 10_000), RecordOutcome::Recorded);
        let reply = reply_with_two_a();
        let filtered = filter_reply(&reply, 10_010, 300).expect("filtered");
        assert_eq!(
            wire::answer_preview(&filtered, 4),
            vec!["117.185.141.218"]
        );
        assert!(filter_reply(&reply, 10_400, 300).is_none(), "ttl expired");
        assert!(filter_reply(&reply, 10_010, 0).is_none(), "disabled");
        clear();
    }

    #[test]
    fn single_ip_retries_never_trip_outage() {
        let _guard = TEST_LOCK.lock().unwrap();
        clear();
        for i in 0..50 {
            assert_eq!(record(ip(1), 20_000 + i), RecordOutcome::Recorded);
        }
        assert!(outage_remaining(20_050) == 0);
        clear();
    }

    #[test]
    fn burst_of_distinct_ips_trips_outage_and_clears_registry() {
        let _guard = TEST_LOCK.lock().unwrap();
        clear();
        let mut outcome = RecordOutcome::Recorded;
        for i in 0..STORM_DISTINCT_THRESHOLD as u8 {
            outcome = record(ip(i), 30_000);
            if i + 1 < STORM_DISTINCT_THRESHOLD as u8 {
                assert_eq!(outcome, RecordOutcome::Recorded);
            }
        }
        assert_eq!(outcome, RecordOutcome::Outage);
        let now = 30_000;
        assert_eq!(outage_remaining(now), STORM_COOLDOWN_SECS);
        assert!(snapshot(now, 300).is_empty(), "registry cleared on storm");
        assert!(
            filter_reply(&reply_with_two_a(), now, 300).is_none(),
            "no filtering during outage cooldown"
        );
        // Failures arriving during the cooldown are ignored.
        assert_eq!(record(ip(200), now + 1), RecordOutcome::Suppressed);
        assert!(snapshot(now + 1, 300).is_empty());
        // After the cooldown per-IP tracking resumes.
        let after = now + STORM_COOLDOWN_SECS + 1;
        assert_eq!(outage_remaining(after), 0);
        assert_eq!(record(ip(201), after), RecordOutcome::Recorded);
        assert_eq!(snapshot(after, 300).len(), 1);
        clear();
    }

    #[test]
    fn old_failures_fall_out_of_storm_window() {
        let _guard = TEST_LOCK.lock().unwrap();
        clear();
        for i in 0..STORM_DISTINCT_THRESHOLD as u8 - 1 {
            assert_eq!(record(ip(i), 40_000), RecordOutcome::Recorded);
        }
        // Window elapsed: the previous distinct failures must not combine
        // with a new one into a false outage.
        let later = 40_000 + STORM_WINDOW_SECS + 1;
        assert_eq!(record(ip(250), later), RecordOutcome::Recorded);
        assert_eq!(outage_remaining(later), 0);
        clear();
    }
}