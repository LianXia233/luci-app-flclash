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

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};

use super::wire;

/// Upper bound on tracked addresses. The map is pruned lazily, so a chatty
/// router cannot grow it without bound.
const MAX_ENTRIES: usize = 4096;
/// Entries older than this are always pruned, regardless of configured TTL.
const MAX_AGE_SECS: i64 = 3600;

fn registry() -> &'static Mutex<HashMap<IpAddr, i64>> {
    static REGISTRY: OnceLock<Mutex<HashMap<IpAddr, i64>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Extracts the destination IP from a sing-box DIRECT dial-timeout log line.
/// Returns `None` for any other line (including proxy dials and refused
/// connections, which do not prove the address is unreachable).
pub fn parse_direct_timeout(payload: &str) -> Option<IpAddr> {
    let lower = payload.to_ascii_lowercase();
    if !lower.contains("open connection to ") || !lower.contains("outbound/direct") {
        return None;
    }
    if !(lower.contains("i/o timeout")
        || lower.contains("no route to host")
        || lower.contains("network is unreachable"))
    {
        return None;
    }
    let start = lower.find("open connection to ")? + "open connection to ".len();
    let rest = payload.get(start..)?;
    let target = rest.split_whitespace().next()?;
    let host = if let Some(stripped) = target.strip_prefix('[') {
        stripped.split(']').next()?
    } else {
        target.rsplit_once(':')?.0
    };
    host.parse::<IpAddr>().ok()
}

/// Records a failed direct dial at `now` (unix seconds).
pub fn record(ip: IpAddr, now: i64) {
    let Ok(mut map) = registry().lock() else {
        return;
    };
    if map.len() >= MAX_ENTRIES {
        let cutoff = now.saturating_sub(MAX_AGE_SECS);
        map.retain(|_, ts| *ts > cutoff);
        if map.len() >= MAX_ENTRIES {
            map.clear();
        }
    }
    map.insert(ip, now);
}

fn is_fresh(ts: i64, now: i64, ttl_secs: u64) -> bool {
    ttl_secs > 0 && now.saturating_sub(ts) < ttl_secs as i64
}

/// Drops failed addresses from a DNS answer when at least one healthy
/// address survives. Returns `None` when the packet needs no change.
pub fn filter_reply(packet: &[u8], now: i64, ttl_secs: u64) -> Option<Vec<u8>> {
    if ttl_secs == 0 {
        return None;
    }
    let map = registry().lock().ok()?;
    if map.is_empty() {
        return None;
    }
    wire::drop_failed_addresses(packet, |ip| {
        map.get(&ip).is_some_and(|ts| is_fresh(*ts, now, ttl_secs))
    })
}

/// Currently active failures (IP, seconds since last failure), for status.
pub fn snapshot(now: i64, ttl_secs: u64) -> Vec<(String, i64)> {
    let Ok(map) = registry().lock() else {
        return Vec::new();
    };
    let mut rows: Vec<(String, i64)> = map
        .iter()
        .filter(|(_, ts)| is_fresh(**ts, now, ttl_secs))
        .map(|(ip, ts)| (ip.to_string(), now.saturating_sub(*ts)))
        .collect();
    rows.sort_by_key(|row| row.1);
    rows.truncate(64);
    rows
}

/// Forget every recorded failure (tests, cache flush).
pub fn clear() {
    if let Ok(mut map) = registry().lock() {
        map.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tests share the process-wide registry and run in parallel.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn parses_direct_timeout_lines_only() {
        let direct = "connection: open connection to 120.204.207.74:80 using outbound/direct[DIRECT]: dial tcp 120.204.207.74:80: i/o timeout";
        assert_eq!(
            parse_direct_timeout(direct),
            Some("120.204.207.74".parse().unwrap())
        );
        let v6 = "connection: open connection to [2406:da00::1]:443 using outbound/direct[DIRECT]: dial tcp [2406:da00::1]:443: i/o timeout";
        assert_eq!(
            parse_direct_timeout(v6),
            Some("2406:da00::1".parse().unwrap())
        );
        // Refused means the host answered; not an unreachable address.
        let refused = "connection: open connection to 120.204.207.74:80 using outbound/direct[DIRECT]: dial tcp 120.204.207.74:80: connect: connection refused";
        assert_eq!(parse_direct_timeout(refused), None);
        // A proxy dial pointing at a node must never blacklist the node IP.
        let proxied = "connection: open connection to 1.2.3.4:443 using outbound/vmess[n1]: dial tcp 5.6.7.8:443: i/o timeout";
        assert_eq!(parse_direct_timeout(proxied), None);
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
        record(bad, 10_000);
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
}
