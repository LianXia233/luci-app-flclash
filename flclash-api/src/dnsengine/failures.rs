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
