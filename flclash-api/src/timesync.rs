//! Built-in SNTP clock sync for log timestamps.
//!
//! OpenWrt normally runs `sysntpd`, but a cold boot can still bring the API
//! up before the clock is sane. Syslog stamps from that window would otherwise
//! show 1970 and make the log page unusable. This module performs a small
//! RFC 4330 client directly over UDP (no extra dependency), sets the clock
//! once when it is clearly wrong, and then corrects drift periodically.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::net::UdpSocket;
use tokio::process::Command;

use crate::state::AppState;

/// Emit through the structured ring instead of stderr: procd tags stderr as
/// daemon.err, so a routine "no reachable NTP server" every six hours would
/// inflate the ERROR count on the status page. `push_app_log` writes a
/// daemon.info prefix for every level except "error" and mirrors to the WebUI.
fn log(st: &AppState, level: &str, message: &str) {
    crate::logring::push_app_log(st, "clock", level, message);
}

/// Seconds between 1900-01-01 (NTP) and 1970-01-01 (Unix).
const NTP_UNIX_OFFSET: u64 = 2_208_988_800;
/// Anything older than 2024-01-01 is treated as an unsynced clock.
const MIN_UNIX_SECS: u64 = 1_704_067_200;
const SYNC_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const QUERY_TIMEOUT: Duration = Duration::from_millis(1500);
/// Ignore sub-second jitter; only write the clock when it is meaningfully off.
const MIN_OFFSET_SECS: i64 = 2;
/// Hostname servers only: a bare IP has no DNS fallback if its NTP port is
/// filtered, while each hostname can resolve to multiple addresses.
const SERVERS: &[&str] = &[
    "ntp.tencent.com",
    "time.cloudflare.com",
    "ntp.aliyun.com",
];

fn unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn needs_sync() -> bool {
    unix_secs() < MIN_UNIX_SECS as i64
}

fn encode_request(now: i64) -> [u8; 48] {
    let mut packet = [0u8; 48];
    // LI = 0, VN = 4, mode = 3 (client).
    packet[0] = 0x23;
    let ntp_secs = (now as u64).saturating_add(NTP_UNIX_OFFSET);
    packet[40..48].copy_from_slice(&ntp_secs.to_be_bytes());
    packet
}

fn decode_secs(packet: &[u8], offset: usize) -> Option<i64> {
    let bytes: [u8; 8] = packet.get(offset..offset + 8)?.try_into().ok()?;
    Some(u64::from_be_bytes(bytes).saturating_sub(NTP_UNIX_OFFSET) as i64)
}

async fn query(server: &str) -> Option<i64> {
    let addrs: Vec<_> = tokio::net::lookup_host((server, 123))
        .await
        .ok()?
        .filter(|addr| addr.is_ipv4())
        .collect();
    let addr = *addrs.first()?;
    let socket = UdpSocket::bind("0.0.0.0:0").await.ok()?;

    let send_at = unix_secs();
    let request = encode_request(send_at);
    socket.send_to(&request, addr).await.ok()?;
    let mut reply = [0u8; 48];
    let (len, _) = tokio::time::timeout(QUERY_TIMEOUT, socket.recv_from(&mut reply))
        .await
        .ok()?
        .ok()?;
    if len < 48 {
        return None;
    }
    let recv_at = unix_secs();
    // Server receive (t2) and transmit (t3) timestamps, followed by the local
    // receive time (t4). Symmetric delay cancels out in the standard offset.
    let t2 = decode_secs(&reply, 32)?;
    let t3 = decode_secs(&reply, 40)?;
    if t2 <= MIN_UNIX_SECS as i64 || t3 <= MIN_UNIX_SECS as i64 {
        return None;
    }
    Some(((t2 - send_at) + (t3 - recv_at)) / 2)
}

async fn sync_once(st: &AppState) -> bool {
    for server in SERVERS {
        let Some(offset) = query(server).await else {
            continue;
        };
        if offset.abs() < MIN_OFFSET_SECS {
            log(st, "info", &format!("{} 时钟已同步（偏差 {}s）", server, offset));
            return true;
        }
        let target = unix_secs() + offset;
        let result = Command::new("date")
            .arg("-s")
            .arg(format!("@{}", target))
            .status()
            .await;
        match result {
            Ok(status) if status.success() => {
                log(st, "info", &format!("时钟已从 {} 校准（偏差 {}s）", server, offset));
                return true;
            }
            Ok(status) => log(st, "warn", &format!("{} 时钟写入失败: {}", server, status)),
            Err(err) => log(st, "warn", &format!("{} 时钟写入失败: {}", server, err)),
        }
    }
    log(st, "warn", "没有可达的 NTP 服务器（系统时钟由 sysntpd 维护）");
    false
}

/// Start the sync loop. An obviously wrong clock is fixed immediately; later
/// passes only run on a long interval so a reachable server can correct drift
/// without competing with `sysntpd` for clock writes.
pub fn spawn(st: Arc<AppState>) {
    tokio::spawn(async move {
        if needs_sync() {
            log(&st, "warn", "系统时钟异常，正在校时");
            let _ = sync_once(&st).await;
        }
        loop {
            tokio::time::sleep(SYNC_INTERVAL).await;
            let _ = sync_once(&st).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn servers_are_all_hostnames() {
        assert_eq!(SERVERS.len(), 3);
        for server in SERVERS {
            assert!(
                server.parse::<std::net::IpAddr>().is_err(),
                "NTP server must be a hostname so DNS can return multiple addresses"
            );
        }
        assert!(SERVERS.contains(&"ntp.tencent.com"));
        assert!(SERVERS.contains(&"ntp.aliyun.com"));
        assert!(SERVERS.contains(&"time.cloudflare.com"));
    }

    #[test]
    fn request_is_mode_4_client_with_ntp_timestamp() {
        let packet = encode_request(1_700_000_000);
        assert_eq!(packet[0], 0x23);
        assert_eq!(packet.len(), 48);
        let stamp = u64::from_be_bytes(packet[40..48].try_into().unwrap());
        assert_eq!(stamp, 1_700_000_000 + NTP_UNIX_OFFSET);
    }

    #[test]
    fn decode_rejects_truncated_packets() {
        assert_eq!(decode_secs(&[0u8; 8], 40), None);
    }

    #[test]
    fn decode_returns_unix_seconds() {
        let mut packet = [0u8; 48];
        let stamp = (1_700_000_123u64 + NTP_UNIX_OFFSET).to_be_bytes();
        packet[40..48].copy_from_slice(&stamp);
        assert_eq!(decode_secs(&packet, 40), Some(1_700_000_123));
    }
}
