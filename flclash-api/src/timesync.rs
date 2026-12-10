//! Built-in SNTP clock sync for log timestamps.
//!
//! OpenWrt normally runs `sysntpd`, but a cold boot can still bring the API
//! up before the clock is sane. Syslog stamps from that window would otherwise
//! show 1970 and make the log page unusable. This module performs a small
//! RFC 4330 client directly over UDP (no extra dependency), sets the clock
//! once when it is clearly wrong, and then corrects drift periodically.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::net::UdpSocket;
use tokio::process::Command;

/// Seconds between 1900-01-01 (NTP) and 1970-01-01 (Unix).
const NTP_UNIX_OFFSET: u64 = 2_208_988_800;
/// Anything older than 2024-01-01 is treated as an unsynced clock.
const MIN_UNIX_SECS: u64 = 1_704_067_200;
const SYNC_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const QUERY_TIMEOUT: Duration = Duration::from_millis(1500);
/// Ignore sub-second jitter; only write the clock when it is meaningfully off.
const MIN_OFFSET_SECS: i64 = 2;
const SERVERS: &[&str] = &[
    "ntp.tencent.com",
    "ntp.aliyun.com",
    "223.5.5.5",
    "time.cloudflare.com",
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

async fn sync_once() -> bool {
    for server in SERVERS {
        let Some(offset) = query(server).await else {
            continue;
        };
        if offset.abs() < MIN_OFFSET_SECS {
            eprintln!("[flclash timesync] {} clock already synced (offset {}s)", server, offset);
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
                eprintln!(
                    "[flclash timesync] clock set from {} (offset {}s)",
                    server, offset
                );
                return true;
            }
            Ok(status) => eprintln!(
                "[flclash timesync] date -s failed for {}: {}",
                server, status
            ),
            Err(err) => eprintln!("[flclash timesync] date -s failed for {}: {}", server, err),
        }
    }
    eprintln!("[flclash timesync] no reachable NTP server");
    false
}

/// Start the sync loop. An obviously wrong clock is fixed immediately; later
/// passes only run on a long interval so a reachable server can correct drift
/// without competing with `sysntpd` for clock writes.
pub fn spawn() {
    tokio::spawn(async move {
        if needs_sync() {
            eprintln!("[flclash timesync] system clock is not sane, syncing now");
            let _ = sync_once().await;
        }
        loop {
            tokio::time::sleep(SYNC_INTERVAL).await;
            let _ = sync_once().await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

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
