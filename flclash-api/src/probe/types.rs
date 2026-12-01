//! Unified probe model shared by both kernels and both transports.
//!
//! A result always carries: which kernel produced it, which node identity it
//! belongs to, which real test ran, the measured stages and a structured
//! error. Failure is never flattened into `timeout`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KernelKind {
    Mihomo,
    SingBox,
}

impl KernelKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mihomo => "mihomo",
            Self::SingBox => "sing-box",
        }
    }
    pub fn from_config(value: &str) -> Self {
        if value == "sing-box" {
            Self::SingBox
        } else {
            Self::Mihomo
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KernelInfo {
    pub kind: String,
    pub configured: bool,
    pub running: bool,
    pub api_version: String,
    pub api_reachable: bool,
    pub epoch: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KernelCapabilities {
    pub kernel: String,
    pub node_list: bool,
    pub native_node_delay: bool,
    pub native_group_delay: bool,
    pub proxy_http: bool,
    pub proxy_https: bool,
    pub tcp: bool,
    pub tls: bool,
    pub dns: bool,
    pub icmp: bool,
    pub cancel: bool,
    pub batch: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ProbeMode {
    Native,
    Http,
    Https,
    Tcp,
    Tls,
    Dns,
    Icmp,
}

impl ProbeMode {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "native" | "proxy" | "proxy-http" => Some(Self::Native),
            "http" => Some(Self::Http),
            "https" => Some(Self::Https),
            "tcp" => Some(Self::Tcp),
            "tls" => Some(Self::Tls),
            "dns" => Some(Self::Dns),
            "icmp" | "ping" => Some(Self::Icmp),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Http => "http",
            Self::Https => "https",
            Self::Tcp => "tcp",
            Self::Tls => "tls",
            Self::Dns => "dns",
            Self::Icmp => "icmp",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnifiedNode {
    pub id: String,
    pub name: String,
    pub kernel: String,
    #[serde(rename = "type")]
    pub node_type: String,
    pub groups: Vec<String>,
    pub delay_ms: i64,
    pub tested: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeOptions {
    pub mode: String,
    pub url: String,
    pub timeout_ms: u64,
    pub concurrency: usize,
    pub download_limit: usize,
    pub follow_redirects: usize,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        Self {
            mode: "native".into(),
            url: "https://www.gstatic.com/generate_204".into(),
            timeout_ms: 5000,
            concurrency: 8,
            download_limit: 256 * 1024,
            follow_redirects: 3,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeError {
    pub code: String,
    pub message: String,
    pub stage: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retryable: Option<bool>,
}

impl ProbeError {
    pub fn new(code: &str, stage: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            stage: stage.into(),
            native: None,
            retryable: None,
        }
    }
    pub fn native(mut self, text: impl Into<String>) -> Self {
        let value = text.into();
        if !value.is_empty() {
            self.native = Some(value);
        }
        self
    }
    pub fn retryable(mut self, value: bool) -> Self {
        self.retryable = Some(value);
        self
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeResult {
    pub task_id: String,
    pub kernel: String,
    pub node_id: String,
    pub node_name: String,
    pub node_type: String,
    pub test_mode: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttfb_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_speed_bps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ProbeError>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_result: Option<Value>,
    pub started_at: i64,
    pub finished_at: i64,
}

impl ProbeResult {
    pub fn base(task_id: &str, info: &KernelInfo, node: &UnifiedNode, mode: &str) -> Self {
        Self {
            task_id: task_id.into(),
            kernel: info.kind.clone(),
            node_id: node.id.clone(),
            node_name: node.name.clone(),
            node_type: node.node_type.clone(),
            test_mode: mode.into(),
            status: "running".into(),
            target: None,
            resolved_ip: None,
            dns_ms: None,
            tcp_ms: None,
            tls_ms: None,
            proxy_ms: None,
            ttfb_ms: None,
            download_ms: None,
            total_ms: None,
            download_speed_bps: None,
            http_status: None,
            error: None,
            native_result: None,
            started_at: crate::events::now_millis(),
            finished_at: 0,
        }
    }
    pub fn finish(&mut self) {
        self.finished_at = crate::events::now_millis();
        if self.error.is_some() {
            self.status = "failed".into();
        } else if self.total_ms.unwrap_or(0) == 0 {
            self.status = "failed".into();
        } else {
            self.status = "success".into();
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeStats {
    pub total: usize,
    pub success: usize,
    pub failed: usize,
    pub timeout: usize,
    pub cancelled: usize,
    pub unsupported: usize,
    pub min_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub average_ms: Option<f64>,
    pub median_ms: Option<f64>,
    pub p50_ms: Option<f64>,
    pub p90_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub p99_ms: Option<f64>,
    pub success_rate: f64,
}

fn percentile(sorted: &[f64], p: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = (p / 100.0) * (sorted.len() as f64 - 1.0);
    let low = rank.floor() as usize;
    let high = rank.ceil() as usize;
    if low == high {
        Some(sorted[low])
    } else {
        let weight = rank - low as f64;
        Some(sorted[low] * (1.0 - weight) + sorted[high] * weight)
    }
}

pub fn summarize(results: &[ProbeResult]) -> ProbeStats {
    let mut stats = ProbeStats {
        total: results.len(),
        ..Default::default()
    };
    let mut latencies = Vec::new();
    for result in results {
        match result.status.as_str() {
            "success" => {
                stats.success += 1;
                if let Some(ms) = result.total_ms.or(result.proxy_ms).or(result.ttfb_ms) {
                    if ms > 0 {
                        latencies.push(ms as f64);
                    }
                }
            }
            "timeout" => stats.timeout += 1,
            "cancelled" => stats.cancelled += 1,
            "unsupported" => stats.unsupported += 1,
            _ => stats.failed += 1,
        }
    }
    if stats.total > 0 {
        stats.success_rate = stats.success as f64 / stats.total as f64;
    }
    latencies.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    if let (Some(first), Some(last)) = (latencies.first(), latencies.last()) {
        stats.min_ms = Some(*first);
        stats.max_ms = Some(*last);
        stats.average_ms = Some(latencies.iter().sum::<f64>() / latencies.len() as f64);
        stats.median_ms = percentile(&latencies, 50.0);
        stats.p50_ms = stats.median_ms;
        stats.p90_ms = percentile(&latencies, 90.0);
        stats.p95_ms = percentile(&latencies, 95.0);
        stats.p99_ms = percentile(&latencies, 99.0);
    }
    stats
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(status: &str, total: Option<u64>) -> ProbeResult {
        ProbeResult {
            task_id: "t".into(),
            kernel: "mihomo".into(),
            node_id: "n".into(),
            node_name: "n".into(),
            node_type: "ss".into(),
            test_mode: "native".into(),
            status: status.into(),
            target: None,
            resolved_ip: None,
            dns_ms: None,
            tcp_ms: None,
            tls_ms: None,
            proxy_ms: None,
            ttfb_ms: None,
            download_ms: None,
            total_ms: total,
            download_speed_bps: None,
            http_status: None,
            error: None,
            native_result: None,
            started_at: 0,
            finished_at: 0,
        }
    }

    #[test]
    fn failures_are_not_counted_as_zero_latency() {
        let stats = summarize(&[
            result("success", Some(40)),
            result("success", Some(80)),
            result("timeout", None),
            result("failed", None),
        ]);
        assert_eq!(stats.success, 2);
        assert_eq!(stats.timeout, 1);
        assert_eq!(stats.average_ms, Some(60.0));
        assert_eq!(stats.p50_ms, Some(60.0));
        assert_eq!(stats.success_rate, 0.5);
    }
}
