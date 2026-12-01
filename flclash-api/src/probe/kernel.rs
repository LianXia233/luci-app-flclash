//! Kernel detection and dual adapters.
//!
//! mihomo and sing-box share the Clash controller surface but differ in what
//! `/group/{name}/delay` means and whether proxy objects carry a stable id.
//! Both adapters own those differences; the scheduler above them only sees
//! `UnifiedNode` and `ProbeResult`.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use serde_json::{json, Value};

use crate::ctrl::{ctrl_req, CtrlReply};
use crate::probe::node::{fallback_id, mihomo_fingerprints, singbox_fingerprints};
use crate::probe::types::{
    KernelCapabilities, KernelInfo, KernelKind, ProbeError, ProbeOptions, ProbeResult, UnifiedNode,
};

const BUILTIN: [&str; 8] = [
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "PASS-RULE",
    "COMPATIBLE",
    "GLOBAL",
    "REJECT-DROP",
];
const DEFAULT_TEST_URL: &str = "https://www.gstatic.com/generate_204";

/// The few state fields the probe path needs. Keeping this separate from
/// `AppState` lets the detached scheduler borrow controller access without
/// creating an `Arc<AppState>` cycle.
#[derive(Clone)]
pub struct ProbeContext {
    pub controller: String,
    pub secret: Option<String>,
    pub data_dir: std::path::PathBuf,
}

impl ProbeContext {
    pub fn from_state(st: &crate::state::AppState) -> Self {
        Self {
            controller: st.controller.clone(),
            secret: st.secret.clone(),
            data_dir: std::path::PathBuf::from(&st.data_dir),
        }
    }
}

pub fn urlencode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{:02X}", byte)),
        }
    }
    out
}

fn parse_api_version(body: &[u8]) -> String {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| {
            v.get("version")
                .or_else(|| v.get("meta").and_then(|m| m.get("version")))
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .unwrap_or_default()
}

pub async fn detect(st: &crate::state::AppState) -> KernelInfo {
    let configured = crate::coremgmt::active();
    let kind = KernelKind::from_config(&configured);
    let epoch = st.probe.epoch();
    let reply = ctrl_req(
        &st.controller,
        st.secret.as_deref(),
        "GET",
        "/version",
        None,
        Duration::from_secs(2),
    )
    .await;
    let (running, api_version) = match &reply {
        Ok(value) => (value.status < 500, parse_api_version(&value.body)),
        Err(_) => (false, String::new()),
    };
    // UCI is authoritative on the router. As a defence for development
    // setups (and for a controller started manually), the live banner wins
    // when it clearly names the other kernel.
    let kind = if api_version.to_ascii_lowercase().contains("sing-box") {
        KernelKind::SingBox
    } else if api_version.to_ascii_lowercase().contains("mihomo")
        || api_version.to_ascii_lowercase().starts_with('v')
    {
        KernelKind::Mihomo
    } else {
        kind
    };
    KernelInfo {
        kind: kind.as_str().into(),
        configured: true,
        running,
        api_version,
        api_reachable: running,
        epoch,
    }
}

pub fn capabilities_for(kind: KernelKind) -> KernelCapabilities {
    let mihomo = kind == KernelKind::Mihomo;
    let mut notes = Vec::new();
    if mihomo {
        notes.push("mihomo exposes per-node and per-group delay natively; the engine still probes each node individually so progress is uniform.".into());
    } else {
        notes.push("sing-box Clash API health-checks the selected member of a selector/urltest group; the engine therefore probes each member explicitly.".into());
        notes.push("sing-box proxy objects may omit a stable id; identity falls back to a config fingerprint.".into());
    }
    KernelCapabilities {
        kernel: kind.as_str().into(),
        node_list: true,
        native_node_delay: true,
        native_group_delay: mihomo,
        proxy_http: true,
        proxy_https: true,
        tcp: true,
        tls: true,
        dns: true,
        icmp: true,
        cancel: true,
        batch: true,
        notes,
    }
}

pub struct Adapter {
    pub kind: KernelKind,
}

impl Adapter {
    pub async fn new(st: &crate::state::AppState) -> Result<(Self, KernelInfo), ProbeError> {
        let info = detect(st).await;
        if !info.api_reachable {
            return Err(ProbeError::new(
                "kernel_api_unavailable",
                "kernel",
                "当前内核 API 不可达，无法启动测速",
            ));
        }
        let kind = if info.kind == "sing-box" {
            KernelKind::SingBox
        } else {
            KernelKind::Mihomo
        };
        Ok((Self { kind }, info))
    }

    pub fn capabilities(&self) -> KernelCapabilities {
        capabilities_for(self.kind)
    }

    pub fn kind(&self) -> KernelKind {
        self.kind
    }

    async fn get(
        &self,
        ctx: &ProbeContext,
        path: &str,
        timeout: Duration,
    ) -> Result<CtrlReply, ProbeError> {
        ctrl_req(
            &ctx.controller,
            ctx.secret.as_deref(),
            "GET",
            path,
            None,
            timeout,
        )
        .await
        .map_err(|err| ProbeError::new("kernel_api_error", "kernel", err).retryable(true))
    }

    /// Reads `/proxies`, filters out built-in/group objects and returns one
    /// entry per real outbound. `group` limits the result to its direct
    /// members; an empty group means "all real nodes".
    pub async fn nodes(
        &self,
        ctx: &ProbeContext,
        group: &str,
    ) -> Result<Vec<UnifiedNode>, ProbeError> {
        let reply = self.get(ctx, "/proxies", Duration::from_secs(5)).await?;
        let doc = serde_json::from_slice::<Value>(&reply.body)
            .map_err(|err| ProbeError::new("kernel_api_error", "nodes", err.to_string()))?;
        let proxies = doc
            .get("proxies")
            .and_then(|v| v.as_object())
            .ok_or_else(|| {
                ProbeError::new("invalid_node_list", "nodes", "controller 未返回 proxies")
            })?;

        // Membership is needed for every node, not only the selected group.
        let mut groups = HashMap::<String, Vec<String>>::new();
        let mut group_names = HashSet::new();
        for (name, value) in proxies {
            if let Some(all) = value.get("all").and_then(|v| v.as_array()) {
                group_names.insert(name.clone());
                let members: Vec<String> = all
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect();
                for member in &members {
                    groups.entry(member.clone()).or_default().push(name.clone());
                }
            }
        }

        let fingerprints = match self.kind {
            KernelKind::Mihomo => mihomo_fingerprints(&ctx.data_dir),
            KernelKind::SingBox => {
                singbox_fingerprints(&crate::profiles::active_singbox_path_for(&ctx.data_dir))
            }
        };
        let selected: HashSet<String> = if group.is_empty() {
            HashSet::new()
        } else {
            proxies
                .get(group)
                .and_then(|v| v.get("all"))
                .and_then(|v| v.as_array())
                .map(|all| {
                    all.iter()
                        .filter_map(|item| item.as_str().map(str::to_string))
                        .collect()
                })
                .ok_or_else(|| {
                    ProbeError::new("node_not_found", "nodes", format!("策略组不存在: {group}"))
                })?
        };

        let mut nodes = Vec::new();
        for (name, value) in proxies {
            if BUILTIN.contains(&name.as_str()) || group_names.contains(name) {
                continue;
            }
            if !selected.is_empty() && !selected.contains(name) {
                continue;
            }
            let node_type = value
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            // Controller-provided IDs are the preferred stable identity; the
            // config fingerprint covers sing-box and older controller builds.
            let id = value
                .get("id")
                .and_then(|v| v.as_str())
                .filter(|id| !id.is_empty())
                .map(|id| format!("{}:{id}", self.kind.as_str()))
                .or_else(|| fingerprints.get(name).cloned())
                .unwrap_or_else(|| fallback_id(self.kind.as_str(), name, &node_type));
            let history = value.get("history").and_then(|v| v.as_array());
            let last_delay = history
                .and_then(|items| items.last())
                .and_then(|item| item.get("delay"))
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            nodes.push(UnifiedNode {
                id,
                name: name.clone(),
                kernel: self.kind.as_str().into(),
                node_type,
                groups: {
                    let mut values = groups.get(name).cloned().unwrap_or_default();
                    values.sort();
                    values
                },
                delay_ms: last_delay,
                tested: history.map(|items| !items.is_empty()).unwrap_or(false),
            });
        }
        // Stable ordering makes the task progress deterministic and keeps
        // repeated UI renders from moving rows around.
        nodes.sort_by(|a, b| a.name.cmp(&b.name));
        if nodes.is_empty() {
            return Err(ProbeError::new(
                "invalid_node_list",
                "nodes",
                "没有可测试的节点",
            ));
        }
        Ok(nodes)
    }

    /// Native proxy test. Both kernels run a real request through the proxy
    /// for this node; the result is not a direct TCP handshake.
    pub async fn probe_node(
        &self,
        ctx: &ProbeContext,
        task_id: &str,
        info: &KernelInfo,
        node: &UnifiedNode,
        options: &ProbeOptions,
    ) -> ProbeResult {
        let mut result = ProbeResult::base(task_id, info, node, options.mode.as_str());
        let target = if options.url.trim().is_empty() {
            DEFAULT_TEST_URL
        } else {
            options.url.trim()
        };
        result.target = Some(target.to_string());
        let timeout = options.timeout_ms.clamp(500, 30_000);
        let path = format!(
            "/proxies/{}/delay?timeout={}&url={}",
            urlencode(&node.name),
            timeout,
            urlencode(target)
        );
        let reply = match self
            .get(ctx, &path, Duration::from_millis(timeout + 2_000))
            .await
        {
            Ok(reply) => reply,
            Err(err) => {
                let timed_out = err.message.to_ascii_lowercase().contains("timeout")
                    || err.message.to_ascii_lowercase().contains("timed out");
                result.error = Some(if timed_out {
                    ProbeError::new("proxy_timeout", "proxy", "控制器等待代理测速超时")
                        .native(err.message)
                        .retryable(true)
                } else {
                    err
                });
                result.finish();
                return result;
            }
        };
        let parsed = serde_json::from_slice::<Value>(&reply.body).ok();
        let delay = parsed
            .as_ref()
            .and_then(|v| v.get("delay").and_then(|v| v.as_i64()))
            .unwrap_or(0);
        result.native_result = parsed.clone();
        if reply.status >= 400 {
            result.error = Some(
                ProbeError::new(
                    "proxy_handshake_error",
                    "proxy",
                    format!("内核返回 HTTP {}", reply.status),
                )
                .native(crate::ctrl::redact_error(
                    String::from_utf8_lossy(&reply.body).trim(),
                )),
            );
            result.finish();
            return result;
        }
        if delay > 0 {
            result.total_ms = Some(delay as u64);
            result.proxy_ms = Some(delay as u64);
            result.status = "success".into();
            result.finish();
            if result.status != "success" {
                result.status = "success".into();
            }
            return result;
        }
        // A zero from the delay endpoint is a real proxy timeout/failure;
        // the controller does not expose a finer cause. Keep the raw body so
        // the UI can show the kernel's own message instead of inventing one.
        let native = parsed
            .as_ref()
            .and_then(|v| v.get("error").and_then(|v| v.as_str()))
            .unwrap_or("")
            .to_string();
        result.error = Some(
            ProbeError::new("proxy_timeout", "proxy", "代理请求超时或节点不可用").native(native),
        );
        result.finish();
        result.status = "timeout".into();
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urlencode_keeps_query_safe_and_escapes_unicode() {
        assert_eq!(urlencode("https://a/b?x=1"), "https%3A%2F%2Fa%2Fb%3Fx%3D1");
        assert_eq!(urlencode("🇸🇬 SGP"), "%F0%9F%87%B8%F0%9F%87%AC%20SGP");
    }

    #[test]
    fn capabilities_are_not_identical() {
        let m = capabilities_for(KernelKind::Mihomo);
        let s = capabilities_for(KernelKind::SingBox);
        assert!(m.native_group_delay);
        assert!(!s.native_group_delay);
        assert!(s.native_node_delay);
    }
}
